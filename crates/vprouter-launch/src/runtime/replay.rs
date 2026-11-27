//! Start step 6: durable journal replay into [`super::reconcile::Inputs`].
//!
//! The pristine owner observes the journal, scopes and staged container read-only.
//! - the journal is `<primary exit state_dir>/namespaces.json`, the same
//!   records directory `owned::Journal` writes under the allocation lock; it is
//!   replayed per member by `owned::replay_member` (never adopted);
//! - scope population is each recorded role scope's `cgroup.events`, under the
//!   installed manager's scope parent;
//! - the container input is the owner-staged launch spec
//!   ([`super::staging`]): a recorded container is restarted, never adopted,
//!   with `Origin::ExistingAdmitted`; a staged file that does not parse as
//!   this deployment's spec is a foreign resource.
//!
//! Any ambiguity anywhere folds into `Journal::Ambiguous`, which reconcile
//! turns into `ambiguous_resources`.
use super::super::owned::{self, Replayed};
use super::super::supervision::{Domains, OwnerDomainRecord, Role};
use super::reconcile::{Boot, Container, Inputs, Journal, Scopes};
use super::reconcile::{Outcome, reconcile};
use super::status::Blocked;
use super::{Seam, Unavailable};
use rustix::fs::{self, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use vprouter_core::allocation::AllocationRecord;

const JOURNAL: &str = "namespaces.json";
const MAX: u64 = 262_145;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    Guard(owned::Identity),
    Executor,
}
type Placements = BTreeMap<String, Placement>;

#[derive(Debug, Default, PartialEq, Eq)]
struct History {
    members: Vec<Replayed>,
    // A placed guard has a durable cgroup identity. Executor records identify
    // the process and namespace, but do not record a cgroup identity.
    placed: Placements,
    // Full custody/preparation validation belongs to owned::Record. A
    // coarse projection of this history can defer, never authorize reuse.
    needs_custody_validation: bool,
}

/// Fold every member's replay with the observed scope population and staged
/// container. Pure: the unit-tested core of step 6.
pub(crate) fn fold(
    members: &[Replayed],
    current_boot: &str,
    scopes: Scopes,
    container: Container,
) -> Inputs {
    let mut journal = Journal::None;
    let mut epoch = None;
    for member in members {
        let recorded = match member {
            Replayed::None => continue,
            Replayed::Ambiguous => {
                journal = Journal::Ambiguous;
                break;
            }
            Replayed::Terminal { boot, .. } | Replayed::Live { boot, .. } => boot.as_str(),
        };
        // Comparing just Same/Previous conflates two distinct old boots.
        if !boot_uuid(recorded) || epoch.replace(recorded).is_some_and(|old| old != recorded) {
            journal = Journal::Ambiguous;
            break;
        }
        // BeginTerminal is written BEFORE spawning the executors. Replayed
        // supplies neither verified completions nor original cgroup pins.
        // Both forms are history only and must take the non-destructive row.
        journal = Journal::Live;
    }
    Inputs {
        journal: if boot_uuid(current_boot) {
            journal
        } else {
            Journal::Ambiguous
        },
        boot: if epoch.is_some_and(|id| id != current_boot) {
            Boot::Previous
        } else {
            Boot::Same
        },
        scopes,
        container,
        deadline_passed: false,
    }
}

fn boot_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

/// Every role scope any member recorded, deduplicated, in record order.
pub(crate) fn recorded_scopes(members: &[Replayed]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for member in members {
        if let Replayed::Terminal { scopes, .. } | Replayed::Live { scopes, .. } = member {
            for scope in scopes {
                if !out.contains(scope) {
                    out.push(scope.clone());
                }
            }
        }
    }
    out
}

/// One scope's `cgroup.events` → its population. `None` is an absent scope.
pub(crate) fn populated(events: &str) -> Option<bool> {
    let mut found = None;
    for line in events.lines() {
        if let Some(value) = line.strip_prefix("populated ") {
            if found.is_some() {
                return None;
            }
            found = match value {
                "0" => Some(false),
                "1" => Some(true),
                _ => return None,
            };
        }
    }
    found
}

/// Fold per-scope observations: `Some(None)` absent, `Some(Some(p))` present
/// with population `p`, `None` unreadable.
pub(crate) fn fold_scopes(observed: &[Option<Option<bool>>]) -> Scopes {
    let mut out = Scopes::Absent;
    for scope in observed {
        match scope {
            None => return Scopes::Unreadable,
            Some(Some(true)) => out = Scopes::Populated,
            Some(Some(false)) if out == Scopes::Absent => out = Scopes::Quiescent,
            Some(_) => {}
        }
    }
    out
}

/// A role scope name exactly as `Domains::unit` writes it; anything else in a
/// replayed record never becomes a path component.
fn scope_name(name: &str) -> bool {
    name.starts_with("vprouter-v2-")
        && name.ends_with(".scope")
        && name.len() <= 200
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        && !name.contains("..")
}

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

fn cgroup_dir(dir: BorrowedFd<'_>, path: &str) -> rustix::io::Result<OwnedFd> {
    let fd = fs::openat2(dir, path, DIR, Mode::empty(), BENEATH)?;
    let stat = fs::fstat(&fd)?;
    if stat.st_uid != 0 || stat.st_gid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(Errno::ACCESS);
    }
    Ok(fd)
}

fn scope_parent(parent: &str) -> Option<OwnedFd> {
    let root = fs::open("/sys/fs/cgroup", DIR | OFlags::NOFOLLOW, Mode::empty()).ok()?;
    if fs::fstatfs(&root).ok()?.f_type as u64 != 0x63677270 {
        return None;
    }
    cgroup_dir(root.as_fd(), parent).ok()
}

/// Only ENOENT for the scope itself under a verified parent means absent.
/// A missing events file or manager parent is an unreadable observation.
fn observe_scope(
    parent: BorrowedFd<'_>,
    name: &str,
    original: Option<&Placement>,
    same_boot: bool,
) -> Option<Option<bool>> {
    if !scope_name(name) {
        return None;
    }
    let group = match cgroup_dir(parent, name) {
        Ok(dir) => dir,
        Err(Errno::NOENT) if original.is_none() || !same_boot => return Some(None),
        Err(_) => return None,
    };
    let identity = owned::Identity::of(&group).ok()?;
    let events = fs::openat2(
        &group,
        "cgroup.events",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        BENEATH,
    )
    .ok()?;
    let mut text = String::new();
    let count = std::fs::File::from(events)
        .take(4097)
        .read_to_string(&mut text)
        .ok()?;
    if count > 4096 {
        return None;
    }
    let live = populated(&text)?;
    if !attributed_population(original, identity, same_boot, live) {
        return None;
    }
    if !live {
        let procs = fs::openat2(
            &group,
            "cgroup.procs",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            BENEATH,
        )
        .ok()?;
        if rustix::io::read(procs, &mut [0u8; 1]).ok()? != 0 {
            return None;
        }
    }
    if owned::Identity::of(cgroup_dir(parent, name).ok()?).ok()? != identity {
        return None;
    }
    Some(Some(live))
}

// An unpinned populated leaf can defer startup. Only a matching original
// can establish a live-empty readback. A replaced guard is always ambiguous.
fn attributed_population(
    original: Option<&Placement>,
    current: owned::Identity,
    same_boot: bool,
    populated: bool,
) -> bool {
    match (same_boot, original) {
        (true, Some(Placement::Guard(expected))) => *expected == current,
        _ => populated,
    }
}

/// The journal bytes, `None` when no journal (or no records directory) was
/// ever written. An unsafe directory or file is a refusal, not "absent".
pub(crate) fn read_journal(records: &Path) -> Result<Option<Vec<u8>>, Blocked> {
    if !super::super::spec::safe_absolute(records) {
        return Err(Blocked::Ambiguous);
    }
    // owned::directory deliberately erases ENOENT. Here absence is a
    // decision-table input, so preserve it only below a trusted ancestor.
    let mut dir =
        fs::open("/", DIR | OFlags::NOFOLLOW, Mode::empty()).map_err(|_| Blocked::Ambiguous)?;
    for component in records.components().skip(1) {
        let st = fs::fstat(&dir).map_err(|_| Blocked::Ambiguous)?;
        if st.st_uid != 0 || st.st_gid != 0 || st.st_mode & 0o022 != 0 {
            return Err(Blocked::Ambiguous);
        }
        dir = match fs::openat(
            &dir,
            component.as_os_str(),
            DIR | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(next) => next,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Blocked::Ambiguous),
        };
    }
    let st = fs::fstat(&dir).map_err(|_| Blocked::Ambiguous)?;
    if st.st_uid != 0 || st.st_gid != 0 || st.st_mode & 0o7777 != 0o700 {
        return Err(Blocked::Ambiguous);
    }
    let opened = fs::openat(
        &dir,
        JOURNAL,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    );
    // Both journal writers preserve interrupted transactions. Even an intact
    // previous commit cannot settle which native side effects took place.
    for entry in fs::Dir::read_from(&dir).map_err(|_| Blocked::Ambiguous)? {
        let entry = entry.map_err(|_| Blocked::Ambiguous)?;
        let name = entry.file_name().to_bytes();
        if name == b".owner-journal.pending"
            || name
                .strip_prefix(b".namespaces-")
                .is_some_and(|pid| !pid.is_empty() && pid.iter().all(u8::is_ascii_digit))
        {
            return Err(Blocked::Ambiguous);
        }
    }
    let named = fs::statat(&dir, JOURNAL, fs::AtFlags::SYMLINK_NOFOLLOW);
    let (fd, named) = match (opened, named) {
        (Ok(fd), Ok(named)) => (fd, named),
        (Err(Errno::NOENT), Err(Errno::NOENT)) => return Ok(None),
        _ => return Err(Blocked::Ambiguous),
    };
    let s = rustix::fs::fstat(&fd).map_err(|_| Blocked::Ambiguous)?;
    if (s.st_dev, s.st_ino) != (named.st_dev, named.st_ino)
        || s.st_uid != 0
        || s.st_gid != 0
        || s.st_mode & 0o7777 != 0o600
        || s.st_nlink != 1
        || FileType::from_raw_mode(s.st_mode) != FileType::RegularFile
    {
        return Err(Blocked::Ambiguous);
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX)
        .read_to_end(&mut bytes)
        .map_err(|_| Blocked::Ambiguous)?;
    // Oversized bytes are passed on: `replay_member` refuses them as
    // ambiguous, exactly as the writer's own reader does.
    Ok(Some(bytes))
}

// replay_member decodes the complete deny_unknown_fields writer schema,
// but it selects one exit at a time. Check cross-member ownership before
// using ANY returned scope name or comparing the recorded boot.
#[derive(serde::Deserialize)]
struct Header {
    primary_exit_id: String,
    base_network: Option<owned::Identity>,
    owner_network: Option<owned::Identity>,
    owner_epoch: Option<OwnerDomainRecord>,
    entries: Vec<Member>,
}

#[derive(serde::Deserialize)]
struct Member {
    exit_id: String,
    data_name: String,
    transport_name: String,
    phase: String,
    data: Option<owned::Identity>,
    transport: Option<owned::Identity>,
    links: Option<serde::de::IgnoredAny>,
    producer: Option<serde::de::IgnoredAny>,
    preparation: Option<serde::de::IgnoredAny>,
    attempt: Option<Attempt>,
    terminal: Option<Terminal>,
}
#[derive(serde::Deserialize)]
struct Attempt {
    exit_id: String,
    owner: OwnerDomainRecord,
    lifecycle: String,
    allocation: String,
    scopes: [String; 4],
    guard_group: Option<owned::Identity>,
}
#[derive(serde::Deserialize)]
struct Terminal {
    lifecycle: String,
    binding: vprouter_core::health::Binding,
    executors: Vec<owned::ExecutorIdentity>,
}

fn members(record: &AllocationRecord, bytes: Option<&[u8]>) -> Result<History, Blocked> {
    let Some(bytes) = bytes else {
        return Ok(History::default());
    };
    let primary = record.exits.first().ok_or(Blocked::Ambiguous)?;
    if bytes.len() as u64 >= MAX {
        return Err(Blocked::Ambiguous);
    }
    let header: Header = serde_json::from_slice(bytes).map_err(|_| Blocked::Ambiguous)?;
    if header.primary_exit_id != primary.exit_id || header.entries.len() > record.exits.len() {
        return Err(Blocked::Ambiguous);
    }
    if header.base_network.is_none()
        && (header.owner_network.is_none() || header.owner_epoch.is_none())
        || [header.base_network, header.owner_network]
            .into_iter()
            .flatten()
            .any(|id| id.ino == 0)
    {
        return Err(Blocked::Ambiguous);
    }
    if let Some(epoch) = &header.owner_epoch {
        let domains = Domains::from_record(record, &primary.exit_id, &"0".repeat(64))
            .map_err(|_| Blocked::Ambiguous)?;
        epoch.validate(&domains).map_err(|_| Blocked::Ambiguous)?;
    }
    let mut placed = Placements::new();
    let mut namespaces = std::collections::BTreeSet::new();
    let mut needs_custody_validation = false;
    for member in &header.entries {
        let exit = record
            .exits
            .iter()
            .find(|e| e.exit_id == member.exit_id)
            .ok_or(Blocked::Ambiguous)?;
        if header.base_network.is_none()
            || member.data_name != exit.data_namespace
            || member.transport_name != exit.transport_namespace
            || member.phase == "creating"
            || member.data.is_none()
            || member.transport.is_none()
            || (member.exit_id == primary.exit_id) != (member.data == header.base_network)
            || member.transport == header.base_network
            || member.phase == "bootstrap" && (member.producer.is_none() || member.links.is_none())
        {
            return Err(Blocked::Ambiguous);
        }
        for namespace in [member.data, member.transport].into_iter().flatten() {
            if namespace.ino == 0 || !namespaces.insert((namespace.dev, namespace.ino)) {
                return Err(Blocked::Ambiguous);
            }
        }
        needs_custody_validation |= member.phase != "offline"
            || member.links.is_some()
            || member.producer.is_some()
            || member.preparation.is_some()
            || member.attempt.is_some()
            || member.terminal.is_some();
        if let Some(attempt) = &member.attempt {
            let domains = Domains::from_record(record, &member.exit_id, &attempt.lifecycle)
                .map_err(|_| Blocked::Ambiguous)?;
            let scopes = [
                Role::Guard,
                Role::ExpiryHost,
                Role::ExpiryTransport,
                Role::ExpiryData,
            ]
            .map(|role| domains.unit(role));
            if header.owner_epoch.as_ref() != Some(&attempt.owner)
                || attempt.exit_id != member.exit_id
                || attempt.allocation != domains.allocation()
                || attempt.scopes != scopes
            {
                return Err(Blocked::Ambiguous);
            }
            if let Some(group) = attempt.guard_group
                && (group.ino == 0
                    || placed
                        .insert(scopes[0].clone(), Placement::Guard(group))
                        .is_some())
            {
                return Err(Blocked::Ambiguous);
            }
        }
        if let Some(terminal) = &member.terminal {
            let attempt = member.attempt.as_ref().ok_or(Blocked::Ambiguous)?;
            let binding = &terminal.binding;
            if binding.validate().is_err()
                || terminal.lifecycle != attempt.lifecycle
                || binding.boot_id != attempt.owner.boot
                || binding.exit_id != exit.exit_id
                || binding.mode != exit.mode
                || binding.deployment_id != record.deployment_id
                || binding.generation != record.generation
            {
                return Err(Blocked::Ambiguous);
            }
            for executor in &terminal.executors {
                let name = attempt
                    .scopes
                    .get(1 + usize::from(executor.scope))
                    .ok_or(Blocked::Ambiguous)?;
                if placed.insert(name.clone(), Placement::Executor).is_some() {
                    return Err(Blocked::Ambiguous);
                }
            }
        }
    }
    let mut members: Vec<_> = record
        .exits
        .iter()
        .map(
            |exit| match owned::replay_member(Some(bytes), record, &exit.exit_id) {
                Replayed::Ambiguous => Err(Blocked::Ambiguous),
                member => Ok(member),
            },
        )
        .collect::<Result<_, _>>()?;
    if header.entries.is_empty()
        && let Some(epoch) = header.owner_epoch
    {
        members.push(Replayed::Live {
            boot: epoch.boot,
            scopes: Vec::new(),
        });
    }
    Ok(History {
        members,
        placed,
        needs_custody_validation,
    })
}

/// Step 6 end to end for one deployment.
pub(crate) fn replay(
    record: &AllocationRecord,
    scope_parent: &str,
    container: Container,
) -> Result<Inputs, Blocked> {
    let primary = record
        .exits
        .first()
        .ok_or(Unavailable(Seam::JournalReplay).blocked())?;
    let bytes = read_journal(&primary.state_dir)?;
    let boot = super::status::boot_id().map_err(|_| Blocked::Ambiguous)?;
    let history = members(record, bytes.as_deref())?;
    let inputs = observed(record, &history, scope_parent, &boot, container);
    // A staged spec identifies the container but does not attest that it is
    // stopped. Step 6b accepts Docker's 304 for an already-running process.
    // Until it can prove a new DATA netns, retain quarantine at that seam.
    match reconcile(inputs) {
        Outcome::RestartContainer | Outcome::TerminalByReboot if container != Container::Absent => {
            return Err(Unavailable(Seam::Lifecycle).blocked());
        }
        Outcome::WaitOldScopes { .. } => (),
        _ => return Ok(inputs),
    }
    let digest = vprouter_core::status_document::deployment_digest(&record.deployment_id);
    let dir = super::dir::RuntimeDir::product(&digest).map_err(|_| Blocked::Ambiguous)?;
    time_wait(&dir, inputs, &history.members, &boot)
}

fn observed(
    record: &AllocationRecord,
    history: &History,
    parent: &str,
    boot: &str,
    container: Container,
) -> Inputs {
    let mut inputs = fold(&history.members, boot, Scopes::Absent, container);
    if inputs.journal != Journal::Ambiguous {
        inputs.scopes = observe_scopes(record, parent, history, inputs.boot == Boot::Same);
        if history.needs_custody_validation && inputs.scopes != Scopes::Populated {
            inputs.journal = Journal::Ambiguous;
        }
    }
    inputs
}

fn time_wait(
    dir: &super::dir::RuntimeDir,
    mut inputs: Inputs,
    members: &[Replayed],
    boot: &str,
) -> Result<Inputs, Blocked> {
    let mut names = recorded_scopes(members);
    names.sort();
    let key = vprouter_worker::bootstrap::digest(
        &serde_json::to_vec(&(boot, names)).map_err(|_| Blocked::Ambiguous)?,
    );
    let now =
        std::time::Duration::try_from(rustix::time::clock_gettime(rustix::time::ClockId::Boottime))
            .map_err(|_| Blocked::Ambiguous)?;
    inputs.deadline_passed = super::reconcile::wait_elapsed(dir, &key, now)?;
    Ok(inputs)
}

fn observe_scopes(
    record: &AllocationRecord,
    parent: &str,
    history: &History,
    same_boot: bool,
) -> Scopes {
    let names = recorded_scopes(&history.members);
    let Some(dir) = scope_parent(parent) else {
        return Scopes::Unreadable;
    };
    let Ok(bytes) = serde_json::to_vec(record) else {
        return Scopes::Unreadable;
    };
    let prefix = format!(
        "vprouter-v2-{}-",
        vprouter_worker::bootstrap::digest(&bytes)
    );
    let Ok(entries) = fs::Dir::read_from(&dir) else {
        return Scopes::Unreadable;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return Scopes::Unreadable;
        };
        let name = entry.file_name().to_bytes();
        // system.slice is shared across deployments. A runit parent only
        // contains this deployment's leaves. A name can veto startup, but
        // can never prove ownership or authorize a signal.
        if unrecorded_scope(parent, &prefix, name, &names) {
            return Scopes::Unreadable;
        }
    }
    let observed: Vec<_> = names
        .iter()
        .map(|name| observe_scope(dir.as_fd(), name, history.placed.get(name), same_boot))
        .collect();
    fold_scopes(&observed)
}

fn unrecorded_scope(parent: &str, prefix: &str, name: &[u8], known: &[String]) -> bool {
    name.starts_with(if parent == "system.slice" {
        prefix.as_bytes()
    } else {
        b"vprouter-v2-"
    }) && name.ends_with(b".scope")
        && !known.iter().any(|s| s.as_bytes() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "11111111-1111-1111-1111-111111111111";
    const OLD: &str = "22222222-2222-2222-2222-222222222222";
    fn live(boot: &str) -> Replayed {
        Replayed::Live {
            boot: boot.into(),
            scopes: vec!["vprouter-v2-a-b-guard.scope".into()],
        }
    }
    fn terminal(boot: &str) -> Replayed {
        Replayed::Terminal {
            boot: boot.into(),
            scopes: vec!["vprouter-v2-a-b-guard.scope".into()],
        }
    }

    #[test]
    fn replay_folds_into_reconcile_and_ambiguity_blocks() {
        use Container as C;
        use Scopes as S;
        let cases: &[(&[Replayed], S, C, Outcome)] = &[
            (&[], S::Absent, C::Absent, Outcome::Fresh),
            (
                &[Replayed::None, Replayed::None],
                S::Absent,
                C::Absent,
                Outcome::Fresh,
            ),
            (&[Replayed::None], S::Populated, C::Absent, Outcome::Blocked),
            (
                &[terminal(OLD)],
                S::Absent,
                C::Stopped,
                Outcome::TerminalByReboot,
            ),
            (&[live(OLD)], S::Populated, C::Absent, Outcome::Blocked),
            (
                &[terminal(NOW)],
                S::Quiescent,
                C::Stopped,
                Outcome::RestartContainer,
            ),
            (&[terminal(NOW)], S::Absent, C::Absent, Outcome::Fresh),
            (
                &[terminal(NOW)],
                S::Populated,
                C::Stopped,
                Outcome::WaitOldScopes {
                    kill_at_deadline: false,
                },
            ),
            (
                &[terminal(NOW), live(NOW)],
                S::Populated,
                C::Stopped,
                Outcome::WaitOldScopes {
                    kill_at_deadline: false,
                },
            ),
            // Ambiguity anywhere: torn/foreign member, mixed boots, foreign
            // container, unreadable scopes.
            (
                &[terminal(NOW), Replayed::Ambiguous],
                S::Absent,
                C::Absent,
                Outcome::Blocked,
            ),
            (
                &[terminal(NOW), live(OLD)],
                S::Absent,
                C::Absent,
                Outcome::Blocked,
            ),
            (&[terminal(NOW)], S::Absent, C::Foreign, Outcome::Blocked),
            (&[terminal(NOW)], S::Unreadable, C::Absent, Outcome::Blocked),
        ];
        for (members, scopes, container, outcome) in cases {
            let inputs = fold(members, NOW, *scopes, *container);
            assert_eq!(
                reconcile(inputs),
                *outcome,
                "{members:?} {scopes:?} {container:?}"
            );
        }
        assert_eq!(
            fold(&[Replayed::Ambiguous], NOW, S::Absent, C::Absent).journal,
            Journal::Ambiguous
        );
    }

    #[test]
    fn scope_observation_is_exact() {
        assert_eq!(populated("populated 1\nfrozen 0\n"), Some(true));
        assert_eq!(populated("populated 0\nfrozen 0\n"), Some(false));
        for bad in [
            "",
            "frozen 0\n",
            "populated 2\n",
            "populated 1\npopulated 1\n",
        ] {
            assert_eq!(populated(bad), None, "{bad:?}");
        }
        assert_eq!(fold_scopes(&[]), Scopes::Absent);
        assert_eq!(fold_scopes(&[Some(None)]), Scopes::Absent);
        assert_eq!(
            fold_scopes(&[Some(None), Some(Some(false))]),
            Scopes::Quiescent
        );
        assert_eq!(
            fold_scopes(&[Some(Some(false)), Some(Some(true))]),
            Scopes::Populated
        );
        assert_eq!(fold_scopes(&[Some(Some(true)), None]), Scopes::Unreadable);
        assert!(scope_name("vprouter-v2-abc-def-guard.scope"));
        for bad in [
            "../x.scope",
            "vprouter-v2-a/../b.scope",
            "foo.scope",
            "vprouter-v2-A.scope",
        ] {
            assert!(!scope_name(bad), "{bad}");
        }
        // A forged record cannot make the owner read outside the parent.
        assert_eq!(
            observe_scopes(
                &super::super::super::tests::record(),
                "not-a-manager-parent",
                &History {
                    members: vec![live(NOW)],
                    placed: Placements::new(),
                    ..History::default()
                },
                true
            ),
            Scopes::Unreadable
        );
        let both = recorded_scopes(&[terminal(NOW), live(NOW), Replayed::Ambiguous]);
        assert_eq!(both, vec!["vprouter-v2-a-b-guard.scope".to_owned()]);
    }

    #[test]
    fn unrecorded_scopes_veto_replay_in_both_manager_layouts() {
        let own = "vprouter-v2-aaa-";
        let name = "vprouter-v2-aaa-bbb-guard.scope";
        for parent in ["system.slice", "vprouter-v2/deployment"] {
            assert!(unrecorded_scope(parent, own, name.as_bytes(), &[]));
            assert!(!unrecorded_scope(
                parent,
                own,
                name.as_bytes(),
                &[name.to_owned()]
            ));
            assert!(!unrecorded_scope(parent, own, b"other.service", &[]));
        }
        let other = b"vprouter-v2-bbb-ccc-guard.scope";
        assert!(!unrecorded_scope("system.slice", own, other, &[]));
        assert!(unrecorded_scope("vprouter-v2/deployment", own, other, &[]));
    }

    #[test]
    fn identity_must_match_again_at_readback() {
        let old = owned::Identity { dev: 7, ino: 11 };
        let replacement = owned::Identity { dev: 7, ino: 12 };
        let guard = Some(Placement::Guard(old));
        for live in [false, true] {
            assert!(attributed_population(guard.as_ref(), old, true, live));
            assert!(!attributed_population(
                guard.as_ref(),
                replacement,
                true,
                live
            ));
        }
        for placement in [None, Some(Placement::Executor)] {
            assert!(!attributed_population(placement.as_ref(), old, true, false));
            assert!(attributed_population(placement.as_ref(), old, true, true));
        }
    }

    #[test]
    fn different_previous_boots_and_invalid_boot_ids_block() {
        let other = "33333333-3333-3333-3333-333333333333";
        for history in [vec![live(OLD), terminal(other)], vec![live("bad-boot")]] {
            assert_eq!(
                reconcile(fold(&history, NOW, Scopes::Absent, Container::Stopped)),
                Outcome::Blocked
            );
        }
        assert_eq!(
            reconcile(fold(
                &[live(OLD)],
                "bad-boot",
                Scopes::Absent,
                Container::Stopped
            )),
            Outcome::Blocked
        );
    }

    #[test]
    fn terminal_intent_does_not_authorize_a_kill_at_deadline() {
        for history in [live(NOW), terminal(NOW)] {
            let mut inputs = fold(&[history], NOW, Scopes::Populated, Container::Stopped);
            assert_eq!(
                reconcile(inputs),
                Outcome::WaitOldScopes {
                    kill_at_deadline: false
                }
            );
            inputs.deadline_passed = true;
            assert_eq!(reconcile(inputs), Outcome::Blocked);
        }
    }

    #[test]
    fn torn_malformed_and_foreign_members_are_ambiguous() {
        use serde_json::json;
        let record = super::super::super::tests::record();
        let exit = &record.exits[0];
        let good = json!({"schema_version":1,"allocation":record,"primary_exit_id":exit.exit_id,
            "base_network":{"dev":1,"ino":1},"entries":[]});
        let bytes = serde_json::to_vec(&good).unwrap();
        assert!(members(&record, Some(&bytes)).is_ok());
        for invalid in [
            b"not a journal".as_slice(),
            &bytes[..bytes.len() - 1],
            b"{}",
            b"[]",
        ] {
            assert_eq!(members(&record, Some(invalid)), Err(Blocked::Ambiguous));
        }
        for (key, value) in [
            ("primary_exit_id", json!("foreign")),
            (
                "entries",
                json!([{"exit_id":"foreign", "data_name":exit.data_namespace, "transport_name":exit.transport_namespace, "phase":"offline"}]),
            ),
            ("allocation", {
                let mut other = record.clone();
                other.generation += 1;
                json!(other)
            }),
        ] {
            let mut foreign = good.clone();
            foreign[key] = value;
            assert_eq!(
                members(&record, Some(&serde_json::to_vec(&foreign).unwrap())),
                Err(Blocked::Ambiguous)
            );
        }
    }

    #[test]
    fn prebirth_epoch_cannot_contain_a_populated_secondary_exit() {
        use serde_json::json;
        let cfg = super::super::status::tests::config();
        let record =
            AllocationRecord::from_structure(&cfg.validate_structure().unwrap(), 1).unwrap();
        let primary = &record.exits[0];
        let secondary = &record.exits[1];
        let domains = Domains::from_record(&record, &primary.exit_id, &"0".repeat(64)).unwrap();
        let mut journal = json!({
            "schema_version": 1, "allocation": record, "primary_exit_id": primary.exit_id,
            "base_network": null, "owner_network": {"dev": 1, "ino": 2}, "entries": [],
            "owner_epoch": {"boot": OLD, "unit": domains.owner_unit(), "pid": 42,
                "start": 1, "invocation": "1".repeat(32), "cgroup": {"dev": 3, "ino": 4}}
        });
        let history = members(&record, Some(&serde_json::to_vec(&journal).unwrap())).unwrap();
        assert_eq!(
            reconcile(fold(
                &history.members,
                NOW,
                Scopes::Absent,
                Container::Absent
            )),
            Outcome::TerminalByReboot
        );
        journal["entries"] = json!([{
            "exit_id": secondary.exit_id, "data_name": secondary.data_namespace,
            "transport_name": secondary.transport_namespace, "phase": "offline",
            "data": {"dev": 1, "ino": 3}, "transport": {"dev": 1, "ino": 4}
        }]);
        assert_eq!(
            members(&record, Some(&serde_json::to_vec(&journal).unwrap())),
            Err(Blocked::Ambiguous)
        );
    }

    #[test]
    fn absent_records_directory_is_no_journal() {
        assert_eq!(
            read_journal(Path::new("/nonexistent/vprouter-v2-replay-test")),
            Ok(None)
        );
        // Present but not a root 0700 tree: refused, never "absent".
        assert_eq!(read_journal(Path::new("/tmp")), Err(Blocked::Ambiguous));
    }
}

#[cfg(test)]
#[path = "fault_matrix.rs"]
pub(crate) mod fault_matrix;
