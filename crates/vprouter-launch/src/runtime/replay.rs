//! Start step 6: durable journal replay into [`super::reconcile::Inputs`].
//!
//! Everything here is a read-only observation by the pristine owner:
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
use super::reconcile::{Boot, Container, Inputs, Journal, Scopes};
use super::status::Blocked;
use super::{Seam, Unavailable};
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use std::io::Read;
use std::path::Path;
use vprouter_core::allocation::AllocationRecord;

const JOURNAL: &str = "namespaces.json";
const MAX: u64 = 262_145;

/// Fold every member's replay with the observed scope population and staged
/// container. Pure: the unit-tested core of step 6.
pub(crate) fn fold(
    members: &[Replayed],
    current_boot: &str,
    scopes: Scopes,
    container: Container,
) -> Inputs {
    let mut journal = Journal::None;
    let mut boot: Option<Boot> = None;
    for member in members {
        let (kind, recorded) = match member {
            Replayed::None => continue,
            Replayed::Ambiguous => {
                journal = Journal::Ambiguous;
                break;
            }
            Replayed::Terminal { boot, .. } => (Journal::Terminal, boot),
            Replayed::Live { boot, .. } => (Journal::Live, boot),
        };
        let this = if recorded == current_boot {
            Boot::Same
        } else {
            Boot::Previous
        };
        // Members of one allocation share one owner epoch: a member from
        // another boot than its sibling is unattributable.
        if boot.is_some_and(|b| b != this) {
            journal = Journal::Ambiguous;
            break;
        }
        boot = Some(this);
        // Live dominates terminal: one live member keeps the generation live.
        if journal != Journal::Live {
            journal = kind;
        }
    }
    Inputs {
        journal,
        boot: boot.unwrap_or(Boot::Same),
        scopes,
        container,
        deadline_passed: false,
    }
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

fn observe_scope(parent: &str, name: &str) -> Option<Option<bool>> {
    if !scope_name(name) {
        return None;
    }
    let path = Path::new("/sys/fs/cgroup").join(parent).join(name);
    match std::fs::read_to_string(path.join("cgroup.events")) {
        Ok(events) => populated(&events).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The directory itself must be gone too, not merely unreadable.
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
                _ => None,
            }
        }
        Err(_) => None,
    }
}

/// The journal bytes, `None` when no journal (or no records directory) was
/// ever written. An unsafe directory or file is a refusal, not "absent".
pub(crate) fn read_journal(records: &Path) -> Result<Option<Vec<u8>>, Blocked> {
    match std::fs::symlink_metadata(records) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Unavailable(Seam::JournalReplay).blocked()),
        Ok(_) => {}
    }
    let dir = owned::directory(records).map_err(|_| Blocked::Ambiguous)?;
    let fd = match rustix::fs::openat(
        &dir,
        JOURNAL,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(Blocked::Ambiguous),
    };
    let s = rustix::fs::fstat(&fd).map_err(|_| Blocked::Ambiguous)?;
    if s.st_uid != 0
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
        .map_err(|_| Unavailable(Seam::JournalReplay).blocked())?;
    // Oversized bytes are passed on: `replay_member` refuses them as
    // ambiguous, exactly as the writer's own reader does.
    Ok(Some(bytes))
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
    let members: Vec<Replayed> = record
        .exits
        .iter()
        .map(|exit| owned::replay_member(bytes.as_deref(), record, &exit.exit_id))
        .collect();
    let observed: Vec<_> = recorded_scopes(&members)
        .iter()
        .map(|scope| observe_scope(scope_parent, scope))
        .collect();
    let boot = super::status::boot_id().map_err(|_| Unavailable(Seam::JournalReplay).blocked())?;
    Ok(fold(&members, &boot, fold_scopes(&observed), container))
}

#[cfg(test)]
mod tests {
    use super::super::reconcile::{Outcome, reconcile};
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
                    kill_at_deadline: true,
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
        assert_eq!(observe_scope("x", "../../etc"), None);
        let both = recorded_scopes(&[terminal(NOW), live(NOW), Replayed::Ambiguous]);
        assert_eq!(both, vec!["vprouter-v2-a-b-guard.scope".to_owned()]);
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
