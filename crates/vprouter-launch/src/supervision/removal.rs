//! Behavioural removed-scope probe (replaces the osrelease allowlist).
//!
//! In a throwaway child cgroup `<base>/.removal-probe-<hex>` this proves, on
//! the running kernel, exactly the semantics `Scope::population` relies on to
//! grant `RemovedOriginal`: live-empty → populated (holder placed, membership
//! read back) → live-empty → rmdir → the complete `offline_original` proof
//! (NODEV pair, deleted fd targets, name absence) through the SAME function.
//! Any deviation is a typed [`RemovalRefusal`]; the result is cached per
//! process and an unprobed process keeps refusing (fail closed).
#![forbid(unsafe_code)]
use super::super::Error;
use super::super::owned::Identity;
use super::{
    OriginalPopulation, PopulationPin, PopulationPins, ScopePopulation, cgroup, group,
    group_parent, offline_original, original_population, read_population,
};
use rustix::fs::{self, Mode, OFlags};
use std::{
    io::Read,
    os::fd::{AsFd, OwnedFd},
    sync::OnceLock,
};

/// Why the running kernel/host did not demonstrate the removed-scope contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemovalRefusal {
    /// The probe parent is not a trusted cgroup2 directory.
    Parent,
    /// The throwaway leaf could not be created (exists, EPERM, ...).
    Create,
    /// Pinning the parent/events/procs descriptors failed.
    Pin,
    /// Live descriptor targets or pin relationships did not hold.
    LiveTargets,
    /// A fresh leaf did not read exactly `populated 0` with no procs.
    LiveEmpty,
    /// The holder process could not be forked.
    Holder,
    /// Writing the holder PID into `cgroup.procs` failed or did not read back.
    Place,
    /// A placed holder did not read `populated 1` with exactly its PID.
    LivePopulated,
    /// The released holder did not drain to `populated 0` within 2 s.
    Drain,
    /// rmdir of the emptied leaf failed.
    Remove,
    /// After rmdir the pinned events/procs did not both read ENODEV.
    OfflineRead,
    /// The shared offline proof (targets, absence, second pair) failed.
    OfflineSemantics,
    /// The leaf could not be removed after a failed probe.
    Cleanup,
}
impl RemovalRefusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Parent => "parent",
            Self::Create => "create",
            Self::Pin => "pin",
            Self::LiveTargets => "live_targets",
            Self::LiveEmpty => "live_empty",
            Self::Holder => "holder",
            Self::Place => "place",
            Self::LivePopulated => "live_populated",
            Self::Drain => "drain",
            Self::Remove => "remove",
            Self::OfflineRead => "offline_read",
            Self::OfflineSemantics => "offline_semantics",
            Self::Cleanup => "cleanup",
        }
    }
}
impl RemovalRefusal {
    /// Every refusal fails closed as `UnsupportedPlatform`. (No `From` impl:
    /// extra `From<_> for Error` impls break `?` inference crate-wide.)
    pub(crate) fn error(self) -> Error {
        Error::UnsupportedPlatform
    }
}

static CONTRACT: OnceLock<std::result::Result<(), RemovalRefusal>> = OnceLock::new();

/// The cached probe outcome; `None` until [`probe`] ran in this process.
pub(crate) fn contract() -> Option<std::result::Result<(), RemovalRefusal>> {
    CONTRACT.get().copied()
}

/// Probe once under `base` (relative to `/sys/fs/cgroup`; must exist and be
/// trusted) and cache the outcome for this process and its forks.
pub(crate) fn probe(base: &str) -> std::result::Result<(), RemovalRefusal> {
    *CONTRACT.get_or_init(|| probe_at(base))
}

fn nonce() -> std::result::Result<String, RemovalRefusal> {
    let mut bytes = [0u8; 8];
    let mut file = std::fs::File::open("/dev/urandom").map_err(|_| RemovalRefusal::Create)?;
    let meta = file.metadata().map_err(|_| RemovalRefusal::Create)?;
    if !std::os::unix::fs::FileTypeExt::is_char_device(&meta.file_type()) {
        return Err(RemovalRefusal::Create);
    }
    file.read_exact(&mut bytes)
        .map_err(|_| RemovalRefusal::Create)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Removes the probe leaf on every failure path (kill + drain first).
struct Cleanup<'a> {
    parent: &'a OwnedFd,
    name: &'a str,
    armed: bool,
}
impl Cleanup<'_> {
    fn finish(mut self) -> std::result::Result<(), RemovalRefusal> {
        self.armed = false;
        self.run()
    }
    fn run(&self) -> std::result::Result<(), RemovalRefusal> {
        match cgroup::open_beneath(self.parent.as_fd(), self.name) {
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(_) => return Err(RemovalRefusal::Cleanup),
            Ok(group) => {
                if cgroup::kill_and_drain(group.as_fd()).is_err() {
                    return Err(RemovalRefusal::Cleanup);
                }
            }
        }
        cgroup::remove(self.parent.as_fd(), self.name).map_err(|_| RemovalRefusal::Cleanup)
    }
}
impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.run();
        }
    }
}

pub(crate) fn probe_at(base: &str) -> std::result::Result<(), RemovalRefusal> {
    let parent = cgroup::open(base).map_err(|_| RemovalRefusal::Parent)?;
    let name = format!(".removal-probe-{}", nonce()?);
    let leaf = cgroup::create(parent.as_fd(), &name).map_err(|_| RemovalRefusal::Create)?;
    let cleanup = Cleanup {
        parent: &parent,
        name: &name,
        armed: true,
    };
    let outcome = exercise(base, &name, &leaf);
    drop(leaf);
    match outcome {
        // Success already removed the leaf; the guard only confirms absence.
        Ok(()) => cleanup.finish(),
        Err(refusal) => {
            cleanup.finish()?;
            Err(refusal)
        }
    }
}

fn exercise(base: &str, name: &str, leaf: &OwnedFd) -> std::result::Result<(), RemovalRefusal> {
    let identity = Identity::of(leaf).map_err(|_| RemovalRefusal::Pin)?;
    if Identity::of(group(base, name).map_err(|_| RemovalRefusal::Pin)?)
        .map_err(|_| RemovalRefusal::Pin)?
        != identity
    {
        return Err(RemovalRefusal::Pin);
    }
    let mut pins = PopulationPins::default();
    PopulationPin::capture(
        &mut pins.parent,
        group_parent(base).map_err(|_| RemovalRefusal::Pin)?,
    )
    .map_err(|_| RemovalRefusal::Pin)?;
    for (slot, file) in [
        (&mut pins.events, "cgroup.events"),
        (&mut pins.procs, "cgroup.procs"),
    ] {
        let fd = fs::openat(
            leaf,
            file,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| RemovalRefusal::Pin)?;
        PopulationPin::capture(slot, fd).map_err(|_| RemovalRefusal::Pin)?;
    }
    pins.verify(base, identity)
        .map_err(|_| RemovalRefusal::LiveTargets)?;
    pins.require_targets(base, name, false)
        .map_err(|_| RemovalRefusal::LiveTargets)?;
    let observe = |pins: &PopulationPins| {
        original_population(
            read_population(pins.events.as_ref().ok_or(Error::CgroupMismatch)?, 4096),
            read_population(pins.procs.as_ref().ok_or(Error::CgroupMismatch)?, 65536),
        )
    };
    if observe(&pins).ok() != Some(OriginalPopulation::Live(ScopePopulation::LiveEmpty)) {
        return Err(RemovalRefusal::LiveEmpty);
    }

    let holder = cgroup::Holder::spawn().map_err(|_| RemovalRefusal::Holder)?;
    // The holder is our unreaped child: its PID cannot be reused until reaped.
    cgroup::place(leaf.as_fd(), holder.pid()).map_err(|_| RemovalRefusal::Place)?;
    let membership = std::fs::read_to_string(format!("/proc/{}/cgroup", holder.pid()))
        .map_err(|_| RemovalRefusal::Place)?;
    if cgroup::parse_membership(&membership).map_err(|_| RemovalRefusal::Place)?
        != format!("{base}/{name}")
    {
        return Err(RemovalRefusal::Place);
    }
    if observe(&pins).ok() != Some(OriginalPopulation::Live(ScopePopulation::Populated))
        || cgroup::procs(leaf.as_fd()).ok() != Some(vec![holder.pid()])
    {
        return Err(RemovalRefusal::LivePopulated);
    }
    holder.release().map_err(|_| RemovalRefusal::Holder)?;
    let events = cgroup::control(leaf.as_fd(), cgroup::Control::Events, false)
        .map_err(|_| RemovalRefusal::Drain)?;
    cgroup::wait_unpopulated(events.as_fd(), cgroup::DRAIN).map_err(|_| RemovalRefusal::Drain)?;
    drop(events);
    if observe(&pins).ok() != Some(OriginalPopulation::Live(ScopePopulation::LiveEmpty)) {
        return Err(RemovalRefusal::Drain);
    }

    let parent = &pins.parent.as_ref().ok_or(RemovalRefusal::Pin)?.fd;
    cgroup::remove(parent.as_fd(), name).map_err(|_| RemovalRefusal::Remove)?;
    if observe(&pins).ok() != Some(OriginalPopulation::Offline) {
        return Err(RemovalRefusal::OfflineRead);
    }
    offline_original(leaf, &pins, base, name, || pins.verify(base, identity))
        .map_err(|_| RemovalRefusal::OfflineSemantics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_has_a_distinct_reason_and_maps_fail_closed() {
        let all = [
            RemovalRefusal::Parent,
            RemovalRefusal::Create,
            RemovalRefusal::Pin,
            RemovalRefusal::LiveTargets,
            RemovalRefusal::LiveEmpty,
            RemovalRefusal::Holder,
            RemovalRefusal::Place,
            RemovalRefusal::LivePopulated,
            RemovalRefusal::Drain,
            RemovalRefusal::Remove,
            RemovalRefusal::OfflineRead,
            RemovalRefusal::OfflineSemantics,
            RemovalRefusal::Cleanup,
        ];
        let names: std::collections::BTreeSet<_> = all.iter().map(|r| r.as_str()).collect();
        assert_eq!(names.len(), all.len());
        for refusal in all {
            assert!(matches!(refusal.error(), Error::UnsupportedPlatform));
        }
    }

    #[test]
    fn bad_parents_are_typed_and_leave_no_contract() {
        for base in [
            "",
            "../etc",
            "a//b",
            "cgroup.kill",
            "vprouter-v2-absent-xyz",
        ] {
            assert_eq!(probe_at(base), Err(RemovalRefusal::Parent), "{base}");
        }
        // `probe_at` never caches: only `probe` can grant the contract.
        assert!(contract().is_none_or(|c| c.is_ok()));
    }

    #[test]
    fn nonce_is_fresh_hex() {
        let (a, b) = (nonce().unwrap(), nonce().unwrap());
        assert_eq!(a.len(), 16);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
