//! Guard-side spine entry (W4-C, D8): the PendingValidation-equivalent the
//! guard can run itself, over the remote journal (`GuardOwner::journal()`).
//!
//! The owner stays pristine and hands over nothing at fork beyond what the
//! frozen `GuardOwner` accessors already give. Everything else the guard
//! opens itself, in this order, and each check has its own typed refusal:
//!
//! 1. **Journal**: `JournalClient::binds(spec)`, so the spec names this
//!    guard's exit and allocation (the remote `JournalClient`).
//! 2. **Configuration**: the protected public configuration, re-read by the
//!    guard, bound to the argv deployment digest (wrong digest:
//!    `OwnershipMismatch`), naming this exit (wrong exit:
//!    `AllocationMismatch`) enabled (`UnsupportedConfiguration`), and
//!    deriving exactly the spec's allocation at its generation
//!    (`AllocationMismatch`).
//! 3. **Protected profiles**: every Mullvad profile, as `Inputs::pin` will
//!    pin it. An absent file is `Unavailable(Configuration)` (absent is a
//!    missing input, never `UnsafeInput`); an unsafe one is
//!    `Failed(UnsafeInput)`. Nothing is read; the pin is dropped at once.
//! 4. **Allocation store**: P55 §2.3 gives `<exit.state_dir>` to the guard,
//!    so the GUARD takes the lock and keeps it for the lifecycle (as
//!    `Journal::open_context` would). The store is the owner's, in the
//!    primary exit's records directory (`runtime::manager`); the stored
//!    record must equal the spec's. `LockBusy` is `Failed(LockBusy)`.
//! 5. **Entry**: `PendingValidation::initial` also needs
//!    `Rc<OwnerDomain>`, which only `OwnerDomain::capture` builds, and it
//!    asserts `Domains::verify_owner` (owner pid and cgroup). The guard is
//!    verified by `Domains::verify_guard` instead and cannot build one, and
//!    `Server::initial` opens an `OwnerHost` journal origin. The entry is
//!    therefore `Unavailable(OwnerCustody)`, with the store lock HELD, until
//!    the GuardInputs request in guard-lifecycle.md ("W4-C requests") lands.
use super::super::{Error, LaunchSpec, StagingEvidence};
use super::engine::{Seam, Step, StepError};
use std::path::PathBuf;
use vprouter_core::allocation::{AllocationRecord, AllocationStore, AllocationTransaction};
use vprouter_core::config::{Mode, StructuredConfiguration};
use vprouter_core::reason::Reason;

/// What the spine validated and holds before the custody chain's entry.
/// Dropping it releases the store lock (the transaction's `flock`).
pub(crate) struct Held {
    /// The validated public configuration `Inputs::pin` consumes.
    #[allow(dead_code)] // consumed by `PendingValidation::initial` (request G1)
    configuration: StructuredConfiguration,
    #[allow(dead_code)] // `PendingValidation::initial`'s allocation (request G1)
    record: AllocationRecord,
    #[allow(dead_code)] // evidence only (tests and `operational_lab`)
    profiles: usize,
    #[allow(dead_code)] // `PendingValidation::initial`'s path (request G1)
    path: PathBuf,
    /// Field order matters: the lock drops before its store.
    _lock: AllocationTransaction,
    #[allow(dead_code)] // borrowed by `PendingValidation::initial` (request G1)
    store: AllocationStore,
}
#[cfg(test)]
impl Held {
    /// The records directory whose lock this lifecycle holds.
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }
    /// The stored record, equal to the spec's.
    pub(crate) fn record(&self) -> &AllocationRecord {
        &self.record
    }
    /// How many protected profiles were pinned and released.
    pub(crate) fn profiles(&self) -> usize {
        self.profiles
    }
}

/// Steps 1-2: the journal binding and the configuration.
pub(crate) fn configuration(
    bytes: &[u8],
    deployment: &[u8; 32],
    exit_id: &str,
    spec: &LaunchSpec,
) -> Step<StructuredConfiguration> {
    // Digest, exit presence and `enabled`: the same pure checks the product
    // runs, so the guard's two reads of the configuration cannot disagree.
    let facts = super::product::exit_facts(bytes, deployment, exit_id)?;
    let structured = vprouter_core::config::Configuration::parse(bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|_| StepError::Failed(Error::InvalidSpec))?;
    if spec.exit.exit_id != exit_id || spec.exit.state_dir != facts.state_dir {
        return Err(StepError::Failed(Error::AllocationMismatch));
    }
    let derived = AllocationRecord::from_structure(&structured, spec.generation)
        .map_err(|_| StepError::Failed(Error::AllocationMismatch))?;
    if !same(&derived, &spec.allocation) {
        return Err(StepError::Failed(Error::AllocationMismatch));
    }
    Ok(structured)
}

/// Step 3: every Mullvad profile `Inputs::pin` will pin, disabled exits
/// included (whole-candidate validation), without reading any of them.
pub(crate) fn profiles(configuration: &StructuredConfiguration) -> Step<usize> {
    let mut pinned = 0;
    for exit in &configuration.configuration().exits {
        let Mode::Mullvad { profile, .. } = &exit.mode else {
            continue;
        };
        profile_present(std::fs::symlink_metadata(profile).map(|_| ()))?;
        drop(
            vprouter_linux::storage::pin_secret(profile)
                .map_err(|_| StepError::Failed(Error::UnsafeInput))?,
        );
        pinned += 1;
    }
    Ok(pinned)
}
/// Absent is a missing input (BLOCKED on configuration), not unsafe input.
fn profile_present(found: std::io::Result<()>) -> Step<()> {
    match found {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(StepError::Unavailable(Seam::Configuration))
        }
        Err(_) => Err(StepError::Failed(Error::UnsafeInput)),
    }
}

/// Step 4: open the owner's store, take its lock, compare the stored record.
pub(crate) fn lock(
    configuration: StructuredConfiguration,
    spec: &LaunchSpec,
    profiles: usize,
) -> Step<Held> {
    let primary = spec
        .allocation
        .exits
        .first()
        .ok_or(StepError::Failed(Error::AllocationMismatch))?;
    let path = primary.state_dir.clone();
    // The records directory is host provisioning by the owner; the guard
    // never creates it. Missing or unsafe is the owner's custody.
    let store = AllocationStore::open(&path, &spec.allocation.deployment_id)
        .map_err(|_| StepError::Unavailable(Seam::OwnerCustody))?;
    let lock = store.lock().map_err(|e| lock_refusal(e.reason()))?;
    let stored = lock
        .read()
        .map_err(|_| StepError::Failed(Error::AllocationMismatch))?;
    stored_matches(stored.as_ref(), &spec.allocation)?;
    Ok(Held {
        configuration,
        record: spec.allocation.clone(),
        profiles,
        path,
        _lock: lock,
        store,
    })
}
fn lock_refusal(reason: Reason) -> StepError {
    StepError::Failed(match reason {
        Reason::LockBusy => Error::LockBusy,
        _ => Error::OwnershipMismatch,
    })
}
/// The owner commits the record before it forks the guard, so `None` is
/// owner custody that does not exist yet; a different record is a mismatch.
fn stored_matches(stored: Option<&AllocationRecord>, spec: &AllocationRecord) -> Step<()> {
    match stored {
        None => Err(StepError::Unavailable(Seam::OwnerCustody)),
        Some(stored) if same(stored, spec) => Ok(()),
        Some(_) => Err(StepError::Failed(Error::AllocationMismatch)),
    }
}
fn same(a: &AllocationRecord, b: &AllocationRecord) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The guard-side spine. Holds what it validated (and the lock) for the
/// lifecycle; [`Spine::stop`] releases it.
#[derive(Default)]
pub(crate) struct Spine {
    held: Option<Held>,
}
impl Spine {
    /// Steps 1-5. Idempotent once the store is held: a re-entry after a park
    /// re-checks nothing and reports the same entry seam.
    pub(crate) fn enter(
        &mut self,
        binds: impl FnOnce(&LaunchSpec) -> super::super::Result<()>,
        bytes: impl FnOnce() -> Step<Vec<u8>>,
        deployment: &[u8; 32],
        exit_id: &str,
        spec: &LaunchSpec,
        staging: &StagingEvidence,
    ) -> Step<()> {
        if self.held.is_none() {
            binds(spec)?;
            spec.bind_staging(staging)?;
            let configuration = configuration(&bytes()?, deployment, exit_id, spec)?;
            let profiles = profiles(&configuration)?;
            self.held = Some(lock(configuration, spec, profiles)?);
        }
        // Step 5: `PendingValidation::initial` needs `Rc<OwnerDomain>`.
        Err(StepError::Unavailable(Seam::OwnerCustody))
    }
    #[cfg(test)]
    pub(crate) fn held(&self) -> Option<&Held> {
        self.held.as_ref()
    }
    /// Release the lock. `Absent` if this lifecycle never took it.
    pub(crate) fn stop(&mut self) -> super::engine::Stopped {
        match self.held.take() {
            Some(_) => super::engine::Stopped::Done,
            None => super::engine::Stopped::Absent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `runtime::status` fixture: exit `a` (Mullvad, enabled), `b`
    /// (Mullvad, disabled), `c` (direct). Profiles under `/etc/v`, absent.
    fn fixture(exit: &str) -> (Vec<u8>, [u8; 32], LaunchSpec) {
        use sha2::Digest;
        let config = super::super::super::runtime::status::tests::config();
        let digest: [u8; 32] = sha2::Sha256::digest(
            format!("vprouter-v2-deployment-owner-v1:{}", config.deployment_id).as_bytes(),
        )
        .into();
        let bytes = serde_json::to_vec(&config).unwrap();
        let structured = vprouter_core::config::Configuration::parse(&bytes)
            .unwrap()
            .validate_structure()
            .unwrap();
        let allocation = AllocationRecord::from_structure(&structured, 1).unwrap();
        let exit = allocation
            .exits
            .iter()
            .find(|e| e.exit_id == exit)
            .unwrap()
            .clone();
        let (mut spec, _) = super::super::super::tests::fixture();
        spec.allocation = allocation;
        spec.exit = exit;
        (bytes, digest, spec)
    }
    fn failed(e: Error) -> StepError {
        StepError::Failed(e)
    }

    #[test]
    fn spine_refuses_a_wrong_deployment_digest() {
        let (bytes, mut digest, spec) = fixture("a");
        assert!(configuration(&bytes, &digest, "a", &spec).is_ok());
        digest[0] ^= 1;
        assert_eq!(
            configuration(&bytes, &digest, "a", &spec).err(),
            Some(failed(Error::OwnershipMismatch))
        );
        assert_eq!(
            configuration(b"{}", &digest, "a", &spec).err(),
            Some(failed(Error::InvalidSpec))
        );
    }

    #[test]
    fn spine_refuses_a_wrong_exit_or_allocation() {
        let (bytes, digest, spec) = fixture("a");
        // The guard's exit is not the spec's.
        assert_eq!(
            configuration(&bytes, &digest, "c", &spec).err(),
            Some(failed(Error::AllocationMismatch))
        );
        // Not configured at all.
        assert_eq!(
            configuration(&bytes, &digest, "z", &spec).err(),
            Some(failed(Error::AllocationMismatch))
        );
        // Disabled: the owner never forks a guard for it.
        let (_, _, disabled) = fixture("b");
        assert_eq!(
            configuration(&bytes, &digest, "b", &disabled).err(),
            Some(failed(Error::UnsupportedConfiguration))
        );
        // A spec whose allocation is not the configuration's derivation.
        let mut other = spec.clone();
        other.allocation.generation = 2;
        other.generation = 2;
        let derived_at_2 = configuration(&bytes, &digest, "a", &other);
        assert!(derived_at_2.is_ok(), "same record at its own generation");
        let mut other = spec.clone();
        other.allocation.exits[0].nft_table.push('x');
        assert_eq!(
            configuration(&bytes, &digest, "a", &other).err(),
            Some(failed(Error::AllocationMismatch))
        );
        // A state directory that is not the configured one.
        let mut other = spec;
        other.exit.state_dir = "/var/lib/v/elsewhere".into();
        assert_eq!(
            configuration(&bytes, &digest, "a", &other).err(),
            Some(failed(Error::AllocationMismatch))
        );
    }

    #[test]
    fn spine_blocks_on_a_missing_protected_profile() {
        let (bytes, digest, spec) = fixture("a");
        let structured = configuration(&bytes, &digest, "a", &spec).unwrap();
        assert!(!std::path::Path::new("/etc/v/a.conf").exists());
        assert_eq!(
            profiles(&structured),
            Err(StepError::Unavailable(Seam::Configuration))
        );
        assert_eq!(
            profile_present(Err(std::io::ErrorKind::NotFound.into())),
            Err(StepError::Unavailable(Seam::Configuration))
        );
        assert_eq!(
            profile_present(Err(std::io::ErrorKind::PermissionDenied.into())),
            Err(failed(Error::UnsafeInput))
        );
        assert_eq!(profile_present(Ok(())), Ok(()));
    }

    #[test]
    fn spine_refuses_a_busy_lock_and_a_foreign_stored_record() {
        assert_eq!(lock_refusal(Reason::LockBusy), failed(Error::LockBusy));
        assert_eq!(
            lock_refusal(Reason::StorageUnsafe),
            failed(Error::OwnershipMismatch)
        );
        let (_, _, spec) = fixture("a");
        assert_eq!(
            stored_matches(Some(&spec.allocation), &spec.allocation),
            Ok(())
        );
        assert_eq!(
            stored_matches(None, &spec.allocation),
            Err(StepError::Unavailable(Seam::OwnerCustody))
        );
        let mut other = spec.allocation.clone();
        other.generation += 1;
        assert_eq!(
            stored_matches(Some(&other), &spec.allocation),
            Err(failed(Error::AllocationMismatch))
        );
    }

    #[test]
    fn spine_checks_run_in_order_and_hold_nothing_on_refusal() {
        let (bytes, digest, spec) = fixture("a");
        let (_, staging) = super::super::super::tests::fixture();
        let mut spine = Spine::default();
        // 1. The journal refusal comes first; nothing else is read.
        let read = std::cell::Cell::new(false);
        let refused = spine.enter(
            |_| Err(Error::AllocationMismatch),
            || {
                read.set(true);
                Ok(bytes.clone())
            },
            &digest,
            "a",
            &spec,
            &staging,
        );
        assert_eq!(refused, Err(failed(Error::AllocationMismatch)));
        assert!(!read.get());
        // 3. A bound spec reaches the missing profile and holds no lock.
        let blocked = spine.enter(
            |_| Ok(()),
            || Ok(bytes.clone()),
            &digest,
            "a",
            &spec,
            &staging,
        );
        assert!(blocked.is_err());
        assert!(spine.held().is_none());
        assert_eq!(spine.stop(), super::super::engine::Stopped::Absent);
    }
}
