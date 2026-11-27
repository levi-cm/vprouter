//! Owner-side staging (integrator decision D1): the allocation this owner
//! runs under, and the launch spec + `vprouter_gateway_v1` evidence it mints
//! for the container it created or started.
//!
//! Layout: `/var/lib/vprouter-v2/<deployment digest>/<exit>.launch.json` and
//! `<exit>.staging.json`, root 0600 files in a root 0700 directory. Both are
//! written atomically (exclusive temp file, fsync, rename, directory fsync)
//! while the deployment's allocation lock is held, so a reader never sees a
//! spec whose allocation differs from the committed record.
//!
//! The guard reads the spec back through `GuardOwner::launch_spec()`. The
//! evidence file is a record only: `StagingEvidence::parse` still refuses
//! every kind, so nothing on disk can mint staging authority.
use super::super::spec::{GATEWAY_KIND, LaunchSpec, StagingEvidence};
use super::super::{Error, Result};
use super::reconcile::Container;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use vprouter_core::allocation::{AllocationRecord, AllocationStore};

pub(crate) const ROOT: &str = "/var/lib/vprouter-v2";

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub(crate) fn directory(digest: &str) -> Result<PathBuf> {
    if !super::super::spec::digest(digest) {
        return Err(Error::UnsafeInput);
    }
    Ok(Path::new(ROOT).join(digest))
}
pub(crate) fn spec_path(digest: &str, exit: &str) -> Result<PathBuf> {
    if !label(exit) {
        return Err(Error::UnsafeInput);
    }
    Ok(directory(digest)?.join(format!("{exit}.launch.json")))
}
pub(crate) fn evidence_path(digest: &str, exit: &str) -> Result<PathBuf> {
    if !label(exit) {
        return Err(Error::UnsafeInput);
    }
    Ok(directory(digest)?.join(format!("{exit}.staging.json")))
}

fn same(a: &AllocationRecord, b: &AllocationRecord) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// The pure acceptance a staged pair must pass before it is written: the same
/// checks `Admission::inspect_evidence` makes before touching Docker
/// (`bind_staging` = `validate` + image/worker identity), plus the producer
/// kind and the allocation this owner committed.
pub(crate) fn accept(
    spec: &LaunchSpec,
    evidence: &StagingEvidence,
    committed: &AllocationRecord,
) -> Result<()> {
    spec.bind_staging(evidence)?;
    if evidence.artifact_kind != GATEWAY_KIND {
        return Err(Error::ExecutableMismatch);
    }
    if !same(&spec.allocation, committed) {
        return Err(Error::AllocationMismatch);
    }
    Ok(())
}

/// A staged spec, interpreted for reconciliation against the current record.
/// `Ok(None)`: no spec was staged for this exit.
pub(crate) fn interpret(bytes: Option<&[u8]>, record: &AllocationRecord, exit: &str) -> Container {
    let Some(bytes) = bytes else {
        return Container::Absent;
    };
    match LaunchSpec::parse(bytes) {
        Ok(spec)
            if spec.exit.exit_id == exit
                && spec.allocation.deployment_id == record.deployment_id
                && record.exits.contains(&spec.exit) =>
        {
            // Recorded by this deployment: the container is restarted
            // (never adopted) by create-or-start; Docker is not read here.
            Container::Stopped
        }
        _ => Container::Foreign,
    }
}
/// Fold per-exit staged containers: any foreign one blocks.
pub(crate) fn fold(containers: &[Container]) -> Container {
    let mut out = Container::Absent;
    for c in containers {
        match c {
            Container::Foreign => return Container::Foreign,
            Container::Running => out = Container::Running,
            Container::Stopped if out == Container::Absent => out = Container::Stopped,
            _ => {}
        }
    }
    out
}

fn read_staged(path: &Path) -> std::result::Result<Option<Vec<u8>>, ()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
        Ok(_) => vprouter_linux::storage::read(
            path,
            vprouter_linux::storage::Kind::SecretFile,
            512 * 1024,
        )
        .map(Some)
        .map_err(|_| ()),
    }
}

/// The replay container input for every exit of `record`.
pub(crate) fn container(digest: &str, record: &AllocationRecord) -> Container {
    let observed: Vec<Container> = record
        .exits
        .iter()
        .map(
            |exit| match spec_path(digest, &exit.exit_id).map(|p| read_staged(&p)) {
                Ok(Ok(bytes)) => interpret(bytes.as_deref(), record, &exit.exit_id),
                _ => Container::Foreign,
            },
        )
        .collect();
    fold(&observed)
}

/// The allocation this owner runs under, from the deployment's store in the
/// primary exit's records directory: an existing record must be exactly the
/// one the public configuration derives at its stored generation; none is
/// committed as generation 1. Returns the committed record.
pub(crate) fn commit_allocation(
    store: &AllocationStore,
    derive: impl Fn(u64) -> std::result::Result<AllocationRecord, Error>,
) -> Result<AllocationRecord> {
    let mut tx = store.lock().map_err(|_| Error::LockBusy)?;
    match tx.read().map_err(|_| Error::AllocationMismatch)? {
        Some(stored) => {
            if same(&stored, &derive(stored.generation)?) {
                Ok(stored)
            } else {
                Err(Error::AllocationMismatch)
            }
        }
        None => {
            let record = derive(1)?;
            tx.commit(None, &record)
                .map_err(|_| Error::AllocationMismatch)?;
            Ok(record)
        }
    }
}

/// Read-only counterpart of [`commit_allocation`] for `finish`: the stored
/// record if it still equals the public configuration's derivation, `None`
/// if nothing was ever committed. Never writes.
pub(crate) fn stored_allocation(
    store: &AllocationStore,
    derive: impl Fn(u64) -> std::result::Result<AllocationRecord, Error>,
) -> Result<Option<AllocationRecord>> {
    match store.read().map_err(|_| Error::AllocationMismatch)? {
        Some(stored) if same(&stored, &derive(stored.generation)?) => Ok(Some(stored)),
        Some(_) => Err(Error::AllocationMismatch),
        None => Ok(None),
    }
}

fn ensure_directory(parent: &OwnedFd, name: &str, mode: u32) -> Result<OwnedFd> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(_) => return Err(Error::UnsafeInput),
    }
    let fd = rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let s = rustix::fs::fstat(&fd).map_err(|_| Error::UnsafeInput)?;
    if s.st_uid != 0 || s.st_gid != 0 || s.st_mode & 0o7777 != mode {
        return Err(Error::UnsafeInput);
    }
    Ok(fd)
}

fn write_atomic(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<()> {
    let temp = format!(".{name}.tmp");
    match rustix::fs::unlinkat(dir, temp.as_str(), rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(_) => return Err(Error::UnsafeInput),
    }
    let fd = rustix::fs::openat(
        dir,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes).map_err(|_| Error::Interrupted)?;
    file.sync_all().map_err(|_| Error::Interrupted)?;
    rustix::fs::renameat(dir, temp.as_str(), dir, name).map_err(|_| Error::Interrupted)?;
    rustix::fs::fsync(dir.as_fd()).map_err(|_| Error::Interrupted)?;
    Ok(())
}

/// Write one exit's staged pair under the allocation lock. The pair is first
/// accepted against the record the store holds right now.
pub(crate) fn write(
    digest: &str,
    store: &AllocationStore,
    spec: &LaunchSpec,
    evidence: &StagingEvidence,
) -> Result<()> {
    let tx = store.lock().map_err(|_| Error::LockBusy)?;
    let committed = tx
        .read()
        .map_err(|_| Error::AllocationMismatch)?
        .ok_or(Error::AllocationMismatch)?;
    accept(spec, evidence, &committed)?;
    let spec_bytes = serde_json::to_vec(spec).map_err(|_| Error::InvalidSpec)?;
    let evidence_bytes = serde_json::to_vec(evidence).map_err(|_| Error::InvalidSpec)?;
    let root = rustix::fs::open(
        "/var/lib",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let base = ensure_directory(&root, "vprouter-v2", 0o755)?;
    let dir = ensure_directory(&base, digest, 0o700)?;
    let exit = &spec.exit.exit_id;
    // Evidence first: a spec on disk always has its evidence beside it.
    write_atomic(&dir, &format!("{exit}.staging.json"), &evidence_bytes)?;
    write_atomic(&dir, &format!("{exit}.launch.json"), &spec_bytes)?;
    drop(tx);
    Ok(())
}

/// The staged spec for `exit`, re-bound to the current record. Used by
/// `GuardOwner::launch_spec`.
pub(crate) fn load(digest: &str, exit: &str) -> Result<LaunchSpec> {
    let path = spec_path(digest, exit)?;
    // Nothing staged yet is the owner-custody seam (`LaunchUnavailable`, the
    // guard's `Blocked{Container, guard_unavailable}`), not a hostile input.
    // Every other read or parse refusal stays fail-closed.
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Err(Error::LaunchUnavailable);
    }
    let spec = LaunchSpec::load(&path)?;
    if spec.exit.exit_id != exit {
        return Err(Error::AllocationMismatch);
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::super::super::spec::StagingProducer;
    use super::*;

    fn minted() -> (AllocationRecord, LaunchSpec, StagingEvidence) {
        let record = super::super::super::tests::record();
        let exit = record.exits[0].clone();
        let content_id = format!("sha256:{}", "d".repeat(64));
        let reference = format!("vprouter-v2-local/gateway@sha256:{}", "b".repeat(64));
        let producer = StagingProducer::new(&record, &exit, &reference, &content_id).unwrap();
        let spec = producer
            .spec(&"a".repeat(64), "2026-11-18T09:15:00.000000001Z", 4242)
            .unwrap();
        (record, spec, producer.evidence().unwrap())
    }

    #[test]
    fn nothing_staged_is_the_owner_custody_seam() {
        // No owner-staged spec exists for this digest on any test host.
        assert_eq!(
            load(&"e".repeat(64), "exit-a").err(),
            Some(Error::LaunchUnavailable)
        );
        assert_eq!(
            load(&"e".repeat(64), "../x").err(),
            Some(Error::UnsafeInput)
        );
    }

    #[test]
    fn the_staged_pair_passes_the_admission_evidence_checks() {
        let (record, spec, evidence) = minted();
        accept(&spec, &evidence, &record).unwrap();
        // Bytes on disk round-trip through the guard's loader.
        let bytes = serde_json::to_vec(&spec).unwrap();
        let back = LaunchSpec::parse(&bytes).unwrap();
        back.bind_staging(&evidence).unwrap();
        // Another generation of the same deployment is not this allocation.
        let mut moved = record.clone();
        moved.generation += 1;
        assert_eq!(
            accept(&spec, &evidence, &moved).err(),
            Some(Error::AllocationMismatch)
        );
        // Another image than the evidence's is refused before any write.
        let mut other: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        other["image_ref"] = format!("vprouter-v2-local/gateway@sha256:{}", "c".repeat(64)).into();
        let other = LaunchSpec::parse(&serde_json::to_vec(&other).unwrap()).unwrap();
        assert_eq!(
            accept(&other, &evidence, &record).err(),
            Some(Error::ImageMismatch)
        );
    }

    #[test]
    fn staged_specs_become_the_reconcile_container_input() {
        let (record, spec, _) = minted();
        let bytes = serde_json::to_vec(&spec).unwrap();
        assert_eq!(interpret(None, &record, "one"), Container::Absent);
        assert_eq!(interpret(Some(&bytes), &record, "one"), Container::Stopped);
        assert_eq!(interpret(Some(&bytes), &record, "two"), Container::Foreign);
        assert_eq!(interpret(Some(b"{"), &record, "one"), Container::Foreign);
        let mut foreign = record.clone();
        foreign.deployment_id = "otherlab".into();
        assert_eq!(interpret(Some(&bytes), &foreign, "one"), Container::Foreign);
        assert_eq!(fold(&[]), Container::Absent);
        assert_eq!(
            fold(&[Container::Absent, Container::Stopped]),
            Container::Stopped
        );
        assert_eq!(
            fold(&[Container::Stopped, Container::Foreign]),
            Container::Foreign
        );
    }

    #[test]
    fn staged_paths_are_confined() {
        let d = "e".repeat(64);
        assert_eq!(
            spec_path(&d, "one").unwrap(),
            Path::new(ROOT).join(&d).join("one.launch.json")
        );
        assert_eq!(
            evidence_path(&d, "one").unwrap(),
            Path::new(ROOT).join(&d).join("one.staging.json")
        );
        for exit in ["", "../x", "a/b", "."] {
            assert!(spec_path(&d, exit).is_err(), "{exit}");
        }
        assert!(directory("../etc").is_err());
    }
}
