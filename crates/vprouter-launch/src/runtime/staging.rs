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
    let (_root, base) = staging_directory()?;
    let dir = ensure_directory(&base, digest, 0o700)?;
    let exit = &spec.exit.exit_id;
    // Evidence first: a spec on disk always has its evidence beside it.
    write_atomic(&dir, &format!("{exit}.staging.json"), &evidence_bytes)?;
    write_atomic(&dir, &format!("{exit}.launch.json"), &spec_bytes)?;
    drop(tx);
    Ok(())
}

/// `<exit>.created.json`: the ID of a container step 6b created but has not
/// yet staged. It exists only between the create and the staged pair, so a
/// failure in that window leaves the container recorded and stoppable rather
/// than unknown to every later stop.
pub(crate) fn created_path(digest: &str, exit: &str) -> Result<PathBuf> {
    if !label(exit) {
        return Err(Error::UnsafeInput);
    }
    Ok(directory(digest)?.join(format!("{exit}.created.json")))
}

fn staging_directory() -> Result<(OwnedFd, OwnedFd)> {
    let root = rustix::fs::open(
        "/var/lib",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let base = ensure_directory(&root, "vprouter-v2", 0o755)?;
    Ok((root, base))
}

/// Record a created container's ID under the allocation lock, before it is
/// started.
pub(crate) fn record_created(
    digest: &str,
    store: &AllocationStore,
    exit: &str,
    id: &str,
) -> Result<()> {
    let path = created_path(digest, exit)?;
    if !super::super::spec::digest(id) {
        return Err(Error::InvalidSpec);
    }
    let tx = store.lock().map_err(|_| Error::LockBusy)?;
    let (_root, base) = staging_directory()?;
    let dir = ensure_directory(&base, digest, 0o700)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::UnsafeInput)?;
    write_atomic(&dir, name, format!("{id}\n").as_bytes())?;
    drop(tx);
    Ok(())
}

/// The recorded-but-unstaged container for `exit`, if any. `NotFound` is
/// `None`; anything unreadable or malformed stays a refusal.
pub(crate) fn created(digest: &str, exit: &str) -> Result<Option<String>> {
    let path = created_path(digest, exit)?;
    let Some(bytes) = read_staged(&path).map_err(|_| Error::UnsafeInput)? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidSpec)?;
    let id = text.strip_suffix('\n').ok_or(Error::InvalidSpec)?;
    if !super::super::spec::digest(id) {
        return Err(Error::InvalidSpec);
    }
    Ok(Some(id.to_owned()))
}

/// Drop the created record once the container is staged or removed.
pub(crate) fn clear_created(digest: &str, store: &AllocationStore, exit: &str) -> Result<()> {
    let path = created_path(digest, exit)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::UnsafeInput)?
        .to_owned();
    let tx = store.lock().map_err(|_| Error::LockBusy)?;
    let (_root, base) = staging_directory()?;
    let dir = match rustix::fs::openat(
        &base,
        digest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(()),
        Err(_) => return Err(Error::UnsafeInput),
    };
    match rustix::fs::unlinkat(&dir, name.as_str(), rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(_) => return Err(Error::UnsafeInput),
    }
    rustix::fs::fsync(dir.as_fd()).map_err(|_| Error::Interrupted)?;
    drop(tx);
    Ok(())
}

/// The container the owner's fallback stop (stop step 8) must act on: the
/// staged spec's container, else a created-but-unstaged one, else none.
pub(crate) fn stop_target(digest: &str, exit: &str) -> Result<Option<String>> {
    match load(digest, exit) {
        Ok(spec) => Ok(Some(spec.container_id)),
        Err(Error::LaunchUnavailable) => created(digest, exit),
        Err(e) => Err(e),
    }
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

/// The staged evidence for `exit`, as the guard reads it back
/// (`GuardOwner::staging`). Nothing staged is the owner-custody seam
/// (`LaunchUnavailable`), exactly as for `load`; every other read or parse
/// refusal stays fail-closed.
pub(crate) fn load_evidence(digest: &str, exit: &str) -> Result<StagingEvidence> {
    let path = evidence_path(digest, exit)?;
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Err(Error::LaunchUnavailable);
    }
    StagingEvidence::load_staged(&path)
}
/// `GuardOwner::staging`'s body (D7): the evidence the owner staged for this
/// guard's exit, bound to the spec the guard already loaded. Every refusal
/// is the loader's or `bind_staging`'s own; absent stays `LaunchUnavailable`.
pub(crate) fn guard_evidence(
    digest: &str,
    exit: &str,
    spec: &LaunchSpec,
) -> Result<StagingEvidence> {
    let evidence = load_evidence(digest, exit)?;
    spec.bind_staging(&evidence)?;
    Ok(evidence)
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
    fn absent_staging_evidence_is_the_owner_custody_seam() {
        let (_, spec, _) = minted();
        // NotFound is LaunchUnavailable for the guard, never UnsafeInput.
        for digest in ["e".repeat(64), "0".repeat(64)] {
            assert_eq!(
                load_evidence(&digest, "one").err(),
                Some(Error::LaunchUnavailable)
            );
            assert_eq!(
                guard_evidence(&digest, "one", &spec).err(),
                Some(Error::LaunchUnavailable)
            );
        }
        assert_eq!(
            guard_evidence(&"e".repeat(64), "../one", &spec).err(),
            Some(Error::UnsafeInput)
        );
        assert_eq!(
            guard_evidence("../x", "one", &spec).err(),
            Some(Error::UnsafeInput)
        );
    }

    #[test]
    fn unsafe_staging_evidence_is_refused() {
        let (_, spec, evidence) = minted();
        let bytes = serde_json::to_vec(&evidence).unwrap();
        let back = StagingEvidence::parse_staged(&bytes).unwrap();
        spec.bind_staging(&back).unwrap();
        // Operator-supplied entry point still refuses the product kind.
        assert!(StagingEvidence::parse(&bytes).is_err());
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let with = |key: &str, v: serde_json::Value| {
            let mut x = value.clone();
            x[key] = v;
            StagingEvidence::parse_staged(&serde_json::to_vec(&x).unwrap()).err()
        };
        assert_eq!(
            with("artifact_kind", "vprouter_worker_v1".into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("artifact_kind", "actual_gateway_lab_v1".into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("artifact_path", "/usr/local/bin/other".into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("artifact_sha256", "0".repeat(64).into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("artifact_size", 65.into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("execution_policy_sha256", "1".repeat(64).into()),
            Some(Error::ExecutableMismatch)
        );
        assert_eq!(
            with("worker_path", "/bin/sh".into()),
            Some(Error::InvalidSpec)
        );
        assert_eq!(
            with("image_ref", "sha256:x".into()),
            Some(Error::InvalidSpec)
        );
        assert_eq!(with("unknown", 1.into()), Some(Error::InvalidSpec));
        assert_eq!(
            StagingEvidence::parse_staged(b"{").err(),
            Some(Error::InvalidSpec)
        );
        assert_eq!(
            StagingEvidence::parse_staged(&vec![b' '; 512 * 1024 + 1]).err(),
            Some(Error::TooLarge)
        );
        // Valid evidence for another image does not bind this spec.
        let other = with(
            "image_ref",
            format!("other@sha256:{}", "b".repeat(64)).into(),
        );
        assert!(other.is_none());
        let mut x = value.clone();
        x["image_ref"] = format!("other@sha256:{}", "b".repeat(64)).into();
        let other = StagingEvidence::parse_staged(&serde_json::to_vec(&x).unwrap()).unwrap();
        assert_eq!(spec.bind_staging(&other).err(), Some(Error::ImageMismatch));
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
        assert_eq!(
            created_path(&d, "one").unwrap(),
            Path::new(ROOT).join(&d).join("one.created.json")
        );
        for exit in ["", "../x", "a/b", "."] {
            assert!(spec_path(&d, exit).is_err(), "{exit}");
            assert!(created_path(&d, exit).is_err(), "{exit}");
        }
        // Nothing created and nothing staged is no stop target, not an error.
        assert_eq!(created(&"e".repeat(64), "one"), Ok(None));
        assert_eq!(stop_target(&"e".repeat(64), "one"), Ok(None));
        assert!(directory("../etc").is_err());
    }
}
