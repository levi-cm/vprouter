#![forbid(unsafe_code)]
//! Initial enrollment: the guard's half of plan P55 WP7.
//!
//! The owner receives the auth key over `control.sock` with `SCM_RIGHTS` and
//! hands the descriptor straight here without reading it, so the owner and the
//! guard both stay `secret_boundary::pristine()`. Everything secret happens in
//! the confined role (`kernel::enrollment_role`); everything durable happens
//! here, from public facts only:
//!
//!   1. `start` refuses unless the exit has no identity yet, claims the single
//!      enrollment slot, and forks the role with the key descriptor;
//!   2. `poll` returns the role's public report once it has exited cleanly;
//!   3. the report is bound into a `Document`, written atomically under
//!      `<exit.state_dir>` (tmp + fsync + rename + fsync parent, mode 0600),
//!      read back through the ordinary authorization path, and only then is the
//!      key file unlinked through the guard's validated dirfd.
//!
//! A restart afterwards preserves the identity with no key in existence, since
//! `PreservedEnrollment` yields the very same `AuthorizedEnrollment` that
//! `actual::launch` already consumes for `DaemonConfiguration::PreservedEnrollment`.
use super::super::{
    Error, LaunchSpec, Result,
    inventory::Registration,
    kernel::enrollment_role::{self, RoleInputs},
    programs::ReviewedBundle,
};
use super::{AuthorizedEnrollment, Document};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    ffi::OsStr,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
};
use vprouter_core::{control_message::TrustedUid, health::Binding};
use vprouter_worker::{bootstrap::digest, localapi::PublicEnrollment, operation::Enrollment};

pub(in super::super) use enrollment_role::Placement;

const DOCUMENT: &str = "enrollment.json";
const PENDING: &str = ".enrollment.json.pending";
const MAX_DOCUMENT: usize = 65536;
const MODE: u32 = 0o600;

/// Production requires the protected key to belong to root. Tests create their
/// key as the running user; under the privileged lab these are the same uid.
fn trusted() -> TrustedUid {
    #[cfg(test)]
    {
        TrustedUid::current_process_for_tests()
    }
    #[cfg(not(test))]
    {
        TrustedUid::ROOT
    }
}

/// One enrollment at a time per guard. A second `Enroll` while a role is alive
/// is refused rather than queued: two roles would race for the same document
/// and would burn two auth keys for one exit.
struct SingleFlight;
thread_local! { static IN_FLIGHT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
impl SingleFlight {
    fn claim() -> Result<Self> {
        IN_FLIGHT.with(|flight| {
            if flight.replace(true) {
                Err(Error::LockBusy)
            } else {
                Ok(Self)
            }
        })
    }
}
impl Drop for SingleFlight {
    fn drop(&mut self) {
        IN_FLIGHT.with(|flight| flight.set(false));
    }
}

/// The binding the guard intends to persist. Its `node_id` is supplied by the
/// control plane through the role's public report, so the template carries a
/// placeholder the guard never trusts and never writes.
pub(in super::super) struct BindingTemplate(Binding);
impl BindingTemplate {
    pub(in super::super) fn new(binding: Binding) -> Self {
        Self(binding)
    }
    fn complete(&self, node_id: &str) -> Result<Binding> {
        if node_id.is_empty() || node_id.len() > 128 || !node_id.is_ascii() {
            return Err(Error::InvalidSpec);
        }
        let mut binding = self.0.clone();
        binding.node_id = node_id.to_owned();
        // `Binding::validate` builds a `HealthMachine`, so an unusable NodeID,
        // fingerprint, boot id or generation is refused before anything is
        // written, not after.
        binding.validate().map_err(|_| Error::InvalidSpec)?;
        Ok(binding)
    }
}

/// What the guard must do with the key file once the identity is durable.
pub(in super::super) enum KeyCustody {
    /// `config::Exit::enrollment_key_file`. The guard deletes it as part of
    /// enrollment, not as cleanup: a surviving key could enroll a SECOND
    /// identity for the same exit.
    Configured(PathBuf),
    /// The key arrived as a descriptor over `control.sock` with no path the
    /// guard owns. There is nothing to unlink, and the report says so.
    Retained,
}
impl KeyCustody {
    fn remove(&self) -> Result<bool> {
        let Self::Configured(path) = self else {
            return Ok(false);
        };
        let (directory, name) = open_parent(path)?;
        // The identity is re-checked and no byte is read: this confirms the
        // guard is deleting the same protected file it handed to the role, not
        // something swapped in since.
        let key = fs::openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| Error::UnsafeInput)?;
        vprouter_core::control_message::verify_auth_key(key.as_fd(), trusted())
            .map_err(|_| Error::UnsafeInput)?;
        drop(key);
        fs::unlinkat(&directory, name, AtFlags::empty()).map_err(|_| Error::UnsafeInput)?;
        fs::fsync(&directory).map_err(|_| Error::UnsafeInput)?;
        if present(&directory, name)? {
            return Err(Error::UnsafeInput);
        }
        Ok(true)
    }
}

/// Everything the guard contributes to one enrollment. The spec and bundle are
/// borrowed, not cloned, so the document can only ever be bound to the exact
/// launch that asked for it.
///
/// Two lifetimes: `'a` (spec, bundle) lives as long as the
/// [`PendingEnrollment`], because the commit binds the document to them; `'f`
/// (LocalAPI, DATA namespace, role image) only has to outlive `start`, which
/// hands the descriptors to the role and keeps none of them. That split is
/// what lets the guard keep servicing the parked `Unenrolled` ladder these
/// descriptors are borrowed from (`PendingOperation::service_parked` needs
/// `&mut`) for as long as the role runs.
pub(in super::super) struct EnrollmentContext<'a, 'f> {
    pub(in super::super) spec: &'a LaunchSpec,
    pub(in super::super) bundle: &'a ReviewedBundle,
    pub(in super::super) binding: BindingTemplate,
    pub(in super::super) custody: KeyCustody,
    pub(in super::super) placement: Placement<'f>,
    pub(in super::super) localapi: BorrowedFd<'f>,
    pub(in super::super) image: BorrowedFd<'f>,
    pub(in super::super) image_sha256: &'f str,
    pub(in super::super) image_bytes: u64,
    pub(in super::super) seconds: f64,
}
/// What `commit` needs once the role is running: no descriptor borrows.
struct Commit<'a> {
    spec: &'a LaunchSpec,
    bundle: &'a ReviewedBundle,
    binding: BindingTemplate,
    custody: KeyCustody,
}

/// A one-pointer continuation handle. Dropping it kills and retires the role,
/// releases the single-enrollment slot and closes the state directory; it never
/// leaves a live process holding a key.
pub(in super::super) struct PendingEnrollment<'a> {
    child: enrollment_role::RoleChild,
    directory: OwnedFd,
    context: Commit<'a>,
    _flight: SingleFlight,
    // The state directory is a guard-held descriptor for the whole enrollment,
    // so it is registered: the role spawner runs `inventory::verify()`, which
    // refuses any open descriptor this process does not own by registration.
    _registration: Registration,
}

/// A durable identity for exactly one exit, minted only after the document was
/// written, fsynced, renamed and read back.
pub(in super::super) struct PreservedEnrollment {
    authorized: AuthorizedEnrollment,
    binding: Binding,
    key_removed: bool,
}
impl PreservedEnrollment {
    pub(in super::super) fn binding(&self) -> &Binding {
        &self.binding
    }
    pub(in super::super) fn value(&self) -> &Enrollment {
        self.authorized.value()
    }
    /// False only for `KeyCustody::Retained`, where the guard owns no path to
    /// the key and cannot delete it. The caller must surface that.
    pub(in super::super) fn key_removed(&self) -> bool {
        self.key_removed
    }
    /// A fresh enrollment and a restart are indistinguishable downstream: both
    /// hand `actual::launch` the same `AuthorizedEnrollment`.
    pub(in super::super) fn authorized(&self) -> &AuthorizedEnrollment {
        &self.authorized
    }
    pub(in super::super) fn into_authorized(self) -> AuthorizedEnrollment {
        self.authorized
    }
    /// The restart path: load the identity the guard previously wrote, with no
    /// key in existence and no daemon consulted.
    pub(in super::super) fn load(
        spec: &LaunchSpec,
        bundle: &ReviewedBundle,
        expected: &Binding,
    ) -> Result<PreservedEnrollment> {
        Ok(Self {
            authorized: AuthorizedEnrollment::load(spec, bundle, expected)?,
            binding: expected.clone(),
            key_removed: true,
        })
    }
}

impl<'a> PendingEnrollment<'a> {
    /// WP-H's entry point. `key` is the descriptor received over `control.sock`;
    /// the owner must never have read it.
    pub(in super::super) fn start(
        key: OwnedFd,
        exit: &str,
        context: EnrollmentContext<'a, '_>,
    ) -> Result<Self> {
        // The whole flow is only sound while no process above the role has read
        // a secret. Checked here as well as in the role spawner.
        if !vprouter_core::secret_boundary::pristine() {
            return Err(Error::OwnershipMismatch);
        }
        if exit.is_empty()
            || exit != context.spec.exit.exit_id
            || exit != context.binding.0.exit_id
            || context.binding.0.deployment_id != context.spec.allocation.deployment_id
            || context.binding.0.generation != context.spec.generation
            || context.binding.0.mode != context.spec.exit.mode
        {
            return Err(Error::AllocationMismatch);
        }
        let flight = SingleFlight::claim()?;
        let directory = open_state_directory(&context.spec.exit.state_dir)?;
        let registration = Registration::owned(&[directory.as_fd()])?;
        // A second Enroll for an exit that already has an identity is refused
        // before the key is handed to any child.
        if present(&directory, DOCUMENT)? {
            return Err(Error::OwnershipMismatch);
        }
        // The guard refuses a key it could not itself have accepted, and reads
        // none of it: `verify_auth_key` inspects metadata only.
        vprouter_core::control_message::verify_auth_key(key.as_fd(), trusted())
            .map_err(|_| Error::UnsafeInput)?;
        let child = enrollment_role::spawn(RoleInputs {
            key,
            localapi: context.localapi,
            image: context.image,
            image_sha256: context.image_sha256,
            image_bytes: context.image_bytes,
            placement: match context.placement {
                Placement::DataNamespace(fd) => Placement::DataNamespace(fd),
                #[cfg(test)]
                Placement::Isolated => Placement::Isolated,
            },
            seconds: context.seconds,
        })?;
        Ok(Self {
            child,
            directory,
            context: Commit {
                spec: context.spec,
                bundle: context.bundle,
                binding: context.binding,
                custody: context.custody,
            },
            _flight: flight,
            _registration: registration,
        })
    }
    /// Lab-only: the live role's pid, so the harness can prove the key is in
    /// neither `/proc/<pid>/cmdline` nor `/proc/<pid>/environ`.
    #[cfg(test)]
    pub(in super::super) fn pid(&self) -> Result<u32> {
        self.child.pid()
    }
    /// `Ok(None)` while the role is still running.
    pub(in super::super) fn poll(&mut self) -> Result<Option<PreservedEnrollment>> {
        let Some(report) = self.child.poll()? else {
            return Ok(None);
        };
        let result = self.commit(&report);
        if result.is_err() {
            // A failed commit must not leave a half-written pending file that a
            // later attempt could mistake for its own.
            let _ = fs::unlinkat(&self.directory, PENDING, AtFlags::empty());
        }
        result.map(Some)
    }
    pub(in super::super) fn cancel(&mut self, reason: Error) {
        self.child.cancel(reason);
    }
    fn commit(&mut self, report: &PublicEnrollment) -> Result<PreservedEnrollment> {
        if report.version != 1
            || report.peers.len() > vprouter_worker::localapi::MAX_ENROLLMENT_ROSTER
        {
            return Err(Error::InvalidSpec);
        }
        let binding = self.context.binding.complete(&report.node_id)?;
        let allocation =
            serde_json::to_vec(&self.context.spec.allocation).map_err(|_| Error::InvalidSpec)?;
        let document = Document {
            version: 1,
            container_id: self.context.spec.container_id.clone(),
            allocation_sha256: digest(&allocation),
            manifest_sha256: self.context.bundle.digest().to_owned(),
            enrollment: Enrollment {
                version: 1,
                binding: binding.clone(),
                ips: report.ips.clone(),
                peers: report.peers.clone(),
            },
        };
        // Bound BEFORE it is written: a document this guard would refuse to
        // load must never reach the disk.
        document.bind(self.context.spec, self.context.bundle, &binding)?;
        let bytes = serde_json::to_vec(&document).map_err(|_| Error::InvalidSpec)?;
        if bytes.len() > MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        write_atomically(&self.directory, &bytes)?;
        // Read back through the ordinary authorization path. Nothing is trusted
        // merely because this process just wrote it.
        let authorized =
            AuthorizedEnrollment::load(self.context.spec, self.context.bundle, &binding)?;
        if authorized.digest != digest(&bytes) {
            return Err(Error::OwnershipMismatch);
        }
        // Only now, with the identity durable, does the key stop existing.
        let key_removed = self.context.custody.remove()?;
        Ok(PreservedEnrollment {
            authorized,
            binding,
            key_removed,
        })
    }
}

/// `<exit.state_dir>` itself, opened once and never re-resolved by path: every
/// later operation goes through this descriptor.
fn open_state_directory(path: &Path) -> Result<OwnedFd> {
    if !path.is_absolute() || path.components().count() < 3 {
        return Err(Error::InvalidSpec);
    }
    let directory = fs::open(
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let stat = fs::fstat(&directory).map_err(|_| Error::UnsafeInput)?;
    if stat.st_uid != trusted().raw() || stat.st_mode & 0o7777 != 0o700 {
        return Err(Error::UnsafeInput);
    }
    Ok(directory)
}
fn open_parent(path: &Path) -> Result<(OwnedFd, &OsStr)> {
    let parent = path.parent().ok_or(Error::InvalidSpec)?;
    let name = path.file_name().ok_or(Error::InvalidSpec)?;
    if !path.is_absolute() || name.as_encoded_bytes().contains(&b'/') {
        return Err(Error::InvalidSpec);
    }
    let directory = fs::open(
        parent,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    Ok((directory, name))
}
/// `KeyCustody::Configured`: open `config::Exit::enrollment_key_file` for the
/// role without reading a byte of it. The parent is opened by path once, the
/// file beneath it with `NOFOLLOW`, and `verify_auth_key` checks metadata only
/// (owner, mode, type, size), exactly as `start` and `KeyCustody::remove` do.
pub(in super::super) fn open_configured_key(path: &Path) -> Result<OwnedFd> {
    let (directory, name) = open_parent(path)?;
    let key = fs::openat(
        &directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)?;
    vprouter_core::control_message::verify_auth_key(key.as_fd(), trusted())
        .map_err(|_| Error::UnsafeInput)?;
    Ok(key)
}
fn present(directory: impl AsFd, name: impl rustix::path::Arg) -> Result<bool> {
    match fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(_) => Err(Error::UnsafeInput),
    }
}
/// `storage::write_plan` is O_EXCL only and has no rename, so the atomic
/// replace lives here: a torn document must never be loadable, and the
/// identity must survive a power cut the instant the daemon could use it.
fn write_atomically(directory: &OwnedFd, bytes: &[u8]) -> Result<()> {
    let _ = fs::unlinkat(directory, PENDING, AtFlags::empty());
    let file = fs::openat(
        directory,
        PENDING,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_bits_truncate(MODE),
    )
    .map_err(|_| Error::UnsafeInput)?;
    let mut written = 0;
    while written < bytes.len() {
        let count = rustix::io::pwrite(&file, &bytes[written..], written as u64)
            .map_err(|_| Error::UnsafeInput)?;
        if count == 0 {
            return Err(Error::UnsafeInput);
        }
        written += count;
    }
    let stat = fs::fstat(&file).map_err(|_| Error::UnsafeInput)?;
    if stat.st_size as usize != bytes.len()
        || stat.st_mode & 0o7777 != MODE
        || stat.st_nlink != 1
        || stat.st_uid != trusted().raw()
    {
        return Err(Error::UnsafeInput);
    }
    fs::fsync(&file).map_err(|_| Error::UnsafeInput)?;
    drop(file);
    fs::renameat(directory, PENDING, directory, DOCUMENT).map_err(|_| Error::UnsafeInput)?;
    // The rename itself must be durable, or a crash can lose an identity whose
    // key the guard is about to delete.
    fs::fsync(directory).map_err(|_| Error::UnsafeInput)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Synthetic throughout. No real auth key exists in this tree, in a fixture
    /// or in any process these tests start.
    const KEY: &str = "tskey-auth-kSYNTHETICnotArealKEY-0123456789abcdef";
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn temp() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vprouter-enroll-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    fn key_file(directory: &Path, bytes: &[u8], mode: u32) -> (PathBuf, OwnedFd) {
        let path = directory.join("auth.key");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let fd = fs::open(
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        (path, fd)
    }
    fn binding(spec: &LaunchSpec, node_id: &str) -> Binding {
        Binding {
            deployment_id: spec.allocation.deployment_id.clone(),
            exit_id: spec.exit.exit_id.clone(),
            mode: spec.exit.mode,
            generation: spec.generation,
            display_name: "test-exit".into(),
            expected_server: Some("de-fra-wg-404".into()),
            node_id: node_id.into(),
            config_fingerprint: "a".repeat(64),
            boot_id: "01234567-1234-1234-1234-0123456789ab".into(),
        }
    }
    fn spec_in(state: &Path) -> LaunchSpec {
        let (mut spec, _) = super::super::super::tests::fixture();
        spec.exit.mode = vprouter_core::config::ExitMode::Mullvad;
        spec.exit.state_dir = state.to_path_buf();
        spec.allocation.exits[0] = spec.exit.clone();
        spec
    }
    /// A pipe end and a directory: neither is a protected regular key file.
    fn not_a_key_file(directory: &Path) -> Vec<OwnedFd> {
        let (read, write) = std::io::pipe().unwrap();
        std::mem::forget(write);
        vec![
            OwnedFd::from(read),
            fs::open(
                directory,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        ]
    }

    /// A guard context whose only purpose is to be refused: the image, the
    /// LocalAPI socket and the digest are placeholders, because every case here
    /// is rejected before `enrollment_role::spawn` can look at them.
    fn refusable<'a>(
        spec: &'a LaunchSpec,
        bundle: &'a ReviewedBundle,
        template: Binding,
        fd: BorrowedFd<'a>,
        sha: &'a str,
    ) -> EnrollmentContext<'a, 'a> {
        EnrollmentContext {
            spec,
            bundle,
            binding: BindingTemplate::new(template),
            custody: KeyCustody::Retained,
            placement: Placement::Isolated,
            localapi: fd,
            image: fd,
            image_sha256: sha,
            image_bytes: 1,
            seconds: 5.,
        }
    }

    /// Every pre-fork refusal in `start`: the key must not reach a child unless
    /// the exit, the allocation, the slot, the absence of an identity and the
    /// descriptor's own shape all check out.
    #[test]
    fn no_key_reaches_a_child_unless_the_whole_allocation_and_descriptor_check_out() {
        let root = temp();
        let state = root.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spec = spec_in(&state);
        let bundle = ReviewedBundle::current().unwrap();
        let exit = spec.exit.exit_id.clone();
        let (_path, key) = key_file(&root, KEY.as_bytes(), 0o600);
        let localapi =
            fs::open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty()).unwrap();

        let sha = "e".repeat(64);
        // An exit that is not this launch's exit, in any of the five ways the
        // binding can disagree with the spec.
        let mut other = spec.clone();
        other.generation = 9;
        let cases: Vec<(&str, &str, Binding)> = vec![
            ("empty exit", "", binding(&spec, "n1")),
            ("foreign exit", "exit-foreign", binding(&spec, "n1")),
            ("foreign generation", &exit, binding(&other, "n1")),
            ("foreign exit in template", &exit, {
                let mut b = binding(&spec, "n1");
                b.exit_id = "exit-foreign".into();
                b
            }),
            ("foreign deployment", &exit, {
                let mut b = binding(&spec, "n1");
                b.deployment_id = "deployment-foreign".into();
                b
            }),
            ("foreign mode", &exit, {
                let mut b = binding(&spec, "n1");
                b.mode = vprouter_core::config::ExitMode::Direct;
                b
            }),
        ];
        for (name, exit_id, template) in cases {
            let duplicate = key.try_clone().unwrap();
            let result = PendingEnrollment::start(
                duplicate,
                exit_id,
                refusable(&spec, &bundle, template, localapi.as_fd(), &sha),
            )
            .map(|_| ());
            assert!(
                matches!(result, Err(Error::AllocationMismatch)),
                "{name}: {result:?}"
            );
        }
        // Descriptors that are not a protected key file, refused before the fork.
        for (index, bad) in not_a_key_file(&root).into_iter().enumerate() {
            let result = PendingEnrollment::start(
                bad,
                &exit,
                refusable(&spec, &bundle, binding(&spec, "n1"), localapi.as_fd(), &sha),
            )
            .map(|_| ());
            assert!(
                matches!(result, Err(Error::UnsafeInput)),
                "descriptor {index}: {result:?}"
            );
        }
        // Empty, oversize, and world-readable keys.
        for (name, bytes, mode) in [
            ("empty", vec![], 0o600),
            ("oversize", vec![b'k'; 1025], 0o600),
            ("group readable", KEY.as_bytes().to_vec(), 0o640),
            ("world readable", KEY.as_bytes().to_vec(), 0o644),
            ("executable", KEY.as_bytes().to_vec(), 0o700),
        ] {
            let directory = temp();
            let (_path, bad) = key_file(&directory, &bytes, mode);
            let result = PendingEnrollment::start(
                bad,
                &exit,
                refusable(&spec, &bundle, binding(&spec, "n1"), localapi.as_fd(), &sha),
            )
            .map(|_| ());
            assert!(
                matches!(result, Err(Error::UnsafeInput)),
                "{name}: {result:?}"
            );
        }
        // A hard link means a second name the guard cannot vouch for.
        let directory = temp();
        let (path, _fd) = key_file(&directory, KEY.as_bytes(), 0o600);
        std::fs::hard_link(&path, directory.join("second")).unwrap();
        let linked = fs::open(&path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        assert!(matches!(
            PendingEnrollment::start(
                linked,
                &exit,
                refusable(&spec, &bundle, binding(&spec, "n1"), localapi.as_fd(), &sha)
            )
            .map(|_| ()),
            Err(Error::UnsafeInput)
        ));
        // An exit that already has an identity: refused before the key is used.
        std::fs::write(state.join(DOCUMENT), b"{}").unwrap();
        let duplicate = key.try_clone().unwrap();
        assert!(matches!(
            PendingEnrollment::start(
                duplicate,
                &exit,
                refusable(&spec, &bundle, binding(&spec, "n1"), localapi.as_fd(), &sha)
            )
            .map(|_| ()),
            Err(Error::OwnershipMismatch)
        ));
        std::fs::remove_file(state.join(DOCUMENT)).unwrap();
        // Only one enrollment at a time, per guard.
        let held = SingleFlight::claim().unwrap();
        let duplicate = key.try_clone().unwrap();
        assert!(matches!(
            PendingEnrollment::start(
                duplicate,
                &exit,
                refusable(&spec, &bundle, binding(&spec, "n1"), localapi.as_fd(), &sha)
            )
            .map(|_| ()),
            Err(Error::LockBusy)
        ));
        drop(held);
        assert!(SingleFlight::claim().is_ok());
        // The guard read none of it.
        assert!(vprouter_core::secret_boundary::pristine());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The state directory is the guard's root of trust for the document, so it
    /// is resolved once and only when it is private and ours.
    #[test]
    fn the_state_directory_is_accepted_only_private_absolute_and_ours() {
        let root = temp();
        assert!(open_state_directory(&root).is_ok());
        for (name, mode) in [("group", 0o750), ("world", 0o755), ("sticky", 0o1700)] {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(open_state_directory(&root).is_err(), "{name}");
        }
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            open_state_directory(Path::new("relative/state")),
            Err(Error::InvalidSpec)
        ));
        assert!(matches!(
            open_state_directory(Path::new("/tmp")),
            Err(Error::InvalidSpec)
        ));
        assert!(open_state_directory(&root.join("missing")).is_err());
        // A symlink to a perfectly good directory is still not that directory.
        let link = root.join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert!(open_state_directory(&link).is_err());
        let file = root.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(open_state_directory(&file).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The document is replaced atomically or not at all, is never group- or
    /// world-readable, and never leaves a pending file behind.
    #[test]
    fn the_document_is_written_private_atomically_and_without_residue() {
        let root = temp();
        let directory = open_state_directory(&root).unwrap();
        // A stale pending file from a killed guard must not block a later write.
        std::fs::write(root.join(PENDING), b"stale").unwrap();
        write_atomically(&directory, br#"{"version":1}"#).unwrap();
        assert!(!present(&directory, PENDING).unwrap());
        assert!(present(&directory, DOCUMENT).unwrap());
        let stat = fs::statat(&directory, DOCUMENT, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(stat.st_mode & 0o7777, MODE);
        assert_eq!(stat.st_nlink, 1);
        assert_eq!(stat.st_uid, trusted().raw());
        assert_eq!(
            std::fs::read(root.join(DOCUMENT)).unwrap(),
            br#"{"version":1}"#
        );
        // A second write replaces it in place, atomically, with no residue.
        write_atomically(&directory, br#"{"version":1,"second":true}"#).unwrap();
        assert_eq!(
            std::fs::read(root.join(DOCUMENT)).unwrap(),
            br#"{"version":1,"second":true}"#
        );
        assert!(!present(&directory, PENDING).unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The key stops existing as part of enrollment, not as cleanup, and only
    /// through a descriptor the guard validated.
    #[test]
    fn the_key_is_unlinked_through_a_validated_dirfd_or_reported_as_retained() {
        let root = temp();
        let (path, fd) = key_file(&root, KEY.as_bytes(), 0o600);
        drop(fd);
        assert!(KeyCustody::Configured(path.clone()).remove().unwrap());
        assert!(!path.exists());
        // Nothing to unlink, and the caller is told so.
        assert!(!KeyCustody::Retained.remove().unwrap());
        // A missing key, or one that was swapped for something unsafe since the
        // role started, is an error rather than a silent success.
        assert!(KeyCustody::Configured(path.clone()).remove().is_err());
        let (path, fd) = key_file(&root, KEY.as_bytes(), 0o644);
        drop(fd);
        assert!(KeyCustody::Configured(path.clone()).remove().is_err());
        assert!(path.exists(), "an unsafe key is not deleted blindly");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir(root.join("dir")).unwrap();
        assert!(KeyCustody::Configured(root.join("dir")).remove().is_err());
        assert!(vprouter_core::secret_boundary::pristine());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Only the control plane names the node, and only a name the health
    /// machine can actually use is ever persisted.
    #[test]
    fn the_node_id_comes_from_the_report_and_must_be_usable() {
        let root = temp();
        let spec = spec_in(&root);
        let template = BindingTemplate::new(binding(&spec, "placeholder-never-persisted"));
        let completed = template.complete("nREALSELF1CNTRL").unwrap();
        assert_eq!(completed.node_id, "nREALSELF1CNTRL");
        assert_eq!(completed.exit_id, spec.exit.exit_id);
        for (name, node_id) in [
            ("empty", String::new()),
            ("oversize", "n".repeat(129)),
            ("non ascii", "nÜBERNODE".into()),
        ] {
            assert!(
                matches!(template.complete(&node_id), Err(Error::InvalidSpec)),
                "{name}"
            );
        }
        // An unusable binding is refused before anything is written.
        let mut broken = binding(&spec, "placeholder");
        broken.config_fingerprint = "not-a-digest".into();
        assert!(
            BindingTemplate::new(broken)
                .complete("nREALSELF1CNTRL")
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A document is usable by exactly one exit of one generation of one
    /// container. The guard binds it before writing, so these are the same
    /// refusals a restart would raise.
    #[test]
    fn a_document_is_refused_for_a_foreign_exit_container_or_generation() {
        let root = temp();
        let spec = spec_in(&root);
        let bundle = ReviewedBundle::current().unwrap();
        let bound = binding(&spec, "nREALSELF1CNTRL");
        let document = Document {
            version: 1,
            container_id: spec.container_id.clone(),
            allocation_sha256: digest(&serde_json::to_vec(&spec.allocation).unwrap()),
            manifest_sha256: bundle.digest().to_owned(),
            enrollment: Enrollment {
                version: 1,
                binding: bound.clone(),
                ips: vec!["100.64.0.7".parse().unwrap()],
                peers: vec![],
            },
        };
        document.bind(&spec, &bundle, &bound).unwrap();

        let mut renamed = spec.clone();
        renamed.container_id = "b".repeat(64);
        assert!(document.bind(&renamed, &bundle, &bound).is_err());

        let mut regenerated = spec.clone();
        regenerated.generation += 1;
        assert!(document.bind(&regenerated, &bundle, &bound).is_err());
        assert!(
            document
                .bind(
                    &regenerated,
                    &bundle,
                    &binding(&regenerated, "nREALSELF1CNTRL")
                )
                .is_err()
        );

        let mut moved = spec.clone();
        moved.exit.exit_id = "exit-foreign".into();
        moved.allocation.exits[0] = moved.exit.clone();
        assert!(document.bind(&moved, &bundle, &bound).is_err());

        let mut foreign = bound.clone();
        foreign.node_id = "nFOREIGN".into();
        assert!(document.bind(&spec, &bundle, &foreign).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
