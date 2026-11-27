//! `/run/vprouter-v2/<digest>/`: 0700, owned by the owner uid (root in
//! production), created and opened dirfd-relative with `O_NOFOLLOW`.
//!
//! | file              | mode | writer                         |
//! |-------------------|------|--------------------------------|
//! | `status.json`     | 0644 | this module ([`RuntimeDir::write_status`]) |
//! | `supervision.json`| 0600 | WP-A `Runit::stamp`            |
//! | `invocation`      | 0600 | WP-A `Runit::detect`           |
//! | `control.sock`    | 0600 | `control.rs` (bound via the dirfd) |
//!
//! Every write is `tmp (O_CREAT|O_EXCL|O_NOFOLLOW) -> fsync -> renameat ->
//! fsync(dir)`, so a reader sees the previous or the next document, never a
//! torn one.
use super::super::{Error, Result};
use rustix::fs::{AtFlags, Mode, OFlags};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// Production parent; tests use [`RuntimeDir::at`].
pub(crate) const PRODUCT_PARENT: &str = "/run/vprouter-v2";
pub(crate) const STATUS: &str = "status.json";
pub(crate) const CONTROL: &str = "control.sock";
pub(crate) const INVOCATION: &str = "invocation";
pub(crate) const SUPERVISION: &str = "supervision.json";
const MAX_SMALL: usize = 4096;

pub(crate) struct RuntimeDir {
    fd: OwnedFd,
    /// Exact RAII custody of `fd` in the owner's descriptor inventory, owner
    /// private (never selected into `GuardInputs`): without it every native
    /// the owner drives (6b's inspect, the 6c spine, the step 7 fork) refuses
    /// the directory as an unregistered descriptor (`DescriptorPolicy`).
    _inventory: super::super::inventory::Registration,
    uid: u32,
    path: std::path::PathBuf,
}

fn open_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    rustix::fs::openat(
        parent,
        name,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(|_| Error::OwnershipMismatch)
}
/// mkdirat (tolerating EEXIST), then open with `O_NOFOLLOW` and verify the
/// opened inode: a directory, owned by `uid`, not group/other writable and,
/// when `exact` is set, exactly that mode.
fn ensure(parent: BorrowedFd<'_>, name: &str, mode: u32, exact: bool, uid: u32) -> Result<OwnedFd> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(Error::OwnershipMismatch),
    }
    let fd = open_dir(parent, name)?;
    // umask may have narrowed a freshly created directory; fix up only bits we
    // own, never widen beyond `mode`.
    let st = rustix::fs::fstat(&fd).map_err(|_| Error::OwnershipMismatch)?;
    if st.st_uid != uid || st.st_mode & 0o022 != 0 {
        return Err(Error::OwnershipMismatch);
    }
    if exact && st.st_mode & 0o7777 != mode {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| Error::OwnershipMismatch)?;
        let st = rustix::fs::fstat(&fd).map_err(|_| Error::OwnershipMismatch)?;
        if st.st_mode & 0o7777 != mode {
            return Err(Error::OwnershipMismatch);
        }
    }
    Ok(fd)
}

impl RuntimeDir {
    /// `/run/vprouter-v2/<digest>`, root-owned. `/run` itself must be a
    /// root-owned directory that is not group/other writable.
    pub(crate) fn product(digest: &str) -> Result<Self> {
        Self::create(std::path::Path::new(PRODUCT_PARENT), digest, 0)
    }
    /// Test-only: `<root>/<digest>` owned by the current uid.
    #[cfg(test)]
    pub(crate) fn at(root: &std::path::Path, digest: &str) -> Result<Self> {
        Self::create(root, digest, rustix::process::geteuid().as_raw())
    }
    fn create(parent: &std::path::Path, digest: &str, uid: u32) -> Result<Self> {
        if !super::argv::deployment_digest(digest) {
            return Err(Error::UnsafeInput);
        }
        let grand = parent.parent().ok_or(Error::UnsafeInput)?;
        let name = parent
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::UnsafeInput)?;
        let grand = rustix::fs::open(
            grand,
            OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
        )
        .map_err(|_| Error::OwnershipMismatch)?;
        let st = rustix::fs::fstat(&grand).map_err(|_| Error::OwnershipMismatch)?;
        // Production: `/run` is root's and not group/other writable.
        if st.st_uid != uid || st.st_mode & 0o022 != 0 {
            return Err(Error::OwnershipMismatch);
        }
        let parent_fd = ensure(grand.as_fd(), name, 0o755, false, uid)?;
        let fd = ensure(parent_fd.as_fd(), digest, 0o700, true, uid)?;
        let _inventory = super::super::inventory::Registration::owned(&[fd.as_fd()])?;
        Ok(Self {
            fd,
            _inventory,
            uid,
            path: parent.join(digest),
        })
    }
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }
    /// Absolute path, for diagnostics and for the `/proc/self/fd` bind trick.
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }
    /// Re-verify the retained directory inode (owner, exact 0700).
    pub(crate) fn verify(&self) -> Result<()> {
        let st = rustix::fs::fstat(&self.fd).map_err(|_| Error::OwnershipMismatch)?;
        if st.st_uid != self.uid || st.st_mode & 0o7777 != 0o700 {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    /// Atomic replace of `name` with `bytes` at exactly `mode`.
    pub(crate) fn write_atomic(&self, name: &str, bytes: &[u8], mode: u32) -> Result<()> {
        use std::io::Write;
        self.verify()?;
        let tmp = format!(".{name}.tmp");
        match rustix::fs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => return Err(Error::OwnershipMismatch),
        }
        let fd = rustix::fs::openat(
            &self.fd,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )
        .map_err(|_| Error::OwnershipMismatch)?;
        // umask can only narrow the create mode; set it exactly.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| Error::OwnershipMismatch)?;
        let mut file = std::fs::File::from(fd);
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if written.is_err() {
            let _ = rustix::fs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty());
            return Err(Error::OwnershipMismatch);
        }
        drop(file);
        rustix::fs::renameat(&self.fd, tmp.as_str(), &self.fd, name)
            .map_err(|_| Error::OwnershipMismatch)?;
        rustix::fs::fsync(&self.fd).map_err(|_| Error::OwnershipMismatch)
    }
    pub(crate) fn write_status(&self, bytes: &[u8]) -> Result<()> {
        self.write_atomic(STATUS, bytes, 0o644)
    }
    /// Read a small regular file with `O_NOFOLLOW`; `None` when absent.
    pub(crate) fn read_small(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.read_limited(name, MAX_SMALL)
    }
    /// `status.json` (at most `status_document::MAX_BYTES`).
    pub(crate) fn read_status(&self) -> Result<Option<Vec<u8>>> {
        self.read_limited(STATUS, vprouter_core::status_document::MAX_BYTES)
    }
    fn read_limited(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        use std::io::Read;
        let fd = match rustix::fs::openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Error::OwnershipMismatch),
        };
        let st = rustix::fs::fstat(&fd).map_err(|_| Error::OwnershipMismatch)?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
            || st.st_uid != self.uid
        {
            return Err(Error::OwnershipMismatch);
        }
        let mut bytes = Vec::new();
        std::fs::File::from(fd)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::OwnershipMismatch)?;
        if bytes.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok(Some(bytes))
    }
    /// The WP-A `invocation` file (32 lowercase hex + newline).
    pub(crate) fn invocation(&self) -> Result<Option<String>> {
        let Some(bytes) = self.read_small(INVOCATION)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::UnsafeInput)?;
        let value = text.strip_suffix('\n').ok_or(Error::UnsafeInput)?;
        if value.len() != 32
            || !value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(Error::UnsafeInput);
        }
        Ok(Some(value.into()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    pub(crate) const D: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A private scratch root under the cargo target tmpdir.
    pub(crate) struct Scratch(pub(crate) std::path::PathBuf);
    impl Scratch {
        pub(crate) fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nonce = format!("{}-{serial}-{nanos:x}", std::process::id());
            let path = std::env::temp_dir().join(format!("vprouter-v2-test-{tag}-{nonce}"));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        pub(crate) fn runtime(&self) -> std::path::PathBuf {
            self.0.join("vprouter-v2")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn creates_0700_dir_and_writes_0644_status_atomically() {
        let scratch = Scratch::new("dir");
        let dir = RuntimeDir::at(&scratch.runtime(), D).unwrap();
        let meta = std::fs::symlink_metadata(scratch.runtime().join(D)).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.mode() & 0o7777, 0o700);
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
        dir.write_status(b"{\"a\":1}").unwrap();
        let path = scratch.runtime().join(D).join(STATUS);
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().mode() & 0o7777,
            0o644,
            "status.json is world-readable inside a 0700 dir"
        );
        // A stale tmp from a crashed writer is replaced, never followed.
        std::os::unix::fs::symlink(
            "/etc/passwd",
            scratch.runtime().join(D).join(".status.json.tmp"),
        )
        .unwrap();
        dir.write_status(b"{\"a\":2}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":2}");
        let names: Vec<_> = std::fs::read_dir(scratch.runtime().join(D))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [STATUS], "no tmp file survives a write");
        // Re-opening an existing directory succeeds and keeps 0700.
        RuntimeDir::at(&scratch.runtime(), D)
            .unwrap()
            .verify()
            .unwrap();
        // Other modes for other files are exact too (supervision is 0600).
        dir.write_atomic(SUPERVISION, b"{}", 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(scratch.runtime().join(D).join(SUPERVISION))
                .unwrap()
                .mode()
                & 0o7777,
            0o600
        );
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn refuses_symlinked_or_widened_directories() {
        let scratch = Scratch::new("dirlink");
        std::fs::create_dir(scratch.runtime()).unwrap();
        let elsewhere = scratch.0.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, scratch.runtime().join(D)).unwrap();
        assert!(RuntimeDir::at(&scratch.runtime(), D).is_err());
        std::fs::remove_file(scratch.runtime().join(D)).unwrap();
        std::fs::create_dir(scratch.runtime().join(D)).unwrap();
        std::fs::set_permissions(
            scratch.runtime().join(D),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(RuntimeDir::at(&scratch.runtime(), D).is_err());
        assert!(RuntimeDir::at(&scratch.runtime(), "nothex").is_err());
    }

    #[test]
    fn invocation_reader_is_strict() {
        let scratch = Scratch::new("inv");
        let dir = RuntimeDir::at(&scratch.runtime(), D).unwrap();
        assert_eq!(dir.invocation().unwrap(), None);
        dir.write_atomic(INVOCATION, b"0123456789abcdef0123456789abcdef\n", 0o600)
            .unwrap();
        assert_eq!(
            dir.invocation().unwrap().as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        dir.write_atomic(INVOCATION, b"0123456789ABCDEF0123456789abcdef\n", 0o600)
            .unwrap();
        assert!(dir.invocation().is_err());
    }
}
