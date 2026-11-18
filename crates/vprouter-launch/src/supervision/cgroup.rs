//! Shared cgroup v2 primitives for the native (runit) backend and the
//! removed-scope probe. Only the core interface files `cgroup.procs`,
//! `cgroup.events` and `cgroup.kill` are reachable: there is deliberately no
//! way to name the subtree-control file (or any controller file), so this module
//! can never enable or delegate controllers anywhere, least of all at the root.
use super::super::{Error, Result};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use std::{
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    time::{Duration, Instant},
};

pub(super) const CGROUP2_MAGIC: u64 = 0x63677270;
pub(super) const ROOT: &str = "/sys/fs/cgroup";
/// Bounded drain after `cgroup.kill`, matching the systemd transient-scope
/// `TimeoutStopUSec=2s` policy (`systemd::transient_scope_properties`).
pub(super) const DRAIN: Duration = Duration::from_secs(2);

/// The only cgroup interface files this backend opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Control {
    Procs,
    Events,
    Kill,
}
impl Control {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Procs => "cgroup.procs",
            Self::Events => "cgroup.events",
            Self::Kill => "cgroup.kill",
        }
    }
}

/// Directory and leaf names: one path component, no dot-prefixed or
/// kernel-reserved `cgroup.` names, bounded length.
pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with("cgroup.")
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'@'))
}
/// Relative cgroup paths below the root: each component must be a valid name.
pub(super) fn valid_relative(path: &str) -> bool {
    !path.is_empty() && path.split('/').all(valid_name)
}

fn require_cgroupfs(fd: BorrowedFd<'_>) -> Result<()> {
    if fs::fstatfs(fd).map_err(|_| Error::CgroupMismatch)?.f_type as u64 != CGROUP2_MAGIC {
        return Err(Error::CgroupMismatch);
    }
    Ok(())
}
/// Root-owned, not group/other-writable directory.
pub(super) fn require_trusted_dir(fd: BorrowedFd<'_>) -> Result<()> {
    let stat = fs::fstat(fd).map_err(|_| Error::CgroupMismatch)?;
    if stat.st_uid != 0
        || stat.st_gid != 0
        || stat.st_mode & 0o022 != 0
        || FileType::from_raw_mode(stat.st_mode) != FileType::Directory
    {
        return Err(Error::CgroupMismatch);
    }
    Ok(())
}

/// `/sys/fs/cgroup`, which must itself be the cgroup2 mount.
pub(super) fn root() -> Result<OwnedFd> {
    let root = fs::open(
        ROOT,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::CgroupMismatch)?;
    require_cgroupfs(root.as_fd())?;
    Ok(root)
}
/// Resolve `relative` strictly beneath `dir`, refusing every symlink.
pub(super) fn open_beneath(dir: BorrowedFd<'_>, relative: &str) -> rustix::io::Result<OwnedFd> {
    fs::openat2(
        dir,
        relative,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
}
/// Open a trusted cgroup directory `/sys/fs/cgroup/<relative>`.
pub(super) fn open(relative: &str) -> Result<OwnedFd> {
    if !valid_relative(relative) {
        return Err(Error::CgroupMismatch);
    }
    let dir = open_beneath(root()?.as_fd(), relative).map_err(|_| Error::CgroupMismatch)?;
    require_cgroupfs(dir.as_fd())?;
    require_trusted_dir(dir.as_fd())?;
    Ok(dir)
}
/// Open `parent/name`, creating it (mode 0755, uid 0) only if absent. Existing
/// directories must already be trusted; foreign owners are refused.
pub(super) fn ensure(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    if !valid_name(name) {
        return Err(Error::CgroupMismatch);
    }
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(Error::CgroupMismatch),
    }
    let dir = open_beneath(parent, name).map_err(|_| Error::CgroupMismatch)?;
    require_cgroupfs(dir.as_fd())?;
    require_trusted_dir(dir.as_fd())?;
    Ok(dir)
}
/// Create a fresh leaf. An existing name is never reused: EEXIST is refused.
pub(super) fn create(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    if !valid_name(name) {
        return Err(Error::CgroupMismatch);
    }
    fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)).map_err(|_| Error::CgroupMismatch)?;
    let dir = open_beneath(parent, name).map_err(|_| Error::CgroupMismatch)?;
    require_cgroupfs(dir.as_fd())?;
    require_trusted_dir(dir.as_fd())?;
    Ok(dir)
}
/// `rmdir`; the kernel refuses populated or non-leaf groups with EBUSY.
pub(super) fn remove(parent: BorrowedFd<'_>, name: &str) -> Result<()> {
    if !valid_name(name) {
        return Err(Error::CgroupMismatch);
    }
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(|_| Error::CgroupMismatch)
}
/// Open one of the three permitted interface files beneath `group`.
pub(super) fn control(group: BorrowedFd<'_>, file: Control, write: bool) -> Result<OwnedFd> {
    let fd = fs::openat(
        group,
        file.name(),
        if write {
            OFlags::WRONLY
        } else {
            OFlags::RDONLY
        } | OFlags::CLOEXEC
            | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::CgroupMismatch)?;
    require_cgroupfs(fd.as_fd())?;
    let stat = fs::fstat(&fd).map_err(|_| Error::CgroupMismatch)?;
    if stat.st_uid != 0 || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Error::CgroupMismatch);
    }
    Ok(fd)
}
fn write_all(fd: BorrowedFd<'_>, bytes: &[u8]) -> Result<()> {
    match rustix::io::write(fd, bytes) {
        Ok(n) if n == bytes.len() => Ok(()),
        _ => Err(Error::PlacementFailed),
    }
}
/// Move `pid` into `group`. Callers own the PID-reuse argument (an unreaped
/// child, or the caller itself) and must read the membership back.
pub(super) fn place(group: BorrowedFd<'_>, pid: u32) -> Result<()> {
    if pid <= 1 {
        return Err(Error::PlacementFailed);
    }
    write_all(
        control(group, Control::Procs, true)?.as_fd(),
        format!("{pid}\n").as_bytes(),
    )
}
/// Kernel ≥5.14 `cgroup.kill`: SIGKILL every process in the subtree.
pub(super) fn kill(group: BorrowedFd<'_>) -> Result<()> {
    kill_fd(control(group, Control::Kill, true)?.as_fd())
}
pub(super) fn kill_fd(kill: BorrowedFd<'_>) -> Result<()> {
    write_all(kill, b"1")
}
fn pread_text(fd: BorrowedFd<'_>, limit: usize) -> Result<String> {
    let mut bytes = vec![0; limit + 1];
    let n = rustix::io::pread(fd, &mut bytes, 0).map_err(|_| Error::CgroupMismatch)?;
    if n > limit {
        return Err(Error::TooLarge);
    }
    bytes.truncate(n);
    String::from_utf8(bytes).map_err(|_| Error::CgroupMismatch)
}
/// Exactly one `populated {0,1}` line, as `original_population` requires.
pub(super) fn parse_populated(events: &str) -> Result<bool> {
    let values: Vec<_> = events
        .lines()
        .filter_map(|line| line.strip_prefix("populated "))
        .collect();
    match values.as_slice() {
        ["0"] => Ok(false),
        ["1"] => Ok(true),
        _ => Err(Error::CgroupMismatch),
    }
}
pub(super) fn populated_fd(events: BorrowedFd<'_>) -> Result<bool> {
    parse_populated(&pread_text(events, 4096)?)
}
/// Members of `cgroup.procs`: canonical decimal PIDs, one per line.
pub(super) fn parse_procs(procs: &str) -> Result<Vec<u32>> {
    procs
        .lines()
        .map(|line| match line.parse::<u32>() {
            Ok(pid) if pid > 0 && pid.to_string() == line => Ok(pid),
            _ => Err(Error::CgroupMismatch),
        })
        .collect()
}
pub(super) fn procs(group: BorrowedFd<'_>) -> Result<Vec<u32>> {
    parse_procs(&pread_text(
        control(group, Control::Procs, false)?.as_fd(),
        65536,
    )?)
}
/// Wait (bounded) for `populated 0`. kernfs signals changes with POLLPRI.
pub(super) fn wait_unpopulated(events: BorrowedFd<'_>, bound: Duration) -> Result<()> {
    let end = Instant::now() + bound;
    loop {
        if !populated_fd(events)? {
            return Ok(());
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Deadline);
        }
        let slice = left.min(Duration::from_millis(50));
        let timeout = rustix::time::Timespec {
            tv_sec: slice.as_secs() as _,
            tv_nsec: slice.subsec_nanos() as _,
        };
        let mut fds = [rustix::event::PollFd::new(
            &events,
            rustix::event::PollFlags::PRI,
        )];
        match rustix::event::poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Err(Error::CgroupMismatch),
        }
    }
}
/// `cgroup.kill`, then the bounded drain on the same group's `cgroup.events`.
pub(super) fn kill_and_drain(group: BorrowedFd<'_>) -> Result<()> {
    let events = control(group, Control::Events, false)?;
    kill(group)?;
    wait_unpopulated(events.as_fd(), DRAIN)
}
/// `0::/<path>` from a `/proc/<pid>/cgroup` body (cgroup v2 unified only).
pub(super) fn parse_membership(body: &str) -> Result<&str> {
    match body.strip_prefix("0::/").and_then(|s| s.strip_suffix('\n')) {
        Some(path) if !path.contains('\n') => Ok(path),
        _ => Err(Error::CgroupMismatch),
    }
}

/// A forked holder process for the removal probe. It blocks on a pipe and
/// `_exit(0)`s when released. The parent never reaps it implicitly before
/// [`Holder::release`], so its PID cannot be reused while it is placed.
pub(super) struct Holder {
    pid: u32,
    release: Option<std::io::PipeWriter>,
    reaped: bool,
}
impl Holder {
    #[allow(unsafe_code)]
    pub(super) fn spawn() -> Result<Self> {
        use std::os::fd::AsRawFd;
        let (reader, writer) = std::io::pipe().map_err(|_| Error::ProcessUnavailable)?;
        let (r, w) = (reader.as_raw_fd(), writer.as_raw_fd());
        // SAFETY: fork has no memory-safety preconditions for the parent. The
        // child runs only async-signal-safe libc calls (close, read, _exit) on
        // descriptors created above, never returns into Rust code, never
        // allocates or locks, and therefore is sound even when the parent is
        // multi-threaded (unit tests).
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: see above; `buf` is a valid one-byte stack buffer.
            unsafe {
                libc::close(w);
                let mut buf = 0u8;
                while libc::read(r, (&raw mut buf).cast(), 1) < 0
                    && *libc::__errno_location() == libc::EINTR
                {}
                libc::_exit(0);
            }
        }
        drop(reader);
        if pid < 0 {
            return Err(Error::ProcessUnavailable);
        }
        Ok(Self {
            pid: pid as u32,
            release: Some(writer),
            reaped: false,
        })
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    /// Close the pipe and reap; the holder must exit 0 by itself.
    pub(super) fn release(mut self) -> Result<()> {
        self.reap()
    }
    fn reap(&mut self) -> Result<()> {
        drop(self.release.take());
        if self.reaped {
            return Ok(());
        }
        let pid = rustix::process::Pid::from_raw(self.pid as i32).ok_or(Error::ChildFailed)?;
        loop {
            match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty()) {
                Ok(Some((_, status))) => {
                    self.reaped = true;
                    return if status.exit_status() == Some(0) {
                        Ok(())
                    } else {
                        Err(Error::ChildFailed)
                    };
                }
                Err(rustix::io::Errno::INTR) => continue,
                _ => {
                    self.reaped = true;
                    return Err(Error::ChildFailed);
                }
            }
        }
    }
}
impl Drop for Holder {
    fn drop(&mut self) {
        // Closing the pipe makes the holder exit; reap so no zombie remains.
        let _ = self.reap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_core_interface_files_are_nameable() {
        let names: Vec<_> = [Control::Procs, Control::Events, Control::Kill]
            .iter()
            .map(|c| c.name())
            .collect();
        assert_eq!(names, ["cgroup.procs", "cgroup.events", "cgroup.kill"]);
        // `subtree_control` (and every controller file) is unreachable: it is
        // not a `Control` and it is not a valid directory name either.
        for forbidden in [
            "cgroup.subtree_control",
            "cgroup.type",
            "cgroup.procs",
            ".",
            "..",
            "",
            "a/b",
            "a b",
            "x\n",
        ] {
            assert!(!valid_name(forbidden), "{forbidden:?}");
        }
        let source = include_str!("cgroup.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        assert!(!code.contains(&["subtree", "_control"].concat()));
    }
    #[test]
    fn relative_paths_are_component_validated() {
        assert!(valid_relative("vprouter-v2/abc"));
        assert!(valid_relative("system.slice"));
        for bad in ["", "/abs", "a//b", "a/../b", "a/./b", "a/", "a/cgroup.kill"] {
            assert!(!valid_relative(bad), "{bad:?}");
        }
    }
    #[test]
    fn populated_and_procs_parsers_are_exact() {
        assert_eq!(parse_populated("populated 0\nfrozen 0\n"), Ok(false));
        assert_eq!(parse_populated("populated 1\n"), Ok(true));
        for bad in [
            "",
            "populated 2\n",
            "populated 0\npopulated 1\n",
            "frozen 0\n",
        ] {
            assert_eq!(parse_populated(bad), Err(Error::CgroupMismatch), "{bad:?}");
        }
        assert_eq!(parse_procs(""), Ok(vec![]));
        assert_eq!(parse_procs("12\n34\n"), Ok(vec![12, 34]));
        for bad in ["0\n", "012\n", "-1\n", "x\n", "1 2\n"] {
            assert_eq!(parse_procs(bad), Err(Error::CgroupMismatch), "{bad:?}");
        }
        assert_eq!(parse_membership("0::/a/b\n"), Ok("a/b"));
        for bad in ["0::/a\n0::/b\n", "1:cpu:/a\n", "0::/a", "0::a\n"] {
            assert_eq!(parse_membership(bad), Err(Error::CgroupMismatch), "{bad:?}");
        }
    }
    #[test]
    fn symlinked_and_escaping_components_are_refused_beneath() {
        let dir = std::env::temp_dir().join(format!("vprouter-cg-beneath-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let base = fs::open(&dir, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        assert!(open_beneath(base.as_fd(), "real").is_ok());
        assert!(open_beneath(base.as_fd(), "link").is_err());
        assert!(open_beneath(base.as_fd(), "../").is_err());
        // Not cgroupfs and not root-owned: both trust predicates refuse it.
        assert!(require_cgroupfs(base.as_fd()).is_err());
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(require_trusted_dir(base.as_fd()).is_err());
        }
        std::fs::remove_file(dir.join("link")).unwrap();
        std::fs::remove_dir(dir.join("real")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
    #[test]
    fn holder_blocks_until_released_and_exits_zero() {
        let holder = Holder::spawn().unwrap();
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", holder.pid())).unwrap();
        assert!(!stat.contains(") Z "));
        holder.release().unwrap();
    }
}
