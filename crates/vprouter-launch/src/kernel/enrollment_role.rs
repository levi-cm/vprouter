//! Fixed one-shot enrollment role (plan P55 WP7 step 3).
//!
//! This is the only confined role in the runtime that is handed a secret. The
//! auth key reaches it as an inherited protected descriptor on fd 0: never in
//! argv, never in the environment, never as a path the role resolves, and never
//! through the parent, which stays `secret_boundary::pristine()` and is checked
//! to be so before the fork. What comes back on fd 1 is one public report.
//!
//! Custody rules this module enforces, not assumes:
//!   * the guard has read no secret (`pristine`) and is single-tasked;
//!   * the role image is the exact reviewed `vprouter-worker-enroll` bytes;
//!   * the role inherits exactly {key, report, LocalAPI, image} and nothing
//!     else, with an empty environment and a fixed one-word argv;
//!   * zero capabilities, uid/gid 65534, locked securebits, non-dumpable,
//!     `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`, AF_UNIX-only seccomp;
//!   * a bounded `CLOCK_BOOTTIME` deadline, and the guard reaps.
use super::*;
use rustix::net::{self, RecvFlags};
use vprouter_worker::{bootstrap::MAX_PROGRAM, localapi::PublicEnrollment};

/// The role is forked with these fixed numbers; `enroll_main.rs` names the same
/// three and nothing else exists for it to name.
const KEY: i32 = 0;
const REPORT: i32 = 1;
const LOCALAPI: i32 = 2;
const IMAGE: i32 = 4;
const RETAINED: [i32; 4] = [KEY, REPORT, LOCALAPI, IMAGE];
/// Staging target for inherited descriptors, matching `worker_exec`.
const STAGE: i32 = 110;
const LIMIT: usize = vprouter_worker::localapi::MAX_ENROLLMENT_REPORT_BYTES;
/// Enrollment waits on a control plane, so the window is minutes, not the two
/// seconds a local validator gets. It is still bounded, and still the guard's.
pub(crate) const MAX_WINDOW: f64 = 300.;
const ARGV0: &CStr = c"vprouter-worker-enroll";

/// Where the role's network namespace comes from. Production hands over the
/// already-created DATA namespace; the lab unshares a throwaway one so no host
/// namespace is entered, joined or mutated by a test.
pub(crate) enum Placement<'a> {
    DataNamespace(BorrowedFd<'a>),
    #[cfg(test)]
    Isolated,
}
pub(crate) struct RoleInputs<'a> {
    /// The protected key file. Opened by the guard (or received over
    /// `control.sock`), never read by it.
    pub key: OwnedFd,
    /// A tailscaled LocalAPI stream the guard already connected and peercred
    /// checked. Connecting is not secret ingress; the guard neither reads nor
    /// writes this socket, it only hands it over.
    pub localapi: BorrowedFd<'a>,
    /// The admitted `vprouter-worker-enroll` image and the identity the guard
    /// requires it to carry. The product must take these from
    /// `programs::ReviewedBundle::enroll_image()`; they stay parameters so the
    /// lab can admit a synthetic image.
    pub image: BorrowedFd<'a>,
    pub image_sha256: &'a str,
    pub image_bytes: u64,
    pub placement: Placement<'a>,
    pub seconds: f64,
}
struct Native {
    creator: u32,
    _capacity: ChildCapacity,
    pid: u32,
    pidfd: OwnedFd,
    reap: std::rc::Rc<ParentReap>,
    pidfd_inventory: Option<super::super::inventory::Registration>,
    channel: OwnedFd,
    _channel_inventory: super::super::inventory::Registration,
    deadline: f64,
    report: Option<Vec<u8>>,
    failed: Option<Error>,
}
/// A one-pointer continuation handle: dropping it kills and retires the role
/// rather than leaking a live process that holds a key.
pub(crate) struct RoleChild {
    native: Option<Native>,
}
thread_local! { static RETIRED: std::cell::RefCell<Vec<Native>> = const { std::cell::RefCell::new(Vec::new()) }; }

fn check_deadline(deadline: f64) -> Result<()> {
    let now = vprouter_core::health::boot_seconds();
    if !deadline.is_finite() || !now.is_finite() || now >= deadline || deadline - now > MAX_WINDOW {
        return Err(Error::Deadline);
    }
    Ok(())
}
/// The reviewed role bytes, re-hashed here because `programs::Role` cannot name
/// this image yet. Mirrors `programs::verify`: ownership, permissions, type and
/// size before the hash, identical inode metadata after it.
fn verify_image(fd: BorrowedFd<'_>, sha256: &str, length: u64) -> Result<()> {
    if !super::super::spec::digest(sha256) || !(64..=MAX_PROGRAM).contains(&length) {
        return Err(Error::ExecutableMismatch);
    }
    let before = fs::fstat(fd).map_err(|_| Error::ExecutableMismatch)?;
    if before.st_uid != 0
        || before.st_gid != 0
        || before.st_mode & 0o7222 != 0
        || before.st_mode & 0o111 == 0
        || fs::FileType::from_raw_mode(before.st_mode) != fs::FileType::RegularFile
        || before.st_size as u64 != length
    {
        return Err(Error::ExecutableMismatch);
    }
    let mut bytes = vec![0; length as usize];
    let mut offset = 0;
    while offset < bytes.len() {
        let read = rustix::io::pread(fd, &mut bytes[offset..], offset as u64)
            .map_err(|_| Error::ExecutableMismatch)?;
        if read == 0 {
            return Err(Error::ExecutableMismatch);
        }
        offset += read;
    }
    let architecture = if cfg!(target_arch = "x86_64") {
        "amd64"
    } else {
        "arm64"
    };
    process::elf(&bytes, architecture)?;
    if vprouter_worker::bootstrap::digest(&bytes) != sha256 {
        return Err(Error::ExecutableMismatch);
    }
    let after = fs::fstat(fd).map_err(|_| Error::ExecutableMismatch)?;
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mode,
        before.st_mtime,
        before.st_mtime_nsec,
        before.st_ctime,
        before.st_ctime_nsec,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mode,
        after.st_mtime,
        after.st_mtime_nsec,
        after.st_ctime,
        after.st_ctime_nsec,
    ) {
        return Err(Error::ExecutableMismatch);
    }
    Ok(())
}
/// AF_UNIX STREAM only. `operational_sockets` additionally admits provider TCP
/// and DNS UDP, which the process holding an auth key has no business owning:
/// its only peer is the LocalAPI socket it already inherited.
fn enroll_sockets(out: &mut Vec<libc::sock_filter>) {
    let mut socket = Vec::new();
    for flags in [
        0,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
    ] {
        // Both 32-bit halves of all three arguments are checked, exactly as
        // the operational gate does; a high-word escape is not a hole here.
        let expected = [
            (20, 0),
            (16, libc::AF_UNIX),
            (28, 0),
            (24, libc::SOCK_STREAM | flags),
            (36, 0),
            (32, 0),
        ];
        for (index, (offset, value)) in expected.into_iter().enumerate() {
            socket.push(libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: offset,
            });
            socket.push(libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: (11 - index * 2) as u8,
                k: value as u32,
            });
        }
        socket.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff0000,
        });
    }
    socket.push(libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x00050001,
    });
    out.push(libc::sock_filter {
        code: 0x15,
        jt: 1,
        jf: 0,
        k: libc::SYS_socket as u32,
    });
    out.push(libc::sock_filter {
        code: 0x05,
        jt: 0,
        jf: 0,
        k: socket.len() as u32,
    });
    out.extend(socket);
    out.push(libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    });
}
/// The operational-monitor profile with a stricter socket gate. That profile is
/// reused deliberately: the role is a tokio+hyper AF_UNIX client exactly like
/// the operational monitor, and it is the only reviewed profile that admits
/// `shutdown`. Its own socket gate is replaced rather than layered — the length
/// to skip is computed from the same generator, so the two cannot drift.
pub(super) fn enroll_filter() -> Vec<libc::sock_filter> {
    let mut out = filter()[..4].to_vec();
    enroll_sockets(&mut out);
    let mut replaced = filter()[..4].to_vec();
    super::operational_sockets(&mut replaced);
    let operational = super::runtime_filter(super::ActualRole::OperationalMonitor);
    out.extend_from_slice(&operational[replaced.len()..]);
    out
}
/// Duplicate an inherited descriptor above every fixed target before any fixed
/// target is overwritten. Without this the report channel could land on the key.
fn stage(fd: BorrowedFd<'_>) -> Result<i32> {
    // SAFETY: creates a new child-owned CLOEXEC descriptor above all fixed
    // numbers. It is never handed to a Rust owner and dies at exec or _exit.
    let staged = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, STAGE) };
    if staged < STAGE {
        return Err(Error::DescriptorPolicy);
    }
    Ok(staged)
}
/// The role's own structural check, mirroring `final_fds` but for a role whose
/// stdio is deliberately NOT /dev/null: 0 is the key file, 1 and 2 are sockets.
/// Enumerated by probing, not by reading `/proc/self/fd`, so the check itself
/// needs no fifth descriptor and cannot be confused by its own directory
/// handle. `inventory::numbers` is private to its own module.
fn structural() -> Result<()> {
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile)
        .current
        .unwrap_or(4096)
        .min(65536) as i32;
    for fd in 0..limit {
        // SAFETY: a scalar descriptor-flags query on the current child.
        let live = unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
        if live != RETAINED.contains(&fd) {
            return Err(Error::DescriptorInventory);
        }
    }
    for fd in RETAINED {
        if descriptor_cloexec(fd)? != (fd == IMAGE) {
            return Err(Error::DescriptorFlags);
        }
        // SAFETY: borrowed for fstat only, in a child that owns all four.
        let stat = fs::fstat(unsafe { BorrowedFd::borrow_raw(fd) })
            .map_err(|_| Error::DescriptorPolicy)?;
        let kind = fs::FileType::from_raw_mode(stat.st_mode);
        let expected = if fd == REPORT || fd == LOCALAPI {
            fs::FileType::Socket
        } else {
            fs::FileType::RegularFile
        };
        if kind != expected {
            return Err(Error::DescriptorPolicy);
        }
    }
    Ok(())
}
fn child(inputs: &RoleInputs<'_>, channel: BorrowedFd<'_>, parent: i32) -> Result<()> {
    parent_death(parent)?;
    // SAFETY: clears this child's environment only. The role is exec'd with an
    // empty env, so no key-shaped variable can exist even transiently.
    cv(unsafe { libc::clearenv() }, Error::ChildFailed)?;
    let key = stage(inputs.key.as_fd())?;
    let report = stage(channel)?;
    let localapi = stage(inputs.localapi)?;
    let image = stage(inputs.image)?;
    // SAFETY: the four staged numbers are live child-owned descriptors; they are
    // borrowed only to be duplicated onto the fixed targets below.
    unsafe {
        dup_fixed(BorrowedFd::borrow_raw(key), KEY, false)?;
        dup_fixed(BorrowedFd::borrow_raw(report), REPORT, false)?;
        dup_fixed(BorrowedFd::borrow_raw(localapi), LOCALAPI, false)?;
        dup_fixed(BorrowedFd::borrow_raw(image), IMAGE, true)?;
    }
    close_except(&RETAINED)?;
    // Namespace entry needs CAP_SYS_ADMIN, so it precedes the credential drop.
    // The role never enters, joins or mutates a host namespace.
    match inputs.placement {
        Placement::DataNamespace(namespace) => enter(namespace, libc::CLONE_NEWNET)?,
        #[cfg(test)]
        Placement::Isolated => unshare(libc::CLONE_NEWNET)?,
    }
    // The LocalAPI connection is already authorized (the guard connected as
    // root and checked peer credentials), so the role needs no identity at all.
    drop_identity(65534)?;
    super::secret::non_dumpable()?;
    parent_death(parent)?;
    structural()?;
    apply_filter(&enroll_filter())?;
    // SAFETY: an empty initialized set unblocks inherited blocked signals in
    // this child only. argv/env are fixed null-terminated pointer arrays, not
    // caller data: a one-word argv and an EMPTY environment.
    let mut empty = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut empty);
    }
    cv(
        unsafe { libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) },
        Error::ChildFailed,
    )?;
    let args = [ARGV0.as_ptr(), std::ptr::null()];
    let env: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: fd 4 is the verified role image, CLOEXEC and intentionally
    // consumed by execveat AT_EMPTY_PATH. No pathname, argv or env byte comes
    // from a caller, and none can carry key material.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            IMAGE,
            c"".as_ptr(),
            args.as_ptr(),
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(Error::ChildFailed)
}
pub(crate) fn spawn(inputs: RoleInputs<'_>) -> Result<RoleChild> {
    process::single_threaded()?;
    // A role retired by an earlier `Drop` is reaped before a new one is forked.
    poll_retired();
    // The guard forks the only process allowed to read a key, so the guard must
    // not have read one. This is the brief's custody rule, checked not assumed.
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Error::ConfinementPolicy);
    }
    if !(1. ..=MAX_WINDOW).contains(&inputs.seconds) {
        return Err(Error::InvalidSpec);
    }
    verify_image(inputs.image, inputs.image_sha256, inputs.image_bytes)?;
    let deadline = vprouter_core::control_message::deadline(inputs.seconds);
    check_deadline(deadline)?;
    let (parent_channel, child_channel) = net::socketpair(
        net::AddressFamily::UNIX,
        net::SocketType::SEQPACKET,
        net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Error::DescriptorPolicy)?;
    let parent_inventory = super::super::inventory::Registration::owned(&[parent_channel.as_fd()])?;
    let child_inventory = super::super::inventory::Registration::owned(&[child_channel.as_fd()])?;
    // Every descriptor the guard holds, including the key and the LocalAPI
    // stream its caller registered, is accounted for before anything forks.
    super::super::inventory::verify()?;
    let parent = std::process::id() as i32;
    let (pid, pidfd) = fork_with_pidfd()?;
    if pid == 0 {
        let result = child(&inputs, child_channel.as_fd(), parent);
        // No diagnostic channel exists by construction: fd 2 is the daemon's
        // control socket, not a log. Only the exit status escapes.
        die(if result.is_ok() { 0 } else { 121 });
    }
    let reap = ParentReap::born(pid as u32).expect("successful fork is a direct child");
    drop(child_inventory);
    drop(child_channel);
    let mut native = Native {
        creator: std::process::id(),
        _capacity: ChildCapacity::created(),
        pid: pid as u32,
        pidfd: pidfd.ok_or(Error::ChildFailed)?,
        reap,
        pidfd_inventory: None,
        channel: parent_channel,
        _channel_inventory: parent_inventory,
        deadline,
        report: None,
        failed: None,
    };
    let result = (|| {
        native.pidfd_inventory = Some(super::super::inventory::Registration::owned(&[native
            .pidfd
            .as_fd()])?);
        if wait_ready(&native.pidfd, Duration::ZERO)? {
            return Err(Error::ChildFailed);
        }
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|_| Error::ProcessUnavailable)?;
        native
            .reap
            .start
            .set(Some(process::stat_start(&stat, pid as u32)?));
        check_deadline(deadline)
    })();
    if let Err(error) = result {
        native.cancel(error);
        RETIRED.with(|retired| retired.borrow_mut().push(native));
        return Err(error);
    }
    // The key descriptor stays with the caller's `OwnedFd` until this returns;
    // the child holds its own duplicate. Dropping it here closes only the
    // guard's copy, which was never read.
    Ok(RoleChild {
        native: Some(native),
    })
}
impl Native {
    fn creator(&self) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    fn cancel(&mut self, reason: Error) {
        if self.creator != std::process::id() {
            return;
        }
        self.failed.get_or_insert(reason);
        let _ = net::shutdown(&self.channel, net::Shutdown::Both);
        let _ = send_or_exited(self.pidfd.as_fd(), libc::SIGKILL);
    }
    fn poll_reap(&mut self) -> Result<Option<i32>> {
        self.creator()?;
        self.reap.poll(self.pid, self.pidfd.as_fd())
    }
    /// Exactly one public report datagram is ever accepted. A second one, or a
    /// truncated one, is a protocol violation and fails the enrollment.
    fn drain(&mut self) -> Result<()> {
        let mut frame = vec![0u8; LIMIT + 1];
        loop {
            let (length, full) = match net::recv(
                &self.channel,
                &mut frame,
                RecvFlags::DONTWAIT | RecvFlags::TRUNC,
            ) {
                Err(rustix::io::Errno::AGAIN) => return Ok(()),
                Err(_) => return Err(Error::DescriptorPolicy),
                Ok(value) => value,
            };
            if length == 0 {
                return Ok(());
            }
            if length != full || length > LIMIT || self.report.is_some() {
                return Err(Error::TooLarge);
            }
            self.report = Some(frame[..length].to_vec());
        }
    }
}
impl Drop for RoleChild {
    fn drop(&mut self) {
        if let Some(mut native) = self.native.take() {
            if native.creator != std::process::id() || native.reap.status.get().is_some() {
                return;
            }
            native.cancel(Error::Interrupted);
            RETIRED.with(|retired| retired.borrow_mut().push(native));
        }
    }
}
fn poll_retired() {
    RETIRED.with(|retired| {
        retired.borrow_mut().retain_mut(|native| {
            if native.creator != std::process::id() {
                return true;
            }
            native.cancel(Error::Interrupted);
            native.poll_reap().ok().flatten().is_none()
        })
    });
}
impl RoleChild {
    /// Lab-only: lets the harness read the live role's `/proc/<pid>/cmdline`
    /// and `/proc/<pid>/environ` and prove the key is in neither.
    #[cfg(test)]
    pub(crate) fn pid(&self) -> Result<u32> {
        let native = self.native.as_ref().ok_or(Error::Interrupted)?;
        native.creator()?;
        Ok(native.pid)
    }
    pub(crate) fn cancel(&mut self, reason: Error) {
        if let Some(native) = &mut self.native {
            native.cancel(reason);
        }
    }
    #[cfg(test)]
    pub(crate) fn reaped(&self) -> bool {
        self.native.as_ref().is_none_or(|native| {
            native.creator == std::process::id() && native.reap.status.get().is_some()
        })
    }
    /// `Ok(None)` while the role is still running. A report is honoured only
    /// from a role that exited 0 after sending exactly one datagram.
    pub(crate) fn poll(&mut self) -> Result<Option<PublicEnrollment>> {
        let native = self.native.as_mut().ok_or(Error::Interrupted)?;
        native.creator()?;
        if let Some(error) = native.failed {
            return Err(error);
        }
        let result = (|| {
            native.drain()?;
            let Some(status) = native.poll_reap()? else {
                // A role that outlives its window is killed, not waited on.
                return check_deadline(native.deadline).map(|()| None);
            };
            if status != 0 {
                // Lab-only: the role has no diagnostic channel by construction,
                // so its exit status is the one thing a failing lab can report.
                #[cfg(test)]
                eprintln!("enrollment_role: role exited with status {status}");
                return Err(Error::ChildFailed);
            }
            let bytes = native.report.as_deref().ok_or(Error::ChildFailed)?;
            serde_json::from_slice::<PublicEnrollment>(bytes)
                .map(Some)
                .map_err(|_| Error::UnsafeInput)
        })();
        match result {
            Err(error) => {
                native.cancel(error);
                Err(error)
            }
            Ok(report) => Ok(report),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replaced gate is byte-for-byte the operational profile apart from
    /// its socket table, and the role's table admits AF_UNIX STREAM alone.
    #[test]
    fn the_role_profile_is_the_operational_profile_with_an_af_unix_only_gate() {
        let mine = enroll_filter();
        let operational =
            super::super::runtime_filter(super::super::ActualRole::OperationalMonitor);
        let mut replaced = filter()[..4].to_vec();
        super::super::operational_sockets(&mut replaced);
        let mut ours = filter()[..4].to_vec();
        enroll_sockets(&mut ours);
        assert_eq!(mine[..ours.len()], ours[..]);
        assert_eq!(mine[ours.len()..], operational[replaced.len()..]);
        // One tuple instead of five, so the gate is strictly smaller.
        assert!(ours.len() < replaced.len());
        // No instruction in the whole program compares against AF_INET.
        assert!(
            !ours
                .iter()
                .any(|i| i.code == 0x15 && i.k == libc::AF_INET as u32)
        );
        // Every program ends in the EPERM denial, never a kill or an allow.
        assert_eq!(mine.last().map(|i| (i.code, i.k)), Some((0x06, 0x00050001)));
        assert!(mine.len() < 4096);
    }

    #[test]
    fn a_window_outside_the_bounded_enrollment_range_is_refused() {
        let now = vprouter_core::health::boot_seconds();
        assert!(check_deadline(now + 1.).is_ok());
        for bad in [
            f64::NAN,
            f64::INFINITY,
            now - 1.,
            now,
            now + MAX_WINDOW + 1.,
        ] {
            assert!(check_deadline(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_image_that_is_not_the_reviewed_role_is_refused_before_any_fork() {
        let fd = fs::memfd_create(c"vprouter-enroll-image-test", fs::MemfdFlags::CLOEXEC).unwrap();
        rustix::io::pwrite(&fd, &vec![0u8; 512], 0).unwrap();
        let digest = vprouter_worker::bootstrap::digest(&vec![0u8; 512]);
        // A memfd is uid-owned and non-executable, so even the right digest and
        // length cannot authorize it; a bad digest or length never could.
        assert!(verify_image(fd.as_fd(), &digest, 512).is_err());
        assert!(verify_image(fd.as_fd(), "not-a-digest", 512).is_err());
        assert!(verify_image(fd.as_fd(), &digest, 0).is_err());
        assert!(verify_image(fd.as_fd(), &digest, MAX_PROGRAM + 1).is_err());
    }
}
