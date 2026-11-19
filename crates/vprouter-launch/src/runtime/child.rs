//! The runtime's only fork: a confined, parent-death-bound child that runs one
//! closure and `_exit`s with its code. Used for the host-admission child and
//! the runit ManagerWatchdog.
//!
//! The parent must be single-threaded and pristine at every fork
//! ([`super::pristine_single_threaded`]), so the child inherits no secret and
//! no other thread's locks. The child never returns into the parent's code:
//! it runs the closure and calls `_exit`, so no destructor, atexit handler or
//! buffered stdio of the parent image ever runs twice.
use super::super::{Error, Result};
use rustix::process::{Pid, Signal, WaitOptions};

/// Exit code for a child whose closure panicked.
pub(crate) const PANICKED: i32 = 101;

/// How the child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    Exited(i32),
    Signalled,
}

/// An unreaped child of this process. Only this process can reap it, so its
/// pid cannot be recycled while the handle lives. Drop kills and reaps.
#[derive(Debug)]
pub(crate) struct Child {
    pid: Pid,
    creator: u32,
    ended: Option<Ended>,
}

/// Confinement applied in the child before the closure runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Confine {
    /// PDEATHSIG + no_new_privs only (ManagerWatchdog: needs cgroup writes).
    DeathBound,
    /// Additionally drop every capability except CAP_NET_ADMIN (read-only
    /// nf_tables GET dumps need it; nothing else does).
    NetAdminOnly,
}

fn confine(level: Confine, parent: u32) -> Result<()> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|_| Error::ConfinementPolicy)?;
    // The parent may have died between fork and PDEATHSIG.
    if rustix::process::getppid().map(|p| p.as_raw_nonzero().get() as u32) != Some(parent) {
        return Err(Error::ConfinementPolicy);
    }
    rustix::thread::set_no_new_privs(true).map_err(|_| Error::ConfinementPolicy)?;
    if level == Confine::NetAdminOnly {
        use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
        let mut sets = capabilities(None).map_err(|_| Error::CapabilityPolicy)?;
        let keep = CapabilitySet::NET_ADMIN;
        sets.effective &= keep;
        sets.permitted &= keep;
        sets.inheritable = CapabilitySet::empty();
        set_capabilities(None, sets).map_err(|_| Error::CapabilityPolicy)?;
        let after = capabilities(None).map_err(|_| Error::CapabilityPolicy)?;
        if !(after.permitted & !keep).is_empty() || !(after.effective & !keep).is_empty() {
            return Err(Error::CapabilityPolicy);
        }
    }
    Ok(())
}

/// Fork, confine, run `body`, `_exit(code)`. A confinement failure exits
/// [`PANICKED`] - 1 (100) without running `body`.
pub(crate) fn fork(level: Confine, body: impl FnOnce() -> i32) -> Result<Child> {
    super::pristine_single_threaded()?;
    let parent = std::process::id();
    #[allow(unsafe_code)]
    // SAFETY: `pristine_single_threaded` just proved this process has exactly
    // one thread, so the child cannot inherit a lock held by another thread;
    // the child only runs `body` and then `_exit`s, never returning into code
    // that assumes the parent's identity. Covered by the `owner_runtime_lab`
    // harness (fork_* scenarios), which runs outside libtest's threads.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(Error::ChildFailed),
        0 => {
            let code = match confine(level, parent) {
                Ok(()) => {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(PANICKED)
                }
                Err(_) => PANICKED - 1,
            };
            #[allow(unsafe_code)]
            // SAFETY: `_exit` is async-signal-safe and never returns; it skips
            // the parent image's atexit handlers and destructors on purpose.
            unsafe {
                libc::_exit(code)
            }
        }
        pid => Ok(Child {
            pid: Pid::from_raw(pid).ok_or(Error::ChildFailed)?,
            creator: parent,
            ended: None,
        }),
    }
}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        self.pid.as_raw_nonzero().get() as u32
    }
    fn reap(&mut self, options: WaitOptions) -> Result<Option<Ended>> {
        if let Some(ended) = self.ended {
            return Ok(Some(ended));
        }
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        match rustix::process::waitpid(Some(self.pid), options) {
            Ok(None) => Ok(None),
            Ok(Some((_, status))) => {
                let ended = match status.exit_status() {
                    Some(code) => Ended::Exited(code),
                    None => Ended::Signalled,
                };
                self.ended = Some(ended);
                Ok(Some(ended))
            }
            Err(rustix::io::Errno::INTR) => Ok(None),
            Err(_) => Err(Error::ChildFailed),
        }
    }
    /// Non-blocking reap.
    pub(crate) fn try_wait(&mut self) -> Result<Option<Ended>> {
        self.reap(WaitOptions::NOHANG)
    }
    /// SIGKILL (our own unreaped child only) and reap.
    pub(crate) fn kill(&mut self) -> Result<Ended> {
        if self.ended.is_none() {
            let _ = rustix::process::kill_process(self.pid, Signal::KILL);
        }
        loop {
            if let Some(ended) = self.reap(WaitOptions::empty())? {
                return Ok(ended);
            }
        }
    }
    /// Wait up to `bound`, then kill. Used only by tests and `finish`.
    pub(crate) fn wait_bounded(&mut self, bound: std::time::Duration) -> Result<Ended> {
        let end = std::time::Instant::now() + bound;
        loop {
            if let Some(ended) = self.try_wait()? {
                return Ok(ended);
            }
            if std::time::Instant::now() >= end {
                self.kill()?;
                return Err(Error::Deadline);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        if self.ended.is_none() && self.creator == std::process::id() {
            let _ = self.kill();
        }
    }
}
