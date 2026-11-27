//! Readiness/liveness notification without libsystemd.
//!
//! [`SdNotify`] is a native `sd_notify(3)` sender: one `AF_UNIX` datagram per
//! message to `NOTIFY_SOCKET` (absolute path or `@abstract`). Under runit the
//! same [`Notify`] handle writes the `supervision.json` stamp instead and
//! feeds the ManagerWatchdog. READY can only be sent with a
//! [`SupervisedContained`] proof: readiness means "supervised and contained",
//! never "exit is READY".
#![deny(unsafe_code)]
use super::super::{Error, Result};
use super::runit::{Phase, Runit, WatchdogFeeder};
use super::{Domains, OwnerDomain};
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, sendto, socket_with,
};
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::Arc,
};

/// Proof that the owner is supervised by its manager and contained in its
/// cgroup; minted only by [`SupervisedContained::attest`]. WP-H must call it
/// only after guard/executor scopes and quarantine are verified.
#[derive(Debug)]
pub(crate) struct SupervisedContained(());
impl SupervisedContained {
    /// Re-verifies the owner domain (manager provenance, owner cgroup and
    /// namespaces) and requires the removed-scope probe to have passed.
    pub(crate) fn attest(domains: &Domains, owner: &OwnerDomain) -> Result<Self> {
        owner.verify(domains)?;
        if !super::removed_scope_contract()? {
            return Err(Error::UnsupportedPlatform);
        }
        Ok(Self(()))
    }
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self(())
    }
}

/// One leaf of the step-8 containment proof: `pid` lives in exactly the
/// cgroup `leaf` (a path below the cgroup2 root, no leading slash) and that
/// leaf lists it. Read-only; a vanished process or leaf is `CgroupMismatch`.
pub(crate) fn verify_leaf(pid: u32, leaf: &str) -> Result<()> {
    if pid <= 1 || leaf.is_empty() || leaf.split('/').any(|c| c.is_empty() || c == "..") {
        return Err(Error::CgroupMismatch);
    }
    let body = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| Error::CgroupMismatch)?;
    if super::cgroup::parse_membership(&body)? != leaf {
        return Err(Error::CgroupMismatch);
    }
    let members = std::fs::read_to_string(format!("/sys/fs/cgroup/{leaf}/cgroup.procs"))
        .map_err(|_| Error::CgroupMismatch)?;
    if !members.lines().any(|m| m == pid.to_string()) {
        return Err(Error::CgroupMismatch);
    }
    Ok(())
}

/// The four messages this runtime ever sends.
#[derive(Debug)]
pub(crate) enum Notification<'a> {
    Ready(&'a SupervisedContained),
    /// Strictly increasing per handle.
    Watchdog {
        seq: u64,
    },
    Stopping,
    Status(&'a str),
}
impl Notification<'_> {
    /// The exact sd_notify datagram. STATUS is single-line, charset-limited.
    pub(crate) fn encode(&self) -> Result<String> {
        Ok(match self {
            Self::Ready(_) => "READY=1".into(),
            Self::Watchdog { .. } => "WATCHDOG=1".into(),
            Self::Stopping => "STOPPING=1".into(),
            Self::Status(status) => {
                if !super::runit::valid_status(status) {
                    return Err(Error::UnsafeInput);
                }
                format!("STATUS={status}")
            }
        })
    }
}

/// The only watchdog interval systemd may impose (IMPLEMENTATION.md:26).
pub(crate) const WATCHDOG_USEC: &str = "90000000";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NotifyTarget {
    Path(std::path::PathBuf),
    Abstract(Vec<u8>),
}
/// Pure parse of the inherited environment. `Ok(None)`: not under a
/// notify-capable manager.
pub(crate) fn parse_env(
    socket: Option<&std::ffi::OsStr>,
    watchdog_usec: Option<&std::ffi::OsStr>,
    watchdog_pid: Option<&std::ffi::OsStr>,
    self_pid: u32,
) -> Result<Option<NotifyTarget>> {
    use std::os::unix::ffi::OsStrExt;
    if let Some(usec) = watchdog_usec
        && usec.as_bytes() != WATCHDOG_USEC.as_bytes()
    {
        return Err(Error::UnsupportedPlatform);
    }
    if let Some(pid) = watchdog_pid
        && pid.as_bytes() != self_pid.to_string().as_bytes()
    {
        return Err(Error::UnsupportedPlatform);
    }
    let Some(socket) = socket else {
        return Ok(None);
    };
    let bytes = socket.as_bytes();
    match bytes.first() {
        Some(b'@') if bytes.len() > 1 && bytes.len() <= 107 => {
            Ok(Some(NotifyTarget::Abstract(bytes[1..].to_vec())))
        }
        Some(b'/') if bytes.len() <= 107 && !bytes.contains(&0) => Ok(Some(NotifyTarget::Path(
            std::path::PathBuf::from(socket.to_owned()),
        ))),
        _ => Err(Error::UnsafeInput),
    }
}

pub(crate) struct SdNotify {
    socket: OwnedFd,
    /// Exact RAII custody of `socket` in the owner's descriptor inventory:
    /// without it the next `inventory::verify()` refuses the notify socket
    /// as an unregistered descriptor (`DescriptorPolicy`, found live on R2).
    _inventory: super::super::inventory::Registration,
    address: SocketAddrUnix,
}
impl std::fmt::Debug for SdNotify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdNotify")
            .field("socket", &self.socket)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}
impl SdNotify {
    /// Reads `NOTIFY_SOCKET`/`WATCHDOG_USEC`/`WATCHDOG_PID`, then removes
    /// them so no forked child (guard, executors) can notify on our behalf.
    pub(crate) fn from_env() -> Result<Option<Self>> {
        let target = parse_env(
            std::env::var_os("NOTIFY_SOCKET").as_deref(),
            std::env::var_os("WATCHDOG_USEC").as_deref(),
            std::env::var_os("WATCHDOG_PID").as_deref(),
            std::process::id(),
        )?;
        let Some(target) = target else {
            return Ok(None);
        };
        super::super::process::single_threaded()?;
        for name in ["NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"] {
            #[allow(unsafe_code)]
            // SAFETY: `single_threaded()` just proved this process has exactly
            // one thread (via /proc/self/task), so no other thread can read or
            // write the environment concurrently, which is remove_var's only
            // precondition. Covered by `from_env_refuses_multithreaded_unset`.
            unsafe {
                std::env::remove_var(name)
            };
        }
        Self::connect(&target).map(Some)
    }
    pub(crate) fn connect(target: &NotifyTarget) -> Result<Self> {
        let address = match target {
            NotifyTarget::Path(path) => SocketAddrUnix::new(path.as_path()),
            NotifyTarget::Abstract(name) => SocketAddrUnix::new_abstract_name(name),
        }
        .map_err(|_| Error::UnsafeInput)?;
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| Error::UnsupportedPlatform)?;
        let inventory = super::super::inventory::Registration::owned(&[socket.as_fd()])?;
        Ok(Self {
            socket,
            _inventory: inventory,
            address,
        })
    }
    pub(crate) fn send(&self, message: &Notification<'_>) -> Result<()> {
        let body = message.encode()?;
        match sendto(
            &self.socket,
            body.as_bytes(),
            SendFlags::NOSIGNAL,
            &self.address,
        ) {
            Ok(n) if n == body.len() => Ok(()),
            _ => Err(Error::ChildFailed),
        }
    }
}

#[derive(Debug)]
pub(crate) struct RunitNotify {
    runit: Arc<Runit>,
    feeder: Option<WatchdogFeeder>,
    status: String,
    supervised: bool,
}

/// Manager-neutral readiness handle with monotonic watchdog sequencing.
#[derive(Debug)]
pub(crate) enum Notify {
    Systemd { sd: SdNotify, seq: u64 },
    Runit(RunitNotify),
}
impl Notify {
    pub(crate) fn systemd(sd: SdNotify) -> Self {
        Self::Systemd { sd, seq: 0 }
    }
    pub(crate) fn runit(runit: Arc<Runit>, feeder: Option<WatchdogFeeder>) -> Self {
        Self::Runit(RunitNotify {
            runit,
            feeder,
            status: "starting".into(),
            supervised: false,
        })
    }
    pub(crate) fn send(&mut self, message: Notification<'_>) -> Result<()> {
        message.encode()?;
        match self {
            Self::Systemd { sd, seq } => {
                if let Notification::Watchdog { seq: next } = message {
                    if next <= *seq {
                        return Err(Error::UnsafeInput);
                    }
                    *seq = next;
                }
                sd.send(&message)
            }
            Self::Runit(state) => {
                let phase = match message {
                    Notification::Ready(_) => {
                        state.supervised = true;
                        state.status = "supervised".into();
                        Phase::Supervised
                    }
                    Notification::Watchdog { seq } => {
                        if let Some(feeder) = state.feeder.as_mut()
                            && feeder.feed()? != seq
                        {
                            return Err(Error::UnsafeInput);
                        }
                        if state.supervised {
                            Phase::Supervised
                        } else {
                            Phase::Starting
                        }
                    }
                    Notification::Stopping => {
                        state.supervised = false;
                        state.status = "stopping".into();
                        Phase::Stopping
                    }
                    Notification::Status(status) => {
                        state.status = status.into();
                        if state.supervised {
                            Phase::Supervised
                        } else {
                            Phase::Starting
                        }
                    }
                };
                state.runit.stamp(phase, &state.status)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn messages_encode_exactly() {
        let proof = SupervisedContained::for_test();
        assert_eq!(Notification::Ready(&proof).encode().unwrap(), "READY=1");
        assert_eq!(
            Notification::Watchdog { seq: 1 }.encode().unwrap(),
            "WATCHDOG=1"
        );
        assert_eq!(Notification::Stopping.encode().unwrap(), "STOPPING=1");
        assert_eq!(
            Notification::Status("guard ok").encode().unwrap(),
            "STATUS=guard ok"
        );
        assert!(Notification::Status("x\nREADY=1").encode().is_err());
    }

    #[test]
    fn env_parse_refuses_foreign_timing_pid_and_sockets() {
        let p = |s: Option<&str>, u: Option<&str>, w: Option<&str>| {
            parse_env(s.map(OsStr::new), u.map(OsStr::new), w.map(OsStr::new), 77)
        };
        assert_eq!(p(None, None, None).unwrap(), None);
        assert_eq!(
            p(Some("@sd"), Some("90000000"), Some("77")).unwrap(),
            Some(NotifyTarget::Abstract(b"sd".to_vec()))
        );
        assert_eq!(
            p(Some("/run/systemd/notify"), None, None).unwrap(),
            Some(NotifyTarget::Path("/run/systemd/notify".into()))
        );
        assert!(p(Some("@sd"), Some("45000000"), None).is_err());
        assert!(p(Some("@sd"), Some("180000000"), None).is_err());
        assert!(p(Some("@sd"), None, Some("78")).is_err());
        for bad in ["", "@", "relative/sock", &format!("/{}", "a".repeat(120))] {
            assert!(p(Some(bad), None, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn from_env_refuses_multithreaded_unset() {
        // The test harness is multi-threaded and has no NOTIFY_SOCKET: the
        // env is never touched, and the single-thread gate itself refuses.
        if std::env::var_os("NOTIFY_SOCKET").is_none() {
            assert!(SdNotify::from_env().unwrap().is_none());
        }
        assert!(super::super::super::process::single_threaded().is_err());
    }

    #[test]
    fn sd_notify_reaches_an_abstract_socket_and_sequences_watchdog() {
        let name = format!("vprouter-v2-test-notify-{}", std::process::id());
        let server = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(
            &server,
            &SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap(),
        )
        .unwrap();
        let sd = SdNotify::connect(&NotifyTarget::Abstract(name.into_bytes())).unwrap();
        // The notify socket is in the owner's exact descriptor custody.
        assert!(sd._inventory.contains(sd.socket.as_fd()));
        let mut notify = Notify::systemd(sd);
        let proof = SupervisedContained::for_test();
        notify.send(Notification::Status("starting")).unwrap();
        notify.send(Notification::Ready(&proof)).unwrap();
        notify.send(Notification::Watchdog { seq: 1 }).unwrap();
        assert!(notify.send(Notification::Watchdog { seq: 1 }).is_err());
        notify.send(Notification::Stopping).unwrap();
        let mut got = Vec::new();
        for _ in 0..4 {
            let mut buf = [0u8; 64];
            let (n, _) =
                rustix::net::recv(&server, &mut buf, rustix::net::RecvFlags::DONTWAIT).unwrap();
            got.push(String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        assert_eq!(
            got,
            ["STATUS=starting", "READY=1", "WATCHDOG=1", "STOPPING=1"]
        );
    }
}
