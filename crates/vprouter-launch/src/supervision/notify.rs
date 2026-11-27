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
    latch: Latch,
}

/// The runit readiness latch (W5-F finding 5): the status text and whether
/// the owner may stamp `Supervised`, the only phase `sv check` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Latch {
    status: String,
    supervised: bool,
}
impl Default for Latch {
    fn default() -> Self {
        Self {
            status: "starting".into(),
            supervised: false,
        }
    }
}
/// One runit readiness event.
#[derive(Clone, Copy, Debug)]
enum Event<'a> {
    Ready,
    Feed,
    Status(&'a str),
    Stopping,
    /// The owner can no longer uphold readiness ([`Notify::revoke`]).
    Revoke(&'a str),
}
impl Latch {
    fn phase(&self) -> Phase {
        if self.supervised {
            Phase::Supervised
        } else {
            Phase::Starting
        }
    }
    /// Write the stamp for `event` through `stamp`. The latch is SET only
    /// once a READY stamp was written; `Stopping` and `Revoke` CLEAR it
    /// before their stamp is written, so a failed write never leaves
    /// readiness latched; feeds and status lines keep it as it is. A
    /// cleared latch never stamps `Supervised`, whatever the status says.
    fn apply(
        &mut self,
        event: Event<'_>,
        stamp: impl FnOnce(Phase, &str) -> Result<()>,
    ) -> Result<()> {
        match event {
            Event::Ready => {
                stamp(Phase::Supervised, "supervised")?;
                self.supervised = true;
                self.status = "supervised".into();
                Ok(())
            }
            Event::Stopping => {
                self.supervised = false;
                self.status = "stopping".into();
                stamp(Phase::Stopping, &self.status)
            }
            Event::Revoke(status) => {
                self.supervised = false;
                self.status = status.into();
                stamp(Phase::Starting, &self.status)
            }
            Event::Status(status) => {
                self.status = status.into();
                stamp(self.phase(), &self.status)
            }
            Event::Feed => stamp(self.phase(), &self.status),
        }
    }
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
            latch: Latch::default(),
        })
    }
    /// Withdraw readiness the owner can no longer uphold (W5-F finding 5):
    /// its guard was lost, or a new lifecycle begins (D3).
    ///
    /// - runit: the latch is cleared, then a non-supervised (`Starting`)
    ///   stamp carrying `status` replaces the `Supervised` one, so `sv check`
    ///   fails at once (`NotSupervised`); later status lines and feeds keep
    ///   stamping `Starting` until a new READY is written.
    /// - systemd: `READY=1` is a one-shot start notification that the
    ///   protocol cannot withdraw, so the owner sends `STATUS=<status>` and
    ///   the status document (`supervised: false`) is the authoritative
    ///   readiness. When the owner cannot re-establish readiness (unproven
    ///   executors, a failed revoke, TERM) it runs the stop sequence, which
    ///   sends `STOPPING=1`, and exits non-zero, so systemd records the
    ///   failure and restarts the unit.
    pub(crate) fn revoke(&mut self, status: &str) -> Result<()> {
        let message = Notification::Status(status);
        message.encode()?;
        match self {
            Self::Systemd { sd, .. } => sd.send(&message),
            Self::Runit(state) => {
                let runit = &state.runit;
                state
                    .latch
                    .apply(Event::Revoke(status), |phase, status| runit.stamp(phase, status))
            }
        }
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
                let event = match message {
                    Notification::Ready(_) => Event::Ready,
                    Notification::Watchdog { seq } => {
                        if let Some(feeder) = state.feeder.as_mut()
                            && feeder.feed()? != seq
                        {
                            return Err(Error::UnsafeInput);
                        }
                        Event::Feed
                    }
                    Notification::Stopping => Event::Stopping,
                    Notification::Status(status) => Event::Status(status),
                };
                let runit = &state.runit;
                state
                    .latch
                    .apply(event, |phase, status| runit.stamp(phase, status))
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

    /// Drive the runit latch through `events`, failing the stamp write of
    /// every event whose index is in `fail`; returns the stamps attempted
    /// and each event's outcome.
    fn latch_run(
        latch: &mut Latch,
        events: &[Event<'_>],
        fail: &[usize],
    ) -> (Vec<(Phase, String)>, Vec<bool>) {
        let mut stamps = Vec::new();
        let mut outcomes = Vec::new();
        for (i, event) in events.iter().enumerate() {
            let outcome = latch.apply(*event, |phase, status| {
                stamps.push((phase, status.to_owned()));
                if fail.contains(&i) {
                    Err(Error::ChildFailed)
                } else {
                    Ok(())
                }
            });
            outcomes.push(outcome.is_ok());
        }
        (stamps, outcomes)
    }

    #[test]
    fn runit_latches_readiness_only_after_the_ready_stamp_is_written() {
        // A failed READY write is never latched: the next feed and status
        // lines stamp `Starting`, so `sv check` cannot pass on it.
        let mut latch = Latch::default();
        let (stamps, outcomes) = latch_run(
            &mut latch,
            &[Event::Ready, Event::Feed, Event::Status("guard ok")],
            &[0],
        );
        assert_eq!(outcomes, [false, true, true]);
        assert_eq!(
            stamps,
            [
                (Phase::Supervised, "supervised".into()),
                (Phase::Starting, "starting".into()),
                (Phase::Starting, "guard ok".into()),
            ]
        );
        assert!(!latch.supervised);
        // A written READY latches; feeds and status keep `Supervised`.
        let mut latch = Latch::default();
        let (stamps, _) = latch_run(
            &mut latch,
            &[Event::Ready, Event::Feed, Event::Status("guard ok")],
            &[],
        );
        assert_eq!(
            stamps.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            [Phase::Supervised; 3]
        );
        assert!(latch.supervised);
    }

    #[test]
    fn runit_after_guard_loss_the_stamp_is_not_supervised() {
        // Ready, then the guard is lost: the revoke stamps `Starting`, and
        // every later status line or feed stays `Starting` until a new READY.
        let mut latch = Latch::default();
        let (stamps, outcomes) = latch_run(
            &mut latch,
            &[
                Event::Ready,
                Event::Revoke("failed guard_unavailable"),
                Event::Status("failed guard_unavailable"),
                Event::Feed,
                Event::Stopping,
            ],
            &[],
        );
        assert!(outcomes.iter().all(|ok| *ok));
        assert_eq!(
            stamps,
            [
                (Phase::Supervised, "supervised".into()),
                (Phase::Starting, "failed guard_unavailable".into()),
                (Phase::Starting, "failed guard_unavailable".into()),
                (Phase::Starting, "failed guard_unavailable".into()),
                (Phase::Stopping, "stopping".into()),
            ]
        );
        // A revoke whose write fails still clears the latch: the error is
        // the caller's, the next write is never `Supervised`.
        let mut latch = Latch::default();
        let (stamps, outcomes) = latch_run(
            &mut latch,
            &[Event::Ready, Event::Revoke("starting"), Event::Feed],
            &[1],
        );
        assert_eq!(outcomes, [true, false, true]);
        assert_eq!(stamps[2], (Phase::Starting, "starting".into()));
        assert!(!latch.supervised);
        // A new lifecycle re-latches only on its own written READY.
        let (stamps, _) = latch_run(&mut latch, &[Event::Ready, Event::Feed], &[]);
        assert_eq!(
            stamps.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            [Phase::Supervised; 2]
        );
    }

    #[test]
    fn systemd_revoke_sends_only_the_status_line() {
        let name = format!("vprouter-v2-test-revoke-{}", std::process::id());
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
        let mut notify = Notify::systemd(sd);
        let proof = SupervisedContained::for_test();
        notify.send(Notification::Ready(&proof)).unwrap();
        notify.revoke("failed guard_unavailable").unwrap();
        // An unsafe status is refused before anything is sent.
        assert!(notify.revoke("x\nREADY=1").is_err());
        notify.send(Notification::Stopping).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok((n, _)) =
            rustix::net::recv(&server, &mut buf, rustix::net::RecvFlags::DONTWAIT)
        {
            got.push(String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        assert_eq!(
            got,
            ["READY=1", "STATUS=failed guard_unavailable", "STOPPING=1"]
        );
    }
}
