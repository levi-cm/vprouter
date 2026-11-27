//! Watchdog gating and the runit feed.
//!
//! Timing is fixed and never relaxed: the manager kills the owner after
//! [`WATCHDOG`] (90 s) without a feed; the guard heartbeat and the owner's own
//! progress are fresh for [`HEARTBEAT`] (45 s); the owner feeds and re-stamps
//! every [`FEED_INTERVAL`] (15 s). These mirror WP-A's private
//! `supervision::runit::{WATCHDOG, HEARTBEAT, FEED_INTERVAL}`; see the report's
//! re-export request, after which these become `pub(super) use`.
//!
//! A feed (`WATCHDOG=1` or a runit feed datagram) is sent only when
//! [`permit`] says so: the owner loop made progress within `HEARTBEAT`, the
//! guard heartbeat is not stale, and (systemd) `WATCHDOG_USEC` was exactly
//! `90000000`. A stale guard therefore lets the manager kill the owner within
//! 90 s, which is the intended fail-closed behaviour.
use super::super::{Error, Result};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

pub(crate) const WATCHDOG: Duration = Duration::from_secs(90);
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(45);
pub(crate) const FEED_INTERVAL: Duration = Duration::from_secs(15);
/// WP-A `runit::FEED_MAGIC`; the wire format is `magic || u64 LE seq`.
const FEED_MAGIC: &[u8; 8] = b"VPRWDOG1";

/// The guard's liveness as the owner sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Guard {
    /// No guard was forked in this invocation (e.g. BLOCKED before the
    /// guard step). Nothing to be stale: feeding keeps a BLOCKED owner up
    /// instead of crash-looping it.
    NotStarted,
    /// Last heartbeat at this owner-relative age.
    Heartbeat(Duration),
    /// A guard was forked but its heartbeat channel failed or it exited.
    Lost,
}

/// Manager timing as captured at start (before `SdNotify::from_env` strips
/// the environment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Timing {
    /// systemd with `WATCHDOG_USEC=90000000`, or runit (fixed 90 s watchdog).
    Exact,
    /// systemd without a watchdog, or with any other value.
    Other,
}
impl Timing {
    pub(crate) fn systemd(watchdog_usec: Option<&std::ffi::OsStr>) -> Self {
        match watchdog_usec.and_then(|v| v.to_str()) {
            Some("90000000") => Self::Exact,
            _ => Self::Other,
        }
    }
}

/// Pure gate. `owner_progress` is the age of the owner loop's last progress.
pub(crate) fn permit(owner_progress: Duration, guard: Guard, timing: Timing) -> bool {
    timing == Timing::Exact
        && owner_progress < HEARTBEAT
        && match guard {
            Guard::NotStarted => true,
            Guard::Heartbeat(age) => age < HEARTBEAT,
            Guard::Lost => false,
        }
}

/// Owner half of the runit feed socket (SEQPACKET). WP-A's `WatchdogFeeder`
/// has private fields and its `feed_pair` is not re-exported, so the owner
/// encodes the identical 16-byte datagram here.
pub(crate) struct Feed {
    socket: OwnedFd,
    /// Owner-private inventory custody of `socket` (see `RuntimeDir`). The
    /// watcher end leaves with the watchdog fork and closes in the owner.
    _inventory: super::super::inventory::Registration,
    seq: u64,
}
impl std::fmt::Debug for Feed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feed")
            .field("socket", &self.socket)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}
impl Feed {
    pub(crate) fn pair() -> Result<(Self, OwnedFd)> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
        let (feeder, watcher) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|_| Error::ChildFailed)?;
        let _inventory = super::super::inventory::Registration::owned(&[feeder.as_fd()])?;
        Ok((
            Self {
                socket: feeder,
                _inventory,
                seq: 0,
            },
            watcher,
        ))
    }
    pub(crate) fn encode(seq: u64) -> [u8; 16] {
        let mut message = [0u8; 16];
        message[..8].copy_from_slice(FEED_MAGIC);
        message[8..].copy_from_slice(&seq.to_le_bytes());
        message
    }
    pub(crate) fn feed(&mut self) -> Result<u64> {
        let seq = self.seq.checked_add(1).ok_or(Error::UnsafeInput)?;
        match rustix::net::send(
            &self.socket,
            &Self::encode(seq),
            rustix::net::SendFlags::NOSIGNAL | rustix::net::SendFlags::DONTWAIT,
        ) {
            Ok(16) => {
                self.seq = seq;
                Ok(seq)
            }
            _ => Err(Error::ChildFailed),
        }
    }
}

/// Feed cadence state shared by both managers.
#[derive(Debug)]
pub(crate) struct Cadence {
    last_feed: Option<std::time::Instant>,
    last_progress: std::time::Instant,
}
impl Cadence {
    pub(crate) fn new(now: std::time::Instant) -> Self {
        Self {
            last_feed: None,
            last_progress: now,
        }
    }
    pub(crate) fn progress(&mut self, now: std::time::Instant) {
        self.last_progress = now;
    }
    pub(crate) fn due(&self, now: std::time::Instant) -> bool {
        self.last_feed
            .is_none_or(|last| now.duration_since(last) >= FEED_INTERVAL)
    }
    /// Whether to feed now, applying the gate.
    pub(crate) fn should_feed(
        &self,
        now: std::time::Instant,
        guard: Guard,
        timing: Timing,
    ) -> bool {
        self.due(now) && permit(now.duration_since(self.last_progress), guard, timing)
    }
    pub(crate) fn fed(&mut self, now: std::time::Instant) {
        self.last_feed = Some(now);
    }
    /// Time until the next feed is due.
    pub(crate) fn until_due(&self, now: std::time::Instant) -> Duration {
        match self.last_feed {
            None => Duration::ZERO,
            Some(last) => FEED_INTERVAL.saturating_sub(now.duration_since(last)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timing_is_fixed() {
        assert_eq!(WATCHDOG, Duration::from_secs(90));
        assert_eq!(HEARTBEAT, Duration::from_secs(45));
        assert_eq!(FEED_INTERVAL, Duration::from_secs(15));
        assert_eq!(HEARTBEAT * 2, WATCHDOG);
        assert_eq!(FEED_INTERVAL * 3, HEARTBEAT);
        use std::ffi::OsStr;
        assert_eq!(Timing::systemd(Some(OsStr::new("90000000"))), Timing::Exact);
        for other in ["45000000", "180000000", "", "90000000 "] {
            assert_eq!(Timing::systemd(Some(OsStr::new(other))), Timing::Other);
        }
        assert_eq!(Timing::systemd(None), Timing::Other);
    }

    #[test]
    fn stale_guard_heartbeat_withholds_watchdog() {
        let fresh = Duration::from_secs(1);
        assert!(permit(fresh, Guard::NotStarted, Timing::Exact));
        assert!(permit(
            fresh,
            Guard::Heartbeat(Duration::from_secs(44)),
            Timing::Exact
        ));
        assert!(!permit(fresh, Guard::Heartbeat(HEARTBEAT), Timing::Exact));
        assert!(!permit(
            fresh,
            Guard::Heartbeat(Duration::from_secs(600)),
            Timing::Exact
        ));
        assert!(!permit(fresh, Guard::Lost, Timing::Exact));
        // A wedged owner loop never feeds, whatever the guard says.
        assert!(!permit(HEARTBEAT, Guard::NotStarted, Timing::Exact));
        // Foreign systemd timing never feeds.
        assert!(!permit(fresh, Guard::NotStarted, Timing::Other));
    }

    #[test]
    fn cadence_feeds_every_interval_only_when_permitted() {
        let t0 = std::time::Instant::now();
        let mut c = Cadence::new(t0);
        assert!(c.should_feed(t0, Guard::NotStarted, Timing::Exact));
        c.fed(t0);
        assert!(!c.should_feed(
            t0 + Duration::from_secs(14),
            Guard::NotStarted,
            Timing::Exact
        ));
        let t15 = t0 + FEED_INTERVAL;
        c.progress(t15);
        assert!(c.should_feed(t15, Guard::NotStarted, Timing::Exact));
        assert!(!c.should_feed(t15, Guard::Heartbeat(HEARTBEAT), Timing::Exact));
        assert_eq!(
            c.until_due(t0 + Duration::from_secs(5)),
            Duration::from_secs(10)
        );
        // No progress for 45 s: due, but withheld.
        let late = t15 + HEARTBEAT;
        assert!(c.due(late));
        assert!(!c.should_feed(late, Guard::NotStarted, Timing::Exact));
    }

    #[test]
    fn feed_wire_format_matches_wp_a() {
        let (mut feed, watcher) = Feed::pair().unwrap();
        assert_eq!(feed.feed().unwrap(), 1);
        assert_eq!(feed.feed().unwrap(), 2);
        let mut buf = [0u8; 32];
        for expect in [1u64, 2] {
            let (n, _) =
                rustix::net::recv(&watcher, &mut buf, rustix::net::RecvFlags::DONTWAIT).unwrap();
            assert_eq!(n, 16);
            assert_eq!(&buf[..8], b"VPRWDOG1");
            assert_eq!(u64::from_le_bytes(buf[8..16].try_into().unwrap()), expect);
        }
        assert_eq!(
            rustix::net::sockopt::socket_type(&watcher).unwrap(),
            rustix::net::SocketType::SEQPACKET
        );
        drop(watcher);
        assert!(feed.feed().is_err(), "a dead watchdog is a hard error");
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
