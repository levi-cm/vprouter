//! Host admission (start step 4) in a confined child, before any host-netns
//! write.
//!
//! `vprouter_linux::platform::admit_host` is read-only (procfs reads plus
//! nf_tables GET dumps), but it parses kernel netlink replies, so the owner
//! runs it in a forked, parent-death-bound, `no_new_privs` child that keeps
//! only CAP_NET_ADMIN. The verdict travels as the child's exit code; there is
//! no other channel. A refusal publishes BLOCKED with the typed reason and the
//! owner re-probes on [`Backoff`] without exiting, so a refused host never
//! crash-loops its manager.
use super::super::Result;
use super::child::{self, Child, Confine, Ended};
use std::time::{Duration, Instant};
use vprouter_linux::platform::Refusal;

/// The child must answer within this bound or it is killed.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

/// Verdict codes (child exit status).
const ADMITTED: i32 = 0;
fn encode(verdict: std::result::Result<(), Refusal>) -> i32 {
    match verdict {
        Ok(()) => ADMITTED,
        Err(Refusal::HostFirewallLegacyUnsupported) => 1,
        Err(Refusal::HostFirewallDockerNftablesUnsupported) => 2,
        Err(Refusal::HostFirewallUnknown) => 3,
        Err(Refusal::HostIpv4ForwardingDisabled) => 4,
        Err(Refusal::HostIpv4ForwardingUnreadable) => 5,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Admitted,
    Refused(Refusal),
    /// Timeout, signal, panic, confinement failure or an unknown code.
    Unknown,
}
pub(crate) fn decode(ended: Ended) -> Verdict {
    match ended {
        Ended::Exited(ADMITTED) => Verdict::Admitted,
        Ended::Exited(1) => Verdict::Refused(Refusal::HostFirewallLegacyUnsupported),
        Ended::Exited(2) => Verdict::Refused(Refusal::HostFirewallDockerNftablesUnsupported),
        Ended::Exited(3) => Verdict::Refused(Refusal::HostFirewallUnknown),
        Ended::Exited(4) => Verdict::Refused(Refusal::HostIpv4ForwardingDisabled),
        Ended::Exited(5) => Verdict::Refused(Refusal::HostIpv4ForwardingUnreadable),
        Ended::Exited(_) | Ended::Signalled => Verdict::Unknown,
    }
}

/// A running admission probe.
#[derive(Debug)]
pub(crate) struct Probe {
    child: Child,
    deadline: Instant,
}
impl Probe {
    /// Product probe: `platform::admit_host` in the confined child.
    pub(crate) fn start() -> Result<Self> {
        Self::start_with(|| vprouter_linux::platform::admit_host().map(drop))
    }
    /// Injectable probe body (lab harness).
    pub(crate) fn start_with(
        body: impl FnOnce() -> std::result::Result<(), Refusal>,
    ) -> Result<Self> {
        let child = child::fork(Confine::NetAdminOnly, || encode(body()))?;
        Ok(Self {
            child,
            deadline: Instant::now() + BOUND,
        })
    }
    /// Non-blocking. `None` while the child runs within its bound.
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Verdict> {
        match self.child.try_wait() {
            Ok(Some(ended)) => Some(decode(ended)),
            Ok(None) if now < self.deadline => None,
            Ok(None) | Err(_) => {
                let _ = self.child.kill();
                Some(Verdict::Unknown)
            }
        }
    }
}

/// Bounded exponential re-probe backoff: 5 s, 10 s, 20 s, 40 s, then 60 s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Backoff {
    attempt: u32,
}
pub(crate) const BACKOFF_FIRST: Duration = Duration::from_secs(5);
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(60);
impl Backoff {
    pub(crate) const fn new() -> Self {
        Self { attempt: 0 }
    }
    /// The delay before the next attempt; advances the counter.
    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = BACKOFF_FIRST
            .checked_mul(1u32 << self.attempt.min(8))
            .unwrap_or(BACKOFF_MAX)
            .min(BACKOFF_MAX);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }
    pub(crate) fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_codes_round_trip() {
        for refusal in [
            Refusal::HostFirewallLegacyUnsupported,
            Refusal::HostFirewallDockerNftablesUnsupported,
            Refusal::HostFirewallUnknown,
            Refusal::HostIpv4ForwardingDisabled,
            Refusal::HostIpv4ForwardingUnreadable,
        ] {
            assert_eq!(
                decode(Ended::Exited(encode(Err(refusal)))),
                Verdict::Refused(refusal)
            );
        }
        assert_eq!(decode(Ended::Exited(encode(Ok(())))), Verdict::Admitted);
        for unknown in [6, 99, child::PANICKED, child::PANICKED - 1, -1] {
            assert_eq!(decode(Ended::Exited(unknown)), Verdict::Unknown);
        }
        assert_eq!(decode(Ended::Signalled), Verdict::Unknown);
    }

    #[test]
    fn backoff_is_bounded() {
        let mut b = Backoff::new();
        let delays: Vec<_> = (0..8).map(|_| b.next_delay().as_secs()).collect();
        assert_eq!(delays, [5, 10, 20, 40, 60, 60, 60, 60]);
        for _ in 0..100 {
            assert!(b.next_delay() <= BACKOFF_MAX);
        }
        b.reset();
        assert_eq!(b.next_delay(), BACKOFF_FIRST);
    }

    #[test]
    fn fork_is_refused_under_libtest_threads() {
        // libtest runs this body on a spawned thread: the fork gate refuses
        // before any child exists (live forks run in `owner_runtime_lab`).
        assert!(Probe::start_with(|| Ok(())).is_err());
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
