//! The owner's handle on its forked product guard (P55 §3.3 step 7).
//!
//! The guard is forked by `owner::PendingOwner::fork_product` (its closure is
//! exactly `guard_lifecycle::run(owner, owner, GuardStart::new(digest))`) and
//! is then driven one nonblocking turn per owner tick through [`Slot`]. The
//! owner never interprets the guard's work beyond the frozen
//! `guard_link::GuardProgress`, which [`super::status::guard_condition`] maps
//! onto a phase and a typed reason.
//!
//! In the product owner the slot is still empty: `PendingOwner::fork` needs a
//! `PlannedAttempt` and an owned `JournalServer`, and both need the
//! `LaunchSpec` of a running gateway container (see `Seam::GuardExecutors`).
use super::super::Error;
use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep};
use super::stop::StepStatus;
use super::watchdog::Guard as Heartbeat;
use super::{Seam, Unavailable};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

/// Bound on waiting for the guard to acknowledge `GuardRequest::Stop` with
/// `Running{Stopping}` or to exit. Equal to the feed interval, so the stop
/// path can never outlive the 45 s heartbeat window.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(15);
const STOP_POLL: Duration = Duration::from_millis(10);

/// One live guard, as the owner loop sees it.
pub(crate) trait Slot {
    /// One nonblocking service turn. `Some(reason)` once the guard is
    /// terminal (death, failed report, missed deadline, channel loss); every
    /// handle is retained and the expiry executors have fired.
    fn service(&mut self) -> Option<Error>;
    /// The guard's latest report.
    fn progress(&self) -> Option<GuardProgress>;
    /// Queue a request for the guard's next `Take`. Refused requests are
    /// returned so an enrollment descriptor is closed by the caller, unread.
    fn request(&mut self, request: GuardRequest) -> Result<(), GuardRequest>;
    /// Watchdog gating input.
    fn heartbeat(&self) -> Heartbeat;
    /// Stop step 5: `Executors::finish_terminal` after the guard stopped.
    fn finish_terminal(&mut self) -> StepStatus;
}

/// Forward an operator enrollment: the descriptor goes to the guard unread.
/// Without a guard (or when the guard refuses it) the descriptor is closed,
/// unread, and the operator gets the typed enrollment seam.
pub(crate) fn enroll(
    slot: Option<&mut dyn Slot>,
    exit: &str,
    key: OwnedFd,
) -> Result<(), Unavailable> {
    let Some(slot) = slot else {
        return super::control::enroll(exit, key);
    };
    slot.request(GuardRequest::Enroll {
        exit: exit.into(),
        key,
    })
    .map_err(|refused| {
        drop(refused);
        Unavailable(Seam::Enrollment)
    })
}

/// Stop step 2: ask the guard to stop and wait, bounded, for it to report
/// `Running{Stopping}` or to exit. No guard: `NotStarted`.
pub(crate) fn stop(slot: Option<&mut dyn Slot>, wait: Duration) -> StepStatus {
    let Some(slot) = slot else {
        return StepStatus::NotStarted;
    };
    let stopping = |slot: &dyn Slot| {
        matches!(
            slot.progress(),
            Some(GuardProgress::Running {
                step: GuardStep::Stopping
            })
        )
    };
    // An already-terminal guard refuses the request: it has exited.
    if slot.request(GuardRequest::Stop).is_err() {
        return if slot.service().is_some() {
            StepStatus::Verified
        } else {
            StepStatus::Failed
        };
    }
    let end = Instant::now() + wait;
    loop {
        if slot.service().is_some() || stopping(slot) {
            return StepStatus::Verified;
        }
        if Instant::now() >= end {
            return StepStatus::Failed;
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// The product slot over a released `ExternalOwner` and its journal.
pub(crate) struct Forked {
    owner: super::super::owner::ExternalOwner,
    journal: super::super::owned::JournalServer,
}
impl Forked {
    /// Adopt the `ExternalOwner` that `PendingOwner::poll` released.
    pub(in super::super) fn new(
        owner: super::super::owner::ExternalOwner,
        journal: super::super::owned::JournalServer,
    ) -> Self {
        Self { owner, journal }
    }
}
impl Slot for Forked {
    fn service(&mut self) -> Option<Error> {
        self.owner.service_tick(&mut self.journal)
    }
    fn progress(&self) -> Option<GuardProgress> {
        self.owner.guard_progress()
    }
    fn request(&mut self, request: GuardRequest) -> Result<(), GuardRequest> {
        self.owner.request(request)
    }
    fn heartbeat(&self) -> Heartbeat {
        // `ExternalOwner` terminalizes itself on a missed guard heartbeat
        // deadline, so a non-terminal owner has a current heartbeat.
        match self.owner.terminal_reason() {
            Some(_) => Heartbeat::Lost,
            None => Heartbeat::Heartbeat(Duration::ZERO),
        }
    }
    fn finish_terminal(&mut self) -> StepStatus {
        // `ExternalOwner` keeps the executors private; the transport-side
        // `finish_terminal` needs the attachment chain (report request).
        StepStatus::NotTested(Seam::Executors)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::fd::AsFd;

    /// A scripted guard.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) progress: Option<GuardProgress>,
        pub(crate) requests: Vec<GuardRequest>,
        pub(crate) terminal: Option<Error>,
        /// Report `Running{Stopping}` after this many service turns once a
        /// Stop was queued; `None`: never.
        pub(crate) stops_after: Option<usize>,
        pub(crate) refuse: bool,
        pub(crate) calls: Vec<&'static str>,
        pub(crate) turns: usize,
    }
    impl Slot for Fake {
        fn service(&mut self) -> Option<Error> {
            self.calls.push("service");
            if self
                .requests
                .iter()
                .any(|r| matches!(r, GuardRequest::Stop))
            {
                self.turns += 1;
                if self.stops_after.is_some_and(|n| self.turns >= n) {
                    self.progress = Some(GuardProgress::Running {
                        step: GuardStep::Stopping,
                    });
                }
            }
            self.terminal
        }
        fn progress(&self) -> Option<GuardProgress> {
            self.progress
        }
        fn request(&mut self, request: GuardRequest) -> Result<(), GuardRequest> {
            self.calls.push("request");
            if self.refuse || self.terminal.is_some() {
                return Err(request);
            }
            self.requests.push(request);
            Ok(())
        }
        fn heartbeat(&self) -> Heartbeat {
            if self.terminal.is_some() {
                Heartbeat::Lost
            } else {
                Heartbeat::Heartbeat(Duration::ZERO)
            }
        }
        fn finish_terminal(&mut self) -> StepStatus {
            self.calls.push("finish_terminal");
            StepStatus::Verified
        }
    }

    /// A synthetic 0600 key file (never real key material).
    fn synthetic_key(scratch: &super::super::dir::tests::Scratch, name: &str) -> OwnedFd {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch.0.join(name);
        std::fs::write(&path, b"tskey-synthetic-not-a-secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::File::open(&path).unwrap().into()
    }

    #[test]
    fn enroll_forwards_the_unread_descriptor_and_stays_pristine() {
        use rustix::fs::{SeekFrom, fstat, seek};
        let scratch = super::super::dir::tests::Scratch::new("genr");
        let key = synthetic_key(&scratch, "k1");
        let before = fstat(&key).unwrap();
        let mut fake = Fake::default();
        assert_eq!(enroll(Some(&mut fake), "a", key), Ok(()));
        let [GuardRequest::Enroll { exit, key }] = fake.requests.as_slice() else {
            panic!("one enrollment expected");
        };
        assert_eq!(exit, "a");
        let after = fstat(key.as_fd()).unwrap();
        assert_eq!((after.st_dev, after.st_ino), (before.st_dev, before.st_ino));
        assert_eq!(seek(key, SeekFrom::Current(0)).unwrap(), 0, "never read");
        assert!(vprouter_core::secret_boundary::pristine());
        // A refusing guard and no guard both give the typed seam.
        let mut refusing = Fake {
            refuse: true,
            ..Fake::default()
        };
        assert_eq!(
            enroll(Some(&mut refusing), "a", synthetic_key(&scratch, "k2")),
            Err(Unavailable(Seam::Enrollment))
        );
        assert!(refusing.requests.is_empty());
        assert_eq!(
            enroll(None, "a", synthetic_key(&scratch, "k3")),
            Err(Unavailable(Seam::Enrollment))
        );
        assert!(vprouter_core::secret_boundary::pristine());
    }

    #[test]
    fn stop_waits_for_stopping_or_exit_and_is_bounded() {
        assert_eq!(stop(None, STOP_WAIT), StepStatus::NotStarted);
        let mut acks = Fake {
            stops_after: Some(3),
            ..Fake::default()
        };
        assert_eq!(stop(Some(&mut acks), STOP_WAIT), StepStatus::Verified);
        assert!(matches!(acks.requests.as_slice(), [GuardRequest::Stop]));
        assert_eq!(acks.calls[0], "request", "Stop is sent before waiting");
        // Guard already dead: the request is refused, exit observed.
        let mut dead = Fake {
            terminal: Some(Error::ChildFailed),
            ..Fake::default()
        };
        assert_eq!(stop(Some(&mut dead), STOP_WAIT), StepStatus::Verified);
        // Guard ignores Stop: bounded, typed failure.
        let mut wedged = Fake::default();
        let started = Instant::now();
        assert_eq!(
            stop(Some(&mut wedged), Duration::from_millis(50)),
            StepStatus::Failed
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
