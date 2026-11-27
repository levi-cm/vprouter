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
    /// How the guard process ended, once reaped (D3); `None` while it lives
    /// or when the end cannot be attributed.
    fn ended(&self) -> Option<GuardEnd>;
    /// Start step 8: one guard-side leaf of `SupervisedContained` (the
    /// guard scope or one expiry executor scope), read back, never assumed.
    ///
    /// `supervision` sits at the crate root, so its `pub(super)` types are
    /// crate-visible in the product; only the harness=false labs that mount
    /// the crate as a submodule see them as narrower than this `pub(crate)`
    /// trait.
    #[allow(private_interfaces)]
    fn verify_leaf(
        &self,
        domains: &super::super::supervision::Domains,
        role: super::super::supervision::Role,
    ) -> Result<(), Error>;
}

/// A reaped guard's end.
pub(crate) type GuardEnd = super::child::Ended;
/// Decode a raw `waitpid` status (exited or signalled only).
pub(crate) fn end_from_wait_status(status: i32) -> GuardEnd {
    if libc::WIFEXITED(status) {
        GuardEnd::Exited(libc::WEXITSTATUS(status))
    } else {
        GuardEnd::Signalled
    }
}

/// What the owner does once its guard is terminal (integrator decision D3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// The operator asked the owner to stop: the stop sequence runs.
    Stop,
    /// The guard exited 0 on its own (e.g. after enrollment, D2): terminalize,
    /// re-audit the host and start a new lifecycle at once, without backoff.
    NewLifecycleNow,
    /// A failed report, a nonzero exit, a signal, a lost heartbeat or a lost
    /// channel: the P55 §2.4 guard-death path, then a new lifecycle after
    /// the admission backoff. A lifecycle is never resumed.
    GuardDeathBackoff,
}
/// Classify a terminal guard. Only a reaped exit 0 without a `Failed` report
/// and without an owner stop is a clean end.
pub(crate) fn classify(
    ended: Option<GuardEnd>,
    progress: Option<GuardProgress>,
    stop_requested: bool,
) -> Next {
    if stop_requested {
        return Next::Stop;
    }
    match (ended, progress) {
        (_, Some(GuardProgress::Failed { .. })) => Next::GuardDeathBackoff,
        (Some(GuardEnd::Exited(0)), _) => Next::NewLifecycleNow,
        _ => Next::GuardDeathBackoff,
    }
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
        // The owner-side executors fire on the owner's terminalization; keep
        // servicing (which reaps and collects completions) until every one
        // finished or failed, bounded by the stop wait.
        let end = std::time::Instant::now() + STOP_WAIT;
        loop {
            let _ = self.owner.service_tick(&mut self.journal);
            let status = executors_step(self.owner.executors_status());
            if status != StepStatus::NotStarted || std::time::Instant::now() >= end {
                return match status {
                    StepStatus::NotStarted => StepStatus::Failed,
                    other => other,
                };
            }
            std::thread::sleep(STOP_POLL);
        }
    }
    fn ended(&self) -> Option<GuardEnd> {
        self.owner.guard_end()
    }
    #[allow(private_interfaces)]
    fn verify_leaf(
        &self,
        domains: &super::super::supervision::Domains,
        role: super::super::supervision::Role,
    ) -> Result<(), Error> {
        self.owner.verify_leaf(domains, role)
    }
}

/// Stop step 5 over the owner's executor custody. `NotStarted` means "still
/// running" to the bounded caller, which turns a timeout into `Failed`.
pub(crate) fn executors_step(status: Option<std::result::Result<bool, Error>>) -> StepStatus {
    match status {
        // No executors were ever installed on this owner: nothing proven.
        None => StepStatus::NotTested(Seam::Executors),
        Some(Err(_)) => StepStatus::Failed,
        Some(Ok(true)) => StepStatus::Verified,
        Some(Ok(false)) => StepStatus::NotStarted,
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
        pub(crate) ended: Option<GuardEnd>,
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
        fn ended(&self) -> Option<GuardEnd> {
            self.ended
        }
        #[allow(private_interfaces)]
        fn verify_leaf(
            &self,
            _domains: &super::super::super::supervision::Domains,
            _role: super::super::super::supervision::Role,
        ) -> Result<(), Error> {
            match self.terminal {
                Some(_) => Err(Error::ChildFailed),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn guard_ends_are_classified_for_a_new_lifecycle() {
        let failed = Some(GuardProgress::Failed {
            step: GuardStep::Container,
        });
        let running = Some(GuardProgress::Running {
            step: GuardStep::Container,
        });
        // Owner stop wins over everything.
        assert_eq!(
            classify(Some(GuardEnd::Exited(0)), running, true),
            Next::Stop
        );
        assert_eq!(classify(None, failed, true), Next::Stop);
        // Exit 0, no failed report: immediate new lifecycle.
        assert_eq!(
            classify(Some(GuardEnd::Exited(0)), running, false),
            Next::NewLifecycleNow
        );
        assert_eq!(
            classify(Some(GuardEnd::Exited(0)), None, false),
            Next::NewLifecycleNow
        );
        // Everything else is guard death with backoff.
        for (ended, progress) in [
            (Some(GuardEnd::Exited(0)), failed),
            (Some(GuardEnd::Exited(1)), running),
            (Some(GuardEnd::Exited(101)), None),
            (Some(GuardEnd::Signalled), running),
            (None, running),
            (None, None),
        ] {
            assert_eq!(
                classify(ended, progress, false),
                Next::GuardDeathBackoff,
                "{ended:?} {progress:?}"
            );
        }
        // Raw wait statuses: exit codes and signals.
        assert_eq!(end_from_wait_status(0), GuardEnd::Exited(0));
        assert_eq!(end_from_wait_status(3 << 8), GuardEnd::Exited(3));
        assert_eq!(end_from_wait_status(9), GuardEnd::Signalled);
        assert_eq!(end_from_wait_status(15 | 0x80), GuardEnd::Signalled);
    }

    #[test]
    fn executor_custody_maps_to_the_stop_step() {
        assert_eq!(executors_step(None), StepStatus::NotTested(Seam::Executors));
        assert_eq!(executors_step(Some(Ok(true))), StepStatus::Verified);
        assert_eq!(executors_step(Some(Ok(false))), StepStatus::NotStarted);
        assert_eq!(
            executors_step(Some(Err(Error::Interrupted))),
            StepStatus::Failed
        );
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
