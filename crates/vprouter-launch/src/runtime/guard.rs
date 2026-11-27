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

/// The guard's own container stop as `guard_lifecycle::product` derives it
/// from the frozen `STOP_GRACE`: three transport stages of `3 s + grace`,
/// plus `STOP_SLACK`; 3 * (3 + 6) + 1 = 28 s. Mirrors the private
/// `attachment::operational::running::stop::CONTAINER_STOP`.
pub(crate) const GUARD_CONTAINER_STOP: Duration = Duration::from_secs(
    3 * (3 + super::super::guard_lifecycle::product::STOP_GRACE as u64)
        + super::super::guard_lifecycle::product::STOP_SLACK.as_secs(),
);
/// The guard's whole stop half after it acknowledged `Stop`: the four
/// ladder verbs plus its container stop, 16 + 28 = 44 s.
const GUARD_STOP_HALF: Duration = Duration::from_secs(
    super::super::attachment::operational::running::stop::STOP_VERB_BUDGET.as_secs()
        + GUARD_CONTAINER_STOP.as_secs(),
);
/// After the guard ends: executor containment (the actors watch the guard's
/// pidfd), their reaps, and up to three serialized completion writes.
const STOP_PATH_SLACK: Duration = Duration::from_secs(6);
/// Stop step 6's bound once step 2 saw the guard acknowledge or end (W5-F
/// finding 3): the guard's stop half, then terminal collection. 44 + 6 = 50 s.
/// The already-terminal D3 path keeps [`STOP_WAIT`].
pub(crate) const STOP_PATH_WAIT: Duration =
    Duration::from_secs(GUARD_STOP_HALF.as_secs() + STOP_PATH_SLACK.as_secs());
const _: () = assert!(GUARD_CONTAINER_STOP.as_secs() == 28 && GUARD_STOP_HALF.as_secs() == 44);
// The stop half fits the guard's heartbeat contract, so a guard that is
// still stopping inside this bound is never declared lost for it.
const _: () = assert!(
    GUARD_STOP_HALF.as_secs()
        <= super::super::guard_lifecycle::engine::HEARTBEAT_CONTRACT.as_secs()
);
const _: () = assert!(STOP_PATH_WAIT.as_secs() == 50 && STOP_WAIT.as_secs() < STOP_PATH_WAIT.as_secs());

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
    /// Stop step 6 and D3: ONE nonblocking executor-collection turn after
    /// the guard stopped. `NotStarted` means "still collecting"; [`finish`]
    /// drives the turns and turns its bound into `Failed`. `Verified` only
    /// on durable, proven executor completion.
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

/// Whether the guard proved it COMPLETED its stop half (W5-F finding 2):
/// the engine returns Ok, so the guard exits 0, only after every stop stage
/// ran; a failed stage reports `Failed{Stopping}` and exits nonzero. An
/// acknowledgement alone, a dead or signalled guard, an unattributed end or
/// a `Failed` report is not proof, and the owner runs its own container stop.
pub(crate) fn stop_completed(slot: &dyn Slot) -> bool {
    slot.ended() == Some(GuardEnd::Exited(0))
        && slot.progress()
            == Some(GuardProgress::Running {
                step: GuardStep::Stopping,
            })
}

/// Stop step 6 and the D3 path: drive `finish_terminal` turns until it
/// settles, bounded. `NotStarted` from a turn means "still collecting"; at
/// the bound it is `Failed`.
pub(crate) fn finish(slot: &mut dyn Slot, bound: Duration) -> StepStatus {
    let end = Instant::now() + bound;
    loop {
        match slot.finish_terminal() {
            StepStatus::NotStarted if Instant::now() >= end => return StepStatus::Failed,
            StepStatus::NotStarted => std::thread::sleep(STOP_POLL),
            settled => return settled,
        }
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
        // One nonblocking turn; [`finish`] bounds the loop. The executors
        // fire when the guard ends; until the owner is terminal, service it.
        // Once terminal, collect: completions are durable and everything
        // retained is drained before the executors are judged (finding 3).
        match self.owner.collect_terminal(&mut self.journal) {
            None => {
                let _ = self.owner.service_tick(&mut self.journal);
                StepStatus::NotStarted
            }
            Some(Ok(false)) => StepStatus::NotStarted,
            Some(Ok(true)) => executors_step(self.owner.executors_status()),
            Some(Err(_)) => StepStatus::Failed,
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
        /// One `finish_terminal` turn's result; `None`: `Verified`.
        pub(crate) finish: Option<StepStatus>,
        /// How the stop half ends: the guard's last report and its reaped
        /// end, applied by the first `finish_terminal` turn (stop step 6 is
        /// when an acknowledged guard runs its stop half).
        pub(crate) then: Option<(GuardProgress, GuardEnd)>,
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
            if let Some((progress, end)) = self.then.take() {
                self.progress = Some(progress);
                self.ended = Some(end);
                self.terminal = Some(Error::ChildFailed);
            }
            self.finish.unwrap_or(StepStatus::Verified)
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

    const STOPPING: Option<GuardProgress> = Some(GuardProgress::Running {
        step: GuardStep::Stopping,
    });

    #[test]
    fn only_an_exit_zero_after_stopping_completes_the_stop_half() {
        let slot = |ended, progress| Fake {
            ended,
            progress,
            terminal: ended.map(|_| Error::ChildFailed),
            ..Fake::default()
        };
        assert!(stop_completed(&slot(Some(GuardEnd::Exited(0)), STOPPING)));
        let failed = Some(GuardProgress::Failed {
            step: GuardStep::Stopping,
        });
        let serving = Some(GuardProgress::Running {
            step: GuardStep::Serving,
        });
        for (ended, progress) in [
            // A bare acknowledgement: still stopping, nothing proven.
            (None, STOPPING),
            // Acknowledged, then `Failed{Stopping}` and a nonzero exit.
            (Some(GuardEnd::Exited(4)), failed),
            (Some(GuardEnd::Exited(0)), failed),
            // Acknowledged, then killed or exited nonzero mid-stop.
            (Some(GuardEnd::Signalled), STOPPING),
            (Some(GuardEnd::Exited(4)), STOPPING),
            // A dead guard that never acknowledged.
            (Some(GuardEnd::Exited(0)), serving),
            (Some(GuardEnd::Signalled), None),
            (None, None),
        ] {
            assert!(
                !stop_completed(&slot(ended, progress)),
                "{ended:?} {progress:?}"
            );
        }
    }

    #[test]
    fn finish_drives_turns_until_settled_and_is_bounded() {
        for settled in [
            StepStatus::Verified,
            StepStatus::Failed,
            StepStatus::NotTested(Seam::Executors),
        ] {
            let mut fake = Fake {
                finish: Some(settled),
                ..Fake::default()
            };
            assert_eq!(finish(&mut fake, STOP_WAIT), settled);
            assert_eq!(fake.calls, ["finish_terminal"]);
        }
        // Still collecting at the bound: typed failure, never a hang.
        let mut collecting = Fake {
            finish: Some(StepStatus::NotStarted),
            ..Fake::default()
        };
        let started = Instant::now();
        assert_eq!(
            finish(&mut collecting, Duration::from_millis(50)),
            StepStatus::Failed
        );
        assert!(collecting.calls.len() > 1, "turns repeat until the bound");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_stop_path_bound_is_derived_from_the_stop_half() {
        use super::super::super::guard_lifecycle::product::{STOP_GRACE, STOP_SLACK};
        assert_eq!(STOP_GRACE, 6, "frozen; never relaxed");
        assert_eq!(STOP_SLACK, Duration::from_secs(1));
        assert_eq!(GUARD_STOP_HALF, Duration::from_secs(44));
        assert_eq!(STOP_PATH_WAIT, Duration::from_secs(50));
        assert_eq!(STOP_WAIT, Duration::from_secs(15), "D3 path unchanged");
    }
}
