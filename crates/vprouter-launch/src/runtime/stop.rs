//! TERM stop sequence (P55 §3.7). The order is fixed:
//!
//! 1. stop latch (no new control requests are served: `Stopping`);
//! 2. guard stop: `GuardRequest::Stop`, then a bounded wait
//!    ([`super::guard::STOP_WAIT`]) for `Running{Stopping}` or guard exit;
//! 3. LocalAPI withdraw (guard-owned);
//! 4. three-scope Offline + readback (guard-owned);
//! 5. monitor stop (guard-owned);
//! 6. `Executors::finish_terminal`, driven by [`super::guard::finish`] for
//!    [`super::guard::STOP_PATH_WAIT`] (the guard's whole stop half plus
//!    terminal collection) once step 2 asked a live guard to stop;
//! 7. tailscaled stop (guard-owned);
//! 8. container stop (guard-owned only when the guard PROVED it completed
//!    its stop half, [`super::guard::stop_completed`]; otherwise the owner
//!    stops the container in its [`Custody`] itself, bounded);
//! 9. journal terminal;
//! 10. `STOPPING=1` (runit: Stopping stamp), exit 0.
//!
//! Host quarantine is **retained**: no step releases it. A step that was
//! never started in this invocation is `NotStarted` (nothing to undo); a step
//! whose producer does not exist yet is typed `NotTested(seam)`; a step that
//! ran and could not be read back is `Failed`, which makes the owner exit 1
//! so the manager's `finish` verifier runs. Steps after a failure still run:
//! every later step only narrows exposure further.
//!
//! The whole sequence is bounded by [`OWNER_STOP_BOUND`]; the manager's stop
//! timeout (systemd `TimeoutStopSec=`, runit `./finish`) must exceed it.
use super::Seam;
use super::guard::{GUARD_CONTAINER_STOP, STOP_PATH_WAIT, STOP_WAIT};
use std::time::Duration;

/// Latch, publish and notify after the bounded steps.
const STOP_TAIL: Duration = Duration::from_secs(2);
/// The owner's worst-case stop sequence (W5-F finding 3): step 2's
/// acknowledgement wait, step 6's stop-path bound and step 8's own container
/// stop (the same `STOP_GRACE`-derived budget as the guard's), plus the tail.
/// 15 + 50 + 28 + 2 = 95 s.
pub(crate) const OWNER_STOP_BOUND: Duration = Duration::from_secs(
    STOP_WAIT.as_secs() + STOP_PATH_WAIT.as_secs() + GUARD_CONTAINER_STOP.as_secs() + STOP_TAIL.as_secs(),
);
const _: () = assert!(OWNER_STOP_BOUND.as_secs() == 95);

/// The owner's custody of the container step 6b created or restarted (W5-F
/// finding 1). It is independent of supervision: it is taken when 6b
/// succeeds and ends only with a `Verified` owner stop, so a lifecycle that
/// step 7 or 8 refuses, a readiness expiry and a TERM all still stop it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Custody(bool);
impl Custody {
    /// Step 6b's result, passed through: a staged (running) container is now
    /// in custody. A refused 6b already stopped what it started (`abort`)
    /// and its record is the next 6b's to remove.
    pub(crate) fn step_6b<E>(&mut self, result: std::result::Result<(), E>) -> std::result::Result<(), E> {
        if result.is_ok() {
            self.0 = true;
        }
        result
    }
    pub(crate) const fn held(self) -> bool {
        self.0
    }
    /// The owner's bounded stop of a container in custody. Custody ends only
    /// on `Verified`; anything else is retried by the next release. Nothing
    /// in custody: `NotStarted`, and `stop` is not called.
    pub(crate) fn release(&mut self, stop: &mut dyn FnMut() -> StepStatus) -> StepStatus {
        if !self.0 {
            return StepStatus::NotStarted;
        }
        let status = stop();
        if status == StepStatus::Verified {
            self.0 = false;
        }
        status
    }
}

/// The run loop after `advance` settled (finding 1): a lifecycle that
/// settled `Blocked` with no forked guard leaves nobody to stop a 6b
/// container, so the owner stops it now, bounded. A forked guard owns its
/// container: its terminal path (D3) or the stop sequence decides. `Failed`
/// ends the loop, and the stop sequence's step 8 releases custody.
pub(crate) fn after_settle(
    custody: &mut Custody,
    blocked: bool,
    guard_forked: bool,
    stop: &mut dyn FnMut() -> StepStatus,
) -> StepStatus {
    if !blocked || guard_forked {
        return StepStatus::NotStarted;
    }
    custody.release(stop)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Step {
    Latch,
    GuardStop,
    LocalApiWithdraw,
    ScopesOffline,
    Monitor,
    Executors,
    Tailscaled,
    Container,
    JournalTerminal,
    Notify,
}
pub(crate) const SEQUENCE: [Step; 10] = [
    Step::Latch,
    Step::GuardStop,
    Step::LocalApiWithdraw,
    Step::ScopesOffline,
    Step::Monitor,
    Step::Executors,
    Step::Tailscaled,
    Step::Container,
    Step::JournalTerminal,
    Step::Notify,
];
impl Step {
    /// The seam that will one day implement this step.
    pub(crate) const fn seam(self) -> Option<Seam> {
        match self {
            Self::Latch | Self::GuardStop | Self::Notify => None,
            Self::LocalApiWithdraw => Some(Seam::LocalApiWithdraw),
            Self::ScopesOffline => Some(Seam::ScopesOffline),
            Self::Monitor => Some(Seam::Monitor),
            Self::Executors => Some(Seam::Executors),
            Self::Tailscaled => Some(Seam::Tailscaled),
            Self::Container => Some(Seam::Container),
            Self::JournalTerminal => Some(Seam::JournalTerminal),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", content = "seam", rename_all = "snake_case")]
pub(crate) enum StepStatus {
    Verified,
    NotStarted,
    NotTested(Seam),
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Report {
    pub(crate) steps: Vec<(Step, StepStatus)>,
    /// Always true: the owner never releases host quarantine on stop.
    pub(crate) host_quarantine_retained: bool,
}
impl Report {
    pub(crate) fn exit_code(&self) -> i32 {
        if self
            .steps
            .iter()
            .any(|(_, status)| *status == StepStatus::Failed)
        {
            1
        } else {
            0
        }
    }
}

/// Step implementations.
pub(crate) trait Stopper {
    fn run(&mut self, step: Step) -> StepStatus;
}

/// Run all ten steps in order, collecting a typed report.
pub(crate) fn run(stopper: &mut dyn Stopper) -> Report {
    Report {
        steps: SEQUENCE.iter().map(|&s| (s, stopper.run(s))).collect(),
        host_quarantine_retained: true,
    }
}

/// What the product owner has to stop today: the latch, the guard stop and
/// the notify are real; `Executors` is the guard slot's `finish_terminal`;
/// every other step is `NotStarted` if the lifecycle never reached it,
/// otherwise `NotTested` (no product producer).
pub(crate) struct Product<'a> {
    /// Highest lifecycle progress this invocation reached.
    pub(crate) lifecycle_started: bool,
    pub(crate) latch: &'a mut dyn FnMut() -> bool,
    /// The forked guard, if step 7 ever produced one.
    pub(crate) guard: Option<&'a mut dyn super::guard::Slot>,
    pub(crate) guard_wait: std::time::Duration,
    pub(crate) notify: &'a mut dyn FnMut() -> bool,
    /// The owner's own bounded stop (step 8) of the container in its
    /// [`Custody`]; `None` when nothing is in custody. It runs unless the
    /// guard proved it completed its stop half: a dead, signalled, failed,
    /// wedged, merely-acknowledging or never-forked guard is no proof.
    pub(crate) container: Option<&'a mut dyn FnMut() -> StepStatus>,
    /// Step 2's status, recorded by `run`; construct with `None`.
    pub(crate) guard_stopped: Option<StepStatus>,
}
impl Stopper for Product<'_> {
    fn run(&mut self, step: Step) -> StepStatus {
        let ok = |b: bool| {
            if b {
                StepStatus::Verified
            } else {
                StepStatus::Failed
            }
        };
        let guard = self
            .guard
            .as_mut()
            .map(|g| &mut **g as &mut dyn super::guard::Slot);
        match (step, guard) {
            (Step::Latch, _) => ok((self.latch)()),
            (Step::GuardStop, guard) => {
                let status = super::guard::stop(guard, self.guard_wait);
                self.guard_stopped = Some(status);
                status
            }
            (Step::Notify, _) => ok((self.notify)()),
            (Step::Executors, Some(guard)) => {
                super::guard::finish(guard, executors_bound(self.guard_stopped))
            }
            // Proof, not an acknowledgement: only a guard that completed its
            // stop half (container stop included) leaves step 8 to itself.
            (Step::Container, Some(guard)) if super::guard::stop_completed(guard) => {
                StepStatus::NotTested(Seam::Container)
            }
            (Step::Container, _) => match self.container.as_mut() {
                Some(stop) => stop(),
                None if self.lifecycle_started => StepStatus::NotTested(Seam::Container),
                None => StepStatus::NotStarted,
            },
            _ => match step.seam() {
                Some(_) if !self.lifecycle_started => StepStatus::NotStarted,
                Some(seam) => StepStatus::NotTested(seam),
                None => StepStatus::Failed,
            },
        }
    }
}

/// Step 6's bound. A guard that acknowledged `Stop` (or had already ended)
/// runs its whole stop half before its executors fire, so the stop path
/// waits [`STOP_PATH_WAIT`]; a guard that never acknowledged gets the D3
/// collection bound, [`STOP_WAIT`].
fn executors_bound(guard_stopped: Option<StepStatus>) -> Duration {
    if guard_stopped == Some(StepStatus::Verified) {
        STOP_PATH_WAIT
    } else {
        STOP_WAIT
    }
}

/// A guard slot that keeps the owner's watchdog fed while the stop sequence
/// drives it: steps 2 and 6 can take [`STOP_WAIT`] + [`STOP_PATH_WAIT`],
/// longer than the manager's 90 s watchdog. `tick` gets the slot's heartbeat
/// after every service or collection turn and applies the run loop's feed
/// gate, so a lost guard is still never fed for (the manager may then kill
/// a stop that wedges, which is the fail-closed end).
pub(crate) struct Fed<'a> {
    pub(crate) slot: &'a mut dyn super::guard::Slot,
    pub(crate) tick: &'a mut dyn FnMut(super::watchdog::Guard),
}
impl super::guard::Slot for Fed<'_> {
    fn service(&mut self) -> Option<super::super::Error> {
        let terminal = self.slot.service();
        (self.tick)(self.slot.heartbeat());
        terminal
    }
    fn progress(&self) -> Option<super::super::guard_link::GuardProgress> {
        self.slot.progress()
    }
    fn request(
        &mut self,
        request: super::super::guard_link::GuardRequest,
    ) -> std::result::Result<(), super::super::guard_link::GuardRequest> {
        self.slot.request(request)
    }
    fn heartbeat(&self) -> super::watchdog::Guard {
        self.slot.heartbeat()
    }
    fn finish_terminal(&mut self) -> StepStatus {
        let status = self.slot.finish_terminal();
        (self.tick)(self.slot.heartbeat());
        status
    }
    fn ended(&self) -> Option<super::guard::GuardEnd> {
        self.slot.ended()
    }
    #[allow(private_interfaces)]
    fn verify_leaf(
        &self,
        domains: &super::super::supervision::Domains,
        role: super::super::supervision::Role,
    ) -> std::result::Result<(), super::super::Error> {
        self.slot.verify_leaf(domains, role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_is_fixed_and_complete() {
        let mut order = Vec::new();
        struct Rec<'a>(&'a mut Vec<Step>);
        impl Stopper for Rec<'_> {
            fn run(&mut self, step: Step) -> StepStatus {
                self.0.push(step);
                StepStatus::Verified
            }
        }
        let report = run(&mut Rec(&mut order));
        assert_eq!(order, SEQUENCE);
        assert_eq!(report.exit_code(), 0);
        assert!(report.host_quarantine_retained);
        assert_eq!(SEQUENCE.first(), Some(&Step::Latch));
        assert_eq!(SEQUENCE.last(), Some(&Step::Notify));
    }

    #[test]
    fn product_types_unwired_steps_not_tested() {
        let (mut latched, mut notified) = (0, 0);
        let mut latch = || {
            latched += 1;
            true
        };
        let mut notify = || {
            notified += 1;
            true
        };
        let report = run(&mut Product {
            lifecycle_started: true,
            latch: &mut latch,
            guard: None,
            guard_wait: super::super::guard::STOP_WAIT,
            notify: &mut notify,
            container: None,
            guard_stopped: None,
        });
        assert_eq!(report.exit_code(), 0);
        for (step, status) in &report.steps {
            match step.seam() {
                None if *step == Step::GuardStop => assert_eq!(*status, StepStatus::NotStarted),
                None => assert_eq!(*status, StepStatus::Verified),
                Some(seam) => assert_eq!(*status, StepStatus::NotTested(seam)),
            }
        }
        assert_eq!((latched, notified), (1, 1));
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains(r#"{"status":"not_tested","seam":"local_api_withdraw"}"#));
        // BLOCKED before the lifecycle: nothing to stop.
        let mut yes = || true;
        let mut no = || false;
        let report = run(&mut Product {
            lifecycle_started: false,
            latch: &mut yes,
            guard: None,
            guard_wait: super::super::guard::STOP_WAIT,
            notify: &mut no,
            container: None,
            guard_stopped: None,
        });
        assert!(
            report
                .steps
                .iter()
                .filter(|(s, _)| s.seam().is_some())
                .all(|(_, st)| *st == StepStatus::NotStarted)
        );
        assert_eq!(report.exit_code(), 1, "a failed STOPPING notify exits 1");
    }

    #[test]
    fn a_failure_does_not_skip_later_steps() {
        struct FailScopes(Vec<Step>);
        impl Stopper for FailScopes {
            fn run(&mut self, step: Step) -> StepStatus {
                self.0.push(step);
                if step == Step::ScopesOffline {
                    StepStatus::Failed
                } else {
                    StepStatus::Verified
                }
            }
        }
        let mut s = FailScopes(Vec::new());
        let report = run(&mut s);
        assert_eq!(s.0, SEQUENCE);
        assert_eq!(report.exit_code(), 1);
        assert!(report.host_quarantine_retained);
    }

    #[test]
    fn guard_stop_precedes_executors_journal_and_notify() {
        use super::super::guard::{STOP_WAIT, tests::Fake};
        use std::cell::RefCell;
        let order = RefCell::new(Vec::new());
        let mut latch = || {
            order.borrow_mut().push("latch");
            true
        };
        let mut notify = || {
            order.borrow_mut().push("notify");
            true
        };
        let mut fake = Fake {
            stops_after: Some(1),
            ..Fake::default()
        };
        let report = run(&mut Product {
            lifecycle_started: true,
            latch: &mut latch,
            guard: Some(&mut fake),
            guard_wait: STOP_WAIT,
            notify: &mut notify,
            container: None,
            guard_stopped: None,
        });
        assert_eq!(report.steps[1], (Step::GuardStop, StepStatus::Verified));
        assert_eq!(
            report
                .steps
                .iter()
                .find(|(s, _)| *s == Step::Executors)
                .map(|(_, st)| *st),
            Some(StepStatus::Verified)
        );
        // Stop is sent and acknowledged before finish_terminal.
        let first = |c| fake.calls.iter().position(|x| *x == c).unwrap();
        assert!(first("request") < first("service"));
        assert!(first("service") < first("finish_terminal"));
        assert_eq!(*order.borrow(), ["latch", "notify"]);
        let position = |step| SEQUENCE.iter().position(|s| *s == step).unwrap();
        assert!(position(Step::Latch) < position(Step::GuardStop));
        assert!(position(Step::GuardStop) < position(Step::Executors));
        assert!(position(Step::Executors) < position(Step::JournalTerminal));
        assert!(position(Step::JournalTerminal) < position(Step::Notify));
        assert!(report.host_quarantine_retained);
        assert_eq!(report.exit_code(), 0);
        // A guard that never acknowledges: bounded, and the owner exits 1
        // so the manager's finish verifier runs; later steps still run.
        let mut wedged = Fake::default();
        let mut yes = || true;
        let mut notified = false;
        let mut notify = || {
            notified = true;
            true
        };
        let report = run(&mut Product {
            lifecycle_started: true,
            latch: &mut yes,
            guard: Some(&mut wedged),
            guard_wait: std::time::Duration::from_millis(30),
            notify: &mut notify,
            container: None,
            guard_stopped: None,
        });
        assert_eq!(report.steps[1], (Step::GuardStop, StepStatus::Failed));
        assert_eq!(report.exit_code(), 1);
        assert!(notified);
        assert!(wedged.calls.contains(&"finish_terminal"));
    }

    /// One stop sequence over `guard` with a container in custody; the
    /// container step's status and how often the owner's stop ran.
    fn container_step(
        guard: Option<&mut super::super::guard::tests::Fake>,
        started: bool,
        custody: &mut Custody,
    ) -> (Option<StepStatus>, usize) {
        let mut calls = 0;
        let mut stop = || {
            calls += 1;
            StepStatus::Verified
        };
        let held = custody.held();
        let mut release = || custody.release(&mut stop);
        let mut yes = || true;
        let mut notify = || true;
        let report = run(&mut Product {
            lifecycle_started: started,
            latch: &mut yes,
            guard: guard.map(|g| g as &mut dyn super::super::guard::Slot),
            guard_wait: Duration::from_millis(30),
            notify: &mut notify,
            container: if held { Some(&mut release) } else { None },
            guard_stopped: None,
        });
        assert!(report.host_quarantine_retained);
        let status = report
            .steps
            .iter()
            .find(|(s, _)| *s == Step::Container)
            .map(|(_, st)| *st);
        (status, calls)
    }
    fn held() -> Custody {
        let mut custody = Custody::default();
        assert_eq!(custody.step_6b(Ok::<(), ()>(())), Ok(()));
        custody
    }

    #[test]
    fn the_owner_stops_the_container_unless_the_guard_proved_its_stop() {
        use super::super::super::guard_link::{GuardProgress, GuardStep};
        use super::super::guard::{GuardEnd, tests::Fake};
        let stopping = GuardProgress::Running {
            step: GuardStep::Stopping,
        };
        // Acknowledged, then the stop half completed: exit 0 after
        // `Stopping`. Step 8 is the guard's; the owner stop never runs.
        let mut completed = Fake {
            stops_after: Some(1),
            then: Some((stopping, GuardEnd::Exited(0))),
            ..Fake::default()
        };
        let mut custody = held();
        assert_eq!(
            container_step(Some(&mut completed), true, &mut custody),
            (Some(StepStatus::NotTested(Seam::Container)), 0)
        );
        assert!(custody.held(), "the owner did not stop it itself");
        // A bare acknowledgement is no proof (finding 2): the guard is still
        // stopping when step 8 runs, so the owner stops the container.
        let mut acked = Fake {
            stops_after: Some(1),
            ..Fake::default()
        };
        let mut custody = held();
        assert_eq!(
            container_step(Some(&mut acked), true, &mut custody),
            (Some(StepStatus::Verified), 1)
        );
        assert!(!custody.held(), "a verified owner stop ends custody");
        // An ack, then `Failed{Stopping}` and a nonzero exit: fallback.
        let mut failed = Fake {
            stops_after: Some(1),
            then: Some((
                GuardProgress::Failed {
                    step: GuardStep::Stopping,
                },
                GuardEnd::Exited(4),
            )),
            ..Fake::default()
        };
        assert_eq!(
            container_step(Some(&mut failed), true, &mut held()),
            (Some(StepStatus::Verified), 1)
        );
        // An ack, then killed mid-stop: fallback.
        let mut killed = Fake {
            stops_after: Some(1),
            then: Some((stopping, GuardEnd::Signalled)),
            ..Fake::default()
        };
        assert_eq!(
            container_step(Some(&mut killed), true, &mut held()),
            (Some(StepStatus::Verified), 1)
        );
        // A dead guard: step 2 is still "asked" (Verified), the fallback runs.
        let mut dead = Fake {
            terminal: Some(super::super::super::Error::ChildFailed),
            ended: Some(GuardEnd::Signalled),
            ..Fake::default()
        };
        let mut calls = 0;
        let mut stop = || {
            calls += 1;
            StepStatus::Verified
        };
        let (mut yes, mut notify) = (|| true, || true);
        let report = run(&mut Product {
            lifecycle_started: true,
            latch: &mut yes,
            guard: Some(&mut dead),
            guard_wait: Duration::from_millis(30),
            notify: &mut notify,
            container: Some(&mut stop),
            guard_stopped: None,
        });
        assert_eq!(report.steps[1], (Step::GuardStop, StepStatus::Verified));
        assert_eq!(calls, 1, "a dead guard's container is the owner's");
        // A wedged guard: the owner's bounded stop runs exactly once.
        let mut wedged = Fake::default();
        assert_eq!(
            container_step(Some(&mut wedged), true, &mut held()),
            (Some(StepStatus::Verified), 1)
        );
        // No guard was ever forked, the lifecycle did start: the owner.
        assert_eq!(
            container_step(None, true, &mut held()),
            (Some(StepStatus::Verified), 1)
        );
        // A failed owner stop is reported and keeps custody.
        let mut custody = held();
        let mut failing = || StepStatus::Failed;
        assert_eq!(custody.release(&mut failing), StepStatus::Failed);
        assert!(custody.held());
        // Nothing in custody: never started, or typed when the lifecycle did.
        let mut none = Custody::default();
        assert_eq!(
            container_step(None, false, &mut none),
            (Some(StepStatus::NotStarted), 0)
        );
        assert_eq!(
            container_step(None, true, &mut none),
            (Some(StepStatus::NotTested(Seam::Container)), 0)
        );
    }

    /// The run loop's start attempt (finding 1) over the real `advance`:
    /// step 6b succeeds, step 7 refuses.
    #[derive(Default)]
    struct SixB {
        custody: Custody,
        executors: Option<super::super::status::Blocked>,
    }
    impl super::super::manager::Start for SixB {
        fn quarantine(&mut self) -> std::result::Result<(), super::super::status::Blocked> {
            Ok(())
        }
        fn replay(
            &mut self,
        ) -> std::result::Result<super::super::reconcile::Inputs, super::super::status::Blocked>
        {
            use super::super::reconcile::{Boot, Container, Inputs, Journal, Scopes};
            Ok(Inputs {
                journal: Journal::None,
                boot: Boot::Same,
                scopes: Scopes::Absent,
                container: Container::Absent,
                deadline_passed: false,
            })
        }
        fn container(
            &mut self,
            _outcome: super::super::reconcile::Outcome,
        ) -> std::result::Result<(), super::super::status::Blocked> {
            // `ProductStart::container` passes its 6b result through
            // `Custody::step_6b` the same way.
            self.custody.step_6b(Ok(()))
        }
        fn executors(&mut self) -> std::result::Result<(), super::super::status::Blocked> {
            self.executors.map_or(Ok(()), Err)
        }
        fn attest_and_notify(
            &mut self,
            _deadline: &super::super::manager::Deadline,
        ) -> std::result::Result<(), super::super::manager::NotReady> {
            Err(super::super::manager::NotReady::Unproven)
        }
    }

    #[test]
    fn a_6b_container_then_a_refused_step_7_is_stopped_at_once() {
        use super::super::admission::Verdict;
        use super::super::manager::{Deadline, Settled, advance};
        use super::super::{Seam, Unavailable};
        let deadline = Deadline::with_clock(Duration::ZERO, || Duration::ZERO);
        for refusal in [Some(Unavailable(Seam::GuardExecutors).blocked()), None] {
            // Step 7 refuses, or step 8 does: both settle Blocked after 6b.
            let mut start = SixB {
                executors: refusal,
                ..SixB::default()
            };
            let settled = advance(Verdict::Admitted, &mut start, deadline);
            assert!(matches!(settled, Settled::Blocked(_)), "{settled:?}");
            assert!(start.custody.held(), "6b took custody");
            let mut calls = 0;
            let mut stop = || {
                calls += 1;
                StepStatus::Verified
            };
            assert_eq!(
                after_settle(
                    &mut start.custody,
                    matches!(settled, Settled::Blocked(_)),
                    false,
                    &mut stop
                ),
                StepStatus::Verified
            );
            assert_eq!(calls, 1, "the run loop stops the 6b container");
            assert!(!start.custody.held(), "custody ends with the verified stop");
        }
        // A forked guard owns its container; settling anything but Blocked
        // never stops here; an empty custody never calls the stop.
        let mut never = || -> StepStatus { unreachable!("not this loop turn") };
        assert_eq!(
            after_settle(&mut held(), true, true, &mut never),
            StepStatus::NotStarted
        );
        assert_eq!(
            after_settle(&mut held(), false, false, &mut never),
            StepStatus::NotStarted
        );
        assert_eq!(
            after_settle(&mut Custody::default(), true, false, &mut never),
            StepStatus::NotStarted
        );
        // A refused 6b takes no custody (its own `abort` stopped it).
        let mut refused = Custody::default();
        assert_eq!(refused.step_6b(Err::<(), _>(4)), Err(4));
        assert!(!refused.held());
    }

    #[test]
    fn readiness_expiry_and_term_stop_the_container_in_custody() {
        use super::super::admission::Verdict;
        use super::super::manager::{Deadline, READINESS_BOUND, Readiness, Settled, advance};
        // Admitted, 6b ran, never supervised (step 7 refused), and the
        // retry still holds custody (the earlier stop failed).
        let mut start = SixB {
            executors: Some(super::super::Unavailable(Seam::GuardExecutors).blocked()),
            ..SixB::default()
        };
        let t0 = std::time::Instant::now();
        let deadline = Deadline::with_clock(Duration::ZERO, || Duration::ZERO);
        let settled = advance(Verdict::Admitted, &mut start, deadline);
        let mut readiness = Readiness::default();
        readiness.settled(Verdict::Admitted, settled, t0);
        let mut failing = || StepStatus::Failed;
        assert_eq!(
            after_settle(&mut start.custody, true, false, &mut failing),
            StepStatus::Failed
        );
        assert!(readiness.overdue(t0 + READINESS_BOUND, READINESS_BOUND));
        assert!(!matches!(settled, Settled::Supervised(_)));
        // The readiness-expiry exit (and TERM) runs the stop sequence, and
        // its step 8 stops the container although supervision never began.
        assert_eq!(
            container_step(None, false, &mut start.custody),
            (Some(StepStatus::Verified), 1)
        );
        assert!(!start.custody.held());
    }

    #[test]
    fn step_six_waits_the_stop_path_only_after_the_guard_was_asked() {
        assert_eq!(executors_bound(Some(StepStatus::Verified)), STOP_PATH_WAIT);
        for unacknowledged in [None, Some(StepStatus::Failed), Some(StepStatus::NotStarted)] {
            assert_eq!(executors_bound(unacknowledged), STOP_WAIT);
        }
        // Step 6 drives collection turns (`guard::finish`, whose bound is
        // tested in `guard`) until one settles.
        use super::super::guard::tests::Fake;
        for settled in [StepStatus::Verified, StepStatus::Failed] {
            let mut guard = Fake {
                finish: Some(settled),
                ..Fake::default()
            };
            let mut product = Product {
                lifecycle_started: true,
                latch: &mut || true,
                guard: Some(&mut guard),
                guard_wait: Duration::from_millis(30),
                notify: &mut || true,
                container: None,
                guard_stopped: Some(StepStatus::Verified),
            };
            assert_eq!(product.run(Step::Executors), settled);
            drop(product);
            assert_eq!(guard.calls, ["finish_terminal"]);
        }
    }

    #[test]
    fn the_owner_stop_bound_covers_every_bounded_step() {
        use super::super::super::kernel::docker_lifecycle::Request;
        use super::super::manager::{OWNER_STOP_GRACE, STOP_SLACK};
        let id = vprouter_linux::docker::lifecycle::ContainerId::parse(&"a".repeat(64)).unwrap();
        // Step 8's owner stop takes the same budget as the guard's own.
        let budget = Request::Stop(id, OWNER_STOP_GRACE).budget().unwrap() + STOP_SLACK;
        assert_eq!(budget, GUARD_CONTAINER_STOP);
        assert_eq!(
            OWNER_STOP_BOUND,
            STOP_WAIT + STOP_PATH_WAIT + budget + STOP_TAIL
        );
        assert_eq!(OWNER_STOP_BOUND, Duration::from_secs(95));
        // Longer than the manager watchdog: the stop feeds it (`Fed`).
        assert!(OWNER_STOP_BOUND > super::super::watchdog::WATCHDOG);
    }

    #[test]
    fn a_fed_slot_ticks_with_the_guards_heartbeat_after_every_turn() {
        use super::super::guard::{Slot, tests::Fake};
        use super::super::watchdog::Guard;
        let mut fake = Fake {
            stops_after: Some(2),
            ..Fake::default()
        };
        let mut beats = Vec::new();
        let mut tick = |heartbeat| beats.push(heartbeat);
        let mut fed = Fed {
            slot: &mut fake,
            tick: &mut tick,
        };
        assert_eq!(
            super::super::guard::stop(Some(&mut fed), STOP_WAIT),
            StepStatus::Verified
        );
        assert_eq!(fed.finish_terminal(), StepStatus::Verified);
        drop(fed);
        assert_eq!(beats, [Guard::Heartbeat(Duration::ZERO); 3]);
        assert_eq!(fake.calls, ["request", "service", "service", "finish_terminal"]);
        // A lost guard is ticked as lost: the feed gate refuses it.
        let mut lost = Fake {
            terminal: Some(super::super::super::Error::ChildFailed),
            ..Fake::default()
        };
        let mut beats = Vec::new();
        let mut tick = |heartbeat| beats.push(heartbeat);
        let _ = Fed {
            slot: &mut lost,
            tick: &mut tick,
        }
        .service();
        assert_eq!(beats, [Guard::Lost]);
        assert!(!super::super::watchdog::permit(
            Duration::ZERO,
            Guard::Lost,
            super::super::watchdog::Timing::Exact
        ));
    }
}
