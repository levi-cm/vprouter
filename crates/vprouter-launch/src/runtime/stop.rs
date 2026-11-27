//! TERM stop sequence (P55 §3.7). The order is fixed:
//!
//! 1. stop latch (no new control requests are served: `Stopping`);
//! 2. guard stop: `GuardRequest::Stop`, then a bounded wait
//!    ([`super::guard::STOP_WAIT`]) for `Running{Stopping}` or guard exit;
//! 3. LocalAPI withdraw (guard-owned);
//! 4. three-scope Offline + readback (guard-owned);
//! 5. monitor stop (guard-owned);
//! 6. `Executors::finish_terminal`;
//! 7. tailscaled stop (guard-owned);
//! 8. container stop (guard-owned; the owner stops the staged container
//!    itself, bounded, when the guard stop was not verified);
//! 9. journal terminal;
//! 10. `STOPPING=1` (runit: Stopping stamp), exit 0.
//!
//! Host quarantine is **retained**: no step releases it. A step that was
//! never started in this invocation is `NotStarted` (nothing to undo); a step
//! whose producer does not exist yet is typed `NotTested(seam)`; a step that
//! ran and could not be read back is `Failed`, which makes the owner exit 1
//! so the manager's `finish` verifier runs. Steps after a failure still run:
//! every later step only narrows exposure further.
use super::Seam;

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
    /// The owner's own bounded container stop (step 8), used only when the
    /// guard stop was not verified: a dead, wedged or never-forked guard
    /// cannot stop the container it owned.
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
            (Step::Executors, Some(guard)) => guard.finish_terminal(),
            (Step::Container, _)
                if self.lifecycle_started && self.guard_stopped != Some(StepStatus::Verified) =>
            {
                match self.container.as_mut() {
                    Some(stop) => stop(),
                    None => StepStatus::NotTested(Seam::Container),
                }
            }
            _ => match step.seam() {
                Some(_) if !self.lifecycle_started => StepStatus::NotStarted,
                Some(seam) => StepStatus::NotTested(seam),
                None => StepStatus::Failed,
            },
        }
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

    #[test]
    fn the_owner_stops_the_container_only_when_the_guard_could_not() {
        use super::super::guard::{STOP_WAIT, tests::Fake};
        let container_status = |guard: Option<&mut Fake>, started: bool| {
            let mut calls = 0;
            let mut stop = || {
                calls += 1;
                StepStatus::Verified
            };
            let mut yes = || true;
            let mut notify = || true;
            let report = run(&mut Product {
                lifecycle_started: started,
                latch: &mut yes,
                guard: guard.map(|g| g as &mut dyn super::super::guard::Slot),
                guard_wait: std::time::Duration::from_millis(30),
                notify: &mut notify,
                container: Some(&mut stop),
                guard_stopped: None,
            });
            let status = report
                .steps
                .iter()
                .find(|(s, _)| *s == Step::Container)
                .map(|(_, st)| *st);
            assert!(report.host_quarantine_retained);
            (status, calls)
        };
        // Acknowledged guard stop: step 8 stays the guard's.
        let mut acked = Fake {
            stops_after: Some(1),
            ..Fake::default()
        };
        let _ = STOP_WAIT;
        assert_eq!(
            container_status(Some(&mut acked), true),
            (Some(StepStatus::NotTested(Seam::Container)), 0)
        );
        // Wedged guard: the owner's bounded stop runs exactly once.
        let mut wedged = Fake::default();
        assert_eq!(
            container_status(Some(&mut wedged), true),
            (Some(StepStatus::Verified), 1)
        );
        // No guard ever forked, lifecycle started: the owner stops it.
        assert_eq!(
            container_status(None, true),
            (Some(StepStatus::Verified), 1)
        );
        // Never started: nothing to stop, nothing is called.
        assert_eq!(
            container_status(None, false),
            (Some(StepStatus::NotStarted), 0)
        );
    }
}
