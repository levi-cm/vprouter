//! TERM stop sequence (P55 §3.7). The order is fixed:
//!
//! 1. stop latch (no new control requests are served: `Stopping`);
//! 2. LocalAPI withdraw;
//! 3. three-scope Offline + readback;
//! 4. monitor stop;
//! 5. `Executors::finish_terminal`;
//! 6. tailscaled stop;
//! 7. container stop;
//! 8. journal terminal;
//! 9. `STOPPING=1` (runit: Stopping stamp), exit 0.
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
    LocalApiWithdraw,
    ScopesOffline,
    Monitor,
    Executors,
    Tailscaled,
    Container,
    JournalTerminal,
    Notify,
}
pub(crate) const SEQUENCE: [Step; 9] = [
    Step::Latch,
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
            Self::Latch | Self::Notify => None,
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

/// Run all nine steps in order, collecting a typed report.
pub(crate) fn run(stopper: &mut dyn Stopper) -> Report {
    Report {
        steps: SEQUENCE.iter().map(|&s| (s, stopper.run(s))).collect(),
        host_quarantine_retained: true,
    }
}

/// What the product owner has to stop today: the latch and the notify are
/// real; everything between is `NotStarted` if the lifecycle never reached
/// it, otherwise `NotTested` (no product producer).
pub(crate) struct Product<'a> {
    /// Highest lifecycle progress this invocation reached.
    pub(crate) lifecycle_started: bool,
    pub(crate) latch: &'a mut dyn FnMut() -> bool,
    pub(crate) notify: &'a mut dyn FnMut() -> bool,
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
        match step.seam() {
            None if step == Step::Latch => ok((self.latch)()),
            None => ok((self.notify)()),
            Some(_) if !self.lifecycle_started => StepStatus::NotStarted,
            Some(seam) => StepStatus::NotTested(seam),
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
            notify: &mut notify,
        });
        assert_eq!(report.exit_code(), 0);
        for (step, status) in &report.steps {
            match step.seam() {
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
            notify: &mut no,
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
}
