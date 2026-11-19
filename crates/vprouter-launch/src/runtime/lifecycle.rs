//! Lifecycle driver (start step 9).
//!
//! Order, each step strictly after the previous one succeeded:
//! 1. docker create-or-start (`Origin::ExistingAdmitted`, `RestartPolicy=no`);
//! 2. `StagingProducer`;
//! 3. the bootstrap spine to `BootstrappedOwner`;
//! 4. `PendingActivation`;
//! 5. the WP-F seam [`activate`] (`PendingActivation -> ActivatedOwner`).
//!
//! Any `Unavailable` becomes a typed BLOCKED (never a crash, never READY), and
//! host quarantine is retained throughout: the driver never releases it, and
//! the [`Driver::quarantine_retained`] readback is checked before and after
//! every step. A lost quarantine is `Failed`, not `Blocked`.
//!
//! The product steps 1–4 need the async docker client and a `LaunchSpec`
//! that the owner does not build (no tokio, no profile parsing in the owner),
//! so [`Product`] reports `Unavailable(Lifecycle)` at step 1 today.
use super::super::attachment::operational::activation::{ActivatedOwner, PendingActivation};
use super::{Seam, Unavailable};

/// WP-F seam: activate a pending owner. Returns `Err(Unavailable)` until WP-F
/// lands the product activation; the pending value is dropped, which restores
/// Offline through its own retention rules.
pub(crate) fn activate(
    pending: PendingActivation,
) -> std::result::Result<ActivatedOwner, Unavailable> {
    drop(pending);
    Err(Unavailable(Seam::Activation))
}

/// One step of the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Step {
    Container,
    Staging,
    Bootstrap,
    PendingActivation,
    Activation,
}
pub(crate) const STEPS: [Step; 5] = [
    Step::Container,
    Step::Staging,
    Step::Bootstrap,
    Step::PendingActivation,
    Step::Activation,
];

/// Where the driver stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// All steps succeeded; the owner may serve (still quarantined).
    Activated,
    /// A step is unavailable: BLOCKED with the seam's typed reason.
    Blocked { at: Step, seam: Seam },
    /// A step failed outright or quarantine readback was lost.
    Failed { at: Step },
}

/// Step implementations. Product and tests differ only here.
pub(crate) trait Driver {
    fn run(&mut self, step: Step) -> std::result::Result<(), StepError>;
    /// Read back that host quarantine is still installed.
    fn quarantine_retained(&mut self) -> bool;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepError {
    Unavailable(Unavailable),
    Failed,
}

/// Drive the steps in order; never skips, never retries within one call.
pub(crate) fn drive(driver: &mut dyn Driver) -> Outcome {
    for step in STEPS {
        if !driver.quarantine_retained() {
            return Outcome::Failed { at: step };
        }
        match driver.run(step) {
            Ok(()) => {}
            Err(StepError::Unavailable(Unavailable(seam))) => {
                return if driver.quarantine_retained() {
                    Outcome::Blocked { at: step, seam }
                } else {
                    Outcome::Failed { at: step }
                };
            }
            Err(StepError::Failed) => return Outcome::Failed { at: step },
        }
    }
    if driver.quarantine_retained() {
        Outcome::Activated
    } else {
        Outcome::Failed {
            at: Step::Activation,
        }
    }
}

/// Product driver: nothing past host quarantine is wired yet.
#[derive(Debug)]
pub(crate) struct Product<Q: FnMut() -> bool> {
    pub(crate) quarantine: Q,
}
impl<Q: FnMut() -> bool> Driver for Product<Q> {
    fn run(&mut self, step: Step) -> std::result::Result<(), StepError> {
        let _ = step;
        Err(StepError::Unavailable(Unavailable(Seam::Lifecycle)))
    }
    fn quarantine_retained(&mut self) -> bool {
        (self.quarantine)()
    }
}

#[cfg(test)]
mod tests {
    use super::super::status::Blocked;
    use super::*;
    use vprouter_core::status_document::StatusReason;

    struct Fake {
        ran: Vec<Step>,
        unavailable_at: Option<(Step, Seam)>,
        fail_at: Option<Step>,
        quarantine: bool,
        drop_quarantine_at: Option<Step>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                ran: Vec::new(),
                unavailable_at: None,
                fail_at: None,
                quarantine: true,
                drop_quarantine_at: None,
            }
        }
    }
    impl Driver for Fake {
        fn run(&mut self, step: Step) -> std::result::Result<(), StepError> {
            self.ran.push(step);
            if self.drop_quarantine_at == Some(step) {
                self.quarantine = false;
            }
            if self.fail_at == Some(step) {
                return Err(StepError::Failed);
            }
            match self.unavailable_at {
                Some((at, seam)) if at == step => Err(StepError::Unavailable(Unavailable(seam))),
                _ => Ok(()),
            }
        }
        fn quarantine_retained(&mut self) -> bool {
            self.quarantine
        }
    }

    #[test]
    fn activation_seam_unavailable_is_blocked_activation_pending() {
        let mut fake = Fake::new();
        fake.unavailable_at = Some((Step::Activation, Seam::Activation));
        let outcome = drive(&mut fake);
        assert_eq!(
            outcome,
            Outcome::Blocked {
                at: Step::Activation,
                seam: Seam::Activation
            }
        );
        assert_eq!(fake.ran, STEPS);
        assert!(fake.quarantine, "quarantine retained");
        assert_eq!(
            Unavailable(Seam::Activation).blocked().reason(),
            StatusReason::ActivationPending
        );
    }

    #[test]
    fn steps_run_in_order_and_stop_at_the_first_problem() {
        for (i, step) in STEPS.into_iter().enumerate() {
            let mut fake = Fake::new();
            fake.unavailable_at = Some((step, Seam::Lifecycle));
            assert_eq!(
                drive(&mut fake),
                Outcome::Blocked {
                    at: step,
                    seam: Seam::Lifecycle
                }
            );
            assert_eq!(fake.ran, STEPS[..=i]);
            let mut fake = Fake::new();
            fake.fail_at = Some(step);
            assert_eq!(drive(&mut fake), Outcome::Failed { at: step });
            assert_eq!(fake.ran, STEPS[..=i]);
            // Quarantine lost during a step is a failure, never BLOCKED/READY.
            let mut fake = Fake::new();
            fake.drop_quarantine_at = Some(step);
            assert!(matches!(drive(&mut fake), Outcome::Failed { .. }));
        }
        let mut fake = Fake::new();
        assert_eq!(drive(&mut fake), Outcome::Activated);
        // No quarantine at all: nothing runs.
        let mut fake = Fake::new();
        fake.quarantine = false;
        assert_eq!(
            drive(&mut fake),
            Outcome::Failed {
                at: Step::Container
            }
        );
        assert!(fake.ran.is_empty());
    }

    #[test]
    fn product_driver_blocks_at_the_container_step() {
        let mut product = Product {
            quarantine: || true,
        };
        let outcome = drive(&mut product);
        assert_eq!(
            outcome,
            Outcome::Blocked {
                at: Step::Container,
                seam: Seam::Lifecycle
            }
        );
        assert_eq!(
            Unavailable(Seam::Lifecycle).blocked(),
            Blocked::Seam(Seam::Lifecycle)
        );
        assert!(vprouter_core::secret_boundary::pristine());
    }
}
