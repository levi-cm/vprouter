#![forbid(unsafe_code)]
//! The guard lifecycle engine: one fixed order of steps, each announced with
//! `Running{step}` BEFORE it runs, and one typed outcome per step.
//!
//! The engine owns ordering, reporting, request servicing and the heartbeat;
//! the [`Driver`] owns every resource. Product and tests differ only in the
//! driver, the [`Heart`] and the [`Clock`], so the properties the unit tests
//! prove (order, BLOCKED mapping, enrollment routing, stop order, cadence) are
//! the properties of the product loop.
//!
//! Fail-closed rules, enforced here and not by the driver:
//!
//! * a step that reports `Unavailable` is BLOCKED with a typed reason and the
//!   engine PARKS: it never skips forward, never retries a missing dependency
//!   by itself, and keeps servicing the heartbeat and the owner's requests;
//! * the only way out of a park is the request that resolves it
//!   (`Enroll` for `EnrollmentRequired`) or `Stop`. While parked the driver
//!   still gets one bounded [`Driver::park`] turn per tick, so a parked
//!   continuation (an `Unenrolled` daemon) keeps being serviced;
//! * [`Advance::Restart`] (a durable change, e.g. a fresh enrollment, that
//!   only a fresh lifecycle may act on) runs the stop half and returns
//!   `Ok(())`: guard exit 0 without an owner `Stop` (integrator decision D3);
//! * `Failed` is reported and returned; the driver's own `Drop` retains
//!   custody (Offline, quarantine kept). Nothing here releases anything;
//! * `Stop` runs the stop half in one fixed order and stops at the first
//!   stage that fails, so a later stage never runs over an unverified Offline.
use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep, OwnerLink};
use super::super::{Error, Result};
use std::os::fd::OwnedFd;
use std::time::Duration;
use vprouter_core::status_document::StatusReason;

/// The owner's heartbeat contract (P55 §2.2, `owner.rs` `Operation::Progress`).
/// A guard that goes this long without a beat is declared lost by the owner.
pub(crate) const HEARTBEAT_CONTRACT: Duration = Duration::from_secs(45);
/// The guard beats three times per contract window, so two consecutive lost
/// or late beats still leave the owner inside its contract.
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Request-servicing tick. A bounded sleep, never a busy spin.
pub(crate) const TICK: Duration = Duration::from_millis(250);
/// `OperationalExit::step` cadence: the WP-F provider cadence (operational.md).
pub(crate) const SERVE_INTERVAL: Duration = Duration::from_secs(5);

const _: () = assert!(HEARTBEAT_INTERVAL.as_millis() * 3 <= HEARTBEAT_CONTRACT.as_millis());
const _: () = assert!(TICK.as_millis() * 4 <= SERVE_INTERVAL.as_millis());

/// The chain steps, in the only order the engine runs them.
pub(crate) const CHAIN: [GuardStep; 5] = [
    GuardStep::Container,
    GuardStep::Staging,
    GuardStep::Bootstrap,
    GuardStep::Activation,
    GuardStep::Operation,
];

/// A dependency that is not available to the guard. Every variant has exactly
/// one public status reason ([`Seam::reason`]); there is no catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seam {
    /// The protected public configuration is absent or unreadable.
    Configuration,
    /// `image_pin::verify_local_pin` needs a `LaunchImage` that only a
    /// confined, non-tainting image query can supply, and none exists.
    ImageVerification,
    /// A container may already exist and cannot be adopted unambiguously.
    ContainerAdoption,
    /// Host admission refused the host firewall (iptables-legacy).
    HostAdmission,
    /// The custody chain's entry (`PendingValidation::initial`) needs the
    /// owner's `OwnerDomain`, protected profiles and staging, none of which
    /// cross the owner/guard seam.
    OwnerCustody,
    /// No `activation::Custody` can be built from the retained chain.
    Custody,
    /// O1: `audit.rs` `PublicStructure::{pin, verify, health}` (WP-N).
    PublicStructure,
    /// No `AuthorizedEnrollment`: neither a preserved identity nor a key.
    Enrollment,
    /// O2: expiry executors not registered.
    Supervision,
}
impl Seam {
    pub(crate) const ALL: [Seam; 9] = [
        Seam::Configuration,
        Seam::ImageVerification,
        Seam::ContainerAdoption,
        Seam::HostAdmission,
        Seam::OwnerCustody,
        Seam::Custody,
        Seam::PublicStructure,
        Seam::Enrollment,
        Seam::Supervision,
    ];
    /// The public reason for this seam.
    ///
    /// `PublicStructure` maps to `provider_unverified`, not
    /// `activation_pending`: when O1 runs, A1-A6 have completed and the
    /// activation result is durable, so "activation pending" would be a false
    /// claim. What is unverified is the provider's public WireGuard structure,
    /// which is exactly what `PublicStructure` pins.
    pub(crate) const fn reason(self) -> StatusReason {
        match self {
            Seam::Configuration | Seam::OwnerCustody => StatusReason::GuardUnavailable,
            Seam::ImageVerification => StatusReason::ImagePinMismatch,
            Seam::ContainerAdoption => StatusReason::AmbiguousResources,
            Seam::HostAdmission => StatusReason::HostFirewallLegacyUnsupported,
            Seam::Custody => StatusReason::ActivationPending,
            Seam::PublicStructure => StatusReason::ProviderUnverified,
            Seam::Enrollment => StatusReason::EnrollmentRequired,
            Seam::Supervision => StatusReason::SupervisionUnverified,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepError {
    Unavailable(Seam),
    Failed(Error),
}
impl From<Error> for StepError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
pub(crate) type Step<T> = std::result::Result<T, StepError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Advance {
    Done,
    /// Still in flight (a continuation handle returned `None`); poll again on
    /// the next tick.
    Pending,
    /// This lifecycle made a durable change it must not act on itself (D2/D3:
    /// an enrollment document written while the ladder was parked). The
    /// engine runs the complete stop half and returns `Ok(())`, so the owner
    /// sees exit 0 without a `Stop` and starts a fresh lifecycle.
    Restart,
}

/// The guard stop half, in its only order (brief WP-M item 5; P55 §2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopStage {
    LocalApiWithdraw,
    ScopesOffline,
    MonitorStop,
    DaemonStop,
    ContainerStop,
}
pub(crate) const STOP_ORDER: [StopStage; 5] = [
    StopStage::LocalApiWithdraw,
    StopStage::ScopesOffline,
    StopStage::MonitorStop,
    StopStage::DaemonStop,
    StopStage::ContainerStop,
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stopped {
    Done,
    /// The resource was never created in this lifecycle; nothing to stop.
    Absent,
}

pub(crate) trait Driver {
    /// Run (or poll) one chain step.
    fn step(&mut self, step: GuardStep) -> Step<Advance>;
    /// Start an enrollment with the owner-received key descriptor. The key is
    /// moved in and never read by the guard.
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> Step<()>;
    /// One bounded, nonblocking turn while the engine is parked. `Ok` keeps
    /// the park; `Unavailable` re-parks on that seam; `Failed` fails the
    /// parked step.
    fn park(&mut self) -> Step<()>;
    /// One `OperationalExit::step` plus its publication.
    fn serve(&mut self) -> Step<()>;
    fn stop(&mut self, stage: StopStage) -> Step<Stopped>;
}
pub(crate) trait Heart {
    fn beat(&self) -> Result<()>;
}
pub(crate) trait Clock {
    /// Boot-clock seconds.
    fn now(&self) -> f64;
    fn sleep(&self, duration: Duration);
}

/// Where the engine is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Chain(usize),
    /// BLOCKED at `step`; only `resolves` (or Stop) leaves this state.
    Parked {
        step: usize,
        seam: Seam,
    },
    Serving,
}

pub(crate) struct Engine<'a> {
    link: &'a dyn OwnerLink,
    heart: &'a dyn Heart,
    clock: &'a dyn Clock,
    last_beat: f64,
    last_serve: Option<f64>,
    /// The current park was entered from `Serving`, not from a chain step.
    serving_park: bool,
}
enum Exit {
    Continue,
    Stop,
}

impl<'a> Engine<'a> {
    pub(crate) fn new(link: &'a dyn OwnerLink, heart: &'a dyn Heart, clock: &'a dyn Clock) -> Self {
        Self {
            link,
            heart,
            clock,
            last_beat: f64::NEG_INFINITY,
            last_serve: None,
            serving_park: false,
        }
    }
    fn beat_if_due(&mut self) -> Result<()> {
        let now = self.clock.now();
        if !now.is_finite() {
            return Err(Error::Deadline);
        }
        if now - self.last_beat >= HEARTBEAT_INTERVAL.as_secs_f64() {
            self.heart.beat()?;
            self.last_beat = now;
        }
        Ok(())
    }
    fn beat_now(&mut self) -> Result<()> {
        let now = self.clock.now();
        if !now.is_finite() {
            return Err(Error::Deadline);
        }
        self.heart.beat()?;
        self.last_beat = now;
        Ok(())
    }
    /// Heartbeat, then at most one owner request. `Exit::Stop` once a stop has
    /// been fully handled (the caller returns immediately).
    fn service(&mut self, driver: &mut dyn Driver, state: &mut State) -> Result<Exit> {
        self.beat_if_due()?;
        match self.link.next_request()? {
            None => Ok(Exit::Continue),
            Some(GuardRequest::Stop) => {
                self.stop(driver)?;
                Ok(Exit::Stop)
            }
            Some(GuardRequest::Enroll { exit, key }) => {
                self.enroll(driver, state, &exit, key)?;
                Ok(Exit::Continue)
            }
        }
    }
    /// Enrollment routing. Only a park on `Seam::Enrollment` is resolved by
    /// an `Enroll`; elsewhere the request is still handed to the driver (which
    /// owns the single-enrollment slot and refuses what it cannot run), but a
    /// refusal there does not change the lifecycle's published progress.
    fn enroll(
        &mut self,
        driver: &mut dyn Driver,
        state: &mut State,
        exit: &str,
        key: OwnedFd,
    ) -> Result<()> {
        let result = driver.enroll(exit, key);
        let State::Parked {
            step,
            seam: Seam::Enrollment,
        } = *state
        else {
            return Ok(());
        };
        match result {
            // Resume the parked step. `run` announces `Running{step}` from its
            // single announce point (the park reset it), so it is not
            // reported here as well.
            Ok(()) => {
                *state = State::Chain(step);
                self.serving_park = false;
                Ok(())
            }
            Err(StepError::Unavailable(seam)) => self.link.report(GuardProgress::Blocked {
                step: CHAIN[step],
                reason: seam.reason(),
            }),
            // The exit is still not enrolled; a failed role is not a failed
            // guard, and the key is gone either way (the driver consumed it).
            Err(StepError::Failed(_)) => self.link.report(GuardProgress::Blocked {
                step: CHAIN[step],
                reason: StatusReason::EnrollmentRequired,
            }),
        }
    }
    fn stop(&mut self, driver: &mut dyn Driver) -> Result<()> {
        self.link.report(GuardProgress::Running {
            step: GuardStep::Stopping,
        })?;
        for stage in STOP_ORDER {
            // Forced, not "if due": a stage may block for its whole budget
            // (a Docker stop), and the drivers size that budget against a
            // beat taken immediately before it.
            self.beat_now()?;
            if let Err(error) = driver.stop(stage) {
                self.link.report(GuardProgress::Failed {
                    step: GuardStep::Stopping,
                })?;
                return Err(match error {
                    StepError::Failed(e) => e,
                    StepError::Unavailable(_) => Error::LaunchUnavailable,
                });
            }
        }
        Ok(())
    }

    /// Drive the lifecycle to a stop. `Ok(())` only after a complete stop
    /// half; every other exit is an error after a `Failed` report.
    pub(crate) fn run(&mut self, driver: &mut dyn Driver) -> Result<()> {
        let mut state = State::Chain(0);
        let mut announced: Option<usize> = None;
        loop {
            if let Exit::Stop = self.service(driver, &mut state)? {
                return Ok(());
            }
            match state {
                State::Chain(index) => {
                    let step = CHAIN[index];
                    if announced != Some(index) {
                        self.link.report(GuardProgress::Running { step })?;
                        announced = Some(index);
                    }
                    match driver.step(step) {
                        Ok(Advance::Restart) => {
                            self.stop(driver)?;
                            return Ok(());
                        }
                        Ok(Advance::Done) if index + 1 == CHAIN.len() => {
                            self.link.report(GuardProgress::Running {
                                step: GuardStep::Serving,
                            })?;
                            state = State::Serving;
                            continue;
                        }
                        Ok(Advance::Done) => {
                            state = State::Chain(index + 1);
                            continue;
                        }
                        Ok(Advance::Pending) => {}
                        Err(StepError::Unavailable(seam)) => {
                            self.link.report(GuardProgress::Blocked {
                                step,
                                reason: seam.reason(),
                            })?;
                            state = State::Parked { step: index, seam };
                            // Re-announce after the park is resolved.
                            announced = None;
                        }
                        Err(StepError::Failed(error)) => {
                            self.link.report(GuardProgress::Failed { step })?;
                            return Err(error);
                        }
                    }
                }
                State::Parked { step, seam } => {
                    let at = if self.serving_park {
                        GuardStep::Serving
                    } else {
                        CHAIN[step]
                    };
                    match driver.park() {
                        Ok(()) => {}
                        Err(StepError::Unavailable(next)) if next == seam => {}
                        Err(StepError::Unavailable(next)) => {
                            self.link.report(GuardProgress::Blocked {
                                step: at,
                                reason: next.reason(),
                            })?;
                            state = State::Parked { step, seam: next };
                        }
                        Err(StepError::Failed(error)) => {
                            self.link.report(GuardProgress::Failed { step: at })?;
                            return Err(error);
                        }
                    }
                }
                State::Serving => {
                    let now = self.clock.now();
                    let due = self
                        .last_serve
                        .is_none_or(|at| now - at >= SERVE_INTERVAL.as_secs_f64());
                    if due {
                        self.last_serve = Some(now);
                        match driver.serve() {
                            Ok(()) => {}
                            Err(StepError::Unavailable(seam)) => {
                                self.link.report(GuardProgress::Blocked {
                                    step: GuardStep::Serving,
                                    reason: seam.reason(),
                                })?;
                                state = State::Parked {
                                    step: CHAIN.len() - 1,
                                    seam,
                                };
                                self.serving_park = true;
                                announced = None;
                            }
                            Err(StepError::Failed(error)) => {
                                self.link.report(GuardProgress::Failed {
                                    step: GuardStep::Serving,
                                })?;
                                return Err(error);
                            }
                        }
                    }
                }
            }
            self.clock.sleep(TICK);
        }
    }
}
