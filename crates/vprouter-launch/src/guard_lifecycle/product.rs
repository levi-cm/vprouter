#![forbid(unsafe_code)]
//! The product guard driver.
//!
//! Every step either runs for real or stops at the first dependency the guard
//! cannot obtain, with that dependency named as a typed [`Seam`]. Nothing is
//! stubbed into success. What runs for real today, in order:
//!
//! * **Container**: the protected public configuration is read with the same
//!   reader the owner uses, bound to the owner-supplied deployment digest and
//!   to `GuardOwner::domains().exit_id()`. The image re-verification
//!   (`image_pin::verify_local_pin`) must precede any Docker write, and it
//!   needs a `LaunchImage` that only a confined, non-tainting image query could
//!   supply; no such query exists (the in-process `DockerClient` taints the
//!   guard for life). The step therefore stops at
//!   [`Seam::ImageVerification`] BEFORE creating anything.
//! * **Stop half**: each stage acts on what this lifecycle actually holds and
//!   reports `Absent` for what it never created. A held container is stopped
//!   through the confined `kernel::docker_lifecycle` child, under a budget that
//!   fits inside the heartbeat contract.
//!
//! Staging, Bootstrap, Activation and Operation are unreachable from product
//! inputs (guard-lifecycle.md "Product reachability"), and each refuses with
//! its own seam rather than a generic failure.
use super::super::{
    Error, LaunchSpec, Result,
    audit::AuditAuthority,
    enrollment::initial::{EnrollmentContext, PendingEnrollment},
    guard_link::GuardStep,
    inventory::Registration,
    kernel::docker_lifecycle,
    owner::GuardOwner,
};
use super::engine::{
    Advance, Driver, HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, Seam, Step, StepError, StopStage,
    Stopped,
};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use vprouter_linux::docker::lifecycle::ContainerId;

/// Operator public configuration (schema 2): the owner's own `CONFIG`.
pub(crate) const CONFIG: &str = super::super::runtime::manager::CONFIG;
/// Docker stop grace. The confined verb's budget is three transport stages
/// of `3 s + grace` (`docker_lifecycle::Request::budget`), and `run` refuses
/// any deadline shorter than that budget, so the guard adds [`STOP_SLACK`].
/// Budget plus slack plus one heartbeat interval must fit inside the heartbeat
/// contract: with 6 s the verb is bounded by 27 + 1 s and 28 + 15 <= 45.
/// Docker's own default (10 s) would give 39 s and is refused by
/// `stop_container` before any fork.
pub(crate) const STOP_GRACE: u8 = 6;
/// Fixed slack between computing the deadline and `docker_lifecycle::run`
/// re-reading the boot clock; without it `end - now < budget` always refuses.
pub(crate) const STOP_SLACK: std::time::Duration = std::time::Duration::from_secs(1);

/// Public, per-exit facts this guard derived from the protected configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExitFacts {
    pub(crate) exit_id: String,
    pub(crate) gateway_image: String,
    pub(crate) state_dir: PathBuf,
}

fn hex(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

/// Bind the configuration bytes to this guard's deployment and exit. Pure, so
/// the refusals are unit-tested without a root-owned file.
pub(crate) fn exit_facts(bytes: &[u8], deployment: &[u8; 32], exit_id: &str) -> Step<ExitFacts> {
    let structured = vprouter_core::config::Configuration::parse(bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|_| StepError::Failed(Error::InvalidSpec))?;
    let config = structured.configuration();
    if vprouter_core::status_document::deployment_digest(&config.deployment_id) != hex(deployment) {
        return Err(StepError::Failed(Error::OwnershipMismatch));
    }
    let exit = config
        .exits
        .iter()
        .find(|e| e.id == exit_id)
        .ok_or(StepError::Failed(Error::AllocationMismatch))?;
    if !exit.enabled {
        // The owner never forks a guard for a disabled exit; one that is
        // disabled now was changed under the owner and must not be started.
        return Err(StepError::Failed(Error::UnsupportedConfiguration));
    }
    Ok(ExitFacts {
        exit_id: exit.id.clone(),
        gateway_image: config.gateway_image.clone(),
        state_dir: exit.state_dir.clone(),
    })
}

/// O-ladder errors that are a missing dependency rather than a failure.
/// `running.rs` refuses O1 with `LaunchUnavailable` while `PublicStructure` is
/// unlanded, and O2 with `DescriptorPolicy` when the bundle has no enrollment.
pub(crate) fn operation_error(at: GuardStep, ladder: OperationStep, error: Error) -> StepError {
    match (at, ladder, error) {
        (GuardStep::Operation, OperationStep::Prepare, Error::LaunchUnavailable) => {
            StepError::Unavailable(Seam::PublicStructure)
        }
        (GuardStep::Operation, OperationStep::Executors, Error::DescriptorPolicy) => {
            StepError::Unavailable(Seam::Enrollment)
        }
        _ => StepError::Failed(error),
    }
}
/// Mirror of `running::Step` without its lifetime-bearing owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OperationStep {
    Prepare,
    Executors,
    Daemon,
    Monitor,
}

/// Brief item 6: `OperationalBundle.authority`. Host-scope evidence comes from
/// the owner through the guard's journal channel, never from a local read.
pub(crate) fn authority(owner: &GuardOwner, spec: &LaunchSpec) -> Result<AuditAuthority> {
    Ok(AuditAuthority::Remote(owner.host_audit(spec)?))
}

/// Brief item 4 descriptor custody: the received key descriptor is registered
/// on this guard's OWN registration for exactly the duration of `start` (the
/// role spawner's `inventory::verify` refuses any unregistered descriptor),
/// and that registration is dropped as soon as `start` returns, whatever it
/// returned. `start` consumes the key; the guard never reads it.
pub(crate) fn start_enrollment<'a>(
    key: OwnedFd,
    exit: &str,
    context: EnrollmentContext<'a>,
) -> Result<PendingEnrollment<'a>> {
    let registration = Registration::owned(&[key.as_fd()])?;
    let started = PendingEnrollment::start(key, exit, context);
    drop(registration);
    started
}

pub(crate) struct Product {
    deployment: [u8; 32],
    exit_id: String,
    config: PathBuf,
    exit: Option<ExitFacts>,
    /// A container this lifecycle created or adopted. Never set from a name,
    /// a label or any other inferred identity.
    container: Option<ContainerId>,
}
impl Product {
    pub(crate) fn new(deployment: [u8; 32], exit_id: &str) -> Self {
        Self {
            deployment,
            exit_id: exit_id.to_owned(),
            config: PathBuf::from(CONFIG),
            exit: None,
            container: None,
        }
    }
    /// Lab only: a configuration path the lab wrote (root-owned, under
    /// `/run/vprouter-v2-test-<nonce>/`) and, optionally, a container the lab
    /// itself created and labelled `vprouter.test=<nonce>`.
    #[cfg(test)]
    pub(crate) fn lab(
        deployment: [u8; 32],
        exit_id: &str,
        config: PathBuf,
        container: Option<ContainerId>,
    ) -> Self {
        let mut product = Self::new(deployment, exit_id);
        product.config = config;
        product.container = container;
        product
    }
    fn container(&mut self) -> Step<Advance> {
        let bytes = vprouter_linux::storage::read(
            Path::new(&self.config),
            vprouter_linux::storage::Kind::PublicFile,
            vprouter_core::config::MAX_PUBLIC_CONFIGURATION_BYTES,
        )
        .map_err(|_| StepError::Unavailable(Seam::Configuration))?;
        self.exit = Some(exit_facts(&bytes, &self.deployment, &self.exit_id)?);
        // Pin first, then Docker: no write verb runs over an image this guard
        // has not re-verified in this lifecycle.
        Err(StepError::Unavailable(Seam::ImageVerification))
    }
    fn stop_container(&mut self) -> Step<Stopped> {
        let Some(id) = self.container.as_ref() else {
            return Ok(Stopped::Absent);
        };
        let request = docker_lifecycle::Request::Stop(id.clone(), STOP_GRACE);
        let budget = request.budget()?;
        // The engine beats immediately before each stop stage; the verb must
        // complete before the following beat would be late.
        let bound = budget + STOP_SLACK;
        if bound + HEARTBEAT_INTERVAL > HEARTBEAT_CONTRACT {
            return Err(StepError::Failed(Error::Deadline));
        }
        let end = vprouter_core::health::boot_seconds() + bound.as_secs_f64();
        let outcome = docker_lifecycle::run(&request, end)?;
        if outcome.container.is_some() {
            return Err(StepError::Failed(Error::ContainerMismatch));
        }
        self.container = None;
        Ok(Stopped::Done)
    }
}
impl Driver for Product {
    fn step(&mut self, step: GuardStep) -> Step<Advance> {
        match step {
            GuardStep::Container => self.container(),
            GuardStep::Staging | GuardStep::Bootstrap => {
                Err(StepError::Unavailable(Seam::OwnerCustody))
            }
            GuardStep::Activation => Err(StepError::Unavailable(Seam::Custody)),
            // No preserved identity can be loaded without the staged spec, and
            // no initial enrollment can run without a LocalAPI.
            GuardStep::Operation => Err(StepError::Unavailable(Seam::Enrollment)),
            GuardStep::Serving | GuardStep::Stopping => Err(StepError::Failed(Error::Interrupted)),
        }
    }
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> Step<()> {
        if exit != self.exit_id {
            drop(key);
            return Err(StepError::Failed(Error::OwnershipMismatch));
        }
        // `EnrollmentContext` needs a connected, peer-checked tailscaled
        // LocalAPI stream and the DATA namespace. Neither exists before O3,
        // and O2 refuses to install executors without the enrollment, so the
        // product cannot reach `start_enrollment` (guard-lifecycle.md).
        drop(key);
        Err(StepError::Unavailable(Seam::Enrollment))
    }
    fn serve(&mut self) -> Step<()> {
        Err(StepError::Failed(Error::Interrupted))
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        match stage {
            StopStage::ContainerStop => self.stop_container(),
            // No LocalAPI advertisement, no scopes, no monitor and no daemon
            // exist in a lifecycle that stopped before Bootstrap.
            StopStage::LocalApiWithdraw
            | StopStage::ScopesOffline
            | StopStage::MonitorStop
            | StopStage::DaemonStop => Ok(Stopped::Absent),
        }
    }
}
