#![forbid(unsafe_code)]
//! The product guard driver (WP-Q "guard chain").
//!
//! Every step either runs for real or stops at the first dependency the guard
//! cannot obtain, with that dependency named as a typed [`Seam`]. Nothing is
//! stubbed into success. Per step:
//!
//! * **Container** (D1): the owner stages the container and the spec; the
//!   guard creates nothing. [`Owner::launch_spec`] (`GuardOwner::launch_spec`)
//!   → `spec.validate()` → `JournalClient::binds` → same exit → the protected
//!   public configuration bound to the deployment digest, the spec's image and
//!   state directory. The spec's `container_id` is the ONLY container the stop
//!   half will ever stop. `LaunchUnavailable` → [`Seam::OwnerCustody`].
//! * **Staging**: the owner-verified [`StagingEvidence`] for that spec
//!   ([`Owner::staging`]), then `spec.bind_staging`. The container/process
//!   identity checks (`Admission::inspect_evidence`'s order) need Docker
//!   inspects, and the in-process `DockerClient` taints the guard for life
//!   (`vprouter_linux::docker` marks ingress), after which no confined role
//!   can be forked: they are the owner's confined inspection's job.
//! * **Bootstrap / Activation**: the custody chain, through a [`Chain`]. The
//!   product chain is `chain::ProductChain` (W4-C): Bootstrap runs the
//!   guard-side spine and holds the store lock, then is BLOCKED on the owner
//!   inputs guard-lifecycle.md lists ("W4-C requests"). [`OwnerChain`] stays
//!   for the unit tests and the lab.
//! * **Operation**: [`Chain::operation`] builds the `OperationalBundle` with
//!   `authority = AuditAuthority::Remote(owner.host_audit(spec)?)` and returns
//!   the O-ladder as a [`Ladder`]; each tick polls it. While it is parked at
//!   `enrollment_required` it is RETAINED and [`Ladder::service_parked`] runs
//!   on every engine tick ([`Driver::park`]).
//! * **Enrollment** (D2): an `Enroll` while parked builds the
//!   [`EnrollmentContext`] from the spec, the reviewed bundle, the parked
//!   ladder's `UnenrolledDaemon` (LocalAPI, `Placement::DataNamespace`) and the
//!   reviewed role image (`ReviewedBundle::enroll_image`, never a caller
//!   digest), then `start_enrollment` → poll → durable `Document` →
//!   [`Advance::Restart`]: the stop half and exit 0 (D3).
//! * **Serving**: `OperationalExit::step` plus `publisher_poll` per serve.
//! * **Stop half**: each stage acts on what this lifecycle holds (the ladder,
//!   the chain, the spec-named container) and reports `Absent` otherwise.
//!   Quarantine is never removed.
use super::super::{
    Error, LaunchSpec, Result, StagingEvidence,
    attachment::operational::running::{
        OperationalBundle, OperationalExit, PendingOperation, Step as LadderStep, UnenrolledDaemon,
    },
    audit::AuditAuthority,
    enrollment::initial::{
        self, BindingTemplate, EnrollmentContext, KeyCustody, PendingEnrollment, Placement,
    },
    guard_link::GuardStep,
    inventory::Registration,
    kernel::docker_lifecycle,
    owner::GuardOwner,
    programs::{ReviewedBundle, Role},
};
use super::engine::{
    Advance, Driver, HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, Seam, Step, StepError, StopStage,
    Stopped,
};
use std::cell::OnceCell;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use vprouter_core::health::Binding;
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
/// The enrollment role's own window (`enrollment_role` bounds it to 300 s).
/// The role runs asynchronously; the guard polls it once per tick and keeps
/// beating, so this window is not a heartbeat bound.
pub(crate) const ENROLL_WINDOW: f64 = 120.;
const _: () = assert!(
    ENROLL_WINDOW >= 1. && ENROLL_WINDOW <= super::super::kernel::enrollment_role::MAX_WINDOW
);

/// Public, per-exit facts this guard derived from the protected configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExitFacts {
    pub(crate) exit_id: String,
    pub(crate) gateway_image: String,
    pub(crate) state_dir: PathBuf,
    /// `config::Exit::enrollment_key_file`: enrolled with
    /// `KeyCustody::Configured`, deleted once the identity is durable.
    pub(crate) enrollment_key_file: Option<PathBuf>,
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
        enrollment_key_file: exit.enrollment_key_file.clone(),
    })
}

/// Bind an owner-staged spec to this guard and to its configuration facts.
/// Pure, so every refusal is unit-tested.
pub(crate) fn bind_spec(spec: &LaunchSpec, exit_id: &str, facts: &ExitFacts) -> Step<ContainerId> {
    spec.validate()?;
    if spec.exit.exit_id != exit_id || facts.exit_id != exit_id {
        return Err(StepError::Failed(Error::OwnershipMismatch));
    }
    if spec.exit.state_dir != facts.state_dir {
        return Err(StepError::Failed(Error::AllocationMismatch));
    }
    if spec.image_ref != facts.gateway_image {
        return Err(StepError::Failed(Error::ImageMismatch));
    }
    ContainerId::parse(&spec.container_id).map_err(|_| StepError::Failed(Error::InvalidSpec))
}

/// O-ladder errors that are a missing dependency rather than a failure, under
/// WP-R's frozen semantics (`running.rs`): O1 refuses with `LaunchUnavailable`
/// while `PublicStructure` is unlanded; O2 refuses with `DescriptorPolicy`
/// while the exit has no enrollment, and the ladder is then parked (it keeps
/// returning that error, `unenrolled()` names its `Unenrolled` daemon, and the
/// caller must retain it).
pub(crate) fn operation_error(at: GuardStep, ladder: OperationStep, error: Error) -> StepError {
    match (at, ladder, error) {
        (GuardStep::Operation, OperationStep::Prepare, Error::LaunchUnavailable) => {
            StepError::Unavailable(Seam::PublicStructure)
        }
        // WP-R's Unenrolled park (D2): every poll from the park refuses with
        // `DescriptorPolicy` without latching; the ladder is retained.
        (GuardStep::Operation, OperationStep::Parked, Error::DescriptorPolicy) => {
            StepError::Unavailable(Seam::Enrollment)
        }
        // Pre-D2 refusal of O2 without an enrollment. Unreachable on the
        // product path now (O2 continues to O3 and parks); kept fail-closed.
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
    Parked,
    Monitor,
    Serve,
}
impl From<LadderStep> for OperationStep {
    fn from(step: LadderStep) -> Self {
        match step {
            LadderStep::Prepare => Self::Prepare,
            LadderStep::Executors => Self::Executors,
            LadderStep::Daemon => Self::Daemon,
            LadderStep::Parked => Self::Parked,
            LadderStep::Monitor => Self::Monitor,
            LadderStep::Serve => Self::Serve,
        }
    }
}

/// `OperationalBundle.authority`. Host-scope evidence comes from the owner
/// through the guard's journal channel, never from a local read.
pub(crate) fn authority(owner: &GuardOwner, spec: &LaunchSpec) -> Result<AuditAuthority> {
    Ok(AuditAuthority::Remote(owner.host_audit(spec)?))
}

/// Descriptor custody: the received key descriptor is registered on this
/// guard's OWN registration for exactly the duration of `start` (the role
/// spawner's `inventory::verify` refuses any unregistered descriptor), and
/// that registration is dropped as soon as `start` returns, whatever it
/// returned. `start` consumes the key; the guard never reads it.
pub(crate) fn start_enrollment<'a>(
    key: OwnedFd,
    exit: &str,
    context: EnrollmentContext<'a, '_>,
) -> Result<PendingEnrollment<'a>> {
    let registration = Registration::owned(&[key.as_fd()])?;
    let started = PendingEnrollment::start(key, exit, context);
    drop(registration);
    started
}

// ---------------------------------------------------------------------------
// Seams the driver is written against.

/// The owner-side facts the guard reads. [`GuardOwner`] is the product
/// implementation; the unit tests and the lab supply their own.
pub(crate) trait Owner {
    /// FROZEN `GuardOwner::launch_spec` (D1/D4).
    fn launch_spec(&self) -> Result<LaunchSpec>;
    /// `JournalClient::binds`: the spec names this guard's exit and allocation.
    fn binds(&self, spec: &LaunchSpec) -> Result<()>;
    /// The owner-verified staging evidence for `spec`: FROZEN
    /// `GuardOwner::staging` (wave-4 D7). The caller binds it with
    /// `LaunchSpec::bind_staging`; `LaunchUnavailable` maps to
    /// `Seam::OwnerCustody`.
    fn staging(&self, spec: &LaunchSpec) -> Result<StagingEvidence>;
    /// `AuditAuthority::Remote(owner.host_audit(spec)?)`.
    fn authority(&self, spec: &LaunchSpec) -> Result<AuditAuthority>;
}
impl Owner for GuardOwner {
    fn launch_spec(&self) -> Result<LaunchSpec> {
        GuardOwner::launch_spec(self)
    }
    fn binds(&self, spec: &LaunchSpec) -> Result<()> {
        self.journal().binds(spec)
    }
    fn staging(&self, spec: &LaunchSpec) -> Result<StagingEvidence> {
        // WP-Q request P1, frozen by the integrator (wave-4 D7). Not
        // `JournalClient::inspect`: before the spine the owner has no
        // inspection policy, refuses, and the refusal kills the guard link.
        GuardOwner::staging(self, spec)
    }
    fn authority(&self, spec: &LaunchSpec) -> Result<AuditAuthority> {
        authority(self, spec)
    }
}

/// The reviewed enrollment role image: a descriptor plus the digest and size
/// the reviewed bundle names for it.
pub(crate) struct EnrollImage {
    pub(crate) fd: Box<dyn AsFd>,
    pub(crate) sha256: String,
    pub(crate) bytes: u64,
}
struct ProgramFd(super::super::programs::Program);
impl AsFd for ProgramFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.fd()
    }
}
/// The image identity comes from `ReviewedBundle::enroll_image` and nowhere
/// else; the descriptor is opened beneath the admitted container root and
/// verified against that same entry. The shipped `programs-*.json` carry no
/// `worker_enroll`, so today this refuses with `ExecutableMismatch` BEFORE any
/// root is needed.
pub(crate) fn reviewed_enroll_image(
    bundle: &ReviewedBundle,
    root: Option<BorrowedFd<'_>>,
) -> Result<EnrollImage> {
    let (sha256, bytes) = bundle.enroll_image()?;
    let program = bundle.open(root.ok_or(Error::LaunchUnavailable)?, Role::WorkerEnroll)?;
    program.revalidate(bundle)?;
    Ok(EnrollImage {
        fd: Box::new(ProgramFd(program)),
        sha256: sha256.to_owned(),
        bytes,
    })
}

/// The custody chain after Staging. Each method is one engine step (or
/// poll) and owns the continuation handles it creates; their `Drop`s retain
/// custody.
pub(crate) trait Chain<'g> {
    /// Bootstrap: spine entry → `PendingBootstrap` → `BootstrappedOwner`.
    fn bootstrap(&mut self, spec: &'g LaunchSpec, staging: &StagingEvidence) -> Step<Advance>;
    /// Activation: `PendingActivation::new(slot, RetainedCustody)` polled
    /// through A6 (the fresh three-scope Bootstrap, under the journal cap).
    fn activation(&mut self) -> Step<Advance>;
    /// Build the `OperationalBundle` (with `authority`) and start the ladder.
    fn operation(
        &mut self,
        spec: &'g LaunchSpec,
        bundle: &'g ReviewedBundle,
        authority: AuditAuthority,
    ) -> Step<Box<dyn Ladder + 'g>>;
    /// The reviewed enrollment image (see [`reviewed_enroll_image`]).
    fn enroll_image(&self, bundle: &ReviewedBundle) -> Result<EnrollImage>;
    /// Stop stages over custody the chain holds before a ladder exists.
    fn stop(&mut self, stage: StopStage) -> Step<Stopped>;
}

/// The frozen O-ladder surface the guard drives (`running.rs`).
pub(crate) trait Ladder {
    /// `PendingOperation::poll`; `Ok(true)` once `OperationalExit` is held.
    fn poll(&mut self) -> Result<bool>;
    /// The ladder step that runs next.
    fn at(&self) -> Result<OperationStep>;
    /// FROZEN `PendingOperation::unenrolled`.
    fn unenrolled(&self) -> Option<UnenrolledDaemon<'_>>;
    /// FROZEN `PendingOperation::service_parked`.
    fn service_parked(&mut self) -> Result<()>;
    /// The binding the ladder runs under (the enrollment template).
    fn binding(&self) -> &Binding;
    /// `OperationalExit::step`, then one `publisher_poll`.
    fn serve(&mut self) -> Result<()>;
    /// One stop stage. `Absent` for what this ladder never created.
    fn stop(&mut self, stage: StopStage) -> Step<Stopped>;
}

/// The enrollment in flight.
pub(crate) trait Enrolling {
    /// `PendingEnrollment::poll`: `Ok(true)` once the document is durable
    /// (written, fsynced, renamed, read back, configured key removed).
    fn poll(&mut self) -> Result<bool>;
}
impl Enrolling for PendingEnrollment<'_> {
    fn poll(&mut self) -> Result<bool> {
        Ok(PendingEnrollment::poll(self)?.is_some())
    }
}
/// How an enrollment is started; the product uses [`start_enrollment`].
pub(crate) type Starter<'g> =
    for<'f> fn(OwnedFd, &str, EnrollmentContext<'g, 'f>) -> Result<Box<dyn Enrolling + 'g>>;
pub(crate) fn start_reviewed<'g>(
    key: OwnedFd,
    exit: &str,
    context: EnrollmentContext<'g, '_>,
) -> Result<Box<dyn Enrolling + 'g>> {
    Ok(Box::new(start_enrollment(key, exit, context)?))
}

/// The WP-Q custody chain, kept for the unit tests and the lab (the product
/// uses `chain::ProductChain`). Bootstrap and Activation cannot be built from
/// the frozen guard inputs (`GuardOwner::{launch_spec, journal, host_audit,
/// domains}` + inherited `GuardInputs`): the spine entry
/// (`PendingValidation::initial`) needs the owner's `AllocationStore` lock,
/// `Rc<OwnerDomain>`, validated protected profiles and an owner-host journal
/// origin, and `RetainedCustody::new` needs the verified moves, an
/// `Enforcement` and a `HostAuthority` the spine does not retain. Each
/// refusal names its seam; guard-lifecycle.md lists the exact requests.
pub(crate) struct OwnerChain;
impl<'g> Chain<'g> for OwnerChain {
    fn bootstrap(&mut self, _spec: &'g LaunchSpec, _staging: &StagingEvidence) -> Step<Advance> {
        Err(StepError::Unavailable(Seam::OwnerCustody))
    }
    fn activation(&mut self) -> Step<Advance> {
        Err(StepError::Unavailable(Seam::Custody))
    }
    fn operation(
        &mut self,
        _spec: &'g LaunchSpec,
        _bundle: &'g ReviewedBundle,
        _authority: AuditAuthority,
    ) -> Step<Box<dyn Ladder + 'g>> {
        Err(StepError::Unavailable(Seam::Custody))
    }
    fn enroll_image(&self, bundle: &ReviewedBundle) -> Result<EnrollImage> {
        reviewed_enroll_image(bundle, None)
    }
    fn stop(&mut self, _stage: StopStage) -> Step<Stopped> {
        Ok(Stopped::Absent)
    }
}

/// The real ladder over `PendingOperation`/`OperationalExit`. Built by a
/// [`Chain`] that holds the `OperationalBundle`'s referents.
pub(crate) struct Running<'g> {
    pending: Option<PendingOperation<'g>>,
    exit: Option<OperationalExit<'g>>,
    binding: Binding,
}
impl<'g> Running<'g> {
    pub(crate) fn new(
        owner: &'g mut Option<
            super::super::attachment::operational::activation::ActivatedOwner<
                super::super::attachment::operational::activation::Product,
            >,
        >,
        bundle: OperationalBundle<'g>,
        binding: Binding,
    ) -> Result<Self> {
        Ok(Self {
            pending: Some(PendingOperation::new(owner, bundle, binding.clone())?),
            exit: None,
            binding,
        })
    }
}
impl Ladder for Running<'_> {
    fn poll(&mut self) -> Result<bool> {
        if self.exit.is_some() {
            return Ok(true);
        }
        let pending = self.pending.as_mut().ok_or(Error::Interrupted)?;
        match pending.poll()? {
            Some(exit) => {
                self.exit = Some(exit);
                Ok(true)
            }
            None => Ok(false),
        }
    }
    fn at(&self) -> Result<OperationStep> {
        match (&self.pending, &self.exit) {
            (_, Some(_)) => Ok(OperationStep::Serve),
            (Some(pending), None) => Ok(pending.step()?.into()),
            (None, None) => Err(Error::Interrupted),
        }
    }
    fn unenrolled(&self) -> Option<UnenrolledDaemon<'_>> {
        self.pending.as_ref()?.unenrolled()
    }
    fn service_parked(&mut self) -> Result<()> {
        self.pending
            .as_mut()
            .ok_or(Error::Interrupted)?
            .service_parked()
    }
    fn binding(&self) -> &Binding {
        &self.binding
    }
    fn serve(&mut self) -> Result<()> {
        let exit = self.exit.as_mut().ok_or(Error::Interrupted)?;
        exit.step()?;
        exit.publisher_poll()?;
        Ok(())
    }
    /// Every stop stage except the container, on all three shapes of this
    /// ladder: still climbing, PARKED at `enrollment_required`, or serving.
    ///
    /// The verbs themselves live in `attachment/operational/running/stop.rs`
    /// (WP-Q request R1); this is only the mapping, and it is deliberately
    /// total - a stage is either a ladder verb or the container. `Absent`
    /// comes back for a resource this lifecycle never created, which is not a
    /// refusal: the engine carries on to the next stage and reaches the
    /// container stop, which is the whole point of the request.
    ///
    /// The ladder's four verbs are bounded by 16 s in total and the container
    /// stop by 28 s, so the complete stop half fits the owner's 45 s
    /// heartbeat contract with the engine's forced beat before every stage
    /// (`running/stop.rs` asserts both; `guard-lifecycle.md` shows the sum).
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        use super::super::attachment::operational::running::stop::{Stop, StopVerb};
        let verb = match stage {
            StopStage::LocalApiWithdraw => StopVerb::Withdraw,
            StopStage::ScopesOffline => StopVerb::Offline,
            StopStage::MonitorStop => StopVerb::Monitor,
            StopStage::DaemonStop => StopVerb::Daemon,
            // The container is the OWNER's resource, stopped by the guard's
            // own confined verb (integrator D1). This ladder never created
            // one, and `Driver::stop` routes the stage there, not here.
            StopStage::ContainerStop => return Ok(Stopped::Absent),
        };
        // Prefer the serving half: `PendingOperation::poll` moves the native
        // into the `OperationalExit` and leaves the pending handle hollow, and
        // a hollow handle answers `Absent` to everything.
        let stopped = match (&mut self.exit, &mut self.pending) {
            (Some(exit), _) => exit.stop(verb)?,
            (None, Some(pending)) => pending.stop(verb)?,
            // Neither half exists: nothing was ever built, and a ladder that
            // cannot say what it holds does not get to report a stop.
            (None, None) => return Err(Error::Interrupted.into()),
        };
        Ok(match stopped {
            Stop::Done => Stopped::Done,
            Stop::Absent => Stopped::Absent,
        })
    }
}

/// Values loaded once per lifecycle and lent to every continuation started
/// from them. It lives in `guard_lifecycle::run`'s frame, so the borrowed
/// handles (`EnrollmentContext<'g, _>`, `OperationalBundle<'g>`) never point
/// into the driver that holds them.
#[derive(Default)]
pub(crate) struct Loaded {
    spec: OnceCell<LaunchSpec>,
    bundle: OnceCell<ReviewedBundle>,
}

// ---------------------------------------------------------------------------
// The driver.

pub(crate) struct Product<'g> {
    owner: &'g dyn Owner,
    loaded: &'g Loaded,
    deployment: [u8; 32],
    exit_id: String,
    config: PathBuf,
    /// Unit tests only: configuration bytes standing in for the protected
    /// (root-owned) file, which an unprivileged test cannot create.
    #[cfg(test)]
    config_bytes: Option<Vec<u8>>,
    exit: Option<ExitFacts>,
    /// The spec-named container (D1). Never set from a name, a label or any
    /// other inferred identity.
    container: Option<ContainerId>,
    staging: Option<StagingEvidence>,
    chain: Box<dyn Chain<'g> + 'g>,
    /// Retained for the whole lifecycle once started, parked or not.
    ladder: Option<Box<dyn Ladder + 'g>>,
    enrollment: Option<Box<dyn Enrolling + 'g>>,
    starter: Starter<'g>,
    stopper: fn(&ContainerId) -> Step<()>,
}
impl<'g> Product<'g> {
    pub(crate) fn new(
        owner: &'g dyn Owner,
        loaded: &'g Loaded,
        deployment: [u8; 32],
        exit_id: &str,
    ) -> Self {
        Self::with(
            owner,
            loaded,
            deployment,
            exit_id,
            PathBuf::from(CONFIG),
            Box::new(super::chain::ProductChain::new(
                owner,
                deployment,
                exit_id,
                PathBuf::from(CONFIG),
            )),
            start_reviewed,
        )
    }
    /// Tests and the lab: a configuration path they wrote, their own chain
    /// and enrollment starter. Production uses [`Product::new`].
    pub(crate) fn with(
        owner: &'g dyn Owner,
        loaded: &'g Loaded,
        deployment: [u8; 32],
        exit_id: &str,
        config: PathBuf,
        chain: Box<dyn Chain<'g> + 'g>,
        starter: Starter<'g>,
    ) -> Self {
        Self {
            owner,
            loaded,
            deployment,
            exit_id: exit_id.to_owned(),
            config,
            #[cfg(test)]
            config_bytes: None,
            exit: None,
            container: None,
            staging: None,
            chain,
            ladder: None,
            enrollment: None,
            starter,
            stopper: docker_stop,
        }
    }
    /// Unit tests only: see `config_bytes`.
    #[cfg(test)]
    pub(crate) fn configured(mut self, bytes: Vec<u8>) -> Self {
        self.config_bytes = Some(bytes);
        self
    }
    fn read_config(&self) -> Step<Vec<u8>> {
        #[cfg(test)]
        if let Some(bytes) = &self.config_bytes {
            return Ok(bytes.clone());
        }
        vprouter_linux::storage::read(
            Path::new(&self.config),
            vprouter_linux::storage::Kind::PublicFile,
            vprouter_core::config::MAX_PUBLIC_CONFIGURATION_BYTES,
        )
        .map_err(|_| StepError::Unavailable(Seam::Configuration))
    }
    fn spec(&self) -> Step<&'g LaunchSpec> {
        let loaded: &'g Loaded = self.loaded;
        loaded
            .spec
            .get()
            .ok_or(StepError::Failed(Error::Interrupted))
    }
    fn bundle(&self) -> Step<&'g ReviewedBundle> {
        let loaded: &'g Loaded = self.loaded;
        if let Some(bundle) = loaded.bundle.get() {
            return Ok(bundle);
        }
        let bundle = ReviewedBundle::current()?;
        Ok(loaded.bundle.get_or_init(|| bundle))
    }

    fn container(&mut self) -> Step<Advance> {
        let spec = self.owner.launch_spec().map_err(|error| match error {
            Error::LaunchUnavailable => StepError::Unavailable(Seam::OwnerCustody),
            error => StepError::Failed(error),
        })?;
        self.owner.binds(&spec)?;
        let bytes = self.read_config()?;
        let facts = exit_facts(&bytes, &self.deployment, &self.exit_id)?;
        let id = bind_spec(&spec, &self.exit_id, &facts)?;
        self.loaded
            .spec
            .set(spec)
            .map_err(|_| StepError::Failed(Error::Interrupted))?;
        self.exit = Some(facts);
        self.container = Some(id);
        Ok(Advance::Done)
    }
    fn staging(&mut self) -> Step<Advance> {
        let spec = self.spec()?;
        let staging = self.owner.staging(spec).map_err(|error| match error {
            Error::LaunchUnavailable => StepError::Unavailable(Seam::OwnerCustody),
            error => StepError::Failed(error),
        })?;
        spec.bind_staging(&staging)?;
        self.staging = Some(staging);
        Ok(Advance::Done)
    }
    fn bootstrap(&mut self) -> Step<Advance> {
        let spec = self.spec()?;
        let staging = self
            .staging
            .as_ref()
            .ok_or(StepError::Failed(Error::Interrupted))?;
        self.chain.bootstrap(spec, staging)
    }
    fn operation(&mut self) -> Step<Advance> {
        if self.enrollment.is_some() {
            return self.enrollment_turn();
        }
        if self.ladder.is_none() {
            let spec = self.spec()?;
            let bundle = self.bundle()?;
            let authority = self.owner.authority(spec)?;
            self.ladder = Some(self.chain.operation(spec, bundle, authority)?);
        }
        let ladder = self
            .ladder
            .as_mut()
            .ok_or(StepError::Failed(Error::Interrupted))?;
        let at = ladder.at()?;
        match ladder.poll() {
            Ok(true) => Ok(Advance::Done),
            Ok(false) => Ok(Advance::Pending),
            // The ladder is RETAINED on every outcome: a parked one owns the
            // `Unenrolled` daemon, a failed one owns the Offline quarantine.
            Err(error) => match operation_error(GuardStep::Operation, at, error) {
                StepError::Unavailable(Seam::Enrollment) => self.configured_enrollment(),
                other => Err(other),
            },
        }
    }
    /// Parked at `enrollment_required` with a configured key file: enroll
    /// from it (`KeyCustody::Configured`) instead of waiting for an `Enroll`.
    fn configured_enrollment(&mut self) -> Step<Advance> {
        let parked = self
            .ladder
            .as_ref()
            .is_some_and(|l| l.unenrolled().is_some());
        let Some(path) = self
            .exit
            .as_ref()
            .and_then(|e| e.enrollment_key_file.clone())
        else {
            return Err(StepError::Unavailable(Seam::Enrollment));
        };
        if !parked {
            return Err(StepError::Unavailable(Seam::Enrollment));
        }
        let key = initial::open_configured_key(&path)?;
        let exit = self.exit_id.clone();
        self.begin(&exit, key, KeyCustody::Configured(path))?;
        Ok(Advance::Pending)
    }
    /// The parked ladder is serviced first, then the role is polled once.
    fn enrollment_turn(&mut self) -> Step<Advance> {
        if let Some(ladder) = self.ladder.as_mut() {
            ladder.service_parked()?;
        }
        let enrolling = self
            .enrollment
            .as_mut()
            .ok_or(StepError::Failed(Error::Interrupted))?;
        match enrolling.poll() {
            Ok(false) => Ok(Advance::Pending),
            // Durable: this lifecycle's ladder still runs `Unenrolled`, and
            // only a fresh lifecycle can launch under the new identity (D3).
            Ok(true) => {
                self.enrollment = None;
                Ok(Advance::Restart)
            }
            // The role failed or the commit was refused; the exit is still
            // unenrolled and the parked ladder is unchanged.
            Err(_) => {
                self.enrollment = None;
                Err(StepError::Unavailable(Seam::Enrollment))
            }
        }
    }
    fn begin(&mut self, exit: &str, key: OwnedFd, custody: KeyCustody) -> Step<()> {
        let spec = self.spec()?;
        let bundle = self.bundle()?;
        let ladder = self
            .ladder
            .as_ref()
            .ok_or(StepError::Unavailable(Seam::Enrollment))?;
        let daemon = ladder
            .unenrolled()
            .ok_or(StepError::Unavailable(Seam::Enrollment))?;
        let image = self
            .chain
            .enroll_image(bundle)
            .map_err(|error| match error {
                // No reviewed `worker_enroll` entry: the exit stays
                // unenrolled (the owner answers `enrollment_unavailable`).
                Error::ExecutableMismatch => StepError::Unavailable(Seam::Enrollment),
                error => StepError::Failed(error),
            })?;
        let context = EnrollmentContext {
            spec,
            bundle,
            binding: BindingTemplate::new(ladder.binding().clone()),
            custody,
            placement: Placement::DataNamespace(daemon.data),
            localapi: daemon.localapi,
            image: image.fd.as_fd(),
            image_sha256: &image.sha256,
            image_bytes: image.bytes,
            seconds: ENROLL_WINDOW,
        };
        let pending = (self.starter)(key, exit, context)?;
        self.enrollment = Some(pending);
        Ok(())
    }

    fn stop_container(&mut self) -> Step<Stopped> {
        let Some(id) = self.container.as_ref() else {
            return Ok(Stopped::Absent);
        };
        (self.stopper)(id)?;
        self.container = None;
        Ok(Stopped::Done)
    }
    /// Lab only: whether the spec-named container is still held.
    #[cfg(test)]
    pub(crate) fn holds_container(&self) -> bool {
        self.container.is_some()
    }
    /// Unit tests only: name a configured enrollment key file after the
    /// Container step (the direct-mode fixture configuration refuses one).
    #[cfg(test)]
    pub(crate) fn configure_key_file(&mut self, path: PathBuf) {
        if let Some(exit) = self.exit.as_mut() {
            exit.enrollment_key_file = Some(path);
        }
    }
    /// Unit tests only: a container stop that never reaches Docker.
    #[cfg(test)]
    pub(crate) fn stopping_with(mut self, stopper: fn(&ContainerId) -> Step<()>) -> Self {
        self.stopper = stopper;
        self
    }
}
/// Stop the spec-named container through the confined lifecycle verb, inside
/// the heartbeat contract.
pub(crate) fn docker_stop(id: &ContainerId) -> Step<()> {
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
    Ok(())
}
impl Driver for Product<'_> {
    fn step(&mut self, step: GuardStep) -> Step<Advance> {
        match step {
            GuardStep::Container => self.container(),
            GuardStep::Staging => self.staging(),
            GuardStep::Bootstrap => self.bootstrap(),
            GuardStep::Activation => self.chain.activation(),
            GuardStep::Operation => self.operation(),
            GuardStep::Serving | GuardStep::Stopping => Err(StepError::Failed(Error::Interrupted)),
        }
    }
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> Step<()> {
        if exit != self.exit_id {
            drop(key);
            return Err(StepError::Failed(Error::OwnershipMismatch));
        }
        if self.enrollment.is_some() {
            // One role per guard; `PendingEnrollment`'s single-flight claim
            // would refuse it as well, after the key had reached a child.
            drop(key);
            return Err(StepError::Failed(Error::LockBusy));
        }
        let parked = self.ladder.as_ref().map(|l| l.unenrolled().is_some());
        match parked {
            Some(true) => self.begin(exit, key, KeyCustody::Retained),
            // A ladder past its park already runs under an identity.
            Some(false)
                if self
                    .ladder
                    .as_ref()
                    .is_some_and(|l| l.at() == Ok(OperationStep::Serve)) =>
            {
                drop(key);
                Err(StepError::Failed(Error::OwnershipMismatch))
            }
            // No parked `Unenrolled` daemon: no LocalAPI to enroll through.
            _ => {
                drop(key);
                Err(StepError::Unavailable(Seam::Enrollment))
            }
        }
    }
    fn park(&mut self) -> Step<()> {
        match self.ladder.as_mut() {
            Some(ladder) if ladder.unenrolled().is_some() => Ok(ladder.service_parked()?),
            _ => Ok(()),
        }
    }
    fn serve(&mut self) -> Step<()> {
        let ladder = self
            .ladder
            .as_mut()
            .ok_or(StepError::Failed(Error::Interrupted))?;
        Ok(ladder.serve()?)
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        // A role still holding a key is killed and reaped (`RoleChild`'s
        // Drop) before anything else stops: nothing it wrote is committed.
        self.enrollment = None;
        match stage {
            StopStage::ContainerStop => self.stop_container(),
            stage => match self.ladder.as_mut() {
                Some(ladder) => ladder.stop(stage),
                None => self.chain.stop(stage),
            },
        }
    }
}
