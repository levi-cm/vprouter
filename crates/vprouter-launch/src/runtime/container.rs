//! Start step 6b (integrator decisions D1, D6): the owner creates or starts
//! the gateway container for the primary exit, reads it back through the
//! confined inspect child, mints the `LaunchSpec` + `vprouter_gateway_v1`
//! evidence, writes the staged pair under the allocation lock, loads it back
//! and accepts it. Only then does the step return `Ok`; the staged pair on
//! disk is the only thing step 7 receives (D6).
//!
//! Per reconcile outcome:
//!
//! | outcome | action |
//! | --- | --- |
//! | `Fresh` | verify the local image pin → create (`GatewayCreate`) → start |
//! | `RestartContainer` | verify the pair and exact object → stop and verify if running → fresh start and readback |
//! | `TerminalByReboot` | a staged container exists → as `RestartContainer`; none → as `Fresh` |
//! | `WaitOldScopes`, `Blocked` | never reach 6b (`manager::advance`); refused defensively |
//!
//! A confirmed old object keeps its ID. A fresh Start and the next inspect
//! must establish new Docker and kernel start times before it can be staged.
//! A confirmed create with a lost reply can be recovered by the deterministic
//! name and ownership labels. The created record is cleared after validated
//! staging or a confined readback of that ID's absence.
use super::super::kernel::{docker_inspect, docker_lifecycle};
use super::super::spec::{LaunchSpec, StagingEvidence, StagingProducer};
use super::super::{
    Error, Result,
    evidence::ImagePin,
    image_pin::{self, PinRecord},
};
use super::reconcile::Outcome;
use super::staging;
use super::status::Blocked;
use super::{Seam, Unavailable};
use std::time::Duration;
use vprouter_core::allocation::{AllocationRecord, AllocationStore, ExitAllocation};
use vprouter_linux::docker::lifecycle::{
    ContainerId, ContainerName, GatewayCreate, ImageId, LabelValue, TunDevice,
};

/// Slack each bounded child gets on top of its own budget, so its reply
/// never races the deadline it checks.
const SLACK: Duration = Duration::from_millis(500);
/// The engine grace of the post-failure stop: none. The container never
/// carried traffic (no guard exists during 6b), so it is killed at once.
const ABORT_GRACE: u8 = 0;

/// One bounded docker_lifecycle verb's deadline budget, as `run` checks it.
fn verb(request: &docker_lifecycle::Request) -> Duration {
    request
        .budget()
        .unwrap_or(Duration::from_secs(60))
        .saturating_add(SLACK)
}
/// The inspect child's deadline budget.
const INSPECT: Duration = docker_inspect::BUDGET.saturating_add(SLACK);
/// The verb budgets 6b is built from: create, start and a zero-grace stop
/// each take `STAGE (3 s) × STAGES (3)` = 9 s in `docker_lifecycle`.
const VERB: Duration = Duration::from_secs(9).saturating_add(SLACK);
/// The largest sum of configured Docker operation budgets in one 6b call:
///
/// `inspect(image) + create + start + inspect(container) + abort stop`
/// = 3.5 + 9.5 + 9.5 + 3.5 + 9.5 = **35.5 s**.
///
/// Leftover cleanup uses at most three inspections and two verbs (29.5 s).
/// A running restart reserves Start + inspect + abort before issuing Start.
/// If the stop and its readback consumed that reservation, the next
/// reconciliation retries from the verified stopped object.
/// Storage fsync and post-timeout reap are outside this arithmetic.
pub(super) const WORST_CASE: Duration =
    Duration::from_millis((INSPECT.as_millis() * 2 + VERB.as_millis() * 3) as u64);

/// What step 6b stages for: one exit of one committed allocation and the
/// image the public configuration names.
pub(super) struct Plan {
    digest: String,
    record: AllocationRecord,
    exit: ExitAllocation,
    image_ref: String,
    content_id: String,
}
impl Plan {
    /// `gateway_image` must be `<name>@sha256:<hex>`: the guard binds
    /// `spec.image_ref == gateway_image` exactly, and a `LaunchSpec` image
    /// reference is always a named digest, so a bare `sha256:` value could
    /// never produce a spec the guard accepts. The content ID is that same
    /// digest: under the containerd image store (and for a local image that
    /// has no repo digest, `vprouter-v2-local@<image id>`) the daemon's image
    /// `Id` is exactly it. Anything else fails the inspect child's
    /// `Id == content_id` check as an image-pin refusal, before any write.
    pub(super) fn new(
        digest: &str,
        record: &AllocationRecord,
        gateway_image: &str,
    ) -> std::result::Result<Self, Blocked> {
        // Only the primary exit is staged: the owner's domains, guard and
        // fallback stop are all bound to `config.exits.first()`.
        let exit = record.exits.first().ok_or(lifecycle())?.clone();
        let (_, hex) = gateway_image
            .split_once("@sha256:")
            .ok_or(Blocked::ImagePin)?;
        if !super::super::spec::image_ref(gateway_image) || !super::super::spec::digest(hex) {
            return Err(Blocked::ImagePin);
        }
        Ok(Self {
            digest: digest.to_owned(),
            record: record.clone(),
            exit,
            image_ref: gateway_image.to_owned(),
            content_id: format!("sha256:{hex}"),
        })
    }
    fn exit_id(&self) -> &str {
        &self.exit.exit_id
    }
    /// A create that committed before its ID was recorded is discoverable by
    /// this exact name. The confined reader also verifies the ownership labels.
    fn name(&self) -> Result<ContainerName> {
        let prefix = self.digest.get(..16).ok_or(Error::UnsafeInput)?;
        ContainerName::parse(&format!("vprouter-v2-gw-{prefix}-{}", self.exit_id()))
            .map_err(|_| Error::UnsafeInput)
    }
    fn create(&self) -> Result<GatewayCreate> {
        GatewayCreate::new(
            self.name()?,
            ImageId::parse(&self.content_id).map_err(|_| Error::ImageMismatch)?,
            LabelValue::parse(&self.record.deployment_id).map_err(|_| Error::UnsafeInput)?,
            LabelValue::parse(self.exit_id()).map_err(|_| Error::UnsafeInput)?,
            self.record.generation,
            // `DeviceAllowance::None` in production (evidence.rs).
            TunDevice::Absent,
        )
        .map_err(|_| Error::UnsafeInput)
    }
}

/// The Docker side of 6b, injected so the dispatch and the "no write before a
/// refusal" rule are unit-tested with a recording fake.
pub(super) trait Docker {
    fn inspect_image(
        &mut self,
        producer: &StagingProducer,
        record: Option<&PinRecord>,
    ) -> Result<docker_inspect::Report>;
    /// Only a confirmed 404 of the requested object returns None.
    fn lookup(
        &mut self,
        producer: &StagingProducer,
        pin: Option<&PinRecord>,
        name: &ContainerName,
        id: Option<&ContainerId>,
    ) -> Result<Option<(ContainerId, docker_inspect::Report)>>;
    fn create(&mut self, create: GatewayCreate) -> Result<ContainerId>;
    fn start(&mut self, id: &ContainerId) -> Result<()>;
    fn stop(&mut self, id: &ContainerId) -> Result<()>;
    fn remove(&mut self, id: &ContainerId) -> Result<()>;
}
/// The host side: the pin record, the staged pair and the created record.
pub(super) trait Host {
    fn pin_record(&mut self, content_id: &str) -> Result<Option<PinRecord>>;
    fn staged(&mut self, digest: &str, exit: &str) -> Result<Option<LaunchSpec>>;
    fn created(&mut self, digest: &str, exit: &str) -> Result<Option<String>>;
    fn record_created(&mut self, digest: &str, exit: &str, id: &ContainerId) -> Result<()>;
    fn clear_created(&mut self, digest: &str, exit: &str) -> Result<()>;
    fn write(&mut self, digest: &str, spec: &LaunchSpec, evidence: &StagingEvidence) -> Result<()>;
    /// Load the pair back from disk and accept it against the committed
    /// allocation; the spec must name `id`.
    fn load_accept(
        &mut self,
        digest: &str,
        exit: &str,
        evidence: &StagingEvidence,
        id: &ContainerId,
    ) -> Result<LaunchSpec>;
}

fn lifecycle() -> Blocked {
    Unavailable(Seam::Lifecycle).blocked()
}

/// Run step 6b for `outcome`. `Ok` carries the spec that was written, read
/// back and accepted.
pub(super) fn stage(
    plan: &Plan,
    outcome: Outcome,
    docker: &mut dyn Docker,
    host: &mut dyn Host,
) -> std::result::Result<LaunchSpec, Blocked> {
    if matches!(outcome, Outcome::Blocked | Outcome::WaitOldScopes { .. }) {
        return Err(lifecycle());
    }
    let began = std::time::Instant::now();
    let exit = plan.exit_id();
    let staged = host
        .staged(&plan.digest, exit)
        .map_err(|_| Blocked::Ambiguous)?;
    if (outcome == Outcome::Fresh && staged.is_some())
        || (outcome == Outcome::RestartContainer && staged.is_none())
    {
        return Err(Blocked::Ambiguous);
    }
    let leftover = host
        .created(&plan.digest, exit)
        .map_err(|_| Blocked::Ambiguous)?;
    let producer =
        StagingProducer::new(&plan.record, &plan.exit, &plan.image_ref, &plan.content_id)
            .map_err(|_| Blocked::ImagePin)?;
    let evidence = producer.evidence().map_err(|_| Blocked::ImagePin)?;
    let pin = match ImagePin::select(&plan.image_ref) {
        ImagePin::LocalPin => Some(
            host.pin_record(&plan.content_id)
                .map_err(|_| Blocked::ImagePin)?
                .ok_or(Blocked::ImagePin)?,
        ),
        ImagePin::RepoDigest => None,
    };
    let name = plan.name().map_err(|_| Blocked::Ambiguous)?;
    let mut object = Gateway {
        producer: &producer,
        pin: pin.as_ref(),
        name,
        docker,
    };
    let mut prior = None;
    let id = if let Some(old) = staged.as_ref() {
        if old.image_ref != plan.image_ref {
            return Err(Blocked::ImagePin);
        }
        if leftover.as_ref().is_some_and(|id| id != &old.container_id) {
            return Err(Blocked::Ambiguous);
        }
        let id = ContainerId::parse(&old.container_id).map_err(|_| Blocked::Ambiguous)?;
        verify_pair(host, plan, old, &evidence, &id).map_err(|_| Blocked::Ambiguous)?;
        // Another process may have started this exact object since old was
        // staged. Require a different incarnation from both observations.
        let current = object.by_id(&id)?.ok_or(Blocked::Ambiguous)?;
        if current.facts.running {
            prior = Some(current);
            object.stop_and_verify(&id)?;
        }
        id
    } else if let Some(leftover) = leftover {
        let id = ContainerId::parse(&leftover).map_err(|_| Blocked::Ambiguous)?;
        if let Some(current) = object.by_id(&id)? {
            if current.facts.running {
                object.stop_and_verify(&id)?;
            }
            object.docker.remove(&id).map_err(|_| lifecycle())?;
            if object.by_id(&id)?.is_some() {
                return Err(Blocked::Ambiguous);
            }
        }
        host.clear_created(&plan.digest, exit)
            .map_err(|_| lifecycle())?;
        return Err(lifecycle());
    } else {
        let image = object
            .docker
            .inspect_image(&producer, pin.as_ref())
            .map_err(|_| Blocked::ImagePin)?;
        if image.facts.image_id != plan.content_id {
            return Err(Blocked::ImagePin);
        }
        match object
            .docker
            .create(plan.create().map_err(|_| lifecycle())?)
        {
            Ok(id) => {
                // If recording fails the container remains unstarted. A later
                // name collision re-enters the same confined ownership check.
                host.record_created(&plan.digest, exit, &id)
                    .map_err(|_| lifecycle())?;
                id
            }
            Err(_) => {
                if let Some((id, observed)) = object.lookup(None)? {
                    // This crash window precedes record_created and Start.
                    if observed.facts.running || observed.process_start_time.is_some() {
                        return Err(Blocked::Ambiguous);
                    }
                    host.record_created(&plan.digest, exit, &id)
                        .map_err(|_| lifecycle())?;
                }
                return Err(lifecycle());
            }
        }
    };
    // A slow recovery stop can consume more of this tick than a create.
    // Keep the staged/created record and resume from the stopped object if
    // starting, inspecting and aborting no longer fit in the 6b budget.
    if began.elapsed() > WORST_CASE.saturating_sub(VERB * 2 + INSPECT) {
        return Err(lifecycle());
    }
    if object.docker.start(&id).is_err() {
        abort(object.docker, &id);
        return Err(lifecycle());
    }
    let result = finish(
        plan,
        &id,
        &mut object,
        host,
        staged.as_ref(),
        prior.as_ref(),
        &evidence,
    );
    match result {
        Ok(spec) => {
            let _ = host.clear_created(&plan.digest, exit);
            Ok(spec)
        }
        Err(blocked) => {
            abort(object.docker, &id);
            Err(blocked)
        }
    }
}

struct Gateway<'a> {
    producer: &'a StagingProducer,
    pin: Option<&'a PinRecord>,
    name: ContainerName,
    docker: &'a mut dyn Docker,
}
impl Gateway<'_> {
    fn lookup(
        &mut self,
        id: Option<&ContainerId>,
    ) -> std::result::Result<Option<(ContainerId, docker_inspect::Report)>, Blocked> {
        self.docker
            .lookup(self.producer, self.pin, &self.name, id)
            .map_err(|_| Blocked::Ambiguous)
    }
    fn by_id(
        &mut self,
        id: &ContainerId,
    ) -> std::result::Result<Option<docker_inspect::Report>, Blocked> {
        match self.lookup(Some(id))? {
            Some((observed, report)) if observed == *id => Ok(Some(report)),
            Some(_) => Err(Blocked::Ambiguous),
            None => Ok(None),
        }
    }
    fn stop_and_verify(&mut self, id: &ContainerId) -> std::result::Result<(), Blocked> {
        self.docker.stop(id).map_err(|_| lifecycle())?;
        match self.by_id(id)? {
            Some(report) if !report.facts.running && report.process_start_time.is_none() => Ok(()),
            _ => Err(Blocked::Ambiguous),
        }
    }
}

/// The rollback only touches the exact ID just created or verified. Its
/// durable record stays available even when the bounded stop fails.
fn abort(docker: &mut dyn Docker, id: &ContainerId) {
    let _ = docker.stop(id);
}
fn same_value<T: serde::Serialize>(left: &T, right: &T) -> Result<bool> {
    let encode = |v: &T| serde_json::to_vec(v).map_err(|_| Error::InvalidSpec);
    Ok(encode(left)? == encode(right)?)
}
fn verify_pair(
    host: &mut dyn Host,
    plan: &Plan,
    expected: &LaunchSpec,
    evidence: &StagingEvidence,
    id: &ContainerId,
) -> Result<LaunchSpec> {
    staging::accept(expected, evidence, &plan.record)?;
    let loaded = host.load_accept(&plan.digest, plan.exit_id(), evidence, id)?;
    if !same_value(expected, &loaded)? {
        return Err(Error::OwnershipMismatch);
    }
    Ok(loaded)
}
fn finish(
    plan: &Plan,
    id: &ContainerId,
    object: &mut Gateway<'_>,
    host: &mut dyn Host,
    old: Option<&LaunchSpec>,
    prior: Option<&docker_inspect::Report>,
    evidence: &StagingEvidence,
) -> std::result::Result<LaunchSpec, Blocked> {
    let report = object.by_id(id)?.ok_or(lifecycle())?;
    let (true, Some(start)) = (report.facts.running, report.process_start_time) else {
        return Err(lifecycle());
    };
    let at = &report.facts.started_at;
    if old.is_some_and(|s| s.started_at == *at || s.process_start_time == start)
        || prior.is_some_and(|r| r.facts.started_at == *at || r.process_start_time == Some(start))
    {
        return Err(Blocked::Ambiguous);
    }
    let spec = object
        .producer
        .spec(id.as_str(), at, start)
        .map_err(|_| lifecycle())?;
    host.write(&plan.digest, &spec, evidence)
        .map_err(|_| lifecycle())?;
    verify_pair(host, plan, &spec, evidence, id).map_err(|_| Blocked::Ambiguous)
}

/// Production Docker: the confined lifecycle and inspect children, each with
/// a deadline of exactly its own budget plus `SLACK`.
pub(super) struct Confined;
impl Confined {
    fn verb(request: docker_lifecycle::Request) -> Result<docker_lifecycle::Outcome> {
        let end = vprouter_core::health::boot_seconds() + verb(&request).as_secs_f64();
        docker_lifecycle::run(&request, end)
    }
    fn inspect(request: &docker_inspect::Request<'_>) -> Result<docker_inspect::Report> {
        let end = vprouter_core::health::boot_seconds() + INSPECT.as_secs_f64();
        docker_inspect::run(request, end)
    }
}
impl Docker for Confined {
    fn inspect_image(
        &mut self,
        producer: &StagingProducer,
        record: Option<&PinRecord>,
    ) -> Result<docker_inspect::Report> {
        Self::inspect(&docker_inspect::Request::image(producer, record))
    }
    fn lookup(
        &mut self,
        p: &StagingProducer,
        r: Option<&PinRecord>,
        name: &ContainerName,
        id: Option<&ContainerId>,
    ) -> Result<Option<(ContainerId, docker_inspect::Report)>> {
        let report = Self::inspect(&docker_inspect::Request::lookup(
            p,
            r,
            name.clone(),
            id.cloned(),
        ))?;
        Ok(report.facts.container_id.clone().map(|id| (id, report)))
    }
    fn create(&mut self, create: GatewayCreate) -> Result<ContainerId> {
        Self::verb(docker_lifecycle::Request::Create(create))?
            .container
            .ok_or(Error::ContainerMismatch)
    }
    fn start(&mut self, id: &ContainerId) -> Result<()> {
        Self::verb(docker_lifecycle::Request::Start(id.clone())).map(drop)
    }
    fn stop(&mut self, id: &ContainerId) -> Result<()> {
        Self::verb(docker_lifecycle::Request::Stop(id.clone(), ABORT_GRACE)).map(drop)
    }
    fn remove(&mut self, id: &ContainerId) -> Result<()> {
        Self::verb(docker_lifecycle::Request::Remove(id.clone())).map(drop)
    }
}

/// Production host: `/var/lib/vprouter-v2/<digest>/` under the allocation
/// lock of `store`.
pub(super) struct Disk<'a> {
    pub(super) store: &'a AllocationStore,
}
impl Host for Disk<'_> {
    fn pin_record(&mut self, content_id: &str) -> Result<Option<PinRecord>> {
        image_pin::read_record(content_id)
    }
    fn staged(&mut self, digest: &str, exit: &str) -> Result<Option<LaunchSpec>> {
        match staging::load(digest, exit) {
            Ok(spec) => Ok(Some(spec)),
            Err(Error::LaunchUnavailable) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn created(&mut self, digest: &str, exit: &str) -> Result<Option<String>> {
        staging::created(digest, exit)
    }
    fn record_created(&mut self, digest: &str, exit: &str, id: &ContainerId) -> Result<()> {
        staging::record_created(digest, self.store, exit, id.as_str())
    }
    fn clear_created(&mut self, digest: &str, exit: &str) -> Result<()> {
        staging::clear_created(digest, self.store, exit)
    }
    fn write(&mut self, digest: &str, spec: &LaunchSpec, evidence: &StagingEvidence) -> Result<()> {
        staging::write(digest, self.store, spec, evidence)
    }
    fn load_accept(
        &mut self,
        digest: &str,
        exit: &str,
        evidence: &StagingEvidence,
        id: &ContainerId,
    ) -> Result<LaunchSpec> {
        let lease = self.store.lock().map_err(|_| Error::LockBusy)?;
        let committed = lease
            .read()
            .map_err(|_| Error::AllocationMismatch)?
            .ok_or(Error::AllocationMismatch)?;
        let spec = staging::load(digest, exit)?;
        let persisted = staging::load_evidence(digest, exit)?;
        staging::accept(&spec, &persisted, &committed)?;
        if !same_value(evidence, &persisted)? {
            return Err(Error::OwnershipMismatch);
        }
        if spec.container_id != id.as_str() {
            return Err(Error::ContainerMismatch);
        }
        Ok(spec)
    }
}

/// The public configuration's `gateway_image`, for this deployment only.
/// The owner reads nothing but `/etc/vprouter/v2/config.json`.
pub(super) fn gateway_image(digest: &str) -> Result<String> {
    let bytes = vprouter_linux::storage::read(
        std::path::Path::new(super::manager::CONFIG),
        vprouter_linux::storage::Kind::PublicFile,
        vprouter_core::config::MAX_PUBLIC_CONFIGURATION_BYTES,
    )
    .map_err(|_| Error::InvalidSpec)?;
    gateway_image_from(digest, &bytes)
}
fn gateway_image_from(digest: &str, bytes: &[u8]) -> Result<String> {
    let structured = vprouter_core::config::Configuration::parse(bytes)
        .and_then(|c| c.validate_structure())
        .map_err(|_| Error::InvalidSpec)?;
    let config = structured.configuration();
    if vprouter_core::status_document::deployment_digest(&config.deployment_id) != digest {
        return Err(Error::OwnershipMismatch);
    }
    Ok(config.gateway_image.clone())
}

/// `ProductStart::container`'s whole body.
pub(super) fn product(
    digest: &str,
    record: Option<&AllocationRecord>,
    store: &AllocationStore,
    outcome: Outcome,
) -> std::result::Result<(), Blocked> {
    let record = record.ok_or(lifecycle())?;
    let image = gateway_image(digest).map_err(|_| lifecycle())?;
    let plan = Plan::new(digest, record, &image)?;
    stage(&plan, outcome, &mut Confined, &mut Disk { store }).map(drop)
}

/// `container_lab` (harness = false, privileged): step 6b against the live
/// daemon with the confined children, the lab image and an in-memory host
/// (the on-disk pair is `staging`'s and needs `/var/lib/vprouter-v2`).
/// Every container it creates carries `vprouter.test=<nonce>` and
/// `NetworkMode: none` and is removed by ID before it returns.
#[cfg(test)]
pub mod lab {
    use super::super::super::spec::LaunchSpec;
    use super::*;
    use std::collections::BTreeMap;
    pub(crate) mod faults;

    const IMAGE: &str = "vprouter-gateway-lab:wpt";

    fn require(ok: bool, what: &str) -> std::result::Result<(), String> {
        if ok { Ok(()) } else { Err(what.into()) }
    }
    fn pristine(step: &str) -> std::result::Result<(), String> {
        super::super::pristine_single_threaded().map_err(|e| format!("{step}: not pristine: {e:?}"))
    }
    fn docker_cli(args: &[&str]) -> std::result::Result<String, String> {
        let out = std::process::Command::new("docker")
            .args(["--host", "unix:///var/run/docker.sock"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("docker {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "docker {args:?}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    struct LabDocker {
        inner: Confined,
        nonce: LabelValue,
        log: Vec<String>,
        created: Vec<ContainerId>,
    }
    impl LabDocker {
        fn writes(&self) -> Vec<String> {
            self.log
                .iter()
                .filter(|l| {
                    ["create", "start", "stop", "remove"]
                        .iter()
                        .any(|v| l.starts_with(v))
                })
                .cloned()
                .collect()
        }
    }
    impl Docker for LabDocker {
        fn inspect_image(
            &mut self,
            p: &StagingProducer,
            r: Option<&PinRecord>,
        ) -> Result<docker_inspect::Report> {
            self.log.push("inspect_image".into());
            self.inner.inspect_image(p, r)
        }
        fn lookup(
            &mut self,
            p: &StagingProducer,
            r: Option<&PinRecord>,
            name: &ContainerName,
            id: Option<&ContainerId>,
        ) -> Result<Option<(ContainerId, docker_inspect::Report)>> {
            let report = self.inner.lookup(p, r, name, id);
            let description = match &report {
                Ok(Some((_, r))) if r.facts.running => "running".to_owned(),
                Ok(Some(_)) => "exited".to_owned(),
                Ok(None) => "absent".to_owned(),
                Err(e) => format!("{e:?}"),
            };
            let selector = id.map_or(name.as_str(), ContainerId::as_str);
            self.log
                .push(format!("inspect_container {selector} -> {description}"));
            report
        }
        fn create(&mut self, create: GatewayCreate) -> Result<ContainerId> {
            self.log.push("create".into());
            let id = self
                .inner
                .create(create.with_test_label(self.nonce.clone()))?;
            self.created.push(id.clone());
            Ok(id)
        }
        fn start(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("start {}", id.as_str()));
            self.inner.start(id)
        }
        fn stop(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("stop {}", id.as_str()));
            self.inner.stop(id)
        }
        fn remove(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("remove {}", id.as_str()));
            self.inner.remove(id)
        }
    }

    /// The staged pair as bytes, read back through the same parsers the
    /// guard uses (`LaunchSpec::parse`, `StagingEvidence::parse_staged`).
    struct Memory {
        record: AllocationRecord,
        spec: BTreeMap<String, Vec<u8>>,
        evidence: BTreeMap<String, Vec<u8>>,
        created: Option<String>,
    }
    impl Host for Memory {
        fn pin_record(&mut self, _: &str) -> Result<Option<PinRecord>> {
            Ok(None)
        }
        fn staged(&mut self, _: &str, exit: &str) -> Result<Option<LaunchSpec>> {
            self.spec
                .get(exit)
                .map(|b| LaunchSpec::parse(b))
                .transpose()
        }
        fn created(&mut self, _: &str, _: &str) -> Result<Option<String>> {
            Ok(self.created.clone())
        }
        fn record_created(&mut self, _: &str, _: &str, id: &ContainerId) -> Result<()> {
            self.created = Some(id.as_str().to_owned());
            Ok(())
        }
        fn clear_created(&mut self, _: &str, _: &str) -> Result<()> {
            self.created = None;
            Ok(())
        }
        fn write(&mut self, _: &str, spec: &LaunchSpec, evidence: &StagingEvidence) -> Result<()> {
            staging::accept(spec, evidence, &self.record)?;
            let exit = spec.exit.exit_id.clone();
            self.evidence.insert(
                exit.clone(),
                serde_json::to_vec(evidence).map_err(|_| Error::InvalidSpec)?,
            );
            self.spec.insert(
                exit,
                serde_json::to_vec(spec).map_err(|_| Error::InvalidSpec)?,
            );
            Ok(())
        }
        fn load_accept(
            &mut self,
            _: &str,
            exit: &str,
            minted: &StagingEvidence,
            id: &ContainerId,
        ) -> Result<LaunchSpec> {
            let spec = LaunchSpec::parse(self.spec.get(exit).ok_or(Error::LaunchUnavailable)?)?;
            let evidence = StagingEvidence::parse_staged(
                self.evidence.get(exit).ok_or(Error::LaunchUnavailable)?,
            )?;
            if !same_value(minted, &evidence)? {
                return Err(Error::OwnershipMismatch);
            }
            staging::accept(&spec, &evidence, &self.record)?;
            if spec.container_id != id.as_str() {
                return Err(Error::ContainerMismatch);
            }
            Ok(spec)
        }
    }

    fn nonce() -> String {
        use sha2::Digest;
        let seed = format!(
            "container-lab-{}-{}",
            std::process::id(),
            vprouter_core::health::boot_seconds()
        );
        sha2::Sha256::digest(seed.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The post-start inspect child itself completed and gave a verdict: the
    /// refusal is the product's decision on real facts, not a broken child.
    fn verdict(docker: &LabDocker, id: &ContainerId) -> std::result::Result<(), String> {
        let prefix = format!("inspect_container {} -> ", id.as_str());
        let seen = docker
            .log
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix(&prefix))
            .ok_or("no post-start inspect")?;
        require(
            matches!(seen, "exited" | "running"),
            &format!("the inspect child itself failed: {seen}"),
        )
    }
    /// One staging call; prints its path so a run log shows which branch ran.
    fn attempt(
        what: &str,
        plan: &Plan,
        outcome: Outcome,
        docker: &mut LabDocker,
        host: &mut Memory,
    ) -> std::result::Result<LaunchSpec, Blocked> {
        docker.log.clear();
        let result = stage(plan, outcome, docker, host);
        println!(
            "container_lab: {what}: {} via {:?}",
            match &result {
                Ok(_) => "staged".to_owned(),
                Err(b) => format!("{b:?}"),
            },
            docker.log
        );
        result
    }

    pub fn run() -> std::result::Result<(), String> {
        pristine("entry")?;
        let image_id = docker_cli(&["image", "inspect", "--format", "{{.Id}}", IMAGE])?;
        let hex = image_id
            .strip_prefix("sha256:")
            .ok_or("lab image id is not sha256")?;
        let image_ref = format!("vprouter-gateway-lab@sha256:{hex}");
        let digest = nonce();
        let label = digest[..16].to_owned();
        let record = super::super::super::tests::record();
        let mut docker = LabDocker {
            inner: Confined,
            nonce: LabelValue::parse(&label).map_err(|_| "nonce label")?,
            log: Vec::new(),
            created: Vec::new(),
        };
        let mut host = Memory {
            record: record.clone(),
            spec: BTreeMap::new(),
            evidence: BTreeMap::new(),
            created: None,
        };
        // 6b runs with the product owner's own descriptors open and
        // inventoried, as `run` holds them: every confined Docker child
        // checks `inventory::verify()` against them.
        let scratch = super::super::dir::tests::Scratch::new("container-lab");
        let held = super::super::manager::lab_owner_descriptors(&scratch.runtime())
            .map_err(|e| format!("owner descriptors: {e:?}"))?;
        let result = scenarios(&digest, &record, &image_ref, &mut docker, &mut host);
        drop(held);
        drop(scratch);
        // Cleanup by ID, then prove nothing with this nonce is left.
        for id in docker.created.clone() {
            let _ = docker.inner.stop(&id);
            let _ = docker.inner.remove(&id);
        }
        let left = docker_cli(&[
            "ps",
            "-aq",
            "--no-trunc",
            "--filter",
            &format!("label=vprouter.test={label}"),
        ])?;
        pristine("cleanup")?;
        result?;
        require(left.is_empty(), &format!("containers left behind: {left}"))?;
        println!(
            "container_lab: removed {} container(s) labelled vprouter.test={label}",
            docker.created.len()
        );
        println!("container_lab: PASS");
        Ok(())
    }

    fn scenarios(
        digest: &str,
        record: &AllocationRecord,
        image_ref: &str,
        docker: &mut LabDocker,
        host: &mut Memory,
    ) -> std::result::Result<(), String> {
        // 1. A pin that cannot be verified: typed refusal, no Docker write.
        let absent = Plan::new(
            digest,
            record,
            &format!("vprouter-gateway-lab@sha256:{}", "0".repeat(64)),
        )
        .map_err(|b| format!("plan: {b:?}"))?;
        let r = attempt("absent image", &absent, Outcome::Fresh, docker, host);
        require(
            r.err() == Some(Blocked::ImagePin),
            "absent image is ImagePin",
        )?;
        require(
            docker.writes().is_empty(),
            "no docker write before the refusal",
        )?;
        require(docker.created.is_empty(), "nothing created")?;
        pristine("absent image")?;

        // 2. Fresh: create -> start -> inspect -> staged | typed refusal.
        let plan = Plan::new(digest, record, image_ref).map_err(|b| format!("plan: {b:?}"))?;
        let r = attempt("fresh", &plan, Outcome::Fresh, docker, host);
        pristine("fresh")?;
        let created = docker
            .created
            .first()
            .cloned()
            .ok_or("fresh created nothing")?;
        let w = docker.writes();
        require(
            w.first().map(String::as_str) == Some("create")
                && w.get(1) == Some(&format!("start {}", created.as_str())),
            "fresh creates then starts",
        )?;
        let labels = docker_cli(&[
            "inspect",
            "--format",
            "{{index .Config.Labels \"vprouter.test\"}} {{.HostConfig.NetworkMode}}",
            created.as_str(),
        ])?;
        require(
            labels == format!("{} none", &digest[..16]),
            &format!("test label and NetworkMode none: {labels}"),
        )?;
        let running_stage = match r {
            Ok(spec) => {
                // Staged -> loaded -> accepted -> the guard's staging read.
                require(
                    spec.container_id == created.as_str(),
                    "spec names the container",
                )?;
                require(host.created.is_none(), "created record cleared once staged")?;
                let evidence = StagingEvidence::parse_staged(&host.evidence["one"])
                    .map_err(|e| format!("staging read: {e:?}"))?;
                spec.bind_staging(&evidence)
                    .map_err(|e| format!("bind_staging: {e:?}"))?;
                println!("container_lab: fresh staged and read back");
                // Keep the real init running for the crash-restart case.
                Some(spec)
            }
            Err(blocked) => {
                // The container did not stay up (this host has no AppArmor
                // `docker-default`, so the reviewed init refuses and exits).
                // The refusal is typed, recorded, and the container stopped.
                require(blocked == lifecycle(), "post-create refusal is Lifecycle")?;
                verdict(docker, &created)?;
                require(
                    w.last() == Some(&format!("stop {}", created.as_str())),
                    "the started container is stopped",
                )?;
                require(
                    host.created.as_deref() == Some(created.as_str()),
                    "the container stays recorded",
                )?;
                require(host.spec.is_empty(), "nothing staged")?;
                let running = docker_cli(&[
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    created.as_str(),
                ])?;
                require(running == "false", "not left running")?;
                // 3. The next call removes the recorded container and refuses.
                let r = attempt("leftover", &plan, Outcome::Fresh, docker, host);
                require(r.err() == Some(lifecycle()), "leftover call refuses")?;
                require(
                    docker.writes() == [format!("remove {}", created.as_str())],
                    "leftover is stopped and removed",
                )?;
                require(host.created.is_none(), "created record cleared")?;
                require(
                    docker_cli(&["inspect", created.as_str()]).is_err(),
                    "leftover container is gone",
                )?;
                pristine("leftover")?;
                None
            }
        };

        // Use the original running stage on gateway-capable hosts. After an
        // early init exit only the stopped-object refusal can be exercised.
        let was_running = running_stage.is_some();
        let (restart, old) = if let Some(old) = running_stage {
            (created, old)
        } else {
            let restart = docker
                .create(plan.create().map_err(|e| format!("create: {e:?}"))?)
                .map_err(|e| format!("lab create: {e:?}"))?;
            let producer = StagingProducer::new(
                record,
                &record.exits[0],
                image_ref,
                &format!("sha256:{}", &image_ref[image_ref.len() - 64..]),
            )
            .map_err(|e| format!("producer: {e:?}"))?;
            let old = producer
                .spec(restart.as_str(), "2026-01-01T00:00:00Z", 1)
                .map_err(|e| format!("spec: {e:?}"))?;
            host.spec.insert(
                "one".into(),
                serde_json::to_vec(&old).map_err(|e| e.to_string())?,
            );
            host.evidence.insert(
                "one".into(),
                serde_json::to_vec(&producer.evidence().map_err(|e| format!("{e:?}"))?)
                    .map_err(|e| e.to_string())?,
            );
            (restart, old)
        };
        let before = docker.created.len();
        let r = attempt("restart", &plan, Outcome::RestartContainer, docker, host);
        pristine("restart")?;
        require(docker.created.len() == before, "restart never creates")?;
        let w = docker.writes();
        let start = format!("start {}", restart.as_str());
        let stop = format!("stop {}", restart.as_str());
        if was_running {
            require(
                w.starts_with(&[stop.clone(), start]),
                "running restart must stop then start",
            )?;
        } else {
            require(
                w.first() == Some(&start),
                "stopped restart starts the staged id",
            )?;
        }
        match r {
            Ok(spec) => {
                require(
                    spec.container_id == restart.as_str(),
                    "restaged the same id",
                )?;
                require(
                    spec.started_at != old.started_at
                        && spec.process_start_time != old.process_start_time,
                    "a new Docker time and kernel start time are staged",
                )?;
                docker
                    .inner
                    .stop(&restart)
                    .map_err(|e| format!("stop: {e:?}"))?;
            }
            Err(blocked) => {
                require(blocked == lifecycle(), "restart refusal is Lifecycle")?;
                verdict(docker, &restart)?;
                require(
                    w.last() == Some(&format!("stop {}", restart.as_str())),
                    "restart failure stops it",
                )?;
                let running = docker_cli(&[
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    restart.as_str(),
                ])?;
                require(running == "false", "not left running")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::evidence::LOCAL_PIN_NAME;
    use super::*;
    use std::collections::BTreeMap;

    const HEX: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const STARTED: &str = "2026-11-27T10:00:00.123456789Z";

    fn record() -> AllocationRecord {
        super::super::super::tests::record()
    }
    fn plan(name: &str) -> Plan {
        Plan::new(&"f".repeat(64), &record(), &format!("{name}@sha256:{HEX}")).unwrap()
    }
    fn id(c: char) -> ContainerId {
        ContainerId::parse(&c.to_string().repeat(64)).unwrap()
    }

    #[derive(Default)]
    struct Fake {
        log: Vec<String>,
        image_ok: bool,
        create_ok: bool,
        start_ok: bool,
        running: bool,
        object: Option<ContainerId>,
        currently_running: bool,
        started: bool,
        miss_stop: bool,
        stale_time: bool,
        stale_ticks: bool,
        read_error: bool,
        foreign_object: bool,
        corrupt_evidence: bool,
        stale_spec: bool,
        disk_evidence: BTreeMap<String, Vec<u8>>,
        foreign_image: bool,
        pin: Option<PinRecord>,
        staged: BTreeMap<String, LaunchSpec>,
        created: Option<String>,
        write_ok: bool,
        record_ok: bool,
    }
    impl Fake {
        fn healthy() -> Self {
            Self {
                image_ok: true,
                create_ok: true,
                start_ok: true,
                running: true,
                write_ok: true,
                record_ok: true,
                ..Self::default()
            }
        }
        fn stage_old(&mut self, plan: &Plan, running: bool) {
            let spec = staged_spec('b', &plan.image_ref);
            let p =
                StagingProducer::new(&plan.record, &plan.exit, &plan.image_ref, &plan.content_id)
                    .unwrap();
            self.disk_evidence.insert(
                plan.exit_id().into(),
                serde_json::to_vec(&p.evidence().unwrap()).unwrap(),
            );
            self.staged.insert(plan.exit_id().into(), spec);
            self.object = Some(id('b'));
            self.currently_running = running;
        }
        fn writes(&self) -> Vec<&str> {
            self.log
                .iter()
                .map(String::as_str)
                .filter(|l| {
                    ["create", "start", "stop", "remove"]
                        .iter()
                        .any(|v| l.starts_with(v))
                })
                .collect()
        }
        fn report(&self, running: bool) -> docker_inspect::Report {
            let content = if self.foreign_image { "e" } else { "d" };
            docker_inspect::Report {
                facts: docker_inspect::Facts {
                    container_id: self.object.clone(),
                    running,
                    pid: if running { 4242 } else { 0 },
                    layout: super::super::super::evidence::DockerCgroupLayout::Cgroupfs,
                    started_at: if running {
                        STARTED.into()
                    } else {
                        String::new()
                    },
                    image_id: format!("sha256:{}", content.repeat(64)),
                },
                process_start_time: running.then_some(777),
            }
        }
    }
    impl Docker for Fake {
        fn inspect_image(
            &mut self,
            _: &StagingProducer,
            _: Option<&PinRecord>,
        ) -> Result<docker_inspect::Report> {
            self.log.push("inspect_image".into());
            if !self.image_ok {
                return Err(Error::ChildFailed);
            }
            Ok(self.report(false))
        }
        fn lookup(
            &mut self,
            p: &StagingProducer,
            r: Option<&PinRecord>,
            name: &ContainerName,
            id: Option<&ContainerId>,
        ) -> Result<Option<(ContainerId, docker_inspect::Report)>> {
            let _ = (p, r, name);
            self.log.push(format!(
                "inspect_container {}",
                id.map_or("name", |i| &i.as_str()[..1])
            ));
            if self.foreign_object || self.read_error {
                return Err(Error::ContainerMismatch);
            }
            let Some(observed) = self.object.as_ref() else {
                return Ok(None);
            };
            if id.is_some_and(|id| id != observed) {
                return Ok(None);
            }
            let mut report = self.report(self.currently_running);
            if self.currently_running && !self.started {
                report.facts.started_at = "2026-11-26T08:00:00Z".into();
                report.process_start_time = Some(5);
            }
            if self.started && self.stale_time {
                report.facts.started_at = "2026-11-26T08:00:00Z".into();
            }
            if self.started && self.stale_ticks {
                report.process_start_time = Some(5);
            }
            Ok(Some((observed.clone(), report)))
        }
        fn create(&mut self, create: GatewayCreate) -> Result<ContainerId> {
            let _ = create;
            self.log.push("create".into());
            if !self.create_ok || self.object.is_some() {
                return Err(Error::DockerUnavailable);
            }
            self.object = Some(id('c'));
            self.started = false;
            Ok(id('c'))
        }
        fn start(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("start {}", &id.as_str()[..1]));
            if self.start_ok && !self.currently_running {
                self.currently_running = self.running;
                self.started = true;
                Ok(())
            } else {
                Err(Error::DockerUnavailable)
            }
        }
        fn stop(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("stop {}", &id.as_str()[..1]));
            if !self.miss_stop {
                self.currently_running = false;
            }
            Ok(())
        }
        fn remove(&mut self, id: &ContainerId) -> Result<()> {
            self.log.push(format!("remove {}", &id.as_str()[..1]));
            self.object = None;
            Ok(())
        }
    }
    impl Host for Fake {
        fn pin_record(&mut self, _: &str) -> Result<Option<PinRecord>> {
            Ok(self.pin.clone())
        }
        fn staged(&mut self, _: &str, exit: &str) -> Result<Option<LaunchSpec>> {
            Ok(self.staged.get(exit).cloned())
        }
        fn created(&mut self, _: &str, _: &str) -> Result<Option<String>> {
            Ok(self.created.clone())
        }
        fn record_created(&mut self, _: &str, _: &str, id: &ContainerId) -> Result<()> {
            self.log.push("record_created".into());
            if !self.record_ok {
                return Err(Error::UnsafeInput);
            }
            self.created = Some(id.as_str().to_owned());
            Ok(())
        }
        fn clear_created(&mut self, _: &str, _: &str) -> Result<()> {
            self.log.push("clear_created".into());
            self.created = None;
            Ok(())
        }
        fn write(&mut self, _: &str, spec: &LaunchSpec, evidence: &StagingEvidence) -> Result<()> {
            self.log.push("write".into());
            if !self.write_ok {
                return Err(Error::Interrupted);
            }
            let mut bytes = serde_json::to_vec(evidence).map_err(|_| Error::InvalidSpec)?;
            if self.corrupt_evidence {
                bytes.truncate(2);
            }
            self.disk_evidence.insert(spec.exit.exit_id.clone(), bytes);
            let mut persisted = spec.clone();
            if self.stale_spec {
                persisted.process_start_time += 1;
            }
            self.staged.insert(spec.exit.exit_id.clone(), persisted);
            Ok(())
        }
        fn load_accept(
            &mut self,
            _: &str,
            exit: &str,
            evidence: &StagingEvidence,
            id: &ContainerId,
        ) -> Result<LaunchSpec> {
            self.log.push("load_accept".into());
            let spec = self
                .staged
                .get(exit)
                .cloned()
                .ok_or(Error::LaunchUnavailable)?;
            let persisted = StagingEvidence::parse_staged(
                self.disk_evidence
                    .get(exit)
                    .ok_or(Error::LaunchUnavailable)?,
            )?;
            if !same_value(evidence, &persisted)? {
                return Err(Error::OwnershipMismatch);
            }
            staging::accept(&spec, &persisted, &record())?;
            if spec.container_id != id.as_str() {
                return Err(Error::ContainerMismatch);
            }
            Ok(spec)
        }
    }
    /// One fake that is both sides, so the log records the full interleaving.
    fn both(
        fake: &mut Fake,
        plan: &Plan,
        outcome: Outcome,
    ) -> std::result::Result<LaunchSpec, Blocked> {
        let cell = std::cell::RefCell::new(std::mem::take(fake));
        let result = {
            let mut d = Split(&cell);
            let mut h = Split(&cell);
            stage(plan, outcome, &mut d, &mut h)
        };
        *fake = cell.into_inner();
        result
    }
    struct Split<'a>(&'a std::cell::RefCell<Fake>);
    impl Docker for Split<'_> {
        fn inspect_image(
            &mut self,
            p: &StagingProducer,
            r: Option<&PinRecord>,
        ) -> Result<docker_inspect::Report> {
            self.0.borrow_mut().inspect_image(p, r)
        }
        fn lookup(
            &mut self,
            p: &StagingProducer,
            r: Option<&PinRecord>,
            name: &ContainerName,
            id: Option<&ContainerId>,
        ) -> Result<Option<(ContainerId, docker_inspect::Report)>> {
            self.0.borrow_mut().lookup(p, r, name, id)
        }
        fn create(&mut self, c: GatewayCreate) -> Result<ContainerId> {
            self.0.borrow_mut().create(c)
        }
        fn start(&mut self, id: &ContainerId) -> Result<()> {
            self.0.borrow_mut().start(id)
        }
        fn stop(&mut self, id: &ContainerId) -> Result<()> {
            self.0.borrow_mut().stop(id)
        }
        fn remove(&mut self, id: &ContainerId) -> Result<()> {
            self.0.borrow_mut().remove(id)
        }
    }
    impl Host for Split<'_> {
        fn pin_record(&mut self, c: &str) -> Result<Option<PinRecord>> {
            self.0.borrow_mut().pin_record(c)
        }
        fn staged(&mut self, d: &str, e: &str) -> Result<Option<LaunchSpec>> {
            self.0.borrow_mut().staged(d, e)
        }
        fn created(&mut self, d: &str, e: &str) -> Result<Option<String>> {
            Host::created(&mut *self.0.borrow_mut(), d, e)
        }
        fn record_created(&mut self, d: &str, e: &str, id: &ContainerId) -> Result<()> {
            self.0.borrow_mut().record_created(d, e, id)
        }
        fn clear_created(&mut self, d: &str, e: &str) -> Result<()> {
            self.0.borrow_mut().clear_created(d, e)
        }
        fn write(&mut self, d: &str, s: &LaunchSpec, e: &StagingEvidence) -> Result<()> {
            self.0.borrow_mut().write(d, s, e)
        }
        fn load_accept(
            &mut self,
            d: &str,
            x: &str,
            e: &StagingEvidence,
            id: &ContainerId,
        ) -> Result<LaunchSpec> {
            self.0.borrow_mut().load_accept(d, x, e, id)
        }
    }
    fn staged_spec(c: char, image: &str) -> LaunchSpec {
        let r = record();
        let p = StagingProducer::new(&r, &r.exits[0], image, &format!("sha256:{HEX}")).unwrap();
        p.spec(id(c).as_str(), "2026-11-26T08:00:00Z", 5).unwrap()
    }
    fn lab_ref() -> String {
        format!("vprouter-gateway-lab@sha256:{HEX}")
    }

    #[test]
    fn fresh_verifies_the_pin_then_creates_starts_and_stages() {
        let plan = plan("vprouter-gateway-lab");
        let mut fake = Fake::healthy();
        let spec = both(&mut fake, &plan, Outcome::Fresh).unwrap();
        assert_eq!(
            fake.log,
            [
                "inspect_image",
                "create",
                "record_created",
                "start c",
                "inspect_container c",
                "write",
                "load_accept",
                "clear_created",
            ]
        );
        assert_eq!(spec.container_id, id('c').as_str());
        assert_eq!(spec.started_at, STARTED);
        assert_eq!(spec.process_start_time, 777);
        assert_eq!(spec.image_ref, lab_ref());
        assert!(fake.created.is_none());
    }

    #[test]
    fn restart_and_reboot_start_the_staged_container_and_never_create() {
        let plan = plan("vprouter-gateway-lab");
        for outcome in [Outcome::RestartContainer, Outcome::TerminalByReboot] {
            let mut fake = Fake::healthy();
            fake.stage_old(&plan, false);
            let spec = both(&mut fake, &plan, outcome).unwrap();
            assert_eq!(fake.writes(), ["start b"], "{outcome:?}");
            assert_eq!(spec.container_id, id('b').as_str());
            // A new start time and StartedAt are staged: nothing is adopted.
            assert_eq!(spec.started_at, STARTED);
            assert_eq!(spec.process_start_time, 777);
        }
        // TerminalByReboot with nothing staged starts fresh.
        let mut fake = Fake::healthy();
        both(&mut fake, &plan, Outcome::TerminalByReboot).unwrap();
        assert_eq!(fake.writes(), ["create", "start c"]);
        // RestartContainer with nothing staged has no identity to act on.
        let mut fake = Fake::healthy();
        assert_eq!(
            both(&mut fake, &plan, Outcome::RestartContainer).err(),
            Some(Blocked::Ambiguous)
        );
        assert!(fake.writes().is_empty());
        // The other outcomes never reach Docker.
        for outcome in [
            Outcome::Blocked,
            Outcome::WaitOldScopes {
                kill_at_deadline: true,
            },
        ] {
            let mut fake = Fake::healthy();
            assert!(both(&mut fake, &plan, outcome).is_err());
            assert!(fake.log.is_empty());
        }
    }

    #[test]
    fn journal_less_running_gateway_requires_a_verified_stop_and_two_new_start_values() {
        use super::super::reconcile::{self, Boot, Container, Inputs, Journal, Scopes};
        let plan = plan("vprouter-gateway-lab");
        let next = reconcile::reconcile(Inputs {
            journal: Journal::None,
            boot: Boot::Same,
            scopes: Scopes::Absent,
            container: Container::Stopped,
            deadline_passed: false,
        });
        assert_eq!(next, Outcome::RestartContainer);
        let mut fake = Fake::healthy();
        fake.stage_old(&plan, true);
        both(&mut fake, &plan, next).unwrap();
        assert_eq!(fake.writes(), ["stop b", "start b"]);
        let mut fake = Fake::healthy();
        fake.stage_old(&plan, true);
        fake.miss_stop = true;
        assert_eq!(both(&mut fake, &plan, next).err(), Some(Blocked::Ambiguous));
        assert_eq!(fake.writes(), ["stop b"]);
        for stale_docker_time in [false, true] {
            let mut fake = Fake::healthy();
            fake.stage_old(&plan, true);
            fake.stale_time = stale_docker_time;
            fake.stale_ticks = !stale_docker_time;
            assert_eq!(both(&mut fake, &plan, next).err(), Some(Blocked::Ambiguous));
            assert_eq!(fake.writes(), ["stop b", "start b", "stop b"]);
            assert_eq!(fake.staged["one"].process_start_time, 5);
        }
    }

    #[test]
    fn confirmed_absence_and_name_collision_recover_created_records() {
        let plan = plan("vprouter-gateway-lab");
        let mut fake = Fake::healthy();
        fake.created = Some(id('c').as_str().to_owned());
        fake.read_error = true;
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(Blocked::Ambiguous)
        );
        assert!(fake.created.is_some());
        fake.read_error = false;
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(lifecycle())
        );
        assert!(fake.created.is_none());
        assert!(fake.writes().is_empty());
        fake.object = Some(id('c'));
        assert!(both(&mut fake, &plan, Outcome::Fresh).is_err());
        assert_eq!(fake.created.as_deref(), Some(id('c').as_str()));
        assert_eq!(fake.writes(), ["create"]);
        fake.foreign_object = true;
        fake.log.clear();
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(Blocked::Ambiguous)
        );
        assert!(fake.writes().is_empty());
        assert!(fake.created.is_some());
        fake.created = None;
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(Blocked::Ambiguous)
        );
        assert!(fake.created.is_none());
        assert_eq!(fake.writes(), ["create"]);
    }

    #[test]
    fn persisted_evidence_is_required_before_restart_and_after_create() {
        let plan = plan("vprouter-gateway-lab");
        let mut fake = Fake::healthy();
        fake.stage_old(&plan, true);
        fake.disk_evidence.clear();
        assert_eq!(
            both(&mut fake, &plan, Outcome::RestartContainer).err(),
            Some(Blocked::Ambiguous)
        );
        assert!(fake.writes().is_empty());
        let mut fake = Fake::healthy();
        fake.corrupt_evidence = true;
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(Blocked::Ambiguous)
        );
        assert_eq!(fake.created.as_deref(), Some(id('c').as_str()));
        assert_eq!(fake.writes(), ["create", "start c", "stop c"]);
        let mut fake = Fake::healthy();
        fake.stale_spec = true;
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(Blocked::Ambiguous)
        );
        assert_eq!(fake.created.as_deref(), Some(id('c').as_str()));
    }

    #[test]
    fn a_refusal_before_the_create_writes_nothing_to_docker() {
        let lab = plan("vprouter-gateway-lab");
        // The image pin cannot be verified.
        let mut fake = Fake::healthy();
        fake.image_ok = false;
        assert_eq!(
            both(&mut fake, &lab, Outcome::Fresh).err(),
            Some(Blocked::ImagePin)
        );
        assert!(fake.writes().is_empty());
        // The daemon reports another image ID.
        let mut fake = Fake::healthy();
        fake.foreign_image = true;
        assert_eq!(
            both(&mut fake, &lab, Outcome::Fresh).err(),
            Some(Blocked::ImagePin)
        );
        assert!(fake.writes().is_empty());
        // A local pin reference with no pin record: refused before Docker.
        let local = plan(LOCAL_PIN_NAME);
        let mut fake = Fake::healthy();
        assert_eq!(
            both(&mut fake, &local, Outcome::Fresh).err(),
            Some(Blocked::ImagePin)
        );
        assert!(fake.log.is_empty());
        // A staged container under another image is not restarted.
        let mut fake = Fake::healthy();
        fake.staged.insert(
            "one".into(),
            staged_spec('b', &format!("other@sha256:{HEX}")),
        );
        assert_eq!(
            both(&mut fake, &lab, Outcome::RestartContainer).err(),
            Some(Blocked::ImagePin)
        );
        assert!(fake.log.is_empty());
        // `gateway_image` forms that can never bind a spec.
        for image in [
            format!("sha256:{HEX}"),
            "x@sha256:short".into(),
            String::new(),
        ] {
            assert_eq!(
                Plan::new(&"f".repeat(64), &record(), &image).err(),
                Some(Blocked::ImagePin),
                "{image}"
            );
        }
    }

    #[test]
    fn a_failure_after_the_create_leaves_the_container_recorded_and_stopped() {
        let plan = plan("vprouter-gateway-lab");
        // Start fails: stopped at once, still recorded.
        let mut fake = Fake::healthy();
        fake.start_ok = false;
        assert!(both(&mut fake, &plan, Outcome::Fresh).is_err());
        assert_eq!(fake.writes(), ["create", "start c", "stop c"]);
        assert_eq!(fake.created.as_deref(), Some(id('c').as_str()));
        // The container exited before it could be read back.
        let mut fake = Fake::healthy();
        fake.running = false;
        assert!(both(&mut fake, &plan, Outcome::Fresh).is_err());
        assert_eq!(fake.writes(), ["create", "start c", "stop c"]);
        assert!(fake.created.is_some());
        assert!(fake.staged.is_empty());
        // The staged pair could not be written.
        let mut fake = Fake::healthy();
        fake.write_ok = false;
        assert!(both(&mut fake, &plan, Outcome::Fresh).is_err());
        assert_eq!(fake.writes(), ["create", "start c", "stop c"]);
        assert!(fake.created.is_some());
        // The next call stops and removes the recorded container first, and
        // refuses so that call stays inside its own budget.
        fake.write_ok = true;
        fake.log.clear();
        assert_eq!(
            both(&mut fake, &plan, Outcome::Fresh).err(),
            Some(lifecycle())
        );
        assert_eq!(fake.writes(), ["remove c"]);
        assert!(fake.created.is_none());
        // ...and the one after that starts clean.
        fake.log.clear();
        both(&mut fake, &plan, Outcome::Fresh).unwrap();
        // A lost ID leaves the fixed-name object unstarted for confined recovery.
        let mut fake = Fake::healthy();
        fake.record_ok = false;
        assert!(both(&mut fake, &plan, Outcome::Fresh).is_err());
        assert_eq!(fake.writes(), ["create"]);
    }

    #[test]
    fn a_matching_created_record_is_cleared_after_the_replacement_stage() {
        let plan = plan("vprouter-gateway-lab");
        let mut fake = Fake::healthy();
        fake.stage_old(&plan, false);
        fake.created = Some(id('b').as_str().to_owned());
        both(&mut fake, &plan, Outcome::RestartContainer).unwrap();
        assert_eq!(fake.writes(), ["start b"]);
    }

    #[test]
    fn the_step_fits_its_bounds() {
        use super::super::manager::READINESS_BOUND;
        use super::super::quarantine::BOUND as QUARANTINE;
        use super::super::watchdog::{FEED_INTERVAL, WATCHDOG};
        // The constants 6b is built from are the children's own budgets.
        let create =
            docker_lifecycle::Request::Create(plan("vprouter-gateway-lab").create().unwrap());
        assert_eq!(verb(&create), VERB);
        assert_eq!(verb(&docker_lifecycle::Request::Start(id('a'))), VERB);
        assert_eq!(
            verb(&docker_lifecycle::Request::Stop(id('a'), ABORT_GRACE)),
            VERB
        );
        assert_eq!(verb(&docker_lifecycle::Request::Remove(id('a'))), VERB);
        assert_eq!(WORST_CASE, Duration::from_millis(35_500));
        // Readiness: quarantine + 6b inside READINESS_BOUND, leaving room for
        // steps 7-8 (W4-B's budget).
        assert!(QUARANTINE + WORST_CASE < READINESS_BOUND);
        assert_eq!(
            READINESS_BOUND - QUARANTINE - WORST_CASE,
            Duration::from_millis(14_500)
        );
        // The leftover cleanup path is shorter than the main path.
        assert!(INSPECT * 3 + VERB * 2 < WORST_CASE);
        // Watchdog: a feed is due at most FEED_INTERVAL after the last one,
        // the whole advance runs synchronously inside one loop iteration, and
        // the feed gate follows it. The loop stamps owner progress right
        // after `advance` returns, so `permit`'s `owner_progress < HEARTBEAT`
        // holds at that gate; the bound that matters is the manager's 90 s.
        // No guard exists during 6b, so no guard heartbeat can be starved.
        assert!(FEED_INTERVAL + QUARANTINE + WORST_CASE < WATCHDOG);
        assert_eq!(
            WATCHDOG - FEED_INTERVAL - QUARANTINE - WORST_CASE,
            Duration::from_millis(29_500)
        );
    }

    #[test]
    fn gateway_image_comes_only_from_this_deployments_public_configuration() {
        let config = serde_json::json!({"schema_version":2,"deployment_id":"launchlab","site":"debdev",
            "gateway_image":format!("vprouter-gateway-lab@sha256:{HEX}"),
            "exits":[{"id":"one","enabled":true,"state_dir":"/var/lib/launchlab/one","mode":{"kind":"direct"}}],
            "dependency_adapters":[],"client_policies":[]});
        let bytes = serde_json::to_vec(&config).unwrap();
        let digest = vprouter_core::status_document::deployment_digest("launchlab");
        assert_eq!(gateway_image_from(&digest, &bytes).unwrap(), lab_ref());
        assert_eq!(
            gateway_image_from(&"f".repeat(64), &bytes).err(),
            Some(Error::OwnershipMismatch)
        );
        assert_eq!(
            gateway_image_from(&digest, b"{").err(),
            Some(Error::InvalidSpec)
        );
        // The name is fixed per digest and exit and fits Docker's grammar.
        let p = plan("vprouter-gateway-lab");
        assert_eq!(
            p.name().unwrap().as_str(),
            format!("vprouter-v2-gw-{}-one", "f".repeat(16))
        );
    }
}
