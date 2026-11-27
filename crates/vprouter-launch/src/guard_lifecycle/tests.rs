//! Engine and product-driver unit tests with a fake `OwnerLink`, a fake
//! clock and a scripted driver. No fork, no namespace, no Docker: every
//! privileged path lives in the `operational_lab` target instead.
use super::super::Error;
use super::super::guard_link::{GuardProgress, GuardRequest, GuardStep, OwnerLink};
use super::engine::{
    Advance, Clock, Driver, Engine, HEARTBEAT_CONTRACT, HEARTBEAT_INTERVAL, Heart, SERVE_INTERVAL,
    STOP_ORDER, Seam, Step, StepError, StopStage, Stopped, TICK,
};
use super::product::{self, OperationStep};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::os::fd::OwnedFd;
use std::time::Duration;
use vprouter_core::status_document::StatusReason;

// ---------------------------------------------------------------------------
// Fakes.

#[derive(Default)]
struct Link {
    reports: RefCell<Vec<GuardProgress>>,
    /// Requests delivered once the clock reaches `at` (boot seconds).
    requests: RefCell<VecDeque<(f64, Request)>>,
    clock: Option<std::rc::Rc<FakeClock>>,
}
#[derive(Clone)]
enum Request {
    Enroll(&'static str),
    Stop,
}
impl OwnerLink for Link {
    fn report(&self, progress: GuardProgress) -> super::super::Result<()> {
        self.reports.borrow_mut().push(progress);
        Ok(())
    }
    fn next_request(&self) -> super::super::Result<Option<GuardRequest>> {
        let now = self.clock.as_ref().map_or(f64::INFINITY, |c| c.now.get());
        let mut queue = self.requests.borrow_mut();
        match queue.front() {
            Some((at, _)) if *at <= now => {}
            _ => return Ok(None),
        }
        let (_, request) = queue.pop_front().ok_or(Error::Interrupted)?;
        Ok(Some(match request {
            Request::Stop => GuardRequest::Stop,
            Request::Enroll(exit) => GuardRequest::Enroll {
                exit: exit.into(),
                key: key(),
            },
        }))
    }
}
fn key() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

#[derive(Default)]
struct FakeClock {
    now: Cell<f64>,
    beats: RefCell<Vec<f64>>,
}
impl Clock for FakeClock {
    fn now(&self) -> f64 {
        self.now.get()
    }
    fn sleep(&self, duration: Duration) {
        self.now.set(self.now.get() + duration.as_secs_f64());
    }
}
impl Heart for FakeClock {
    fn beat(&self) -> super::super::Result<()> {
        self.beats.borrow_mut().push(self.now.get());
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Ev {
    Step(GuardStep),
    Enroll(String),
    Serve,
    Park,
    Stop(StopStage),
}
#[derive(Default)]
struct Script {
    /// Results per step, consumed front first; an empty script means Done.
    steps: HashMap<&'static str, VecDeque<Step<Advance>>>,
    enroll: VecDeque<Step<()>>,
    serve: VecDeque<Step<()>>,
    park: VecDeque<Step<()>>,
    stop: HashMap<&'static str, Step<Stopped>>,
    events: Vec<Ev>,
}
fn name(step: GuardStep) -> &'static str {
    match step {
        GuardStep::Container => "container",
        GuardStep::Staging => "staging",
        GuardStep::Bootstrap => "bootstrap",
        GuardStep::Activation => "activation",
        GuardStep::Operation => "operation",
        GuardStep::Serving => "serving",
        GuardStep::Stopping => "stopping",
    }
}
fn stage_name(stage: StopStage) -> &'static str {
    match stage {
        StopStage::LocalApiWithdraw => "withdraw",
        StopStage::ScopesOffline => "offline",
        StopStage::MonitorStop => "monitor",
        StopStage::DaemonStop => "daemon",
        StopStage::ContainerStop => "container",
    }
}
impl Script {
    fn on(mut self, step: GuardStep, results: impl IntoIterator<Item = Step<Advance>>) -> Self {
        self.steps.entry(name(step)).or_default().extend(results);
        self
    }
}
impl Driver for Script {
    fn step(&mut self, step: GuardStep) -> Step<Advance> {
        self.events.push(Ev::Step(step));
        self.steps
            .get_mut(name(step))
            .and_then(VecDeque::pop_front)
            .unwrap_or(Ok(Advance::Done))
    }
    fn enroll(&mut self, exit: &str, key: OwnedFd) -> Step<()> {
        drop(key);
        self.events.push(Ev::Enroll(exit.into()));
        self.enroll.pop_front().unwrap_or(Ok(()))
    }
    fn serve(&mut self) -> Step<()> {
        self.events.push(Ev::Serve);
        self.serve.pop_front().unwrap_or(Ok(()))
    }
    fn park(&mut self) -> Step<()> {
        self.events.push(Ev::Park);
        self.park.pop_front().unwrap_or(Ok(()))
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        self.events.push(Ev::Stop(stage));
        self.stop
            .get(stage_name(stage))
            .copied()
            .unwrap_or(Ok(Stopped::Done))
    }
}

struct Run {
    result: super::super::Result<()>,
    reports: Vec<GuardProgress>,
    events: Vec<Ev>,
    beats: Vec<f64>,
    end: f64,
}
fn run(mut script: Script, requests: Vec<(f64, Request)>) -> Run {
    let clock = std::rc::Rc::new(FakeClock::default());
    clock.now.set(1000.);
    let link = Link {
        requests: RefCell::new(
            requests
                .into_iter()
                .map(|(at, r)| (1000. + at, r))
                .collect(),
        ),
        clock: Some(clock.clone()),
        ..Link::default()
    };
    let result = Engine::new(&link, &*clock, &*clock).run(&mut script);
    Run {
        result,
        reports: link.reports.take(),
        events: script.events,
        beats: clock.beats.take(),
        end: clock.now.get(),
    }
}
fn running(step: GuardStep) -> GuardProgress {
    GuardProgress::Running { step }
}
fn blocked(step: GuardStep, reason: StatusReason) -> GuardProgress {
    GuardProgress::Blocked { step, reason }
}
const CHAIN_REPORTS: [GuardStep; 6] = [
    GuardStep::Container,
    GuardStep::Staging,
    GuardStep::Bootstrap,
    GuardStep::Activation,
    GuardStep::Operation,
    GuardStep::Serving,
];
fn stops() -> Vec<Ev> {
    STOP_ORDER.into_iter().map(Ev::Stop).collect()
}

// ---------------------------------------------------------------------------
// Order and progress.

#[test]
fn every_step_is_announced_before_it_runs_in_the_fixed_order() {
    let r = run(Script::default(), vec![(20., Request::Stop)]);
    r.result.unwrap();
    let mut expected: Vec<_> = CHAIN_REPORTS.into_iter().map(running).collect();
    expected.push(running(GuardStep::Stopping));
    assert_eq!(r.reports, expected);
    let steps: Vec<_> = r
        .events
        .iter()
        .filter(|e| matches!(e, Ev::Step(_)))
        .cloned()
        .collect();
    assert_eq!(
        steps,
        super::engine::CHAIN.map(Ev::Step).to_vec(),
        "no step skipped, repeated or reordered"
    );
    // Serving ran on its cadence: at t=0, 5, 10, 15 (and 20 if before Stop).
    let serves = r.events.iter().filter(|e| **e == Ev::Serve).count();
    assert!((4..=5).contains(&serves), "{serves} serves in 20 s");
    assert_eq!(r.events[r.events.len() - 5..], stops()[..]);
}

#[test]
fn a_pending_step_is_polled_on_ticks_and_announced_once() {
    let script = Script::default().on(
        GuardStep::Activation,
        [
            Ok(Advance::Pending),
            Ok(Advance::Pending),
            Ok(Advance::Done),
        ],
    );
    let r = run(script, vec![(10., Request::Stop)]);
    r.result.unwrap();
    let activation = r
        .reports
        .iter()
        .filter(|p| **p == running(GuardStep::Activation))
        .count();
    assert_eq!(activation, 1);
    let polls = r
        .events
        .iter()
        .filter(|e| **e == Ev::Step(GuardStep::Activation))
        .count();
    assert_eq!(polls, 3);
}

// ---------------------------------------------------------------------------
// BLOCKED mapping.

#[test]
fn each_seam_has_one_fixed_public_reason() {
    use StatusReason as R;
    let table = [
        (Seam::Configuration, R::GuardUnavailable),
        (Seam::ImageVerification, R::ImagePinMismatch),
        (Seam::ContainerAdoption, R::AmbiguousResources),
        (Seam::HostAdmission, R::HostFirewallLegacyUnsupported),
        (Seam::OwnerCustody, R::GuardUnavailable),
        (Seam::Custody, R::ActivationPending),
        (Seam::PublicStructure, R::ProviderUnverified),
        (Seam::Enrollment, R::EnrollmentRequired),
        (Seam::Supervision, R::SupervisionUnverified),
    ];
    assert_eq!(table.len(), Seam::ALL.len());
    for (seam, reason) in table {
        assert_eq!(seam.reason(), reason, "{seam:?}");
    }
}

#[test]
fn every_unavailable_blocks_with_its_reason_parks_and_never_retries() {
    for at in super::engine::CHAIN {
        for seam in Seam::ALL {
            let script = Script::default().on(at, [Err(StepError::Unavailable(seam))]);
            let r = run(script, vec![(120., Request::Stop)]);
            r.result.unwrap();
            let index = super::engine::CHAIN.iter().position(|s| *s == at).unwrap();
            let mut expected: Vec<_> = super::engine::CHAIN[..=index]
                .iter()
                .copied()
                .map(running)
                .collect();
            expected.push(blocked(at, seam.reason()));
            expected.push(running(GuardStep::Stopping));
            assert_eq!(r.reports, expected, "{at:?} {seam:?}");
            let calls = r.events.iter().filter(|e| **e == Ev::Step(at)).count();
            assert_eq!(calls, 1, "a missing dependency is never retried");
            assert!(!r.events.contains(&Ev::Serve), "never served past a block");
            // The guard kept its heartbeat for the whole park.
            assert!(r.beats.len() >= 120 / HEARTBEAT_INTERVAL.as_secs() as usize);
        }
    }
}

#[test]
fn a_failed_step_is_reported_returned_and_never_stops_or_serves() {
    let script = Script::default().on(
        GuardStep::Staging,
        [Err(StepError::Failed(Error::DockerUnavailable))],
    );
    let r = run(script, vec![(5., Request::Stop)]);
    assert_eq!(r.result, Err(Error::DockerUnavailable));
    assert_eq!(
        r.reports,
        vec![
            running(GuardStep::Container),
            running(GuardStep::Staging),
            GuardProgress::Failed {
                step: GuardStep::Staging
            },
        ]
    );
    assert!(
        !r.events
            .iter()
            .any(|e| matches!(e, Ev::Stop(_) | Ev::Serve))
    );
}

#[test]
fn a_serving_unavailable_blocks_serving_and_a_serving_failure_fails_it() {
    let mut script = Script::default();
    script
        .serve
        .extend([Ok(()), Err(StepError::Unavailable(Seam::PublicStructure))]);
    let r = run(script, vec![(30., Request::Stop)]);
    r.result.unwrap();
    assert_eq!(
        r.reports[6..],
        [
            blocked(GuardStep::Serving, StatusReason::ProviderUnverified),
            running(GuardStep::Stopping)
        ]
    );
    assert_eq!(r.events.iter().filter(|e| **e == Ev::Serve).count(), 2);

    let mut script = Script::default();
    script
        .serve
        .push_back(Err(StepError::Failed(Error::NetworkPolicy)));
    let r = run(script, vec![]);
    assert_eq!(r.result, Err(Error::NetworkPolicy));
    assert_eq!(
        r.reports.last(),
        Some(&GuardProgress::Failed {
            step: GuardStep::Serving
        })
    );
}

// ---------------------------------------------------------------------------
// Enrollment routing.

#[test]
fn enroll_resolves_only_an_enrollment_park_and_reannounces_operation() {
    let script = Script::default().on(
        GuardStep::Operation,
        [
            Err(StepError::Unavailable(Seam::Enrollment)),
            Ok(Advance::Done),
        ],
    );
    let r = run(
        script,
        vec![(10., Request::Enroll("a")), (40., Request::Stop)],
    );
    r.result.unwrap();
    assert_eq!(
        r.reports[4..],
        [
            running(GuardStep::Operation),
            blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
            running(GuardStep::Operation),
            running(GuardStep::Serving),
            running(GuardStep::Stopping),
        ]
    );
    let enroll = r.events.iter().position(|e| *e == Ev::Enroll("a".into()));
    let second = r
        .events
        .iter()
        .rposition(|e| *e == Ev::Step(GuardStep::Operation));
    assert!(enroll.unwrap() < second.unwrap(), "routed before the retry");
}

#[test]
fn a_refused_enrollment_stays_blocked_on_enrollment() {
    for refusal in [
        StepError::Unavailable(Seam::Enrollment),
        StepError::Failed(Error::LockBusy),
    ] {
        let mut script = Script::default().on(
            GuardStep::Operation,
            [Err(StepError::Unavailable(Seam::Enrollment))],
        );
        script.enroll.push_back(Err(refusal));
        let r = run(
            script,
            vec![(5., Request::Enroll("a")), (9., Request::Stop)],
        );
        r.result.unwrap();
        assert_eq!(
            r.reports[4..],
            [
                running(GuardStep::Operation),
                blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
                blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
                running(GuardStep::Stopping),
            ]
        );
        assert_eq!(
            r.events
                .iter()
                .filter(|e| **e == Ev::Step(GuardStep::Operation))
                .count(),
            1
        );
    }
}

#[test]
fn enroll_elsewhere_reaches_the_driver_but_never_unparks_another_seam() {
    let script = Script::default().on(
        GuardStep::Activation,
        [Err(StepError::Unavailable(Seam::Custody))],
    );
    let r = run(
        script,
        vec![(5., Request::Enroll("a")), (9., Request::Stop)],
    );
    r.result.unwrap();
    assert!(r.events.contains(&Ev::Enroll("a".into())));
    assert_eq!(
        r.reports[3..],
        [
            running(GuardStep::Activation),
            blocked(GuardStep::Activation, StatusReason::ActivationPending),
            running(GuardStep::Stopping),
        ]
    );
    assert_eq!(
        r.events
            .iter()
            .filter(|e| **e == Ev::Step(GuardStep::Activation))
            .count(),
        1
    );
}

// ---------------------------------------------------------------------------
// Stop.

#[test]
fn stop_runs_the_guard_half_in_order_from_any_point() {
    // Mid-chain (a pending step), while parked, and while serving.
    let pending = Script::default().on(GuardStep::Bootstrap, [Ok(Advance::Pending); 64]);
    let parked = Script::default().on(
        GuardStep::Container,
        [Err(StepError::Unavailable(Seam::ImageVerification))],
    );
    for script in [pending, parked, Script::default()] {
        let r = run(script, vec![(3., Request::Stop)]);
        r.result.unwrap();
        assert_eq!(r.reports.last(), Some(&running(GuardStep::Stopping)));
        let tail: Vec<_> = r
            .events
            .iter()
            .skip_while(|e| !matches!(e, Ev::Stop(_)))
            .cloned()
            .collect();
        assert_eq!(tail, stops(), "nothing runs after the stop half");
    }
}

#[test]
fn stop_halts_at_the_first_failed_stage_and_never_stops_the_container_over_it() {
    let mut script = Script::default();
    script
        .stop
        .insert("offline", Err(StepError::Failed(Error::NetworkPolicy)));
    let r = run(script, vec![(1., Request::Stop)]);
    assert_eq!(r.result, Err(Error::NetworkPolicy));
    assert_eq!(
        r.reports[r.reports.len() - 2..],
        [
            running(GuardStep::Stopping),
            GuardProgress::Failed {
                step: GuardStep::Stopping
            }
        ]
    );
    let stops: Vec<_> = r
        .events
        .iter()
        .filter(|e| matches!(e, Ev::Stop(_)))
        .cloned()
        .collect();
    assert_eq!(
        stops,
        [
            Ev::Stop(StopStage::LocalApiWithdraw),
            Ev::Stop(StopStage::ScopesOffline)
        ]
    );
}

// ---------------------------------------------------------------------------
// Heartbeat cadence.

#[test]
fn the_heartbeat_never_exceeds_its_interval_and_beats_before_every_stop_stage() {
    // A slow chain (each step pending for 40 s) and then 5 minutes of serving.
    let slow = [Ok(Advance::Pending); 160];
    let mut script = Script::default();
    for step in super::engine::CHAIN {
        script = script.on(step, slow);
    }
    let r = run(script, vec![(500., Request::Stop)]);
    r.result.unwrap();
    assert!(r.end >= 1500.);
    assert_eq!(r.beats.first(), Some(&1000.), "first beat before any step");
    let limit = HEARTBEAT_INTERVAL.as_secs_f64() + TICK.as_secs_f64() + 1e-9;
    for pair in r.beats.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(gap <= limit, "gap {gap}");
        assert!(gap < HEARTBEAT_CONTRACT.as_secs_f64());
    }
    // Five stop stages, each preceded by a forced beat at the same instant.
    let tail = &r.beats[r.beats.len() - 5..];
    assert!(tail.iter().all(|t| *t == r.end));
    assert!(SERVE_INTERVAL < HEARTBEAT_INTERVAL);
}

// ---------------------------------------------------------------------------
// Product driver.

fn config_bytes() -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let config = super::super::runtime::status::tests::config();
    let digest: [u8; 32] = sha2::Sha256::digest(
        format!("vprouter-v2-deployment-owner-v1:{}", config.deployment_id).as_bytes(),
    )
    .into();
    (serde_json::to_vec(&config).unwrap(), digest)
}

#[test]
fn product_binds_configuration_to_deployment_and_exit() {
    let (bytes, deployment) = config_bytes();
    let facts = product::exit_facts(&bytes, &deployment, "a").unwrap();
    assert_eq!(facts.exit_id, "a");
    assert_eq!(facts.state_dir, std::path::Path::new("/var/lib/v/a"));
    assert!(facts.gateway_image.ends_with(&"a".repeat(64)));
    let failed = |e| Err(StepError::Failed(e));
    let mut other = deployment;
    other[0] ^= 1;
    assert_eq!(
        product::exit_facts(&bytes, &other, "a"),
        failed(Error::OwnershipMismatch)
    );
    assert_eq!(
        product::exit_facts(&bytes, &deployment, "z"),
        failed(Error::AllocationMismatch)
    );
    assert_eq!(
        product::exit_facts(&bytes, &deployment, "b"),
        failed(Error::UnsupportedConfiguration)
    );
    assert_eq!(
        product::exit_facts(b"{}", &deployment, "a"),
        failed(Error::InvalidSpec)
    );
}

// ---------------------------------------------------------------------------
// Engine: the park hook and Restart.

#[test]
fn a_parked_step_is_serviced_on_every_tick_and_a_new_seam_is_reported() {
    let mut script = Script::default().on(
        GuardStep::Operation,
        [Err(StepError::Unavailable(Seam::Enrollment))],
    );
    script.park.extend([Ok(()); 8]);
    script
        .park
        .push_back(Err(StepError::Unavailable(Seam::Supervision)));
    let r = run(script, vec![(10., Request::Stop)]);
    r.result.unwrap();
    let parks = r.events.iter().filter(|e| **e == Ev::Park).count();
    let ticks = (10. / TICK.as_secs_f64()) as usize;
    assert!(parks + 2 >= ticks, "{parks} parks in {ticks} ticks");
    assert_eq!(
        r.reports[4..],
        [
            running(GuardStep::Operation),
            blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
            blocked(GuardStep::Operation, StatusReason::SupervisionUnverified),
            running(GuardStep::Stopping),
        ]
    );
    // A failing park service fails the parked step.
    let mut script = Script::default().on(
        GuardStep::Operation,
        [Err(StepError::Unavailable(Seam::Enrollment))],
    );
    script
        .park
        .push_back(Err(StepError::Failed(Error::NetworkPolicy)));
    let r = run(script, vec![(10., Request::Stop)]);
    assert_eq!(r.result, Err(Error::NetworkPolicy));
    assert_eq!(
        r.reports.last(),
        Some(&GuardProgress::Failed {
            step: GuardStep::Operation
        })
    );
    assert!(!r.events.iter().any(|e| matches!(e, Ev::Stop(_))));
}

#[test]
fn restart_runs_the_stop_half_and_exits_ok_without_an_owner_stop() {
    let script = Script::default().on(
        GuardStep::Operation,
        [Ok(Advance::Pending), Ok(Advance::Restart)],
    );
    let r = run(script, vec![]);
    r.result.unwrap();
    assert_eq!(r.reports.last(), Some(&running(GuardStep::Stopping)));
    assert!(!r.reports.contains(&running(GuardStep::Serving)));
    let tail: Vec<_> = r
        .events
        .iter()
        .skip_while(|e| !matches!(e, Ev::Stop(_)))
        .cloned()
        .collect();
    assert_eq!(tail, stops());
}

// ---------------------------------------------------------------------------
// Product driver over fake owner, chain, ladder and enrollment.

thread_local! {
    /// Everything the fakes saw, in order. Each `#[test]` runs on its own
    /// thread, so this never mixes tests.
    static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// `Enrolling::poll` results, consumed front first (default: pending).
    static ENROLL: RefCell<VecDeque<super::super::Result<bool>>> =
        const { RefCell::new(VecDeque::new()) };
    /// The descriptor numbers the fake starter received.
    static STARTED: RefCell<Vec<Started>> = const { RefCell::new(Vec::new()) };
}
fn log(entry: impl Into<String>) {
    LOG.with(|l| l.borrow_mut().push(entry.into()));
}
fn logged() -> Vec<String> {
    LOG.with(|l| l.borrow().clone())
}
#[derive(Debug, PartialEq)]
struct Started {
    exit: String,
    retained: bool,
    data: i32,
    localapi: i32,
    image_sha256: String,
    image_bytes: u64,
    seconds: f64,
}

pub(super) fn spec_and_staging() -> (super::super::LaunchSpec, super::super::StagingEvidence) {
    super::super::tests::fixture()
}
/// Configuration bound to the fixture spec (deployment `launchlab`, exit
/// `one`, the spec's image and state directory).
pub(super) fn spec_config(key_file: Option<&str>) -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let (spec, _) = spec_and_staging();
    let mut exit = serde_json::json!({
        "id": "one", "enabled": true, "state_dir": spec.exit.state_dir,
        "mode": {"kind": "direct"}
    });
    if let Some(path) = key_file {
        exit["enrollment_key_file"] = path.into();
    }
    let config = serde_json::json!({
        "schema_version": 2, "deployment_id": "launchlab", "site": "debdev",
        "gateway_image": spec.image_ref, "exits": [exit],
        "dependency_adapters": [], "client_policies": []
    });
    let digest: [u8; 32] =
        sha2::Sha256::digest(b"vprouter-v2-deployment-owner-v1:launchlab").into();
    (serde_json::to_vec(&config).unwrap(), digest)
}

struct FakeOwner {
    spec: super::super::Result<super::super::LaunchSpec>,
    binds: super::super::Result<()>,
    staging: fn() -> super::super::Result<super::super::StagingEvidence>,
}
impl Default for FakeOwner {
    fn default() -> Self {
        Self {
            spec: Ok(spec_and_staging().0),
            binds: Ok(()),
            staging: || Ok(spec_and_staging().1),
        }
    }
}
impl product::Owner for FakeOwner {
    fn launch_spec(&self) -> super::super::Result<super::super::LaunchSpec> {
        self.spec.clone()
    }
    fn binds(&self, _: &super::super::LaunchSpec) -> super::super::Result<()> {
        self.binds
    }
    fn staging(
        &self,
        _: &super::super::LaunchSpec,
    ) -> super::super::Result<super::super::StagingEvidence> {
        (self.staging)()
    }
    fn authority(
        &self,
        _: &super::super::LaunchSpec,
    ) -> super::super::Result<super::super::audit::AuditAuthority> {
        log("authority");
        Ok(super::super::audit::AuditAuthority::Local)
    }
}

/// A ladder that parks at O2 (`DescriptorPolicy`) when `parks`, otherwise
/// reaches `OperationalExit`; `held` names the stop stages it created.
struct FakeLadder {
    polls: VecDeque<super::super::Result<bool>>,
    at: OperationStep,
    parked: bool,
    localapi: OwnedFd,
    data: OwnedFd,
    held: Vec<StopStage>,
}
impl FakeLadder {
    fn parks() -> Self {
        let mut ladder = Self::serves();
        ladder.polls = VecDeque::from([Ok(false), Err(Error::DescriptorPolicy)]);
        ladder
    }
    fn serves() -> Self {
        Self {
            polls: VecDeque::new(),
            at: OperationStep::Prepare,
            parked: false,
            localapi: key(),
            data: key(),
            held: vec![StopStage::ScopesOffline, StopStage::MonitorStop],
        }
    }
}
impl Drop for FakeLadder {
    fn drop(&mut self) {
        log("ladder dropped");
    }
}
impl product::Ladder for FakeLadder {
    fn poll(&mut self) -> super::super::Result<bool> {
        log("poll");
        if self.parked {
            return Err(Error::DescriptorPolicy);
        }
        match self.polls.pop_front().unwrap_or(Ok(true)) {
            Err(Error::DescriptorPolicy) => {
                self.at = OperationStep::Executors;
                self.parked = true;
                Err(Error::DescriptorPolicy)
            }
            Ok(true) => {
                self.at = OperationStep::Serve;
                Ok(true)
            }
            // A pending poll advanced the ladder: O1 done, O2 runs next.
            Ok(false) => {
                self.at = OperationStep::Executors;
                Ok(false)
            }
            other => {
                if let Err(Error::LaunchUnavailable) = other {
                    self.at = OperationStep::Prepare;
                }
                other
            }
        }
    }
    fn at(&self) -> super::super::Result<OperationStep> {
        Ok(self.at)
    }
    fn unenrolled(
        &self,
    ) -> Option<super::super::attachment::operational::running::UnenrolledDaemon<'_>> {
        use std::os::fd::AsFd;
        self.parked.then(
            || super::super::attachment::operational::running::UnenrolledDaemon {
                localapi: self.localapi.as_fd(),
                data: self.data.as_fd(),
            },
        )
    }
    fn service_parked(&mut self) -> super::super::Result<()> {
        assert!(self.parked, "serviced only while parked");
        log("service");
        Ok(())
    }
    fn binding(&self) -> &vprouter_core::health::Binding {
        static BINDING: std::sync::OnceLock<vprouter_core::health::Binding> =
            std::sync::OnceLock::new();
        BINDING.get_or_init(|| {
            let (spec, _) = spec_and_staging();
            vprouter_core::health::Binding {
                deployment_id: spec.allocation.deployment_id.clone(),
                exit_id: spec.exit.exit_id.clone(),
                mode: spec.exit.mode,
                generation: spec.generation,
                display_name: "test-exit".into(),
                expected_server: None,
                node_id: "n".repeat(8),
                config_fingerprint: "a".repeat(64),
                boot_id: "01234567-1234-1234-1234-0123456789ab".into(),
            }
        })
    }
    fn serve(&mut self) -> super::super::Result<()> {
        log("serve");
        Ok(())
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        log(format!("ladder stop {stage:?}"));
        Ok(if self.held.contains(&stage) {
            Stopped::Done
        } else {
            Stopped::Absent
        })
    }
}

struct FakeChain {
    ladder: Option<FakeLadder>,
    bootstrap: Step<Advance>,
    activation: Step<Advance>,
    image: bool,
}
impl FakeChain {
    fn with(ladder: FakeLadder) -> Self {
        Self {
            ladder: Some(ladder),
            bootstrap: Ok(Advance::Done),
            activation: Ok(Advance::Done),
            image: true,
        }
    }
}
impl<'g> product::Chain<'g> for FakeChain {
    fn bootstrap(
        &mut self,
        _: &'g super::super::LaunchSpec,
        _: &super::super::StagingEvidence,
    ) -> Step<Advance> {
        self.bootstrap
    }
    fn activation(&mut self) -> Step<Advance> {
        self.activation
    }
    fn operation(
        &mut self,
        _: &'g super::super::LaunchSpec,
        _: &'g super::super::programs::ReviewedBundle,
        _: super::super::audit::AuditAuthority,
    ) -> Step<Box<dyn product::Ladder + 'g>> {
        log("operation");
        Ok(Box::new(
            self.ladder
                .take()
                .ok_or(StepError::Failed(Error::Interrupted))?,
        ))
    }
    fn enroll_image(
        &self,
        _: &super::super::programs::ReviewedBundle,
    ) -> super::super::Result<product::EnrollImage> {
        if !self.image {
            return Err(Error::ExecutableMismatch);
        }
        Ok(product::EnrollImage {
            fd: Box::new(key()),
            sha256: "e".repeat(64),
            bytes: 4096,
        })
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        log(format!("chain stop {stage:?}"));
        Ok(Stopped::Absent)
    }
}

struct FakeEnrolling;
impl product::Enrolling for FakeEnrolling {
    fn poll(&mut self) -> super::super::Result<bool> {
        log("enroll poll");
        ENROLL.with(|e| e.borrow_mut().pop_front().unwrap_or(Ok(false)))
    }
}
impl Drop for FakeEnrolling {
    fn drop(&mut self) {
        log("enrollment dropped");
    }
}
fn fake_start<'g>(
    key: OwnedFd,
    exit: &str,
    context: super::super::enrollment::initial::EnrollmentContext<'g, '_>,
) -> super::super::Result<Box<dyn product::Enrolling + 'g>> {
    use super::super::enrollment::initial::{KeyCustody, Placement};
    use std::os::fd::AsRawFd;
    drop(key);
    let Placement::DataNamespace(data) = context.placement else {
        panic!("the product enrolls only inside the DATA namespace");
    };
    STARTED.with(|s| {
        s.borrow_mut().push(Started {
            exit: exit.into(),
            retained: matches!(context.custody, KeyCustody::Retained),
            data: data.as_raw_fd(),
            localapi: context.localapi.as_raw_fd(),
            image_sha256: context.image_sha256.into(),
            image_bytes: context.image_bytes,
            seconds: context.seconds,
        })
    });
    log("enrollment started");
    Ok(Box::new(FakeEnrolling))
}
fn fake_docker_stop(_: &vprouter_linux::docker::lifecycle::ContainerId) -> Step<()> {
    log("container stopped");
    Ok(())
}
fn product<'g>(
    owner: &'g FakeOwner,
    loaded: &'g product::Loaded,
    chain: FakeChain,
    key_file: Option<&str>,
) -> product::Product<'g> {
    let (bytes, deployment) = spec_config(key_file);
    product::Product::with(
        owner,
        loaded,
        deployment,
        "one",
        "/nonexistent/vprouter-v2-test/config.json".into(),
        Box::new(chain),
        fake_start,
    )
    .configured(bytes)
    .stopping_with(fake_docker_stop)
}
fn drive(driver: &mut dyn Driver, requests: Vec<(f64, Request)>) -> Run {
    let clock = std::rc::Rc::new(FakeClock::default());
    clock.now.set(1000.);
    let link = Link {
        requests: RefCell::new(
            requests
                .into_iter()
                .map(|(at, r)| (1000. + at, r))
                .collect(),
        ),
        clock: Some(clock.clone()),
        ..Link::default()
    };
    let result = Engine::new(&link, &*clock, &*clock).run(driver);
    Run {
        result,
        reports: link.reports.take(),
        events: Vec::new(),
        beats: clock.beats.take(),
        end: clock.now.get(),
    }
}
fn assert_heartbeat(r: &Run) {
    let limit = HEARTBEAT_INTERVAL.as_secs_f64() + TICK.as_secs_f64() + 1e-9;
    assert_eq!(r.beats.first(), Some(&1000.));
    for pair in r.beats.windows(2) {
        assert!(pair[1] - pair[0] <= limit, "gap {}", pair[1] - pair[0]);
    }
}
fn failed<T>(error: Error) -> Step<T> {
    Err(StepError::Failed(error))
}
fn unavailable<T>(seam: Seam) -> Step<T> {
    Err(StepError::Unavailable(seam))
}

#[test]
fn product_container_binds_the_owner_staged_spec_or_names_what_is_missing() {
    let loaded = product::Loaded::default();
    let un = FakeOwner {
        spec: Err(Error::LaunchUnavailable),
        ..FakeOwner::default()
    };
    let mut p = product(&un, &loaded, FakeChain::with(FakeLadder::serves()), None);
    assert_eq!(
        p.step(GuardStep::Container),
        unavailable(Seam::OwnerCustody)
    );
    for (owner, error) in [
        (
            FakeOwner {
                spec: Err(Error::InvalidSpec),
                ..FakeOwner::default()
            },
            Error::InvalidSpec,
        ),
        (
            FakeOwner {
                binds: Err(Error::AllocationMismatch),
                ..FakeOwner::default()
            },
            Error::AllocationMismatch,
        ),
    ] {
        let loaded = product::Loaded::default();
        let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
        assert_eq!(p.step(GuardStep::Container), failed(error));
        assert!(!p.holds_container());
    }
    // Without the test bytes the protected reader refuses: a missing
    // dependency, never a failure.
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let (_, deployment) = spec_config(None);
    for path in ["/nonexistent/vprouter-v2-test/config.json", "/tmp"] {
        let mut p = product::Product::with(
            &owner,
            &loaded,
            deployment,
            "one",
            path.into(),
            Box::new(FakeChain::with(FakeLadder::serves())),
            fake_start,
        );
        assert_eq!(
            p.step(GuardStep::Container),
            unavailable(Seam::Configuration)
        );
    }
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    assert_eq!(p.step(GuardStep::Container), Ok(Advance::Done));
    assert!(p.holds_container(), "the spec-named container is held");
}

#[test]
fn product_spec_binding_refuses_every_mismatch() {
    let (spec, _) = spec_and_staging();
    let facts = product::ExitFacts {
        exit_id: "one".into(),
        gateway_image: spec.image_ref.clone(),
        state_dir: spec.exit.state_dir.clone(),
        enrollment_key_file: None,
    };
    let id = product::bind_spec(&spec, "one", &facts).unwrap();
    assert_eq!(id.as_str(), spec.container_id);
    assert_eq!(
        product::bind_spec(&spec, "two", &facts),
        failed(Error::OwnershipMismatch)
    );
    let mut other = facts.clone();
    other.gateway_image = format!("tailscale/tailscale@sha256:{}", "f".repeat(64));
    assert_eq!(
        product::bind_spec(&spec, "one", &other),
        failed(Error::ImageMismatch)
    );
    let mut other = facts.clone();
    other.state_dir = "/var/lib/launchlab/elsewhere".into();
    assert_eq!(
        product::bind_spec(&spec, "one", &other),
        failed(Error::AllocationMismatch)
    );
    let mut bad = spec.clone();
    bad.generation += 1;
    assert_eq!(
        product::bind_spec(&bad, "one", &facts),
        failed(Error::AllocationMismatch)
    );
}

#[test]
fn product_staging_and_custody_steps_block_on_their_own_seams() {
    // Staging: no owner accessor, or evidence for another product.
    let owner = FakeOwner {
        staging: || Err(Error::LaunchUnavailable),
        ..FakeOwner::default()
    };
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(p.step(GuardStep::Staging), unavailable(Seam::OwnerCustody));
    let owner = FakeOwner {
        staging: || {
            let (_, mut staging) = spec_and_staging();
            staging.artifact_sha256 = "f".repeat(64);
            Ok(staging)
        },
        ..FakeOwner::default()
    };
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    p.step(GuardStep::Container).unwrap();
    assert!(matches!(
        p.step(GuardStep::Staging),
        Err(StepError::Failed(_))
    ));

    // The staged pair reaches D11 Bootstrap, with no inherited custody.
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let (bytes, deployment) = spec_config(None);
    let (spec, _) = spec_and_staging();
    let domains = super::super::supervision::Domains::new(&spec, &"1".repeat(64)).unwrap();
    let start = super::GuardStart::new(deployment);
    let mut p = product::Product::with(
        &owner,
        &loaded,
        deployment,
        "one",
        product::CONFIG.into(),
        Box::new(super::chain::ProductChain::new(start, &domains)),
        product::start_reviewed,
    )
    .configured(bytes)
    .stopping_with(fake_docker_stop);
    assert_eq!(p.step(GuardStep::Container), Ok(Advance::Done));
    assert_eq!(p.step(GuardStep::Staging), Ok(Advance::Done));
    assert_eq!(
        p.step(GuardStep::Bootstrap),
        unavailable(Seam::OwnerCustody)
    );
    assert_eq!(p.step(GuardStep::Activation), unavailable(Seam::Custody));
    assert_eq!(p.step(GuardStep::Operation), unavailable(Seam::Custody));
    assert_eq!(logged(), ["authority"], "authority asked before the ladder");
    for stage in STOP_ORDER {
        let expected = if stage == StopStage::ContainerStop {
            Stopped::Done
        } else {
            Stopped::Absent
        };
        assert_eq!(p.stop(stage), Ok(expected), "{stage:?}");
    }
    assert_eq!(p.stop(StopStage::ContainerStop), Ok(Stopped::Absent));

    // The chain's own refusals pass through unchanged.
    let mut chain = FakeChain::with(FakeLadder::serves());
    chain.bootstrap = unavailable(Seam::HostAdmission);
    chain.activation = unavailable(Seam::Custody);
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, chain, None);
    p.step(GuardStep::Container).unwrap();
    p.step(GuardStep::Staging).unwrap();
    assert_eq!(
        p.step(GuardStep::Bootstrap),
        unavailable(Seam::HostAdmission)
    );
    assert_eq!(p.step(GuardStep::Activation), unavailable(Seam::Custody));
}

#[test]
fn product_maps_the_ladder_refusals_and_retains_the_ladder() {
    let owner = FakeOwner::default();
    // O1: PublicStructure is unlanded.
    let mut ladder = FakeLadder::serves();
    ladder.polls = VecDeque::from([Err(Error::LaunchUnavailable)]);
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(ladder), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(
        p.step(GuardStep::Operation),
        unavailable(Seam::PublicStructure)
    );
    // Any other ladder error is a failure.
    let mut ladder = FakeLadder::serves();
    ladder.polls = VecDeque::from([Err(Error::NetworkPolicy)]);
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(ladder), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(p.step(GuardStep::Operation), failed(Error::NetworkPolicy));
    // O2 parks: blocked on enrollment, the ladder kept and serviced.
    LOG.with(|l| l.borrow_mut().clear());
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::parks()), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(p.step(GuardStep::Operation), Ok(Advance::Pending));
    assert_eq!(p.step(GuardStep::Operation), unavailable(Seam::Enrollment));
    assert_eq!(p.park(), Ok(()));
    assert_eq!(p.park(), Ok(()));
    let log = logged();
    assert_eq!(log.iter().filter(|e| *e == "operation").count(), 1);
    assert_eq!(log.iter().filter(|e| *e == "service").count(), 2);
    assert!(!log.contains(&"ladder dropped".to_owned()));
}

#[test]
fn product_services_a_parked_ladder_every_tick_and_never_drops_it() {
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::parks()), None);
    let r = drive(&mut p, vec![(30., Request::Stop)]);
    r.result.unwrap();
    assert_eq!(
        r.reports[4..],
        [
            running(GuardStep::Operation),
            blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
            running(GuardStep::Stopping),
        ]
    );
    drop(p);
    let log = logged();
    let services = log.iter().filter(|e| *e == "service").count();
    let ticks = (30. / TICK.as_secs_f64()) as usize;
    assert!(
        services + 3 >= ticks,
        "{services} services in {ticks} ticks"
    );
    // Built once, kept through the park and the whole stop half.
    assert_eq!(log.iter().filter(|e| *e == "operation").count(), 1);
    let dropped = log.iter().position(|e| e == "ladder dropped").unwrap();
    assert_eq!(dropped, log.len() - 1, "dropped only with the driver");
    assert_heartbeat(&r);
}

#[test]
fn product_enrolls_while_parked_then_stops_and_exits_ok() {
    ENROLL.with(|e| e.borrow_mut().extend([Ok(false), Ok(false), Ok(true)]));
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let ladder = FakeLadder::parks();
    let (data, localapi) = {
        use std::os::fd::AsRawFd;
        (ladder.data.as_raw_fd(), ladder.localapi.as_raw_fd())
    };
    let mut p = product(&owner, &loaded, FakeChain::with(ladder), None);
    // No Stop request: the durable enrollment alone ends the lifecycle.
    let r = drive(&mut p, vec![(5., Request::Enroll("one"))]);
    r.result.unwrap();
    assert_eq!(
        r.reports[4..],
        [
            running(GuardStep::Operation),
            blocked(GuardStep::Operation, StatusReason::EnrollmentRequired),
            running(GuardStep::Operation),
            running(GuardStep::Stopping),
        ]
    );
    let started = STARTED.with(|s| s.take());
    assert_eq!(
        started,
        [Started {
            exit: "one".into(),
            retained: true,
            data,
            localapi,
            image_sha256: "e".repeat(64),
            image_bytes: 4096,
            seconds: product::ENROLL_WINDOW,
        }]
    );
    let log = logged();
    let begin = log.iter().position(|e| e == "enrollment started").unwrap();
    // Each enrollment poll is preceded by a service of the parked ladder.
    let turns: Vec<_> = log[begin + 1..]
        .iter()
        .take_while(|e| !e.contains("stop"))
        .collect();
    assert_eq!(
        turns,
        [
            "service",
            "enroll poll",
            "service",
            "enroll poll",
            "service",
            "enroll poll",
            "enrollment dropped"
        ]
    );
    // The stop half, over what exists: the ladder's stages, then the
    // spec-named container.
    let stops: Vec<_> = log
        .iter()
        .filter(|e| e.contains("stop"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        stops,
        [
            "ladder stop LocalApiWithdraw",
            "ladder stop ScopesOffline",
            "ladder stop MonitorStop",
            "ladder stop DaemonStop",
            "container stopped",
        ]
    );
    assert_heartbeat(&r);
}

#[test]
fn product_refuses_enroll_unless_parked() {
    let owner = FakeOwner::default();
    // Before any ladder: no LocalAPI to enroll through.
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(p.enroll("one", key()), unavailable(Seam::Enrollment));
    assert_eq!(p.enroll("two", key()), failed(Error::OwnershipMismatch));
    // Serving: the exit already runs under an identity.
    assert_eq!(p.step(GuardStep::Operation), Ok(Advance::Done));
    assert_eq!(p.enroll("one", key()), failed(Error::OwnershipMismatch));
    // A ladder pending before its park.
    let mut ladder = FakeLadder::serves();
    ladder.polls = VecDeque::from([Ok(false)]);
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(ladder), None);
    p.step(GuardStep::Container).unwrap();
    assert_eq!(p.step(GuardStep::Operation), Ok(Advance::Pending));
    assert_eq!(p.enroll("one", key()), unavailable(Seam::Enrollment));
    // Parked but no reviewed enrollment image: still unenrolled.
    let mut chain = FakeChain::with(FakeLadder::parks());
    chain.image = false;
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, chain, None);
    p.step(GuardStep::Container).unwrap();
    p.step(GuardStep::Operation).unwrap();
    assert_eq!(p.step(GuardStep::Operation), unavailable(Seam::Enrollment));
    assert_eq!(p.enroll("one", key()), unavailable(Seam::Enrollment));
    // A second enrollment while one is in flight.
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::parks()), None);
    p.step(GuardStep::Container).unwrap();
    p.step(GuardStep::Operation).unwrap();
    p.step(GuardStep::Operation).unwrap_err();
    assert_eq!(p.enroll("one", key()), Ok(()));
    assert_eq!(p.enroll("one", key()), failed(Error::LockBusy));
    assert_eq!(STARTED.with(|s| s.borrow().len()), 1);
}

#[test]
fn a_failed_enrollment_reparks_on_enrollment_with_the_ladder_kept() {
    ENROLL.with(|e| e.borrow_mut().push_back(Err(Error::ChildFailed)));
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::parks()), None);
    p.step(GuardStep::Container).unwrap();
    p.step(GuardStep::Operation).unwrap();
    p.step(GuardStep::Operation).unwrap_err();
    p.enroll("one", key()).unwrap();
    assert_eq!(p.step(GuardStep::Operation), unavailable(Seam::Enrollment));
    // Parked again, still the same ladder, and a new Enroll may start.
    assert_eq!(p.park(), Ok(()));
    assert_eq!(p.enroll("one", key()), Ok(()));
    let log = logged();
    assert!(!log.contains(&"ladder dropped".to_owned()));
    assert_eq!(log.iter().filter(|e| *e == "operation").count(), 1);
}

#[test]
fn a_configured_key_file_is_opened_only_through_the_protected_reader() {
    // An unsafe or missing configured key is refused before any role starts.
    let owner = FakeOwner::default();
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::parks()), None);
    p.step(GuardStep::Container).unwrap();
    p.configure_key_file("/nonexistent/vprouter-v2-test/enroll.key".into());
    p.step(GuardStep::Operation).unwrap();
    assert!(matches!(
        p.step(GuardStep::Operation),
        Err(StepError::Failed(_))
    ));
    assert!(STARTED.with(|s| s.borrow().is_empty()));
}

#[test]
fn product_stop_reports_absent_for_what_this_lifecycle_never_created() {
    let owner = FakeOwner::default();
    // Nothing yet: every stage is absent, the chain is asked, Docker is not.
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    for stage in STOP_ORDER {
        assert_eq!(p.stop(stage), Ok(Stopped::Absent), "{stage:?}");
    }
    assert!(!logged().contains(&"container stopped".to_owned()));
    // Serving: the ladder answers for what it created.
    let loaded = product::Loaded::default();
    let mut p = product(&owner, &loaded, FakeChain::with(FakeLadder::serves()), None);
    let r = drive(&mut p, vec![(12., Request::Stop)]);
    r.result.unwrap();
    assert!(r.reports.contains(&running(GuardStep::Serving)));
    let log = logged();
    let serves = log.iter().filter(|e| *e == "serve").count();
    assert!((2..=4).contains(&serves), "{serves} serves in 12 s");
    let tail: Vec<_> = log
        .iter()
        .skip_while(|e| !e.contains("ladder stop"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            "ladder stop LocalApiWithdraw",
            "ladder stop ScopesOffline",
            "ladder stop MonitorStop",
            "ladder stop DaemonStop",
            "container stopped",
        ]
    );
    assert_heartbeat(&r);
}

#[test]
fn the_shipped_bundle_has_no_reviewed_enrollment_image() {
    use product::Chain;
    let bundle = super::super::programs::ReviewedBundle::current().unwrap();
    // Refused from the reviewed bundle itself, before any root is needed.
    assert_eq!(
        product::reviewed_enroll_image(&bundle, None).err(),
        Some(Error::ExecutableMismatch)
    );
    assert_eq!(
        product::OwnerChain.enroll_image(&bundle).err(),
        Some(Error::ExecutableMismatch)
    );
}

#[test]
fn product_maps_only_the_known_ladder_refusals_to_seams() {
    use OperationStep as O;
    let op = GuardStep::Operation;
    assert_eq!(
        product::operation_error(op, O::Prepare, Error::LaunchUnavailable),
        StepError::Unavailable(Seam::PublicStructure)
    );
    assert_eq!(
        product::operation_error(op, O::Executors, Error::DescriptorPolicy),
        StepError::Unavailable(Seam::Enrollment)
    );
    assert_eq!(
        product::operation_error(op, O::Parked, Error::DescriptorPolicy),
        StepError::Unavailable(Seam::Enrollment)
    );
    for (ladder, error) in [
        (O::Prepare, Error::DescriptorPolicy),
        (O::Executors, Error::LaunchUnavailable),
        (O::Daemon, Error::LaunchUnavailable),
        (O::Monitor, Error::Interrupted),
        (O::Parked, Error::LaunchUnavailable),
    ] {
        assert_eq!(
            product::operation_error(op, ladder, error),
            StepError::Failed(error)
        );
    }
}

#[test]
fn the_product_container_stop_fits_inside_the_heartbeat_contract() {
    use super::super::kernel::docker_lifecycle::Request;
    let id = vprouter_linux::docker::lifecycle::ContainerId::parse(&"a".repeat(64)).unwrap();
    let budget = Request::Stop(id.clone(), product::STOP_GRACE)
        .budget()
        .unwrap();
    assert!(
        budget + product::STOP_SLACK + HEARTBEAT_INTERVAL <= HEARTBEAT_CONTRACT,
        "{budget:?}"
    );
    // Docker's default grace would not fit, so the product never uses it.
    let default = Request::Stop(id, 10).budget().unwrap();
    assert!(default + HEARTBEAT_INTERVAL > HEARTBEAT_CONTRACT);
}
