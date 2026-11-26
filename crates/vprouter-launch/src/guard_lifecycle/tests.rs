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
    Stop(StopStage),
}
#[derive(Default)]
struct Script {
    /// Results per step, consumed front first; an empty script means Done.
    steps: HashMap<&'static str, VecDeque<Step<Advance>>>,
    enroll: VecDeque<Step<()>>,
    serve: VecDeque<Step<()>>,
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

#[test]
fn product_refuses_each_unreachable_step_with_its_own_seam() {
    // An unreadable configuration is a missing dependency, never a failure;
    // a world-writable one is refused by the same protected reader.
    for path in ["/nonexistent/vprouter-v2-test/config.json", "/tmp"] {
        let mut p = product::Product::lab([0; 32], "a", path.into(), None);
        assert_eq!(
            p.step(GuardStep::Container),
            Err(StepError::Unavailable(Seam::Configuration)),
            "{path}"
        );
    }
    let mut p = product::Product::new([0; 32], "a");
    let un = |s| Err(StepError::Unavailable(s));
    // The real CONFIG may or may not exist on the build host; whichever
    // refusal it gives, the step never reaches Docker and never succeeds.
    match p.step(GuardStep::Container) {
        Err(StepError::Unavailable(Seam::Configuration | Seam::ImageVerification))
        | Err(StepError::Failed(_)) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(p.step(GuardStep::Staging), un(Seam::OwnerCustody));
    assert_eq!(p.step(GuardStep::Bootstrap), un(Seam::OwnerCustody));
    assert_eq!(p.step(GuardStep::Activation), un(Seam::Custody));
    assert_eq!(p.step(GuardStep::Operation), un(Seam::Enrollment));
    assert_eq!(
        p.enroll("b", key()),
        Err(StepError::Failed(Error::OwnershipMismatch))
    );
    assert_eq!(
        p.enroll("a", key()),
        Err(StepError::Unavailable(Seam::Enrollment))
    );
    for stage in STOP_ORDER {
        assert_eq!(p.stop(stage), Ok(Stopped::Absent), "{stage:?}");
    }
}

#[test]
fn product_maps_only_the_two_known_ladder_refusals_to_seams() {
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
    for (ladder, error) in [
        (O::Prepare, Error::DescriptorPolicy),
        (O::Executors, Error::LaunchUnavailable),
        (O::Daemon, Error::LaunchUnavailable),
        (O::Monitor, Error::Interrupted),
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
