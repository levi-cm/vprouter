//! Unit tests for the ladder's stop verbs.
//!
//! What can be decided in THIS harness: every `Absent`, every typed refusal,
//! the creator gate, idempotence, the fact that a latched failure does not
//! block a stop, the stop algorithm itself (against a fake [`StopTarget`]),
//! and the budget arithmetic.
//!
//! What cannot: the `Done` side of a verb that has a resource behind it. Each
//! of those needs a real `Handoff`, a real pinned `LiveDaemon` behind a real
//! tailscaled, or a real `kernel::Child` - and therefore a single-threaded
//! process, which libtest gives no `#[test]` body (every one runs on a spawned
//! thread, and `PendingOperation::new` refuses a multi-threaded parent). Those
//! belong to the privileged `ladder_lab` runner and are reported there.
use super::*;
use std::cell::Cell;
use vprouter_core::config::ExitMode;

fn binding() -> Binding {
    Binding {
        deployment_id: "test".into(),
        exit_id: "one".into(),
        mode: ExitMode::Mullvad,
        generation: 1,
        display_name: "mullvad-de-exit-de-fra-wg-404".into(),
        expected_server: Some("de-fra-wg-404".into()),
        node_id: "node".into(),
        config_fingerprint: "a".repeat(64),
        boot_id: "01234567-1234-1234-1234-0123456789ab".into(),
    }
}
/// The driver type parameter is never constructed: no stop verb touches a
/// driver.
type Lab = super::super::super::activation::Product;

/// A ladder in a chosen state with no custody behind it at all - which is
/// exactly the interesting case for a stop: every resource it could stop is
/// one it never created.
fn native(step: Step, creator: u32, failure: Option<Error>) -> Box<Native<'static, Lab>> {
    Box::new(Native {
        creator,
        step,
        binding: binding(),
        owner: None,
        enforcement: None,
        bundle: None,
        programs: None,
        enrolled: step == Step::Serve,
        handoff: None,
        daemon_child: None,
        daemon: None,
        daemon_stop_failure: None,
        monitor: None,
        publisher: None,
        phase: if failure.is_some() {
            Phase::Failed
        } else {
            Phase::Starting
        },
        reason: None,
        serviced_at: 0.,
        failure,
        offline_entered: failure.is_some(),
        sessions: 0,
        anchor: std::rc::Rc::new(()),
    })
}
fn pending(step: Step) -> PendingOperation<'static, Lab> {
    PendingOperation {
        native: Some(native(step, std::process::id(), None)),
    }
}
fn serving() -> OperationalExit<'static, Lab> {
    OperationalExit {
        native: Some(native(Step::Serve, std::process::id(), None)),
    }
}

/// The three shapes the brief names - pending, parked and serving - answer the
/// same four verbs, and a ladder that created nothing answers `Absent` to the
/// three resource verbs.
///
/// `Offline` is the one verb that is never `Absent`: the owner staged the three
/// scopes before the guard existed (integrator D1), so a ladder that cannot
/// prove Offline must refuse. With neither a `Handoff` nor an
/// `OperationalBundle` in this harness there is nothing to prove it through,
/// and `Interrupted` is that refusal.
#[test]
fn pending_parked_and_serving_all_answer_the_same_four_verbs() {
    for step in [Step::Prepare, Step::Daemon, Step::Parked] {
        let mut l = pending(step);
        assert_eq!(l.stop(StopVerb::Withdraw), Ok(Stop::Absent), "{step:?}");
        assert_eq!(
            l.stop(StopVerb::Offline),
            Err(Error::Interrupted),
            "{step:?}"
        );
        assert_eq!(l.stop(StopVerb::Monitor), Ok(Stop::Absent), "{step:?}");
        assert_eq!(l.stop(StopVerb::Daemon), Ok(Stop::Absent), "{step:?}");
    }
    let mut e = serving();
    assert_eq!(e.stop(StopVerb::Withdraw), Ok(Stop::Absent));
    assert_eq!(e.stop(StopVerb::Offline), Err(Error::Interrupted));
    assert_eq!(e.stop(StopVerb::Monitor), Ok(Stop::Absent));
    assert_eq!(e.stop(StopVerb::Daemon), Ok(Stop::Absent));
}

/// Every verb runs twice with the same answer and no new effect. Idempotence
/// is what lets the guard's stop half be retried, and what makes a stop after
/// a stop honest instead of a second claim.
#[test]
fn every_stop_verb_is_idempotent() {
    for verb in VERBS {
        let mut l = pending(Step::Parked);
        let first = l.stop(verb);
        assert_eq!(l.stop(verb), first, "{verb:?}");
        assert_eq!(l.stop(verb), first, "{verb:?}");
    }
}

/// A stop is exactly what a FAILED ladder still owes: the latched failure that
/// refuses `poll`, `service_parked` and `step` must not refuse a stop verb.
#[test]
fn a_latched_failure_never_blocks_a_stop_verb() {
    let mut l = PendingOperation::<'static, Lab> {
        native: Some(native(
            Step::Parked,
            std::process::id(),
            Some(Error::ChildFailed),
        )),
    };
    assert_eq!(l.service_parked(), Err(Error::ChildFailed));
    assert_eq!(l.stop(StopVerb::Withdraw), Ok(Stop::Absent));
    assert_eq!(l.stop(StopVerb::Monitor), Ok(Stop::Absent));
    assert_eq!(l.stop(StopVerb::Daemon), Ok(Stop::Absent));
    // Still the scope verb's own refusal, not the latched error: there is
    // nothing in this harness to read the three scopes back through.
    assert_eq!(l.stop(StopVerb::Offline), Err(Error::Interrupted));
}

/// A fork copy shares none of the creator's authority. It may not stop the
/// PARENT's daemon or monitor, and the refusal comes before any resource is
/// touched.
#[test]
fn a_foreign_process_cannot_run_a_stop_verb() {
    let mut l = PendingOperation::<'static, Lab> {
        native: Some(native(Step::Parked, std::process::id() ^ 0x4000, None)),
    };
    for verb in VERBS {
        assert_eq!(l.stop(verb), Err(Error::OwnershipMismatch), "{verb:?}");
    }
}

/// `poll` moves the native into the `OperationalExit`, leaving the pending
/// handle hollow. `Running` holds both halves, so the hollow one must answer
/// `Absent` rather than refusing - otherwise the guard's stop half would halt
/// on the half of itself that is no longer live.
#[test]
fn a_hollow_pending_handle_stops_absent() {
    let mut l = PendingOperation::<'static, Lab> { native: None };
    let mut e = OperationalExit::<'static, Lab> { native: None };
    for verb in VERBS {
        assert_eq!(l.stop(verb), Ok(Stop::Absent), "{verb:?}");
        assert_eq!(e.stop(verb), Ok(Stop::Absent), "{verb:?}");
    }
}

/// The ladder owns `STOP_ORDER` up to, and not including, the container.
#[test]
fn the_ladder_owns_every_stop_stage_except_the_container() {
    use super::super::super::super::super::guard_lifecycle::engine::{STOP_ORDER, StopStage};
    assert_eq!(STOP_ORDER.len(), VERBS.len() + 1);
    assert_eq!(STOP_ORDER[STOP_ORDER.len() - 1], StopStage::ContainerStop);
    assert_eq!(
        VERBS,
        [
            StopVerb::Withdraw,
            StopVerb::Offline,
            StopVerb::Monitor,
            StopVerb::Daemon,
        ]
    );
}

/// The arithmetic the brief asks for, as a test rather than only a comment.
/// The const asserts in `stop.rs` already fail the build if this stops
/// holding; this one also prints the numbers the report quotes.
#[test]
fn the_whole_stop_half_fits_the_owner_heartbeat_contract() {
    let verbs: u64 = VERBS.iter().map(|v| v.bound().as_secs()).sum();
    assert_eq!(verbs, STOP_VERB_BUDGET.as_secs());
    assert_eq!(verbs, 16);
    // `product.rs`: three transport stages of `3 s + STOP_GRACE`, plus slack.
    let container = 3 * (3 + u64::from(STOP_GRACE)) + STOP_SLACK.as_secs();
    assert_eq!(container, 28);
    assert!(verbs + container <= HEARTBEAT_CONTRACT.as_secs());
    // Per stage, with the engine's forced beat immediately before each one.
    for verb in VERBS {
        assert!(
            verb.bound().as_secs() + HEARTBEAT_INTERVAL.as_secs() <= HEARTBEAT_CONTRACT.as_secs(),
            "{verb:?}"
        );
    }
}

/// A fake target, so the ask/watch/force/prove algorithm is tested without a
/// process. `dies_after` is how many `live()` calls still report it running.
struct Peer<'a> {
    polls: &'a Cell<u32>,
    asked: &'a Cell<u32>,
    forced: &'a Cell<u32>,
    dies_after: u32,
    reap_fails: bool,
}
impl StopTarget for Peer<'_> {
    fn live(&self) -> Result<bool> {
        self.polls.set(self.polls.get() + 1);
        Ok(self.polls.get() <= self.dies_after)
    }
    fn ask_stop(&self) -> Result<()> {
        self.asked.set(self.asked.get() + 1);
        Ok(())
    }
    fn force(self, _end: Instant) -> Result<()> {
        self.forced.set(self.forced.get() + 1);
        if self.reap_fails {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
}
fn peer<'a>(
    counters: &'a (Cell<u32>, Cell<u32>, Cell<u32>),
    dies_after: u32,
    reap_fails: bool,
) -> Peer<'a> {
    Peer {
        polls: &counters.0,
        asked: &counters.1,
        forced: &counters.2,
        dies_after,
        reap_fails,
    }
}

#[test]
fn stop_and_reap_asks_once_watches_the_pidfd_and_always_reaps() {
    // Already gone: no signal is sent, and the reap still runs - an unreaped
    // dead child is not stopped, it is a zombie.
    let c = (Cell::new(0), Cell::new(0), Cell::new(0));
    assert_eq!(
        stop_and_reap(
            peer(&c, 0, false),
            Duration::ZERO,
            Instant::now() + StopVerb::Daemon.bound()
        ),
        Ok(Reaped { graceful: true })
    );
    assert_eq!((c.0.get(), c.1.get(), c.2.get()), (1, 0, 1));
    // Exits on its SIGTERM: asked exactly once, then watched until gone.
    let c = (Cell::new(0), Cell::new(0), Cell::new(0));
    assert_eq!(
        stop_and_reap(
            peer(&c, 1, false),
            Duration::from_secs(1),
            Instant::now() + StopVerb::Daemon.bound()
        ),
        Ok(Reaped { graceful: true })
    );
    assert_eq!((c.0.get(), c.1.get(), c.2.get()), (2, 1, 1));
}

/// A target that ignores SIGTERM is killed, and the report says so: `graceful`
/// is evidence, not decoration.
#[test]
fn stop_and_reap_kills_a_target_that_outlives_its_grace() {
    let c = (Cell::new(0), Cell::new(0), Cell::new(0));
    assert_eq!(
        stop_and_reap(
            peer(&c, u32::MAX, false),
            Duration::ZERO,
            Instant::now() + StopVerb::Daemon.bound()
        ),
        Ok(Reaped { graceful: false })
    );
    assert_eq!((c.1.get(), c.2.get()), (1, 1));
}

/// The reap IS the readback. A target that cannot be reaped within the bound
/// refuses, and the verb above it reports a refusal rather than a stop.
#[test]
fn stop_and_reap_refuses_when_the_reap_cannot_be_proven() {
    let c = (Cell::new(0), Cell::new(0), Cell::new(0));
    assert_eq!(
        stop_and_reap(
            peer(&c, 0, true),
            Duration::ZERO,
            Instant::now() + StopVerb::Daemon.bound()
        ),
        Err(Error::Deadline)
    );
    assert_eq!(c.2.get(), 1);
}

#[test]
fn expired_stop_deadline_refuses_before_signalling_or_reaping() {
    let c = (Cell::new(0), Cell::new(0), Cell::new(0));
    assert_eq!(
        stop_and_reap(
            peer(&c, u32::MAX, false),
            Duration::from_secs(1),
            Instant::now()
        ),
        Err(Error::Deadline),
    );
    assert_eq!((c.0.get(), c.1.get(), c.2.get()), (0, 0, 0));
}

#[test]
fn launcher_term_uses_only_the_time_left_before_the_reap_reserve() {
    let end = Instant::now() + REAP_RESERVE + Duration::from_millis(10);
    assert_eq!(term_deadline(LAUNCHER_GRACE, end), Ok(end - REAP_RESERVE));
}

#[test]
fn repeated_daemon_stop_refuses_if_either_readback_failed() {
    for error in [Error::PlacementFailed, Error::MountState] {
        let mut pending = pending(Step::Parked);
        // The launch child has been reaped, but its pin or state proof
        // failed. Even with empty process slots this obligation survives.
        pending.native.as_mut().unwrap().daemon_stop_failure = Some(error);
        assert_eq!(pending.stop(StopVerb::Daemon), Err(error));
        assert_eq!(pending.stop(StopVerb::Daemon), Err(error));
    }
}
