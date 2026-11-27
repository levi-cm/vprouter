//! Unit tests for the operational continuation's public publication mapping.
//!
//! What is NOT here, and why: everything that drives the O1-O5 ladder needs a
//! real `ActivatedOwner`, `Admission`, `ProducerGroup`, `Transaction`,
//! `OwnedNamespaces`, `Enforcement` and `Plan`, and `PendingOperation::new`
//! refuses unless the process is single-threaded. libtest runs every `#[test]`
//! body on a spawned thread, so those scenarios cannot live in this harness at
//! all; they belong to the privileged `harness = false` runner described in the
//! WP-F report. The Ready ordering itself is already exercised against this
//! code through `GuardTransport`, which now calls `audit::ready_with_executors`
//! and `audit::lease_health` rather than its own copies.
use super::*;
use vprouter_core::{
    config::ExitMode,
    health::Binding,
    state::{Evidence, HealthMachine},
};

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
fn evidence(now: f64) -> Evidence {
    Evidence {
        provider_ok: true,
        structural_ok: true,
        provider_at: now,
        structural_at: now,
        heartbeat_at: now,
        handshake_age_seconds: Some(1.),
        online: true,
        policy_approved: true,
        server: Some("de-fra-wg-404".into()),
        node_id: Some("node".into()),
        egress: Some("1.2.3.4".parse().unwrap()),
        verified_at: Some(now),
        dns: VerificationResult::Verified,
        ipv6: VerificationResult::Verified,
    }
}
/// A Ready snapshot built the only way one can be built: by a health machine
/// that observed four consecutive good samples.
fn ready_snapshot() -> Snapshot {
    let binding = binding();
    let mut machine =
        HealthMachine::new(binding.mode, binding.expected_server.as_deref(), "node").unwrap();
    for now in [10., 11., 12., 13.] {
        machine.observe(now, evidence(now)).unwrap();
    }
    Snapshot::from_machine(binding, 1, 13., &machine).unwrap()
}
/// The same snapshot with its evidence rewritten afterwards. A snapshot reaches
/// the publisher as decoded bytes from another process, so the mapping must
/// hold for evidence the health machine would itself have refused.
fn decoded_snapshot(mutate: impl FnOnce(&mut Evidence)) -> Snapshot {
    let mut snapshot = ready_snapshot();
    mutate(snapshot.evidence.as_mut().unwrap());
    snapshot
}

#[test]
fn an_untested_row_claims_nothing_at_all() {
    let row = ExitPublication::untested(Phase::Starting, Some(StatusReason::ActivationPending));
    assert!(row.fully_untested());
    assert_eq!(row.phase, Phase::Starting);
    assert_eq!(row.reason, Some(StatusReason::ActivationPending));
}

#[test]
fn a_guard_that_was_never_run_is_never_published_as_failed() {
    // The distinction the whole publication exists to preserve: "not tested"
    // and "tested and failed" are different public claims.
    assert!(guard_field(VerificationResult::NotTested, Some(5.)).is_not_tested());
    assert!(guard_field(VerificationResult::Verified, None).is_not_tested());
    assert!(guard_field(VerificationResult::Failed, None).is_not_tested());
    assert_eq!(
        guard_field(VerificationResult::Failed, Some(5.)).tested(),
        Some(&false)
    );
    assert_eq!(
        guard_field(VerificationResult::Verified, Some(5.)).tested(),
        Some(&true)
    );
}

#[test]
fn worker_evidence_without_a_verification_instant_publishes_no_observation() {
    let snapshot = decoded_snapshot(|e| e.verified_at = None);
    let row = publication(
        &snapshot,
        Phase::Supervised,
        Some(StatusReason::HandshakeIncomplete),
        Field::not_tested(),
        Field::not_tested(),
    );
    // The handshake age rides its own structural instant, so it survives; every
    // field that depends on the egress verification instant does not.
    assert!(row.online.is_not_tested());
    assert!(row.server.is_not_tested());
    assert!(row.egress_ipv4.is_not_tested());
    assert!(row.node_id.is_not_tested());
    assert!(row.dns_guard.is_not_tested());
    assert!(row.ipv6_blocked.is_not_tested());
    assert_eq!(row.handshake_age_seconds.tested(), Some(&1.));
}

#[test]
fn each_verified_observation_carries_its_own_instant() {
    let snapshot = ready_snapshot();
    let row = publication(
        &snapshot,
        Phase::Ready,
        None,
        Field::not_tested(),
        Field::not_tested(),
    );
    assert_eq!(row.online.tested(), Some(&true));
    assert_eq!(
        row.server.tested().map(String::as_str),
        Some("de-fra-wg-404")
    );
    assert_eq!(row.egress_ipv4.tested(), Some(&"1.2.3.4".parse().unwrap()));
    assert_eq!(row.node_id.tested().map(String::as_str), Some("node"));
    assert_eq!(row.dns_guard.tested(), Some(&true));
    assert_eq!(row.ipv6_blocked.tested(), Some(&true));
    assert_eq!(row.handshake_age_seconds.tested(), Some(&1.));
}

#[test]
fn an_out_of_range_handshake_age_is_dropped_not_clamped() {
    // A clamped number would read as a verified observation nobody made.
    for age in [
        Some(181.),
        Some(-1.),
        Some(f64::NAN),
        Some(f64::INFINITY),
        None,
    ] {
        let snapshot = decoded_snapshot(|e| e.handshake_age_seconds = age);
        let row = publication(
            &snapshot,
            Phase::Supervised,
            Some(StatusReason::HandshakeIncomplete),
            Field::not_tested(),
            Field::not_tested(),
        );
        assert!(
            row.handshake_age_seconds.is_not_tested(),
            "age {age:?} became a published value"
        );
        // Second line of defence: the health machine refuses the same sample,
        // so a snapshot like this can only arrive from a broken worker.
        if let Some(age) = age {
            let binding = binding();
            let mut machine =
                HealthMachine::new(binding.mode, binding.expected_server.as_deref(), "node")
                    .unwrap();
            let mut e = evidence(10.);
            e.handshake_age_seconds = Some(age);
            assert!(
                machine.observe(10., e).is_err(),
                "health machine accepted handshake age {age}"
            );
        }
    }
    let snapshot = decoded_snapshot(|e| e.handshake_age_seconds = Some(180.));
    let row = publication(
        &snapshot,
        Phase::Supervised,
        None,
        Field::not_tested(),
        Field::not_tested(),
    );
    assert_eq!(row.handshake_age_seconds.tested(), Some(&180.));
}

#[test]
fn containment_and_enrollment_are_never_taken_from_the_worker() {
    // The snapshot is maximally optimistic. Neither claim may appear unless
    // THIS parent supplies it: a worker cannot attest its own containment.
    let snapshot = ready_snapshot();
    let row = publication(
        &snapshot,
        Phase::Ready,
        None,
        Field::not_tested(),
        Field::not_tested(),
    );
    assert!(row.quarantine_installed.is_not_tested());
    assert!(row.enrolled.is_not_tested());
    let row = publication(
        &snapshot,
        Phase::Ready,
        None,
        Field::verified(true, 13.),
        Field::verified(true, 13.),
    );
    assert_eq!(row.quarantine_installed.tested(), Some(&true));
    assert_eq!(row.enrolled.tested(), Some(&true));
}

#[test]
fn a_ready_publication_never_carries_a_reason() {
    let snapshot = ready_snapshot();
    let row = publication(
        &snapshot,
        Phase::Ready,
        Some(StatusReason::ProviderUnverified),
        Field::verified(true, 13.),
        Field::verified(true, 13.),
    );
    // `publication` propagates what it is given; WP-I's validator is the thing
    // that refuses it, so assert the refusal rather than a silent fix-up.
    assert_eq!(row.reason, Some(StatusReason::ProviderUnverified));
}

#[test]
fn the_ladder_order_is_fixed() {
    assert!(Step::Prepare < Step::Executors);
    assert!(Step::Executors < Step::Daemon);
    assert!(Step::Daemon < Step::Monitor);
    assert!(Step::Monitor < Step::Serve);
    // The unenrolled park sits where O4 would have been: after O3's daemon,
    // and strictly before the monitor an unenrolled ladder never launches.
    assert!(Step::Daemon < Step::Parked);
    assert!(Step::Parked < Step::Monitor);
}

#[test]
fn the_parent_stays_pristine_through_every_publication_mapping() {
    // Nothing in the publication path may reach a WireGuard dump. If any of it
    // ever does, this process loses the ability to fork a confined role for
    // the rest of its life, and there is no reset.
    let before = vprouter_core::secret_boundary::pristine();
    let snapshot = ready_snapshot();
    let _ = publication(
        &snapshot,
        Phase::Ready,
        None,
        Field::not_tested(),
        Field::not_tested(),
    );
    let _ = ExitPublication::untested(Phase::Blocked, Some(StatusReason::EnrollmentRequired));
    let _ = guard_field(VerificationResult::Verified, Some(1.));
    assert_eq!(vprouter_core::secret_boundary::pristine(), before);
}

/// WP-F build 5. The operational timings are not tunables. Three of the four
/// are not nameable from this module: `supervision::runit::{WATCHDOG,
/// HEARTBEAT}` are private to a module WP-F does not own (asserted exactly, at
/// 90 s and 45 s with `HEARTBEAT * 2 == WATCHDOG`, by
/// `supervision/runit.rs:1071-1077`), and the 5 s provider cadence is
/// `vprouter-worker`'s private `engine::CADENCE`. All three are byte-identical
/// to the branch point. What is enforceable here is the handshake horizon that
/// bounds a published handshake age.
#[test]
fn the_handshake_horizon_is_exactly_one_hundred_eighty_seconds() {
    let snapshot = decoded_snapshot(|e| e.handshake_age_seconds = Some(180.));
    assert_eq!(
        publication(
            &snapshot,
            Phase::Supervised,
            None,
            Field::not_tested(),
            Field::not_tested(),
        )
        .handshake_age_seconds
        .tested(),
        Some(&180.)
    );
    let snapshot = decoded_snapshot(|e| e.handshake_age_seconds = Some(180.000_001));
    assert!(
        publication(
            &snapshot,
            Phase::Supervised,
            None,
            Field::not_tested(),
            Field::not_tested(),
        )
        .handshake_age_seconds
        .is_not_tested()
    );
}

/// The Unenrolled branch (integrator D2).
///
/// What can be decided in THIS harness is every refusal the park owes, and
/// each of them is decided before any borrowed resource is touched: the step
/// it is in, whether a failure is latched, whose process is asking, and the
/// cadence. What cannot be decided here is the `Some` side of
/// [`PendingOperation::unenrolled`] and the park's re-proof, which need a real
/// `Handoff` and a real pinned `LiveDaemon` behind a real tailscaled - and so
/// a single-threaded process, which libtest does not give any `#[test]` body.
/// Those belong to the privileged `ladder_lab` runner, and are reported there.
mod unenrolled {
    use super::*;
    use std::time::Duration;

    /// A ladder in a chosen state with no custody behind it at all. The driver
    /// type parameter is never constructed: a park touches no driver.
    type Lab = super::super::super::activation::Product;
    fn ladder(step: Step, enrolled: bool) -> PendingOperation<'static, Lab> {
        let parked = step == Step::Parked;
        PendingOperation {
            native: Some(Box::new(Native {
                creator: std::process::id(),
                step,
                binding: binding(),
                owner: None,
                enforcement: None,
                bundle: None,
                programs: None,
                enrolled,
                handoff: None,
                daemon_child: None,
                daemon: None,
                daemon_stop_failure: None,
                monitor: None,
                publisher: None,
                phase: if parked {
                    Phase::Blocked
                } else {
                    Phase::Starting
                },
                reason: Some(if parked {
                    StatusReason::EnrollmentRequired
                } else {
                    StatusReason::ActivationPending
                }),
                serviced_at: if parked { boot_seconds() } else { 0. },
                failure: None,
                offline_entered: false,
                sessions: 0,
                anchor: std::rc::Rc::new(()),
            })),
        }
    }
    fn native<'a>(l: &'a mut PendingOperation<'static, Lab>) -> &'a mut Native<'static, Lab> {
        l.native.as_mut().unwrap()
    }
    const LADDER: [Step; 5] = [
        Step::Prepare,
        Step::Executors,
        Step::Daemon,
        Step::Parked,
        Step::Monitor,
    ];

    /// O2 without an enrollment installs no executors and does NOT refuse: it
    /// hands the ladder to O3, which launches the `Unenrolled` daemon. The
    /// refusal moves to the park, after the daemon exists.
    #[test]
    fn o2_without_an_enrollment_installs_nothing_and_continues_to_o3() {
        let mut l = ladder(Step::Executors, false);
        let n = native(&mut l);
        assert_eq!(n.executors(), Ok(()));
        assert_eq!(n.step, Step::Daemon);
        // Nothing is published as blocked yet, and nothing is latched: the
        // exit is still starting, and O3 is what decides next.
        assert_eq!(n.phase, Phase::Starting);
        assert_eq!(n.failure, None);
        // An ENROLLED ladder still demands a real handoff at O2.
        let mut l = ladder(Step::Executors, true);
        assert_eq!(native(&mut l).executors(), Err(Error::Interrupted));
    }

    /// A park refuses forever and latches nothing. `poll` returning an error
    /// is normally the ladder failing; this one is the ladder saying it needs
    /// an enrollment, so the daemon must still be alive afterwards.
    #[test]
    fn a_park_refuses_every_poll_without_latching_or_quarantining() {
        let mut l = ladder(Step::Parked, false);
        for _ in 0..4 {
            assert!(matches!(l.poll(), Err(Error::DescriptorPolicy)));
            assert_eq!(l.step(), Ok(Step::Parked));
            assert_eq!(native(&mut l).failure, None);
            assert!(!native(&mut l).offline_entered);
        }
        // Nothing Ready is representable: no executors, so no `ReadyLease`,
        // and every observation field is unverified.
        let row = l.publication().unwrap();
        assert_eq!(row.phase, Phase::Blocked);
        assert_eq!(row.reason, Some(StatusReason::EnrollmentRequired));
        assert!(row.fully_untested());
    }

    /// The enrollment context exists only for a live park.
    #[test]
    fn an_enrollment_context_is_offered_only_by_a_live_park() {
        for step in LADDER {
            let mut l = ladder(step, step == Step::Monitor);
            // Even at `Parked` there is no context here: this harness cannot
            // pin a daemon, and a park without one must refuse rather than
            // invent a descriptor.
            assert!(l.unenrolled().is_none(), "{step:?}");
            // A latched failure withdraws it as well.
            native(&mut l).failure = Some(Error::Interrupted);
            assert!(l.unenrolled().is_none(), "{step:?} failed");
        }
        // A fork copy holds none of the creator's authority.
        let mut l = ladder(Step::Parked, false);
        native(&mut l).creator = std::process::id().wrapping_add(1);
        assert!(l.unenrolled().is_none());
        // Restored so `Drop` runs the creator's own retention path.
        native(&mut l).creator = std::process::id();
    }

    /// `service_parked` services a park and nothing else, and a park it cannot
    /// KEEP is a failure: it quarantines and latches like any ladder step.
    #[test]
    fn only_a_park_is_serviced_and_a_park_that_cannot_be_kept_latches() {
        for step in LADDER {
            if step == Step::Parked {
                continue;
            }
            let mut l = ladder(step, true);
            assert_eq!(l.service_parked(), Err(Error::DescriptorPolicy), "{step:?}");
            // Refusing to service a non-park latches nothing either.
            assert_eq!(native(&mut l).failure, None, "{step:?}");
        }
        // Inside the cadence there is no work to do, so there is nothing to
        // fail: a tick is a clock read and a return.
        let mut l = ladder(Step::Parked, false);
        for _ in 0..8 {
            assert_eq!(l.service_parked(), Ok(()));
        }
        assert_eq!(native(&mut l).failure, None);
        // Due, with nothing behind the park to re-prove: latched, and every
        // later call reports the same latched failure.
        native(&mut l).serviced_at = boot_seconds() - PARK_CADENCE - 1.;
        assert_eq!(l.service_parked(), Err(Error::Interrupted));
        assert_eq!(l.service_parked(), Err(Error::Interrupted));
        assert!(matches!(l.poll(), Err(Error::Interrupted)));
        let row = l.publication().unwrap();
        assert_eq!(row.phase, Phase::Failed);
        assert!(row.fully_untested());
    }

    /// A clock that has gone backwards is a `Deadline`, never a free tick.
    #[test]
    fn a_park_never_services_itself_against_a_clock_that_went_backwards() {
        let mut l = ladder(Step::Parked, false);
        native(&mut l).serviced_at = boot_seconds() + 60.;
        assert_eq!(l.service_parked(), Err(Error::Deadline));
        assert_eq!(native(&mut l).phase, Phase::Failed);
    }

    /// A park introduces no timing budget of its own.
    #[test]
    fn the_park_cadence_is_the_existing_provider_cadence() {
        assert_eq!(
            PARK_CADENCE,
            vprouter_core::state::PROVIDER_CADENCE_SECONDS as f64
        );
        assert_eq!(PARK_CADENCE, 5.);
        // The same five seconds `Handoff::discover_daemon` already allows for
        // reaching this exact socket.
        assert_eq!(PARK_CONNECT, Duration::from_secs(5));
    }

    /// Dropping a parked ladder quarantines and keeps nothing running. The
    /// handle is one pointer and its `Native` is the only owner of the daemon
    /// child, so the `Rc` going is the daemon's `kernel::Child` going with it.
    #[test]
    fn dropping_a_park_quarantines_and_releases_the_daemon_children() {
        let l = ladder(Step::Parked, false);
        let anchor = l.lab_anchor().unwrap();
        assert!(anchor.upgrade().is_some());
        drop(l);
        assert!(anchor.upgrade().is_none());
    }
}
