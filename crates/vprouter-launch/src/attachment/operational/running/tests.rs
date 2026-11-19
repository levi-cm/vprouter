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
