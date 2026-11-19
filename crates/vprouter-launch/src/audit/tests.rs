//! Unit tests for the parts of the lifted audit that need no live kernel.
//!
//! The audit's interesting behaviour — the full producer/journal/structural
//! chain in [`ActiveAudit::audit_stage`], `ready_with_executors` and
//! `lease_health` — runs against three live namespaces and three forked
//! expiry executors, so it is covered by the privileged lab fixtures in
//! `expiry.rs` (which now call these very functions) rather than here. What
//! this module pins down is the two time-bounded proofs that decide whether a
//! Ready claim may be published at all.
use super::*;
use vprouter_core::{
    config::ExitMode,
    health::{Binding, Snapshot, boot_seconds},
    state::{Evidence, HealthMachine, HealthState},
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
fn ready() -> Snapshot {
    let binding = binding();
    let mut machine =
        HealthMachine::new(binding.mode, binding.expected_server.as_deref(), "node").unwrap();
    for now in [10., 11., 12., 13.] {
        machine
            .observe(
                now,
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
                    dns: vprouter_core::state::VerificationResult::Verified,
                    ipv6: vprouter_core::state::VerificationResult::Verified,
                },
            )
            .unwrap();
    }
    let snapshot = Snapshot::from_machine(binding, 1, 13., &machine).unwrap();
    assert_eq!(snapshot.state, HealthState::Ready);
    snapshot
}
/// A proof minted over exactly these bytes, valid for `lifetime` more seconds.
fn proof(snapshot: &Snapshot, lifetime: f64) -> ReadyPublication {
    ReadyPublication {
        digest: vprouter_worker::bootstrap::digest(&serde_json::to_vec(snapshot).unwrap()),
        expires_at: boot_seconds() + lifetime,
    }
}

#[test]
fn a_ready_proof_binds_the_exact_snapshot_bytes() {
    let snapshot = ready();
    let proof = proof(&snapshot, 30.);
    proof.check(&snapshot).unwrap();
    // One changed byte anywhere in the snapshot invalidates the proof: the
    // publisher cannot be handed a different snapshot than the one the lease
    // readback covered.
    let mut other = snapshot.clone();
    other.sequence += 1;
    assert_eq!(proof.check(&other), Err(Error::DescriptorPolicy));
    let mut other = snapshot.clone();
    other.published_at += 0.000_001;
    assert_eq!(proof.check(&other), Err(Error::DescriptorPolicy));
}

#[test]
fn a_ready_proof_refuses_a_snapshot_that_is_not_ready() {
    let mut snapshot = ready();
    snapshot.state = HealthState::Blocked;
    // Minted over these exact bytes, so only the state check can refuse it.
    let proof = proof(&snapshot, 30.);
    assert_eq!(proof.check(&snapshot), Err(Error::DescriptorPolicy));
}

#[test]
fn a_ready_proof_dies_with_the_executor_deadline() {
    let snapshot = ready();
    for lifetime in [0., -1., -1000.] {
        let proof = proof(&snapshot, lifetime);
        assert_eq!(proof.check_time(), Err(Error::Deadline), "{lifetime}");
        assert_eq!(proof.check(&snapshot), Err(Error::Deadline), "{lifetime}");
    }
    for expires_at in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut proof = proof(&snapshot, 30.);
        proof.expires_at = expires_at;
        assert_eq!(proof.check_time(), Err(Error::Deadline), "{expires_at}");
    }
    let proof = proof(&snapshot, 30.);
    proof.check_time().unwrap();
    assert!(proof.expires_at() > boot_seconds());
}

#[test]
fn local_host_evidence_is_valid_for_exactly_two_seconds() {
    let (spec, _staging) = super::super::tests::fixture();
    let authority = AuditAuthority::Local;
    assert!(authority.is_local());
    // Freshly begun evidence passes.
    let fresh = authority.begin(&spec).unwrap();
    authority.check(&fresh, &spec).unwrap();
    assert_eq!(fresh.expires_at(), fresh.checked_at() + 2.);

    let now = boot_seconds();
    authority
        .check(&HostEvidence::Local(now - 1.9), &spec)
        .unwrap();
    for at in [now - 2.1, now - 60., now + 1., f64::NAN, -1.] {
        assert_eq!(
            authority.check(&HostEvidence::Local(at), &spec),
            Err(Error::Deadline),
            "{at}"
        );
    }
}
