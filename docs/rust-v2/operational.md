# Operational continuation (WP-F)

`ActivatedOwner -> PendingOperation -> OperationalExit` (P55 §1.3, WP6).

## Steps

| Step | What | Where | Product state |
| --- | --- | --- | --- |
| O1 | `Handoff::prepare` over an `ActiveAudit` built from chain receipts | `attachment/operational/running.rs::Native::prepare` | wired; the audit's `pin`/`verify`/`health` refuse `LaunchUnavailable` until A5 carries public DATA state |
| O2 | owner installs the three expiry executors, `Registered` acks verified before any Ready is reachable | `handoff.rs::install_executors` + `executors_registered` | wired; the executor side is WP-H's `owner.rs` (see the seam below) |
| O3 | `launch_daemon` -> `discover_daemon` -> `pin_daemon` | `attachment/operational/running.rs::Native::daemon` | wired |
| O4 | `launch_monitor` as `OperationalMonitor` with `AuthorizedEnrollment`; without enrollment the exit is BLOCKED `enrollment_required` | `attachment/operational/running.rs::Native::monitor` | wired; `AuthorizedEnrollment` is WP-G's |
| O5 | `serve_operational` loop; Ready only via `ReadyLease` -> `Enforcement::ready` -> lease recheck | `OperationalExit::step` | wired |

## Invariants

- The parent stays `secret_boundary::pristine()`. `PendingOperation::new`
  refuses outright if it is not, and the audit observes through
  `observe_public`/`PublicWireguard` only. `NativeNetwork::observe` on a
  namespace holding WireGuard is never called from this path.
- Ready is unreachable without three registered executor leases. The ordering is
  structural, not checked: `Executors::spawn_inner` journals and then blocks on
  each `Ack::Registered`, and `Enforcement::ready` is only reachable through a
  `ReadyLease` that borrows those `Executors`.
- The published phase is a readback (`ActiveAudit::verified_stage` through
  `Handoff::operational_phase`), never an inference from `serve_operational`
  returning `Ok`.
- A failure at any step quarantines once (`Handoff::enter_offline`, which also
  stops the executors) and latches. Bootstrap is only re-entered through a fresh
  lifecycle.
- The publisher never writes a status field that was not verified in the current
  boot. Every per-exit field is `Field::not_tested` unless this parent observed
  it; `VerificationResult::NotTested` is never published as `false`, and an
  out-of-range handshake age is dropped rather than clamped.
- `quarantine_installed` and `enrolled` are supplied by this parent, never taken
  from the worker snapshot.
- Timings are exact: watchdog 90 s and heartbeat 45 s
  (`supervision/runit.rs:28,31`, asserted at `supervision/runit.rs:1071-1077`),
  provider cadence 5 s (`vprouter-worker/src/engine.rs:25`), handshake horizon
  180 s (`vprouter-core/src/health.rs:328` and the publication bound at
  `attachment/operational/running.rs:198`).

## Under the guard (WP-M)

`guard_lifecycle::run` drives this continuation as its Operation and Serving
steps (`guard-lifecycle.md`). O1's `LaunchUnavailable` is reported as
`Blocked{Operation, provider_unverified}` (A1–A6 are already durable, so
`activation_pending` would be false); O2's missing enrollment is
`Blocked{Operation, enrollment_required}`. The bundle's `authority` is
`AuditAuthority::Remote(owner.host_audit(spec))`. Initial enrollment is
circular as ordered: `EnrollmentContext` needs the O3 LocalAPI while O2
requires `AuthorizedEnrollment` (see `guard-lifecycle.md`).

## NOT_TESTED

- The O1-O5 ladder itself, and the fault-at-every-step-ends-Offline ladder.
  `PendingOperation::new` requires a single-threaded process, which libtest
  cannot provide, and the `OperationalBundle` seam is filled by WP-H's
  `owner.rs`, which does not exist yet. Needs a `harness = false` target
  modelled on the `expiry.rs` `ExternalOwner::spawn` fixture.
- Ready refused with a stale lease, on replay, and with a tainting observation,
  end to end. The proofs that implement those refusals are unit-tested
  (`audit/tests.rs`), and `GuardTransport`'s privileged lab in `expiry.rs`
  exercises `audit::ready_with_executors`/`audit::lease_health` directly, but
  not through `OperationalExit`.
- Monitor kill plus guard SIGSTOP, with containment verified before the lease
  ends. Same blocker: no owner-side bundle to drive the ladder with.
- `status.json` as written by the confined publisher child. The document
  mapping and the Ready-needs-a-proof rule are unit-tested; the child's own
  re-validation and the two-cache write path are not exercised for
  `Cache::Status`.
- `PublicStructure::{pin, verify, health}`. A5 hands back a 32-byte digest
  only, so these refuse `LaunchUnavailable`. Needs WP-D's
  `ActiveLinks::{audit_observed, pin_daemon_observed, audit_daemon_observed,
  audit_daemon_observed_health}` over pre-joined snapshots plus a public
  wrapper over `check_public_wireguard`, or WP-E widening `PublicAudit` to
  carry the DATA `PublicSnapshot`/`PublicWireguard`.
- The host `/dev/net/tun` resolver is unit-tested for never walking the
  container root, but not against a live gateway container (this host refuses
  at admission with `host_firewall_legacy_unsupported`).
