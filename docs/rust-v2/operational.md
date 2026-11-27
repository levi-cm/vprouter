# Operational continuation (WP-F)

`ActivatedOwner -> PendingOperation -> OperationalExit` (P55 §1.3, WP6).

## Steps

| Step | What | Where | Product state |
| --- | --- | --- | --- |
| O1 | `Handoff::prepare` over an `ActiveAudit` built from chain receipts | `attachment/operational/running.rs::Native::prepare` | wired and closed (WP-R): A5 hands over `PublicEvidence` (two agreeing samples) and a projectable `PublicBaseline`, so `PublicStructure::{pin, verify, health}` all work off real DATA state |
| O2 | owner installs the three expiry executors, `Registered` acks verified before any Ready is reachable | `handoff.rs::install_executors` + `executors_registered` | wired; the executor side is WP-H's `owner.rs` (see the seam below) |
| O3 | `launch_daemon` -> `discover_daemon` -> `pin_daemon` | `attachment/operational/running.rs::Native::daemon` | wired |
| O4 | `launch_monitor` as `OperationalMonitor` with `AuthorizedEnrollment`; without enrollment the ladder parks after O3 (see the Unenrolled branch) | `attachment/operational/running.rs::Native::monitor` | wired; `AuthorizedEnrollment` is WP-G's |
| O5 | `serve_operational` loop; Ready only via `ReadyLease` -> `Enforcement::ready` -> lease recheck | `OperationalExit::step` | wired |

## Invariants

- The parent stays `secret_boundary::pristine()`. `PendingOperation::new`
  refuses outright if it is not, and the audit observes through
  `observe_public`/`PublicWireguard` only. `NativeNetwork::observe` on a
  namespace holding WireGuard is never called from this path.
- The widened audit mints no verdict of its own. `PublicAudit` carries the
  `PublicBaseline` it projected and the `PublicEvidence` it collected, and every
  O1 answer is re-derived from those two by the baseline: `audit_observed` for
  `verify`, `pin_daemon_observed` for `pin` (which needs exactly
  `MAX_EVIDENCE_SAMPLES` = 2 agreeing samples), `audit_daemon_observed_health`
  for `health`. A digest that no longer matches, or evidence the baseline
  refuses, is a refusal, never a fallback to the stored verdict.
- `audit_public` applies the strict A5 verdict only on the first audit of a
  freshly adopted `ObservedData` (a one-way latch on `ObservedData`), because
  the daemon's own `tailscale0` makes DATA legitimately drift away from the A4
  baseline afterwards. Identity (`audit_identity`) is checked on every audit.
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

## Exact API (WP-R)

| Item | Location |
| --- | --- |
| `kernel::activation::audit_public` (collects `MAX_EVIDENCE_SAMPLES` samples) | `kernel/activation.rs:302` |
| `PublicAudit` (`digest`, `observed_at`, `public`, `evidence`) | `kernel/activation.rs:74` / `:108` / `:111` / `:115` / `:119` |
| `PublicAudit::Public` (`baseline`, `evidence`) | `kernel/activation.rs:95` / `:100` / `:103` |
| `PublicAudit::lab` (digest-only, frozen 2-arg signature) / `lab_observed` | `kernel/activation.rs:123` / `:135` |
| `audit::PublicStructure` (`new`, `fresh`, `observed`) | `audit.rs:407` / `:416` / `:428` / `:452` |
| `PublicStructure::{audit, pin, verify, health}` | `audit.rs:471` / `:485` / `:500` / `:512` |
| `Step::Parked` | `attachment/operational/running.rs:111` |
| `UnenrolledDaemon<'a>` (`localapi`, `data`) | `attachment/operational/running.rs:297` |
| `PendingOperation::unenrolled` (D4 signature) | `attachment/operational/running.rs:373` |
| `PendingOperation::service_parked` (D4 signature) | `attachment/operational/running.rs:397` |
| `ObservedData::activation_unaudited` / `claim_activation_audit` (the A5 latch) | `vprouter-network` `guarded/activation.rs:823` / `:829` |
| `running::stop::{Stop, StopVerb, VERBS}` (the four stop verbs) | `attachment/operational/running/stop.rs:43` / `:53` / `:65` |
| `StopVerb::bound` / `STOP_VERB_BUDGET` (16 s) / `REAP_BOUND` | `attachment/operational/running/stop.rs:98` / `:111` / `:91` |
| `running::stop::StopTarget` (`live`, `ask_stop`, `force`) + `impl` for `kernel::Child` | `attachment/operational/running/stop.rs:150` / `:163` |
| `running::stop::{Reaped, stop_and_reap}` (ask once, watch the pidfd, always reap) | `attachment/operational/running/stop.rs:184` / `:196` |
| `PendingOperation::stop(StopVerb)` / `OperationalExit::stop(StopVerb)` | `attachment/operational/running/stop.rs:396` / `:407` |
| `NativeDaemon::{withdraw_localapi, stop_target, target_exited, state_directory}` | `daemon.rs:787` / `:809` / `:652` / `:840` |
| `daemon::StateDirectory` (`measure`, `kept`, `had_state`) | `daemon.rs:601` / `:611` / `:641` / `:646` |
| `ladder_lab::run(tun)` (privileged) | `attachment/operational/ladder_lab.rs` |

`PublicAudit` carries `public: Option<Public>` rather than the evidence
directly because `PublicAudit::lab`'s two-argument signature is frozen and is
called from a fake driver's tests: a synthesized audit has no plan, no namespace
and no observation to project, so `None` is the honest value and every
`PublicStructure` method that needs evidence refuses it with
`LaunchUnavailable`. Falling back to the privileged `pin_daemon_metadata` would
issue a `GetDevice` and taint the operational parent for life.

## Under the guard (D11)

The product guard still parks before activation while inherited custody
cannot be re-homed. Once A1–A6 are durable, the guard uses
`AuditAuthority::Remote(owner.host_audit(spec))`. O1's
`LaunchUnavailable` maps to `Blocked{Operation, provider_unverified}`.
The completed Unenrolled path parks after O3 and reports
`Blocked{Operation, enrollment_required}`.

G4 remains open. `OperationalBundle` supplies a mutable enforcement borrow
beside the borrowed activated owner. `ActiveAudit::over_receipts` retains
both borrows through `Handoff`. To take enforcement from activated custody,
the product audit needs to own it for the handoff's lifetime. The
preparation chain also needs to provide the exact admission, producer
cgroup and DATA/TRANSPORT pins consumed at O1.

## The Unenrolled branch (D2)

With no `enrollment.json` the ladder is not refused; it is parked. O1 and O3 run
with `DaemonConfiguration::Unenrolled`, O4/O5 are not entered, and the exit
reports BLOCKED `enrollment_required` as `OperationStep::Parked` while the
daemon it just launched stays alive. `PendingOperation::unenrolled` hands the
guard that parked daemon's LocalAPI stream and DATA namespace as an
`UnenrolledDaemon`, which is what makes an `EnrollmentContext` buildable at all:
O2's `AuthorizedEnrollment` requirement therefore applies only to an exit that
is already enrolled. Dropping a parked `PendingOperation` quarantines and
latches like any other step failure, so a parked ladder cannot be abandoned
half-live. A park is also a stoppable state: the guard's stop half runs the
same four verbs against it (`guard-lifecycle.md`), and because O4/O5 were never
entered the monitor verb answers `Absent` while the withdraw and daemon verbs
act on the LocalAPI and the daemon O3 did create -- with `stop_daemon` keeping
`/state/tailscaled.state` so the next lifecycle's `PreservedEnrollment` path
still has it. A stop that arrives while an enrollment is in flight is the same
case: `Driver::stop` drops the in-flight `Enrolling` before any stage runs
(`guard_lifecycle/product.rs:849`), so the role child is killed and reaped by
`RoleChild`'s `Drop` and nothing it wrote is committed; the verbs then see
exactly a parked ladder. After a durable enrollment `Document` the guard exits 0 without an
owner `Stop`, which D3 defines as a completed lifecycle asking for a fresh one
(no backoff); the new lifecycle takes the `PreservedEnrollment` path.

The W5-B `ladder_lab` regression run recorded 23 passes, one typed
no-handshake refusal and six cases marked `NOT_RUN`. It reaped its test
peers, cleaned up all three disposable namespaces and left the host links
at `lo enp3s0 tailscale0 docker0`.

## NOT_TESTED

- The O1-O5 ladder itself, and the fault-at-every-step-ends-Offline ladder.
  `PendingOperation::new` requires a single-threaded process, which libtest
  cannot provide, and a live `OperationalExit` needs both a usable `tailscaled`
  image and an enrollment, neither of which this host has. O1's own judgment
  *is* exercised on a live kernel by the privileged `ladder_lab`
  (`attachment/operational/ladder_lab.rs`), which judges real
  `PublicEvidence`/`PublicBaseline` pairs -- including a real `tailscale0` and
  `daemon_rules`' four IPv4 rules in DATA -- after the collecting authority is
  gone. O2-O5 are not reached by it.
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
- O5 `health` against a real handshake. `handshake_age` requires
  `peers[0].handshake_unix` finite and inside 0..180 s, and a synthetic
  WireGuard device has no peer to handshake with, so `ladder_lab` reports
  `audit_daemon_observed_health` as a typed `Drifted` refusal rather than
  passing it. Needs a real provider endpoint.
- The Unenrolled park against a real `Unenrolled` daemon. No reviewable pinned
  `tailscaled` image exists on this host, and O3's gateway container is refused
  at admission (`host_firewall_legacy_unsupported`, iptables 1.8.11 legacy).
  The branch is unit-tested only.
- `PublicStructure` itself, as a `Structure` impl. `ladder_lab` drives the four
  method bodies over real evidence, but the seam is reached through
  `PendingActivation::with_driver`, which is a private `fn` in
  `attachment/operational/activation.rs`, so the lab re-judges the parts
  instead of the trait.
- The host `/dev/net/tun` resolver is unit-tested for never walking the
  container root, but not against a live gateway container (this host refuses
  at admission with `host_firewall_legacy_unsupported`).
- The `Done` side of three stop verbs against the real resource. `ladder_lab`
  runs the real `stop_and_reap` against real `/bin/sh` peers (graceful and
  `trap '' TERM`), proves a real `shutdown(Both)` ends a real LocalAPI offer,
  and proves `StateDirectory` keeps a real `tailscaled.state`; but
  `stop_from_a_parked_ladder_with_a_real_daemon`,
  `stop_from_serving_with_a_real_monitor` and
  `scopes_offline_readback_through_a_real_audit` are reported `not_run` by the
  lab, each naming its blocker (no reviewable pinned `tailscaled` image, no
  gateway container at admission, no owner-side bundle). They are never
  bypassed and never reported as PASS.
- `withdraw_localapi` on a SERVING ladder, as an unadvertise on the wire. The
  verb ends the parent's own LocalAPI custody (latch + readback) and answers
  `Absent` when the parent holds no stream, because the monitor child owns the
  LocalAPI conversation after O4 and re-advertises whenever it observes itself
  unadvertised (`vprouter-worker/src/engine.rs:193-197`). A PATCH of
  `AdvertiseRoutes` from the guard parent would be a second, untested LocalAPI
  client in the parent and would race the monitor; the container stop is what
  ends the advertisement. See `guard-lifecycle.md` (Stop).
