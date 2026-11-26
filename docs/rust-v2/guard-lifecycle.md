# Guard lifecycle (WP-M)

`guard_lifecycle::run(owner, link, GuardStart::new(deployment))` is the guard
body. WP-L's fork closure calls it unchanged
(`crates/vprouter-launch/src/guard_lifecycle.rs:59`).

## Layout

| File | What |
| --- | --- |
| `guard_lifecycle.rs` | `GuardStart`, `run`, `BootClock`, `Heart for GuardOwner` |
| `guard_lifecycle/engine.rs` | product-independent engine: chain, parking, request servicing, heartbeat, stop half |
| `guard_lifecycle/product.rs` | the product `Driver`: what the guard can reach today |
| `guard_lifecycle/tests.rs` | fake `OwnerLink`, fake clock, scripted driver (16 unit tests) |
| `guard_lifecycle/lab.rs`, `lab_main.rs` | privileged `operational_lab` (`harness = false`) |

## Engine

- Chain `Container -> Staging -> Bootstrap -> Activation -> Operation ->
  Serving`. `Running{step}` is reported before each step runs. A step that
  is still in flight returns `Advance::Pending`; it is polled on each 250 ms tick
  and announced only once.
- Every tick services `OwnerLink::next_request()` and the heartbeat. This runs
  in every state, including while parked on a BLOCKED seam, so
  `Enroll{exit,key}` and `Stop` always reach the guard.
- Heartbeat: interval 15 s against the 45 s contract
  (`engine.rs:30,33`). A forced beat precedes every stop stage. Timing is
  never relaxed; the serve cadence is 5 s.
- `StepError::Unavailable(seam)` reports `Blocked{step, seam.reason()}` once,
  then parks. It never retries. `StepError::Failed` reports `Failed{step}` and
  returns the error. It never stops or serves.
- `Stop` reports `Running{Stopping}` first. Then it runs, in this only order:
  LocalAPI withdraw -> three-scope Offline + readback -> monitor stop ->
  tailscaled stop (state kept) -> container stop. It returns `Ok(())`, or
  `Failed{Stopping}` at the first failed stage; later stages are never run
  over a failure. Host quarantine is retained: nothing here touches the host
  scope.

The WP-L integrator requests (`Running{Stopping}` before teardown, and polling
`next_request()` while `Blocked{Operation, EnrollmentRequired}`) are both met
by the engine as written. The tests are
`stop_runs_the_guard_half_in_order_from_any_point` and
`enroll_resolves_only_an_enrollment_park_and_reannounces_operation`.

## Seams and public reasons

There is one fixed reason per seam and no catch-all (`engine.rs:96`).

| Seam | Reason | Where the product meets it |
| --- | --- | --- |
| Configuration | `guard_unavailable` | `CONFIG` unreadable or not a protected public file |
| OwnerCustody | `guard_unavailable` | Staging, Bootstrap: no `LaunchSpec`, allocation or chain reaches the guard |
| ImageVerification | `image_pin_mismatch` | Container, after the configuration is bound and before any Docker write |
| ContainerAdoption | `ambiguous_resources` | (driver contract; not reached by the product) |
| HostAdmission | `host_firewall_legacy_unsupported` | (driver contract; the intended refusal on this host) |
| Custody | `activation_pending` | Activation: no owned custody chain reaches the guard |
| PublicStructure | `provider_unverified` | O1 `Handoff::prepare` refuses `LaunchUnavailable` until WP-N |
| Enrollment | `enrollment_required` | Operation; O2 `DescriptorPolicy` without enrollment |
| Supervision | `supervision_unverified` | (driver contract) |

**O1 is `provider_unverified`, not `activation_pending`.** By O1, A1–A6 are
durable and the `ActivationResult` is journalled. Reporting "activation
pending" would therefore be false. What is missing is the public structural
verification of the provider path (`PublicStructure::{pin,verify,health}`).
`operation_error` maps only these two known ladder refusals to seams. Any
other error is `Failed` (`product.rs:103`).

## Product reachability today

- **Container.** The product reads `CONFIG` with
  `vprouter_linux::storage::read(PublicFile)`. The path must be root-owned,
  with no group/other write and nlink 1. The product then binds it to the
  deployment digest (a mismatch is `OwnershipMismatch`) and to this guard's
  exit (an unknown exit is `UnsupportedConfiguration`). It then blocks at
  `ImageVerification` before any Docker verb runs.
- **Staging / Bootstrap -> `guard_unavailable`.** **Activation ->
  `activation_pending`.** **Operation -> `enrollment_required`.**
- **Stop.** Only `ContainerStop` can hold a resource. It runs the confined
  `docker_lifecycle` Stop verb with grace `STOP_GRACE = 6 s`. The verb's
  budget is three stages of `3 s + grace` = 27 s, and `STOP_SLACK = 1 s` is
  added because `docker_lifecycle::run` refuses any deadline shorter than the
  budget. 27 + 1 + one 15 s interval <= 45 s. Docker's default 10 s grace
  (39 s) is refused before any fork (`product.rs:50,53`).
- **Authority.** `authority()` is `AuditAuthority::Remote(owner.host_audit(spec))`
  (`product.rs:125`).
- **Enrollment custody.** `start_enrollment` registers the key descriptor on
  the guard's own `Registration` for exactly the duration of
  `PendingEnrollment::start`, then drops it (`product.rs:134`).

### Enrollment circularity

`PendingEnrollment::start` needs an `EnrollmentContext`: a connected,
peer-checked tailscaled LocalAPI stream and the DATA namespace. The LocalAPI
exists only after O3 (`launch_daemon`). O2 refuses to install executors
without an `AuthorizedEnrollment`. So the initial enrollment cannot run inside
the O-ladder as ordered. The product's `enroll` checks the exit, drops the key
unread, and stays `Blocked{Operation, enrollment_required}`. The resolution
belongs to the plan owner. Either O3 runs before O2 for an unenrolled exit, or
enrollment gets a pre-O2 daemon of its own. Keyless
`PreservedEnrollment::load` on restart also needs the staged spec, which does
not reach the guard yet.

## A6 and the journal (activation.md)

`Custody::fresh_bootstrap` returns `Option<FreshLifecycle>`, one
`FreshScope{policy, completed_at}` per scope. The A6 step journals it inside
`ActivationResult`'s `Outcome::fresh`. The journal keeps its
`bootstrap.len() == 3` cap, so the fresh lifecycle is not a fourth bootstrap
entry. `Outcome::fresh_admissible` requires the following:

- every policy is nonzero;
- the times are finite, nondecreasing, and within `[requested_at, verified_at]`;
- the result digest covers `FRESH_DOMAIN`, each policy, and `completed_at.to_bits()`.

`RetainedCustody` (`attachment/operational/custody.rs`) is the owning
implementation. Each scope's policy is
`scope_binding(scope, namespace identity, ownership alias, endpoint)`.

**`EnforcementOffline` is kept, as semantics.** `Parts` lends
`host`/`transport`/`data` mutably at the same time as the witness, and A5
adopts `data` into `ObservedData`. So a borrowing `EnforcementOffline` cannot
be rebuilt per step. `OwnedOffline` performs the identical check over an owned
`Enforcement`: `verify(.., Offline)` readback, and restore = `offline()` +
readback. `RetainedCustody::new` still runs `EnforcementOffline::new` to
refuse scope networks from different plans. No dedicated netfilter_role
Offline job is introduced.

## Tests

```sh
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib guard_lifecycle
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib activation
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --test operational_lab
sudo -n target/debug/deps/operational_lab-<hash> --ignored < /dev/null
```

`operational_lab` checks that it is root and single-threaded. It then enters a
private network namespace and verifies that it holds only `lo`. It builds a
local busybox image labelled `vprouter.test=<nonce>` by `docker import`, with
no pull, and runs each container with `--network none`. It drives the real
`Product` through the real `Engine` with a scheduled `OwnerLink`:

- `configuration_unavailable`: missing config ->
  `Blocked{Container, guard_unavailable}`, then the stop half.
- `configuration_refusals`: foreign deployment digest -> `OwnershipMismatch`;
  unknown exit -> `UnsupportedConfiguration`.
- `blocked_then_stopped`: a running labelled container, `Enroll` at 1 s and
  `Stop` at 2 s. The expected sequence is `Running{Container}`,
  `Blocked{Container, image_pin_mismatch}`, `Running{Stopping}`, `Ok(())`. The
  container is stopped through the confined verb, about 3.5 s.
- `stop_fault`: the container is removed under the guard ->
  `Failed{Stopping}`, `Err(ChildFailed)`. Six or more beats, none late.

Cleanup removes containers by ID and then sweeps by label. It removes the
image by ID and the `/run/vprouter-v2-test-<nonce>` dir. Recorded 2026-11-26:
4 scenarios passed; 0 labelled containers and 0 labelled images left; host
`ip -br link` unchanged (`lo enp3s0 tailscale0 docker0`).

## NOT_TESTED

- `ActivatedOwner` with a live `RetainedCustody`. The moves, `HostAuthority`
  and `Enforcement` are produced only by confined roles, and the network
  crate's lab exports only `activation_chain`. Its policy binding is
  unit-tested, and A6 journalling is tested with a fake custody.
- Product Staging through Serving, and the O-ladder under the guard. No
  `LaunchSpec`, allocation or chain reaches the guard.
- Product `enroll` -> `start` -> `poll` -> `into_authorized`, and
  `PreservedEnrollment::load`. See the circularity above.
- Product container creation. The gateway image pin has no confined query,
  and the `vprouter.test` label on `GatewayCreate` is `cfg(test)` only in
  vprouter-linux. The lab therefore creates its container with the docker CLI
  and lets the product stop it.
