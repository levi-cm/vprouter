# Guard lifecycle (WP-M, guard chain WP-Q)

`guard_lifecycle::run(owner, link, GuardStart::new(deployment))` is the guard
body. WP-L's fork closure calls it unchanged
(`crates/vprouter-launch/src/guard_lifecycle.rs:59`). It creates a
`product::Loaded` frame (the spec and reviewed bundle, loaded once and lent
to every continuation) and runs the engine over `Product::new(owner, &loaded,
deployment, exit_id)` (`guard_lifecycle.rs:62-64`).

## Layout

| File | What |
| --- | --- |
| `guard_lifecycle.rs` | `GuardStart`, `run`, `BootClock`, `Heart for GuardOwner` |
| `guard_lifecycle/engine.rs` | product-independent engine: chain, parking (with `Driver::park`), request servicing, heartbeat, stop half, `Advance::Restart` |
| `guard_lifecycle/product.rs` | the product `Driver` and the seams it is written against (`Owner`, `Chain`, `Ladder`, `Enrolling`) |
| `guard_lifecycle/chain.rs` | `ProductChain`, the product `Chain` (W4-C) |
| `guard_lifecycle/spine.rs` | the guard-side spine entry: configuration, protected profiles, allocation store lock (W4-C) |
| `guard_lifecycle/tests.rs` | fake `OwnerLink`, fake clock, scripted driver, fake owner/chain/ladder/enrollment (28 unit tests) |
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
  then parks. It never re-runs the step. While parked, **`Driver::park()` runs
  on every tick** (`engine.rs:369`): `Ok` or the same seam keeps the park; a
  different seam re-reports `Blocked` with the new reason; `Failed` reports
  `Failed{step}` and returns. This is how a parked O-ladder is serviced.
- `StepError::Failed` reports `Failed{step}` and returns the error. It never
  stops or serves.
- `Advance::Restart` (`engine.rs:137`, handled at `:338`): a durable change
  this lifecycle cannot run under (a fresh enrollment). The engine runs the
  complete stop half and returns `Ok(())`, so the guard exits 0 without an
  owner `Stop` and the owner starts a fresh lifecycle (D3). No new
  `guard_link` variant.
- `Stop` reports `Running{Stopping}` first. Then it runs, in this only order:
  LocalAPI withdraw -> three-scope Offline + readback -> monitor stop ->
  tailscaled stop (state kept) -> container stop. It returns `Ok(())`, or
  `Failed{Stopping}` at the first failed stage; later stages are never run
  over a failure. Host quarantine is retained: nothing here touches the host
  scope.

## Seams and public reasons

There is one fixed reason per seam and no catch-all (`engine.rs:96`).

| Seam | Reason | Where the product meets it |
| --- | --- | --- |
| Configuration | `guard_unavailable` | Container: `CONFIG` unreadable or not a protected public file |
| OwnerCustody | `guard_unavailable` | Container: `launch_spec()` is `LaunchUnavailable`; Staging: no staging accessor; Bootstrap: no spine entry |
| ImageVerification | `image_pin_mismatch` | (driver contract; the owner verifies the image under D1) |
| ContainerAdoption | `ambiguous_resources` | (driver contract) |
| HostAdmission | `host_firewall_legacy_unsupported` | (driver contract; the intended refusal on this host) |
| Custody | `activation_pending` | Activation (and Operation before any ladder): no `RetainedCustody`/`ActivatedOwner` |
| PublicStructure | `provider_unverified` | O1 refuses `LaunchUnavailable` until WP-R lands |
| Enrollment | `enrollment_required` | O2 `DescriptorPolicy` (parked ladder); an `Enroll` that cannot run; a failed role |
| Supervision | `supervision_unverified` | (driver contract; since W4-D every stop stage except `ContainerStop` has a verb, so no product stop stage yields it) |

**O1 is `provider_unverified`, not `activation_pending`.** By O1, A1–A6 are
durable and the `ActivationResult` is journalled. What is missing is the
public structural verification of the provider path. `operation_error`
(`product.rs:155`) maps only the two known ladder refusals (O1
`LaunchUnavailable`, O2 `DescriptorPolicy`) to seams; anything else is
`Failed`. The owner's `enrollment_unavailable` is a `control_message`
refusal, not a `StatusReason`, so an unrunnable enrollment is reported as
`enrollment_required`.

## The product chain (WP-Q)

`Product<'g>` (`product.rs:465`) is written against four seams so every step
is either real or a typed BLOCKED:

| Seam | Product implementation | Line |
| --- | --- | --- |
| `Owner` | `GuardOwner`: `launch_spec`, `journal().binds`, `host_audit`; `staging` refuses `LaunchUnavailable` | `product.rs:214,225` |
| `Chain<'g>` | `ProductChain` (W4-C, below). `OwnerChain` (Bootstrap -> `OwnerCustody`, Activation/Operation -> `Custody`, stop `Absent`) is kept for the unit tests and `operational_lab` | `chain.rs`, `product.rs:291,359` |
| `Ladder` | `Running<'g>` over `PendingOperation`/`OperationalExit` | `product.rs:300,373` |
| `Enrolling` | `PendingEnrollment` | `product.rs:318,323` |

Per step:

- **Container (D1)** (`product.rs:567`). `owner.launch_spec()`
  (`LaunchUnavailable` -> `OwnerCustody`) -> `journal().binds(spec)` -> the
  protected `CONFIG` (`storage::read(PublicFile)`; unreadable ->
  `Configuration`) bound to the deployment digest and this exit
  (`exit_facts`, `product.rs:107`) -> `bind_spec` (`product.rs:135`):
  `spec.validate()`, same exit (`OwnershipMismatch`), same state dir
  (`AllocationMismatch`), `spec.image_ref == gateway_image`
  (`ImageMismatch`). The spec's `container_id` is the only container the stop
  half ever stops. **The guard creates nothing.**
- **Staging** (`product.rs:584`). `owner.staging(spec)` then
  `spec.bind_staging`. The product owner has no accessor, so this is
  `Blocked{Staging, guard_unavailable}` today.
- **Bootstrap / Activation**. `chain.bootstrap(spec, staging)` and
  `chain.activation()`; see "The product chain (W4-C)" below.
- **Operation** (`product.rs:602`). Builds the ladder once through
  `chain.operation(spec, bundle, owner.authority(spec)?)`, where
  `authority = AuditAuthority::Remote(owner.host_audit(spec)?)`
  (`product.rs:189`). Then polls it each tick. The ladder is **retained on
  every outcome**. When it parks at O2 (`unenrolled().is_some()`), the step is
  `Blocked{Operation, enrollment_required}` and `Driver::park` calls
  `service_parked()` every tick (`product.rs:799`). If the configuration
  names an `enrollment_key_file`, the guard opens it with
  `initial::open_configured_key` and starts the enrollment itself with
  `KeyCustody::Configured`.
- **Enrollment (D2)** (`enroll`, `product.rs:768`; `begin`, `:675`). Only
  while parked: another exit -> `Failed(OwnershipMismatch)`; one in flight ->
  `Failed(LockBusy)`; serving -> `Failed(OwnershipMismatch)`; no parked
  daemon -> `Unavailable(Enrollment)`. Otherwise the `EnrollmentContext` is
  the spec, the reviewed bundle, `BindingTemplate::new(ladder.binding())`,
  `KeyCustody::Retained`, `Placement::DataNamespace(daemon.data)`,
  `localapi: daemon.localapi`, and the image from
  `reviewed_enroll_image` (`product.rs:263`): `ReviewedBundle::enroll_image()`
  first, then `open(root, Role::WorkerEnroll)` + `revalidate`, never a caller
  digest. `seconds = ENROLL_WINDOW = 120` (const-asserted within
  `enrollment_role::MAX_WINDOW`). Each later Operation tick first services
  the parked ladder, then polls the role (`product.rs:651`). Durable
  `Document` -> `Advance::Restart` -> stop half -> `Ok(())`. A failed role ->
  `Blocked{Operation, enrollment_required}` with the ladder kept.
  **The shipped `programs-*.json` have no `worker_enroll`**, so
  `enroll_image()` is `ExecutableMismatch` and the product answers
  `enrollment_required` before any root or key is used.
- **Serving**. `ladder.serve()` = `OperationalExit::step()` +
  `publisher_poll()` on the 5 s cadence.
- **Stop** (`product.rs:846`). An enrollment in flight is dropped first
  (`product.rs:849`; `RoleChild` kills and reaps it), so a stop that arrives
  mid-enrollment sees a plain parked ladder. Container stop acts only on the
  spec-named id; the other stages go to the ladder when one exists, else to
  the chain. `Absent` is reported for what this lifecycle never created.
  `Running::stop` (`product.rs:457`) now maps **every** stage except
  `ContainerStop` onto a ladder verb, for all three shapes of the ladder -
  still climbing, parked at `enrollment_required`, or serving - and prefers
  the serving half, because `PendingOperation::poll` leaves the pending
  handle hollow and a hollow handle answers `Absent` to everything.
  The verbs live in `attachment/operational/running/stop.rs`:

  | Stage | Verb | What it does, and what reads back |
  | --- | --- | --- |
  | LocalApiWithdraw | `withdraw_localapi()` | Shuts down, closes and **latches** the one LocalAPI stream this parent offers (`UnenrolledDaemon::localapi`), so no enrollment context can be minted again. Readback: `LiveDaemon::localapi()` refuses, and `connect_localapi` refuses for the rest of the pin's life. A serving ladder never opened one: `Absent`. It does **not** PATCH `AdvertiseRoutes`: that conversation belongs to the worker (`vprouter_worker::localapi::withdraw`), a parent-side PATCH would be undone by the live monitor's re-advertise, and the stage that actually removes egress is the next one. |
  | ScopesOffline | `enter_offline()` | With a `Handoff`, the one-shot quarantine (`Handoff::enter_offline`, Offline then executor stop) and then `operational_phase()`, which re-reads the three scopes through the retained namespace sockets and must map to `Blocked`. Before O1 there is no audit to map through, so it falls back to `Enforcement::offline`, whose `install_quarantine` re-inspects each scope's own table. **Never `Absent`**: the owner staged the scopes before the guard existed (D1), so a ladder that cannot prove Offline refuses. |
  | MonitorStop | `stop_monitor()` | SIGTERM through the monitor child's retained pidfd, watched for 2 s, then SIGKILL and a bounded reap (`kernel::Child::terminate`). The reap is the readback. An unenrolled ladder parks before O4 and answers `Absent`. |
  | DaemonStop | `stop_daemon()` | Measures `/state` FIRST through the pin's retained container root (that root is `/proc/<tailscaled>/root` and stops resolving once the daemon dies; the measurement retains an `O_PATH` dirfd that does not), SIGTERMs the pinned main process through its retained pidfd, stops and reaps the launch child, then reads back twice: the pinned process has exited, and `/state` still holds the same directory with the same `tailscaled.state` inode. A vanished state file is `MountState`, not a clean stop. |

  Every verb is idempotent (a second call is `Absent`, or `Done` with no new
  effect), bounded, and gated on the creator pid. **A latched failure does not
  block a stop**: a stop is what a failed ladder still owes. `Absent` is not
  a refusal - the engine carries on to the container stop, which is what
  request R1 was for.
- **Stop budget** (`running/stop.rs`, const-asserted). The engine takes a
  forced beat immediately before every stage, so each stage must fit
  `bound + HEARTBEAT_INTERVAL <= HEARTBEAT_CONTRACT`, and the whole half must
  fit the contract:

  | Stage | Bound | Made of |
  | --- | --- | --- |
  | LocalApiWithdraw | 1 s | one `shutdown` + close + one readback |
  | ScopesOffline | 3 s | 1 s per scope re-inspection |
  | MonitorStop | 5 s | 2 s SIGTERM grace + `kernel`'s existing 3 s reap |
  | DaemonStop | 7 s | 3 s daemon grace + 1 s launch-child grace + 3 s reap |
  | **ladder total** | **16 s** | |
  | ContainerStop | 28 s | `docker_stop` (`product.rs:775`) runs the confined `docker_lifecycle` Stop verb with `STOP_GRACE = 6 s`: three stages of `3 s + grace` = 27 s, plus `STOP_SLACK = 1 s`. Docker's default 10 s grace would give 39 s and is refused before any fork. |
  | **stop half** | **44 s** | `<= HEARTBEAT_CONTRACT = 45 s` |

  Per stage the widest is `DaemonStop`: `7 + 15 <= 45`. No timing constant is
  changed to make this hold, and nothing may be relaxed to keep it holding -
  if a verb needs more, the stop half no longer fits and the owner would
  declare the guard lost mid-stop.
- **Enrollment custody**. `start_enrollment` (`product.rs:198`) registers the
  key descriptor for exactly the duration of `PendingEnrollment::start`.

### Why the guard does not inspect Docker itself

The brief asks for container identity verification "via the unchanged
`Admission::inspect_evidence` order". The in-process `DockerClient` marks the
process as having taken ingress for good
(`vprouter-linux/src/docker.rs:258-260`). After that `PendingOperation::new`
and every confined-role fork refuse the guard. `journal().inspect(Container)`
cannot stand in either: before the spine, the owner's `ExternalOwner` answers
`OwnershipMismatch`, and the guard's client then marks the link failed. So
the identity checks belong to the owner's confined inspection and reach the
guard as staging evidence (request P1).

### WP-Q requests

- **P1 (WP-P, owner.rs near `launch_spec`, `:421`)**:
  `GuardOwner::staging(&self, spec: &LaunchSpec) -> Result<StagingEvidence>`,
  the evidence the owner's confined inspection verified for the staged
  container. Product use: `Owner::staging` (`product.rs:232`).
- **P2 (WP-P)**: a guard-side spine entry: a `PendingValidation`-equivalent
  over the remote `JournalClient`, the `Rc<OwnerDomain>`, the validated
  protected profiles and the allocation store lock, or a `GuardOwner`
  accessor that returns the bootstrapped owner for the staged spec.
  Product use: `Chain::bootstrap`.
- **P3 (network crate / kernel)**: the `RetainedCustody::new` inputs: the
  `VerifiedVethHostMove` and `VerifiedWireguardMove` (`kernel/host_link.rs:46`,
  `kernel/wireguard_role.rs:43`), an `Enforcement`, and a `HostAuthority`
  outside `host_admission`'s poll (refused on this host). Product use:
  `Chain::activation`.
- **R1 (WP-R, running.rs)**: `PendingOperation::enter_offline()`, and on
  `OperationalExit`/`PendingOperation` `withdraw_localapi()`,
  `stop_monitor()`, `stop_daemon()` (state kept), each with readback.
  Product use: `Running::stop`. **Closed by W4-D**: `running/stop.rs`, the
  stop half reaches the container within 44 s ≤ 45 s (see "Stop budget").

## The product chain (W4-C)

`Product::new` builds `chain::ProductChain::new(owner, deployment, exit_id,
CONFIG)` (`product.rs:512`; `chain.rs:29,66`). Under D8 it uses only `GuardOwner`'s public accessors
(`Owner::binds` = `journal().binds`) plus what the guard opens itself.

**Bootstrap = the guard-side spine** (`Spine::enter`, `spine.rs:185`).
It is a `PendingValidation::initial`-equivalent. Each check below runs in
order, and each refusal is typed:

1. `JournalClient::binds(spec)`, then `spec.bind_staging(staging)`.
2. **Configuration** (`spine::configuration`, `spine.rs:73`). The protected
   `CONFIG` is re-read by the guard (`storage::read(PublicFile)`; unreadable
   -> `Unavailable(Configuration)`). `product::exit_facts` checks the digest
   (`OwnershipMismatch`), then the exit (`AllocationMismatch`), then
   `enabled` (`UnsupportedConfiguration`). Then the spec must name this exit
   and its state dir, and `AllocationRecord::from_structure(config,
   spec.generation)` must equal `spec.allocation` (`AllocationMismatch`).
3. **Protected profiles** (`spine::profiles`, `spine.rs:98`). Every Mullvad
   profile, disabled exits included, as `Inputs::pin` pins them. An absent
   file is `Unavailable(Configuration)`, because absent is a missing input,
   checked with `symlink_metadata` first since `pin_secret` maps NotFound to
   `UnsafePath`. An unsafe file is `Failed(UnsafeInput)`. Nothing is read,
   and the pinned descriptor is dropped at once. The owner stays pristine.
4. **Allocation store** (`spine::lock`, `spine.rs:125`). This is P55's lock
   decision: §2.3 gives `<exit.state_dir>` to the guard, so **the guard takes
   the lock and keeps it** for the lifecycle, as `Journal::open_context`
   would. The guard opens the owner's store
   (`spec.allocation.exits.first().state_dir`, as `runtime::manager` does)
   and never creates it, so an open failure is `Unavailable(OwnerCustody)`.
   `LockBusy` -> `Failed(LockBusy)`, any other lock error ->
   `Failed(OwnershipMismatch)`. The stored record must equal the spec's:
   `None` -> `Unavailable(OwnerCustody)`, a different record ->
   `Failed(AllocationMismatch)`.
5. **Entry**: `Unavailable(OwnerCustody)` -> `Blocked{Bootstrap,
   guard_unavailable}`, with the lock **held** (`Held`). The reason:
   `PendingValidation::initial` (`secret.rs:338`) takes `Rc<OwnerDomain>`.
   Only `OwnerDomain::capture` builds one, after `Domains::verify_owner`
   (owner pid and cgroup), and the guard is `verify_guard`'s. Its
   `preparation::Server::initial` also opens an `OwnerHost` journal origin.
   See request G1.

A re-entry after a park re-checks nothing while the lock is held.

- **Activation** -> `Unavailable(Custody)`: no `BootstrappedOwner` exists
  without G1. The `RetainedCustody` inputs exist (activation.md, "Guard
  seam") but reach the guard only through G2/G3.
- **Operation** -> `Unavailable(Custody)`: needs an `ActivatedOwner` and G4.
- **enroll_image**: `reviewed_enroll_image(bundle, None)`, unchanged.
- **stop(stage)**: before a ladder exists the chain holds only the store
  lock. It is released at `DaemonStop`, the last chain stage before the
  container. Every other stage is `Absent`: the chain created nothing.

### W4-C requests

- **G1 (owner.rs `GuardInputs` / `GuardOwner`, and `owned/preparation.rs`
  `Server::initial`; WP-P)**: the custody entry for the guard. One of two
  options:
  - (a) a guard-origin `Rc<OwnerDomain>`-equivalent and a guard
    `JournalOrigin` accepted by `Journal::open_context`, so `ProductChain`
    calls `PendingValidation::initial(&held.store, held.path,
    held.record, member, primary, held.configuration, domain, domains)`
    itself. `Held` already keeps every other argument.
  - (b) a `GuardInputs` field handed over at fork, carrying the owner's
    `Rc<OwnerDomain>` for the guard's lifetime (type `Rc<OwnerDomain>`,
    authority: the owner's `verify_owner` capture, lifetime: one guard
    lifecycle).

  Until then Bootstrap is BLOCKED at step 5. Lab path: none, because the
  domain is the owner's process identity. Typed refusal:
  `Unavailable(OwnerCustody)`.
- **G2 (attachment/host_addition/operation.rs:196,200; attachment/movement.rs:86)**:
  `pub(super)` accessors returning `&mut host_link::Verified` /
  `&mut wireguard_role::Verified` from the attachment records, so the chain
  can call `take_move()` (`kernel/host_link.rs:681`,
  `kernel/wireguard_role.rs:807`) into `RetainedCustody::new`.
- **G3 (owned/** and attachment/operational.rs)**: hand the A6 three-scope
  actuators (or their namespaces and policies) to the guard, so it builds
  `Enforcement::adopt(.., Stage::Bootstrap)` over its own sockets. Hand the
  HOST `DownLink`, record and declared snapshot to it as well, for
  `HostAuthority::admit_member`.
- **G4 (running.rs, W4-D)**: `OperationalBundle` borrows `&'g mut
  Enforcement` separately from the `ActivatedOwner` that owns the custody
  (and the enforcement). `Loaded` has no `'g` slot for a `&mut`, and the
  crate denies `unsafe_code`. A `PendingOperation::new` that takes the
  enforcement from the activated custody would remove the split borrow.
- **Disagreement (P55 §2.2 vs code)**: P55 places the spine in the guard, but
  `PendingValidation::initial` binds it to the owner through `OwnerDomain`.
  Also, the guard now holds the store lock for its lifecycle, so the owner's
  own `staging::commit_allocation` during that lifecycle gets `LockBusy`
  (shown live in `operational_lab` `spine_entry`). The owner must commit
  before fork and never while a guard runs, or go through the guard.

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
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib guard_lifecycle   # 37 passed (W4-C: +5 spine, +4 chain)
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib enrollment        # 16 passed
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --test operational_lab --no-run
sudo -n modprobe dummy numdummies=0
sudo -n target/debug/deps/operational_lab-<hash> --ignored < /dev/null
```

Unit tests over the fakes cover: each BLOCKED mapping (owner spec, binds,
configuration, every spec/config mismatch, staging, the product chain, O1,
O2, chain refusals); a parked ladder serviced every tick and never dropped
until the driver is; `Enroll` while parked -> enrollment (Retained custody,
DATA placement, the parked daemon's descriptors, the chain's reviewed image)
-> stop half -> `Ok(())` with no owner `Stop`; `Enroll` refused unless parked
(no ladder, pending ladder, serving, no reviewed image, in flight); a failed
role re-parks with the ladder kept; a configured key file goes only through
the protected reader; the stop half covers only what exists; the heartbeat
bound holds over each product run; the shipped bundle has no
`worker_enroll`.

`operational_lab` checks that it is root and single-threaded. It then enters a
private network namespace and verifies that it holds only `lo`. It builds a
local busybox image labelled `vprouter.test=<nonce>` by `docker import`, with
no pull, and runs each container with `--network none`. It drives the real
`Product` (product `OwnerChain`, product enrollment starter) through the real
`Engine`, with a `LabOwner` whose spec is lab-staged as a root `0600` file
read by `LaunchSpec::load`:

- `configuration_unavailable`: no staged spec, then a staged spec with no
  config -> `Blocked{Container, guard_unavailable}` both times, then the stop
  half.
- `configuration_refusals`: foreign deployment digest -> `OwnershipMismatch`;
  disabled exit -> `UnsupportedConfiguration`.
- `blocked_then_stopped`: the spec names a running labelled container.
  `Running{Container}`, `Running{Staging}`, `Blocked{Staging,
  guard_unavailable}`, `Enroll` at 1 s routed without unparking, `Stop` at
  2 s -> `Running{Stopping}`, `Ok(())`. The spec-named container is stopped
  through the confined verb (3.25 s).
- `stop_fault`: the spec names a container removed under the guard ->
  `Failed{Stopping}`, `Err(ChildFailed)`. Six or more beats, none late.
- `spine_entry` (W4-C, `lab.rs:655`): the product `ProductChain::bootstrap`
  is called directly, because Staging is still owner-blocked. Its inputs are
  lab-owned: a root `0644` configuration (`chain::lab_configuration`, the
  `runtime::status` fixture re-rooted under the lab dir), two synthetic
  root `0600` profiles (all-zero keys, TEST-NET-1 peer `192.0.2.1`, D9), and
  the owner's root `0700` allocation store with the generation-1 record
  committed first.
  - Bootstrap -> `Unavailable(OwnerCustody)` with the lock held at the
    primary state dir, and 2 profiles pinned (1033 us).
  - The owner's own later `lock()` -> `LockBusy`, and a second lifecycle ->
    `Failed(LockBusy)`.
  - Re-entry keeps the lock.
  - Stop: `DaemonStop` -> `Done`, every other stage `Absent`, and the owner
    can lock again.
  - With `a.conf` removed -> `Unavailable(Configuration)`.

Cleanup removes containers by ID and then sweeps by label. It removes the
image by ID and the `/run/vprouter-v2-test-<nonce>` dir. Recorded 2026-11-27:
5 scenarios passed; 0 labelled containers and 0 labelled images left; host
`ip -br link` unchanged (`lo enp3s0 tailscale0 docker0`).

## NOT_TESTED

- Lab spine custody entry -> `ActivatedOwner` with a real `RetainedCustody`
  -> A6 -> `chain.operation()` -> first ladder poll. NOT exercised: the
  guard-side spine runs live up to the entry (`spine_entry`), and the A1-A6
  chain with the new inputs runs live in the network `activation_lab` /
  launch `ladder_lab`. The joint path needs requests G1-G4. A6 journalling is
  tested with a fake custody, and `RetainedCustody`'s policy binding is
  unit-tested.
- `Running` (the real `Ladder`) under the guard, and real `service_parked`.
  The frozen stubs return `None`/`Ok`, and no `ActivatedOwner` reaches the
  guard.
- Real enrollment through the product: the reviewed bundle has no
  `worker_enroll` image. The enrollment role itself is lab-tested in
  `enrollment_lab`.
- `KeyCustody::Configured` with a real protected key file (unit tests cover
  only the refusal; a direct-mode exit may not name a key file).
- `PreservedEnrollment::load` on the fresh lifecycle after `Restart` (owner
  side, WP-P).
