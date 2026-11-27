# Guard lifecycle (WP-M, guard chain WP-Q)

`guard_lifecycle::run(owner, link, start)` is the guard body. It creates a
`product::Loaded` frame for the spec and reviewed bundle, then runs the
engine over `Product::new(owner, &loaded, start)`. Under D11 the owner
passes `GuardStart::with_custody(deployment, InheritedCustody::new(owner))`
from the fork closure after completing the spine.

## Layout

| File | What |
| --- | --- |
| `guard_lifecycle.rs` | `GuardStart`, `run`, `BootClock`, `Heart for GuardOwner` |
| `guard_lifecycle/engine.rs` | product-independent engine: chain, parking (with `Driver::park`), request servicing, heartbeat, stop half, `Advance::Restart` |
| `guard_lifecycle/product.rs` | the product `Driver` and the seams it is written against (`Owner`, `Chain`, `Ladder`, `Enrolling`) |
| `guard_lifecycle/chain.rs` | `ProductChain`, the D11 custody handoff |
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
| OwnerCustody | `guard_unavailable` | Container: `launch_spec()` is `LaunchUnavailable`; Staging: no staging accessor; Bootstrap: no usable inherited custody |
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
| `Chain<'g>` | `ProductChain` (D11, below). `OwnerChain` (Bootstrap -> `OwnerCustody`, Activation/Operation -> `Custody`, stop `Absent`) is kept for the unit tests and `operational_lab` | `chain.rs`, `product.rs:291,359` |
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
  `spec.bind_staging`. A missing staged pair yields
  `Blocked{Staging, guard_unavailable}`.
- **Bootstrap / Activation**. `chain.bootstrap(spec, staging)` and
  `chain.activation()`; see "The D11 custody handoff" below.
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
  | ScopesOffline | `enter_offline()` | Install and read back Offline under one absolute deadline. The Handoff stop path leaves executor channels armed and publishes `Blocked` with reason `Stopping`. Before O1 the same deadline covers all scoped installation and readback using the activation enforcement. A ladder that cannot prove Offline refuses. |
  | MonitorStop | `stop_monitor()` | SIGTERM through the monitor child's retained pidfd, watched for 2 s, then SIGKILL and a bounded reap (`kernel::Child::terminate`). The reap is the readback. An unenrolled ladder parks before O4 and answers `Absent`. |
  | DaemonStop | `stop_daemon()` | Measures `/state` FIRST through the pin's retained container root (that root is `/proc/<tailscaled>/root` and stops resolving once the daemon dies; the measurement retains an `O_PATH` dirfd that does not), SIGTERMs the pinned main process through its retained pidfd, stops and reaps the launch child, then reads back twice: the pinned process has exited, and `/state` still holds the same directory with the same `tailscaled.state` inode. A vanished state file returns `MountState`. Either failed proof latches the stop error for subsequent calls. The pin is released only after both readbacks succeed. |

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
  | ScopesOffline | 3 s | Shared across all three installations and their readbacks |
  | MonitorStop | 5 s | 2 s SIGTERM grace + `kernel`'s existing 3 s reap |
  | DaemonStop | 7 s | Up to 3 s for daemon TERM. Launcher TERM gets at most 1 s from the remainder before the 3 s reap and readback reserve. |
  | **ladder total** | **16 s** | |
  | ContainerStop | 28 s | `docker_stop` (`product.rs:775`) runs the confined `docker_lifecycle` Stop verb with `STOP_GRACE = 6 s`: three stages of `3 s + grace` = 27 s, plus `STOP_SLACK = 1 s`. Docker's default 10 s grace would give 39 s and is refused before any fork. |
  | **verb windows** | **44 s** | 16 s ladder + 28 s Docker operation window |

  The 44 s sum covers the verb windows. The engine sends progress and
  heartbeat exchanges outside those windows. A timed-out confined Docker
  operation may also wait for up to 1,024 × 10 ms in
  `kernel/docker_lifecycle.rs::Pending::finish`. The existing timeout path
  therefore allows 54.24 s plus reporting and heartbeat exchanges. An
  end-to-end 45 s stop bound needs Docker timeout finalization charged to
  the same deadline and bounded reporting. Independently, executor health
  expiry still runs during stop and may freeze a guard whose last lease
  expires before the end of cleanup.
- **Enrollment custody.** `start_enrollment` registers the key descriptor
  for the duration of `PendingEnrollment::start`.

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
- **R1 (WP-R, running.rs)**: `PendingOperation::enter_offline()`, and on
  `OperationalExit`/`PendingOperation` `withdraw_localapi()`,
  `stop_monitor()`, `stop_daemon()` (state kept), each with readback.
  Product use: `Running::stop`. **Closed by W4-D**: `running/stop.rs`, the
  stop-half verb windows add to 44 s (see "Stop budget" for the protocol and timeout paths).

## The D11 custody handoff

The owner takes the allocation lock and runs the spine to
`BootstrappedOwner`. This changes P55 §2.2's placement of the attachment
chain. The guard takes its `GuardStart` custody once at Bootstrap and
retains the inert fork copy on refusal. It opens neither the allocation
store nor protected profiles. Both processes remain single-threaded and
pristine, with secret reads confined to role children.

Bootstrap takes custody once. It matches the completed origin, staged
spec and evidence, allocation, member, owner epoch and lifecycle. It
re-measures the original HOST, TRANSPORT and DATA pins and binds their
identities and link indices through the live owner's journal. An absent
handoff or absent selected sockets parks at `OwnerCustody`. An invalid
identity fails the step.

The guard reads both veth ends and the WireGuard device back DOWN using
fresh namespace-bound route sockets. The move transfer checks the
acknowledged history and fork parent before consuming each copied DOWN
receipt once. The original receipt APIs still check their original
creator and deadline. The guard reconstructs `HostAuthority` over the
original baseline plus the one verified member and adopts Bootstrap
through `Enforcement::adopt_bound`. That constructor binds the three
actuators to the exact namespace identities, alias and endpoint before
adoption can write emergency policy on failure. Before that call, the
guard verifies the retained container process, matches the three initial
policy digests and checks the live DATA policy producer against the
journalled group and the owner's producer verification.

After rebind, the four frozen `JournalClient` calls journal guard
activation. A6 hands an `ActivatedOwner` to the ladder. O1 moves the same
enforcement and public-structure continuation into `ActiveAudit`, and
`Handoff::prepare_rebound` checks the pinned admission, producer and
namespace custody over the remote transaction. Once the ladder has taken
enforcement, it owns Offline recovery and stop.

### W4-C requests under D11

- **G1** is superseded by D11. Owner-side promotion and service remain
  W5-A work. The base preparation producer binding still requires
  `Creating` without links or an attempt. `start_attempt` requires
  `Bootstrap` with exact link identities.
- **G2** has a guard-side transfer in the network and launch move receipts.
  A full preparation-origin transfer remains to be exercised.
- **G3** has the guard socket selection, namespace and link checks, member
  admission, actuator adoption and frozen journal dispatch. Product input
  construction and selection remain W5-A work.
- **G4** has owned enforcement and a remote-bound O1 constructor. The
  prepared producer projection remains open. A rebound daemon pin combines
  the owner inspection token with a local pinned process for LocalAPI, DATA
  and the stop readback. The combined daemon pin needs guest evidence.

### Requests to W5-A

1. Add one field to `inventory::ProductGuardInputs` beside `attempt`:
   `pub(super) custody: guard_lifecycle::GuardCustodyInputs`. Prepare a
   fresh route/generic pair and a fresh main/emergency nft pair in each
   original namespace, ordered HOST, TRANSPORT, DATA. From the completed
   socket-only roles use `VerifiedSocketPreparation::take_guard_network`
   and `VerifiedNetfilterSockets::take_guard_actuator`. Hand the 3
   `NativeNetwork`s and 3 `Actuator`s to `GuardCustodyInputs::new`, which
   registers the 12 open socket slots and the DATA policy's independent
   producer group descriptor in a single retained registration.
   The policy must be the exact installed scope policy, including the
   prepared DATA producer binding.
2. In `GuardInputs::product`, accept `bootstrapped: &BootstrappedOwner`
   alongside the current arguments and return
   `Result<(GuardInputs, GuardCustodyInputs)>`. Destructure
   `ProductGuardInputs { attempt, custody }`. Bind `attempt`, then call
   `custody.select_guard(bootstrapped, &mut selected)`.
   This selects the scope and policy producer slots, the original namespace
   registrations
   and the original `Admission.process` registration as
   `GuardAuthority::SelectedMember`. Validate the product set against
   those exact registrations. Kernel fork adds the gate. The owner keeps
   the allocation OFD, journal writer, protected profile pins and
   historical role timers, gates and pidfds in owner-private custody.
3. For O1, pass `Some(GuardOperationPins)` to `GuardCustodyInputs::new`.
   Its fields are the inherited owner `Transaction`, the
   `Rc<ProducerGroup>` over the original parent/group pins, the public
   resolver, lifecycle health `Binding`, and
   `Option<AuthorizedEnrollment>`. Select the read-only producer parent,
   group and DATA socket-owner pins with their exact registrations. A
   producer projection constructor and selector are needed in
   `producer.rs` because `ProducerGroup::create` creates a group via an
   owner mutation and `ProducerGroup::select_guard` also selects the
   retirement lease. The DATA policy needs a separately pinned group via
   `SocketProducer::from_owned_group`, which currently verifies the systemd
   Docker path. For cgroupfs, the producer path and nft cgroup level must
   agree across preparation and rebind before that layout can be exercised.
   The projected producer must check the original
   preparation history and journal group identities and carry no
   retirement lease. With no enrollment the operation pins still carry
   the resolver and health binding, and `enrollment` is `None`.
4. Move the selected inputs into the fork closure using
   `InheritedCustody::new(bootstrapped).with_inputs(custody)` inside
   `GuardStart::with_custody`. The stage-7 attempt names the same
   lifecycle, allocation, staged spec and journalled namespace and link
   identities. The guard uses `fork_remote` on the inherited transaction
   and `GuardOwner::journal()` for A1 and A6.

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
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib guard_lifecycle   # 30 passed
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib inherited_tests  # 2 passed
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
  through the confined verb (3.61 s in the W5-B run).
- `stop_fault`: the spec names a container removed under the guard ->
  `Failed{Stopping}`, `Err(ChildFailed)`. Six or more beats, none late.
- `missing_custody`: the real `ProductChain::bootstrap` parks with the
  allocation store held by the lab owner. The guard stop stages report
  absent, the owner's competing lock is still busy, and dropping the
  owner's original lock makes the store available again.

Cleanup removes containers by ID and then sweeps by label. It removes the
image by ID and the `/run/vprouter-v2-test-<nonce>` dir. The W5-B run on
2026-11-27 passed all five scenarios. The test label had zero containers
and images, its run directory was gone, and the host link list remained
`lo enp3s0 tailscale0 docker0`.

## NOT_TESTED

- Full guard handoff from a real completed owner spine, guard A1–A6
  against the live remote journal, and parked or serving O1–O5. The
  ladder lab's owner double tests scope socket selection, Bootstrap
  adoption and Offline readback in disposable namespaces. It supplies
  no Docker admission or durable move histories.
- Real enrollment through the product: the reviewed bundle has no
  `worker_enroll` image. The enrollment role itself is lab-tested in
  `enrollment_lab`.
- `KeyCustody::Configured` with a real protected key file (unit tests cover
  only the refusal; a direct-mode exit may not name a key file).
- `PreservedEnrollment::load` on the fresh lifecycle after `Restart` (owner
  side, WP-P).
