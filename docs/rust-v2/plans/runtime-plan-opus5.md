# Runtime plan (opus5): deployable single-exit vprouter on systemd AND runit

Scope: make one Mullvad exit actually activate, fail-closed, under both service managers.
Source snapshot verified for this plan: `rust/v2` HEAD; `git diff --stat f35b15a..HEAD` shows
**no `crates/` change** since the gap-analysis snapshot, so every code claim in
`docs/rust-v2/runtime-gap-analysis.md` is still live. All `file:line` below were read directly.

---

## 1. Activation path decision

**Decision: hybrid, one-way — the new custody chain owns steps 0–8 (prepare → three-scope
Bootstrap), and the *methods* of the older `GuardTransport` own steps 9–13 (operational pin,
structural verify, expiry/lease, READY publication, retirement). They are joined by a new
adopting constructor `GuardTransport::adopt(BootstrappedOwner, …)`. `GuardTransport::activate`
is never called in production and stays test-only.**

### Why not `GuardTransport::activate`

`activate` takes a parsed profile by reference in the calling process:

```
crates/vprouter-launch/src/transport.rs:682   pub fn activate(
crates/vprouter-launch/src/transport.rs:686       profile: &Profile,
```

Producing that `&Profile` in the guard parent means calling the profile parser in the parent,
and the parser is required to taint the process first —
`vprouter_core::secret_boundary::mark_ingress()` (`crates/vprouter-core/src/secret_boundary.rs:11`)
sets a process-wide latch with, verbatim, "No PID reset: a fork copy inherits true. There is
deliberately no reset API." Once tainted, `pristine()`
(`crates/vprouter-core/src/secret_boundary.rs:17`) is false forever, which permanently fails:

- `Inputs::pin` in `crates/vprouter-launch/src/secret.rs` (pristine check before `pin_secret`),
- `InspectionNative::advance()` in `crates/vprouter-launch/src/attachment.rs` (requires
  `kernel::owner_admission_permitted()` **and** `secret_boundary::pristine()`).

So the old entry point and the custody chain are mutually exclusive *in the same process* by
construction, not by accident. This is the contract requirement at
`docs/rust-v2/IMPLEMENTATION.md:107-118` ("No passwords/keys in argv/logs/reports") taken to its
structural conclusion: the parent never ingests key material; only confined no-fork children do
(`crates/vprouter-network/src/lib.rs:30-37`, the `PendingWireguardProvision` /
`VerifiedWireguardProvision` family).

Secondary: `activate` has exactly four callers, all inside a `#[cfg(test)]` module —
`crates/vprouter-launch/src/transport_lab.rs:1410`, `:1413`, `:1716`, `:1731`.

### Why not the custody chain alone

`BootstrappedOwner` (`crates/vprouter-launch/src/attachment/operational/bootstrap.rs:280-283`)
has **no accessors at all** — only `Drop` (`:603`) which retains its `Box<Native>`. Its only
reference anywhere else in the workspace is a size assertion
(`crates/vprouter-launch/src/attachment.rs:116`). Everything after Bootstrap already exists, but
only as `GuardTransport` methods: `pin` (`transport.rs:335`), `pin_operational` (`:363`),
`structural` (`:396`), `verify` (`:434`), `owner_expiry` (`:929`), `start_expiry` (`:958`),
`lease_health` (`:978`), `ready_with_executors` (`:1010`), `quiescence` (`:611`), `stop` (`:622`),
`bind` (`:631`), `into_retirement` (`:665`), `cleanup` (`:1365`). Rewriting those is ~8k lines of
the most safety-critical code in the tree; the brief says reuse.

`OperationalOwner` is explicit that it is not the end: its doc comment says it "grants no UP,
placement, policy permit or READY" (`crates/vprouter-launch/src/attachment/operational.rs`), and
Bootstrap is producer-only three-scope quarantine over
`Scope::{Host,Transport,Data}` (`crates/vprouter-launch/src/attachment/quarantine.rs:19-31`).

### The seam (WP6)

Add to `bootstrap.rs` a consuming method, not getters:

```rust
impl BootstrappedOwner {
    pub(crate) fn into_parts(self) -> Result<BootstrapHandoff>;   // consumes; no Drop retention on success
}
pub(crate) struct BootstrapHandoff {
    transaction: Transaction, namespaces: OwnedNamespaces, producer: ProducerGroup,
    enforcement: Enforcement, plan: Plan, spec: LaunchSpec,
    host: Scope, transport: Scope, data: Scope,          // netfilter scope handles, quarantined
    bootstrap: Vec<(Rc<docker_query::Accepted>, kernel::bootstrap::Verified)>,
}
impl<'a> GuardTransport<'a> {
    pub(super) fn adopt(h: BootstrapHandoff, admission: &'a Admission,
                        inputs: &secret::PreparedValidation,
                        host_authority: &vprouter_network::HostAuthority) -> Result<Self>;
}
```

`adopt` performs the same invariant set `activate` does *after* its creation steps — it must call
`transaction.revalidate(spec)` and `namespaces.bind(spec)` (as `activate` does at
`transport.rs:690-692`), re-run `process::host_preflight()`, and refuse unless all three
`Scope`s report quarantined. It must **not** take a `&Profile`; resolver/endpoint facts reach it
through `PreparedValidation` (`crates/vprouter-launch/src/secret.rs`), whose only reader is
`Inputs::report(role)` inside the confined child. `activate`'s
`if profile.resolvers().is_empty() { return Err(Error::ResolverUnavailable) }`
(`transport.rs:688-690`) becomes a check on the child-reported descriptor set.

### What stays refused (do not touch)

| Refusal | Site | Stays because |
|---|---|---|
| `Admission::launch()` → `LaunchUnavailable` | `crates/vprouter-launch/src/lib.rs:132` | `launch()` is a blind "go" with no custody chain; activation must enter through `vprouter run` |
| `vprouter-launch-admit` always exits 1 | `crates/vprouter-launch/src/main.rs` | that binary is the inspect-only tool; it stays inspect-only |
| `StagingEvidence::parse` → `LaunchUnavailable` | `crates/vprouter-launch/src/spec.rs:137` | its comment is correct: "An operator cannot turn arbitrary root-owned bytes into production worker evidence." WP2 adds `StagingEvidence::from_staged()` fed by the release descriptor instead; `parse` keeps refusing operator JSON |
| `GuardTransport::activate` | `transport.rs:682` | left `pub` + lab-only; it is the reference implementation and the lab's fault-injection surface |
| Privileged/host-network/socket-mount container | `evidence.rs` `container_inner` | contract `IMPLEMENTATION.md:87-105` |
| Guard holding CAP_SYS_ADMIN (bit 19) | `process.rs` `role_credentials()` | `Role::Guard` must not hold it; only Setup does |
| No cross-scope nft transaction | `netfilter` per-namespace atomic only | `IMPLEMENTATION.md:16-17` |
| Ambiguous cleanup retains quarantine | `IMPLEMENTATION.md:22`; `Drop`→`RETAINED` in every continuation | fail-closed |

---

## 2. Process / runtime model

### Entry points (`crates/vprouter/src/main.rs`, today `Validate|Status|Probe|Migrate|Diagnose`)

| Command | Behaviour |
|---|---|
| `vprouter run --config P` | foreground host guard daemon; the only activating path. Never forks to background. |
| `vprouter stop --config P` | request graceful retirement via the control socket; **retains quarantine** |
| `vprouter quarantine --config P [--terminal]` | idempotent fail-closed containment; used by `ExecStopPost` / runit `./finish` |
| `vprouter status --config P` | reads the live snapshot; keeps JSON shape of `main.rs:84` but `actively_verified` becomes true only on a fresh verified lease |
| `vprouter probe --config P` | status + one on-demand active verification round trip |
| `vprouter reconcile --config P` | boot/crash reconciliation only, no activation |
| existing `validate`/`diagnose`/`migrate` | unchanged |

`crates/vprouter/Cargo.toml` has **no** `vprouter-launch` dependency today; WP5 adds it. Every
launch type is `pub(crate)`/`pub(super)` inside `vprouter-launch`, so the driver module lives
**inside that crate** (`crates/vprouter-launch/src/runtime/`) and `vprouter` only calls a thin
`vprouter_launch::runtime::run(&Path) -> Result<ExitCode>`.

### Threading

The guard parent is **single-threaded, synchronous**. This is mandatory, not stylistic:
`process::role_credentials()` requires `Threads: 1`, and `process::single_threaded()` is asserted
at the top of `Inputs::pin`, `Admission::revalidate` (`lib.rs:111`) and `supervision::manager`
(`supervision.rs:1341`). Async work (Docker GETs, D-Bus) is executed in short-lived
`tokio::runtime::Builder::new_current_thread()` instances created and dropped inside each call —
exactly the shape already used by `supervision::manager` (`:1340-1350`) and
`crates/vprouter-launch/src/main.rs`. `#[tokio::main]` must **not** be used for `run`.

The driver is a cooperative `poll()` loop over the continuation chain, already the chain's own
contract. Note the hard deadlines it must respect: `InspectionRequest::deadline` is
`requested_at + 2.` (`crates/vprouter-launch/src/attachment.rs:998`), `Inputs` has the same 2 s
budget, and `supervision::manager` uses a 2 s D-Bus deadline (`supervision.rs:1343`). On this
emulated CPU these are the single most likely source of spurious `Interrupted`.

### Process tree

```
systemd: vprouter@<inst>.service   |  runit: /etc/sv/vprouter-<inst>-router/run
  └─ vprouter run                 (host guard, Threads:1, no CAP_SYS_ADMIN)
       ├─ fork-only confined secret children (vprouter-native-role; no exec)
       │     PendingWireguardProvision/Move/Query, PendingVethCreation/HostMove,
       │     PendingSocketPreparation   (crates/vprouter-network/src/lib.rs:30-37)
       ├─ transient scope: Role::ExpiryHost       -> expiry writer  (expiry.rs:302/311/329)
       ├─ transient scope: Role::ExpiryTransport  -> expiry writer
       ├─ transient scope: Role::ExpiryData       -> expiry writer
       └─ Docker container "gateway" (network_mode=none, cap_drop ALL, readonly rootfs)
             ├─ PID1  vprouter-gateway-init   (inert namespace holder; lib.rs:144)
             ├─ vprouter-worker-observe  (placed by guard into the container cgroup+ns)
             ├─ vprouter-worker-monitor  (monitor_main.rs)
             └─ tailscaled               (started and supervised by the worker, DATA ns)
```

tailscaled ownership: the worker, not the guard. `crates/vprouter-worker/src/` already carries
`localapi.rs`, `provider.rs`, `publish.rs`, `placement.rs`, `dns.rs`, `monitor.rs` and
`vprouter_worker::start()` (`lib.rs:55`); the guard has no business holding a Tailscale
LocalAPI socket, and the worker is the only component inside the DATA namespace.

### State and journal locations

- Durable, per exit: `exit.state_dir` from the schema-2 config, validated absolute at
  `crates/vprouter-core/src/allocation.rs:131`; allocation records via
  `AllocationStore::open(path, deployment)` (`allocation.rs:315`) — root-owned, locked,
  generation-CAS, fsync.
- Volatile: `/run/vprouter-v2/<deployment_id>/<exit_id>/`, i.e.
  `health::Descriptor::host_directory()` (`crates/vprouter-core/src/health.rs:50-55`); the same
  root is read by `status::status` (`crates/vprouter-linux/src/status.rs:103`, `:145`).
- New (WP5/WP7): `/run/vprouter-v2/<deployment_id>/control.sock` (root 0600, `vprouter stop`),
  `.../ready` (readiness stamp for runit `./check`), `.../liveness` (written only by
  `Role::ExpiryHost`; the watchdog's input).
- Journal: the existing `owned::JournalServer` (`transport.rs:631` `bind`), under the durable
  state dir. Config is schema 2 only (`crates/vprouter-core/src/config.rs:349`).

### Boot / restart / crash reconciliation

`/run` is a tmpfs, so **reboot loses all volatile state — that is the correct fail-closed
default**: `vprouter reconcile` after boot finds no volatile state and must (a) apply terminal
quarantine in the host scope before anything else, (b) remove any orphaned gateway container,
(c) exit without activating. Ordering is enforced by the service graph: the `-quarantine` unit
runs before `-capture` before `-router` (`tools/release_engineering/release.py:57-58`).

Crash of the guard with the container alive: the expiry writers are independent processes in
their own scopes; their lease deadline is `now + 90.` (`expiry.rs:127`, refreshed at `:176`),
matching `vprouter_core::state::WATCHDOG_SECONDS = 90`
(`crates/vprouter-core/src/state.rs:11`). On restart, `reconcile` must either re-adopt via
`Domains::complete_placement` + `pin_executor` (`supervision.rs:538`, `:496`) when the recorded
`ExecutorIdentity` still verifies, or declare the generation dead and quarantine. Never
"clean up and retry" — `IMPLEMENTATION.md:22`.

---

## 3. Service-manager abstraction

### Exactly what is systemd-specific today

| # | Site | Hard requirement |
|---|---|---|
| 1 | `crates/vprouter-launch/src/evidence.rs:27` | `d.cgroup_driver != "systemd"` → `Error::UnsupportedPlatform`. **This host's Docker uses `cgroupfs`, so inspection fails before anything else.** |
| 2 | `crates/vprouter-launch/src/process.rs:283-294` | `cgroup_path()` requires the container cgroup to be exactly `format!("/system.slice/docker-{id}.scope")`, else `Error::CgroupMismatch`. Re-checked after placement by `verify_placement()`. |
| 3 | `crates/vprouter-launch/src/process.rs:577` `producer_ancestry()`, `:873` `verify_producer_links()` | walks cgroup root → `system.slice` → `docker-{container}.scope` edge by edge |
| 4 | `crates/vprouter-launch/src/supervision.rs` | `Domains::verify_owner()` requires `/proc/1/comm == "systemd\n"` and `/proc/self/cgroup == "0::/system.slice/{owner_unit}\n"`; `OwnerDomain::capture()` reads systemd `InvocationID` (16 bytes) and `MainPID` |
| 5 | `supervision.rs:414`, `:423-430`, `:473-488` | placement is `StartTransientUnit` with a cloned **pidfd** ("Unsupported managers fail closed; there is deliberately no PIDs fallback"), then `ActiveState` polling to `active`, with `transient_scope_properties()` = `Slice=system.slice`, `Delegate=false`, `KillMode=control-group`, `KillSignal=SIGKILL`, `TimeoutStopUSec=2_000_000`, `SendSIGHUP=false`, `SendSIGKILL=true` |
| 6 | `supervision.rs:1453-1485` `verify_scope_properties()` | readback must equal `ControlGroup == /system.slice/{unit}`, `Id == unit`, `Transient`, empty `BindsTo`/`PartOf`, and the same kill/slice/delegate tuple |
| 7 | `supervision.rs:958` `group_parent()`, `:1208` `group(unit)` | open `/sys/fs/cgroup` then `system.slice[/{unit}]` with `RESOLVE_BENEATH|NO_SYMLINKS`, fstatfs magic `0x63677270` |
| 8 | `supervision.rs:1317` `manager_credentials()`, `:1340` `manager()` | D-Bus via `/run/dbus/system_bus_socket`, owner of `org.freedesktop.systemd1` must be pid 1 / uid 0, 2 s deadline |
| 9 | `supervision.rs:755-763` `removed_scope_contract()` | **osrelease allowlist**: `"6.12.113+deb13-cloud-amd64" \| "6.12.113+deb13-cloud-arm64" \| "7.2.9-arch1-1"`. This host is `6.18.59_1` → `UnsupportedPlatform`. Not just a systemd issue — a *kernel-string* issue. |
| 10 | `Scope::population()` offline branch | expects the literal readlink target `"/sys/fs/cgroup/system.slice/{unit} (deleted)"` |
| 11 | `tools/release_engineering/release.py:68`, `:77` | `Type=notify` / `NotifyAccess=main` / `WatchdogSec=90` drafts |
| 12 | `crates/vprouter-launch/src/kernel/docker_query.rs:1054`; `actual_lab.rs:45,347,460`; `execution_lab.rs:169,903` | `"CgroupDriver":"systemd"` fixture and `system.slice/docker-<id>.scope` lab paths |

Not systemd-bound, and a useful asymmetry: the CLI preflight **already accepts this host** —
`crates/vprouter-linux/src/host.rs:85-87` matches `Some("void") => manager == "runit"` against
`/proc/1/comm` read at `:114`. The runit gap is entirely inside `vprouter-launch`.

### The abstraction (WP1 + WP3 + WP4)

Introduce `crates/vprouter-launch/src/supervision/manager.rs`:

```rust
pub(super) enum ManagerKind { Systemd, Runit }
pub(super) struct Capability {          // captured once at guard start, then immutable
    kind: ManagerKind,
    slice: &'static str,                // "system.slice" | "vprouter.slice"
    docker_cgroup: DockerCgroupLayout,  // Systemd | Cgroupfs
    removal: RemovalContract,           // ProbedRemoved | RetainsOffline
    notify: NotifyChannel,              // SdNotify(socket) | ReadyFile(path)
}
pub(super) trait Placement {
    fn create_scope(&self, unit: &str, pidfd: BorrowedFd<'_>) -> Result<()>;
    fn verify_scope(&self, unit: &str) -> Result<()>;
    fn scope_dir(&self, unit: &str) -> Result<OwnedFd>;     // replaces group()/group_parent()
    fn deleted_target(&self, unit: &str) -> String;         // replaces the literal at Scope::population
    fn stop_scope(&self, unit: &str) -> Result<()>;
}
```

`OwnerDomainRecord` loses `unit`/`invocation` as *types* and gains
`OwnerIdentity { kind, name, token: [u8;16], cgroup: Identity }`, where `token` is systemd's
`InvocationID` or, under runit, a 16-byte random nonce written `O_EXCL` + fsync to
`<state_dir>/owner.nonce` at guard start and unlinked on clean retirement. Identity strength
under runit = `(boot_id, cgroup inode+dev Identity, nonce)` — boot_id already read by
`OwnerDomain::verify()`, and `Identity::of(&group)` already pins inode/dev, so this loses only
systemd's attestation of *who* created the cgroup. That loss is real and is listed in §7.

**runit placement.** runsv creates no cgroups, so the guard creates its own tree itself:
`/sys/fs/cgroup/vprouter.slice/` (mode 0700, root) and per-role
`vprouter-v2-{allocation}-{lifecycle}-{suffix}` directories — the same names
`Domains::unit(role)` already generates. Placement = `openat2` the dir with
`BENEATH|NO_SYMLINKS`, write the pid to `cgroup.procs`, then re-read `/proc/<pid>/cgroup` and
compare — which is what `process::place()`/`verify_placement()` already do after
`StartTransientUnit`. The pidfd is still held for the liveness proof; it just isn't handed to a
manager. The "deliberately no PIDs fallback" comment stays honoured because there is no
*pid-number* round trip: the fd we write came from a pidfd-pinned `Survivor`.

Property readback under runit substitutes directly-enforced kernel state for
`verify_scope_properties`: `cgroup.type == domain`, `cgroup.procs` == exactly the expected pid
set, `cgroup.events: populated 1`, no `cgroup.subtree_control` delegation, and `pids.max`/
`memory.max` set by us. Encode that as `Placement::verify_scope` for `Runit`.

**Readiness.** There is **no `sd_notify` implementation anywhere** —
`grep -rn 'sd_notify|NOTIFY_SOCKET|WATCHDOG_USEC|READY=1' crates/ tools/` returns nothing, while
`release.py:68` already emits `Type=notify`. So readiness is unimplemented on *both* managers.
WP7 adds `crates/vprouter-core/src/notify.rs`: a 60-line `SOCK_DGRAM`/`SOCK_SEQPACKET` sender to
`$NOTIFY_SOCKET` (no libsystemd), emitting `READY=1` only after `ready_with_executors`
(`transport.rs:1010`) succeeds, plus `WATCHDOG=1` and `STOPPING=1`. For runit: the same state
transition writes `/run/vprouter-v2/<deployment>/ready` (0600, O_TRUNC, pid + monotonic stamp),
and the service tree gets a `./check` script (runsv honours `./check` for `sv -w N start`) that
requires the stamp to be younger than 45 s — `STALENESS_SECONDS`
(`crates/vprouter-core/src/state.rs:10`).

**Watchdog (90 s).** systemd: `WatchdogSec=90` on the quarantine unit (`release.py:77`) plus
`WATCHDOG=1` keepalives from the guard loop, gated on a *fresh verified* lease
(`ReadyLease::check`, `expiry.rs:282`) — never on "the loop is still spinning". runit: a fourth,
independently supervised service `/etc/sv/vprouter-<inst>-watchdog/run` running
`vprouter watchdog --config P`, which only reads `.../liveness` (written solely by
`Role::ExpiryHost`) and on `now - stamp > 90` executes `vprouter quarantine --terminal` then
`sv force-down vprouter-<inst>-router`. Independence is preserved because the deadline is
produced by the expiry writer processes (`expiry.rs:302/311/329`, `child_failure` at `:190`),
not by the thing being watched; the runit service is only the actuator systemd would have been.

**Restart.** systemd `Restart=on-failure`, `RestartSec=5`, `StartLimitBurst=3` (already in the
draft, `release.py:62-72`). runit restarts unconditionally, which would retry forever: the
`./run` script must consult a crash-count file and `exec chpst -b ... sv down $PWD` after 3
failures in 60 s, reproducing the start-limit. `./finish` keeps `exit 0` and never removes
policy (`release.py:86`).

**Stop-quarantine.** systemd: `KillMode=control-group`, `TimeoutStopSec=15`, plus a new
`ExecStopPost=/opt/vprouter/current/vprouter quarantine --config … --terminal`. runit: `./finish`
calls the same command. Both drive `TerminalQuarantine::open` / `verify_existing` / `contain`
(`crates/vprouter-netfilter/src/terminal.rs:57`, `:79`, `:110`) with a
`BootDeadline::at` (`:21`), and both are idempotent — `verify_existing` is the re-entry path.

**Docker cgroupfs vs systemd driver.** `evidence::daemon` (`evidence.rs:27`) becomes
`match d.cgroup_driver { "systemd" => DockerCgroupLayout::Systemd, "cgroupfs" =>
DockerCgroupLayout::Cgroupfs, _ => return Err(UnsupportedPlatform) }`, and the layout is
carried in `DaemonSecurity` so it is part of the value compared in `Admission::revalidate`
(`lib.rs:117`) — a mid-flight driver change then invalidates admission, which is the behaviour
we want. `process::cgroup_path` (`:283-294`) takes the layout and expects
`/system.slice/docker-{id}.scope` or `/docker/{id}`; `producer_ancestry` (`:577`) /
`verify_producer_links` (`:873`) walk root→`system.slice`→`docker-{id}.scope` or
root→`docker`→`{id}`. The per-edge inode/dev identity checks are unchanged — only the names
and arity differ.

**`removed_scope_contract()` must stop being an osrelease allowlist** (`supervision.rs:755-763`).
Replace with a one-shot startup probe in `Capability::capture()`: create
`vprouter.slice/.probe-<nonce>`, pin `cgroup.events` + `cgroup.procs`, place a `fork`ed child
that `_exit(0)`s, reap, `rmdir`, then observe whether reads return `NODEV` and the dir readlink
gains ` (deleted)`. Record `RemovalContract::ProbedRemoved` or `RetainsOffline`. Under
`RetainsOffline`, `Scope::quiescent()` (`supervision.rs:1097`) accepts only
`ScopePopulation::LiveEmpty` — strictly stronger, never weaker. This keeps the stated intent
("Other kernels retain offline scopes until their contract is verified") while replacing a
string match with evidence.

---

## 4. Container lifecycle

Today `crates/vprouter-linux/src/docker.rs:1` is, verbatim, "GET-only Docker API", pinned to
`/v1.45/` (`:506`), exposing only `version` (`:359`), `inventory` (`:381`),
`launch_container` (`:409`), `launch_image` (`:422`), `launch_daemon` (`:429`). Host offers API
1.56 with min 1.40, so `v1.45` negotiates fine.

**Decision: add a separate, narrow write client; leave `docker.rs` GET-only.**
New file `crates/vprouter-linux/src/docker_control.rs` (WP4) with exactly four verbs:
`create(&CreateSpec) -> Result<String>`, `start(&str)`, `stop(&str, timeout)`,
`remove(&str)` — nothing else. No `exec`, no `attach`, no `update`, no `cp`, no `commit`, no
`build`, no streaming endpoints. `CreateSpec` is *generated from the same constants that
`evidence::container_inner` verifies*, so creator and verifier cannot drift: `NetworkMode=none`,
`Privileged=false`, `ReadonlyRootfs=true`, empty pid/userns/uts mode, `CgroupnsMode=private`,
`IpcMode=private`, `CapAdd=[]`, `CapDrop=["ALL"]`, `SecurityOpt=["no-new-privileges"]`, no
binds/mounts/tmpfs/sysctls/group_add, empty `CgroupParent`, `Runtime=runc`, `Init` unset, plus
labels `io.vprouter.deployment` and `io.vprouter.role=gateway`.

Why not pre-staged: `evidence::container` requires an exact `started_at` string
(`spec::valid_start`, `crates/vprouter-launch/src/spec.rs:107-126`) tied to the admitted spec, and
reboot/crash reconciliation needs create-if-absent without an operator in the loop. A pre-staged
container cannot provide either. The risk of adding POSTs is contained because every byte we
send is re-read and verified by the existing evidence code immediately afterwards, and by
`Admission::revalidate` before placement (`lib.rs:107-133`).

**Two blockers found here that the gap analysis does not name:**

1. **`/dev/net/tun` is forbidden in production evidence.** `evidence::container_inner` rejects any
   `devices` entry; only the `#[cfg(test)]` `artifact_kind == "actual_gateway_lab_v1"` branch
   allows exactly `/dev/net/tun`. tailscaled needs a TUN to be an exit node. Production evidence
   therefore needs a precisely argued extension: `DeviceAllowance::TunOnly` permitting exactly
   one entry `{PathOnHost:"/dev/net/tun", PathInContainer:"/dev/net/tun", CgroupPermissions:"rwm"}`
   and nothing else, with `DeviceCgroupRules` empty. Everything else stays exact. (Alternative —
   guard creates the tun in the DATA netns and passes an fd — has no supported tailscaled
   interface, so it is not a real option.) Owner: WP3, and it must be reviewed as a contract
   amendment, not slipped in.

2. **A locally built image has no RepoDigest.** `evidence::image` requires `i.id ==
   stage.content_id`, matching os/arch, **exactly one `RepoDigest` equal to `spec.image_ref`**,
   and ≤32 digests. RepoDigests only exist after a registry push/pull. On this host with no
   registry, a `docker build` image fails evidence. Chosen fix for the live test: run a throwaway
   `registry:2` on `127.0.0.1:5000`, `docker push`, `docker pull` by digest, pin
   `spec.image_ref = 127.0.0.1:5000/vprouter-gateway@sha256:…`. Evidence code stays unchanged.
   Documented alternative for air-gapped installs: `LocalPin` mode accepting zero RepoDigests
   when `image_ref == format!("local@{}", content_id)` — WP3, behind the release descriptor.

**Image build/pinning on this host.** `Dockerfile` with a `scratch`/`distroless` base containing
only `vprouter-gateway-init` (as PID 1), `vprouter-worker-observe`, `vprouter-worker-monitor`
and a pinned `tailscaled` + `tailscale` (same static tarball version the VM lab pins, 1.104.5).
Build via `docker build` out-of-band — it stays out of the Rust code. `release.py` already builds
static musl targets (`tools/release_engineering/release.py:10`, `BINARIES` at `:11-12`), so the
image is a copy step; `release.json` records `artifact_hashes` and the image digest, and that
descriptor — not operator JSON — feeds `StagingEvidence::from_staged()`.

---

## 5. Work packages (parallel, split by file ownership)

Sizes: S ≤ 2 days, M 3–6, L 7–12 engineer-days on this hardware.

### WP1 — Service-manager capability + placement abstraction  (L, no deps)
Owns: `crates/vprouter-launch/src/supervision.rs` (sole owner), new
`crates/vprouter-launch/src/supervision/manager.rs`, `supervision/systemd.rs`,
`supervision/runit.rs`.
Exposes: `ManagerKind`, `Capability::capture()`, `Placement` trait, `OwnerIdentity`,
`RemovalContract`; `Domains`/`OwnerDomain` keep their signatures plus a `&Capability`.
Replaces: `/proc/1/comm` equality, `group()`/`group_parent()` literals (`:958`, `:1208`),
`removed_scope_contract()` (`:755`) → behavioural probe, `Scope::population` deleted-target
literal, `verify_scope_properties` (`:1453`) → per-manager readback.
Tests: unit tables for both kinds over synthetic cgroup trees in a `tmpfs` + `cgroup2`
sub-hierarchy; privileged on-host test creating `/sys/fs/cgroup/vprouter.slice/.test-<nonce>`
only (never touching `system.slice` or any existing cgroup), asserting the removal probe
classifies kernel 6.18 and that `quiescent()` degrades to `LiveEmpty`-only.
DoD: `Domains::place_retained` succeeds under runit with no D-Bus present; all existing
supervision tests still pass with `ManagerKind::Systemd`.

### WP2 — Worker staging evidence from the release descriptor  (M, dep: none)
Owns: new `crates/vprouter-launch/src/staging.rs`; `crates/vprouter-launch/src/spec.rs`
(sole owner); `tools/release_engineering/release.py` `release.json`/`artifact_hashes` section.
Exposes: `StagedWorker::open(&Path) -> Result<StagedWorker>` (reads `release.json`, verifies
`artifact_hashes` against the on-disk 0555 binaries), `StagingEvidence::from_staged(&StagedWorker,
&ImagePin) -> Result<StagingEvidence>`. `parse()` keeps returning `LaunchUnavailable`.
Tests: unit — mismatched hash, extra binary, missing binary, wrong arch all refuse; `parse()`
still refuses on a byte-identical hand-written JSON.
DoD: `Admission::inspect` reaches evidence checks with release-derived staging; `grep` shows no
caller of `StagingEvidence::parse` outside tests.

### WP3 — Evidence + cgroup-layout portability  (M, dep: WP1 for the layout enum)
Owns: `crates/vprouter-launch/src/evidence.rs`, `crates/vprouter-launch/src/process.rs` (sole
owner of both). Also owns the two contract extensions: `DeviceAllowance::TunOnly` and
`ImagePin::{RepoDigest, LocalPin}`.
Consumes: `DockerCgroupLayout` from WP1.
Changes: `evidence.rs:27` accepts `cgroupfs`; `process.rs:283-294` `cgroup_path` and
`:577`/`:873` ancestry parameterized; `kernel/docker_query.rs:1054` fixture gains a cgroupfs twin
(coordinate: WP3 owns that one fixture line, WP6 owns the rest of `docker_query.rs`).
Tests: unit tables for both drivers; refusal tests that a *second* device, any bind mount,
`privileged`, host network, or >1 RepoDigest still fail.
DoD: on this host, `evidence::daemon` + `evidence::container` accept a real cgroupfs gateway
container; every pre-existing refusal test still red-lines.

### WP4 — Narrow Docker write client  (S/M, dep: WP3 for the shared spec constants)
Owns: new `crates/vprouter-linux/src/docker_control.rs`; one `pub mod` line in
`crates/vprouter-linux/src/lib.rs` (coordinate with WP9, which owns that file).
Exposes: `DockerControl::{create, start, stop, remove}`, `CreateSpec`.
Tests: unit against a captured-request fixture asserting the exact JSON body and that no other
endpoint is reachable; privileged on-host test creating and removing
`vprouter-test-<nonce>` only, asserting `docker ps` shows nothing left behind.
DoD: create→inspect→`evidence::container` round-trips green on this host.

### WP5 — `vprouter run` driver and CLI surface  (L, dep: WP1–WP4, WP6)
Owns: new `crates/vprouter-launch/src/runtime/{mod,driver,control,reconcile}.rs`;
`crates/vprouter/src/main.rs`; `crates/vprouter/Cargo.toml`.
Exposes: `vprouter_launch::runtime::{run, stop, reconcile, quarantine, watchdog}`.
Drives: `PendingValidation::initial` → `PreparedValidation` → `PendingInspection::initial`
(`attachment.rs:433`) → mount → transport → provision → movement → quarantine → assembly →
producer_binding → host_addition → `OperationalOwner::new` → `PendingBootstrap` →
`BootstrappedOwner` → WP6 seam → `GuardTransport` operational methods. Calls
`attachment::poll_retained()`, `netfilter::poll_retained_native()` and
`network::poll_retained_secret_roles()` every tick.
Tests: unit — driver state machine over a fault-injecting fake chain; a deadline test proving a
slow step produces `Interrupted` + retained quarantine, never a partial activation.
DoD: `vprouter run` reaches READY on this host; `vprouter stop` retires leaving quarantine in
place; `status` reports `actively_verified:true` only with a fresh lease.

### WP6 — Bootstrap → GuardTransport adoption seam  (L, dep: WP1)
Owns: `crates/vprouter-launch/src/attachment/operational/bootstrap.rs`,
`crates/vprouter-launch/src/attachment/operational.rs`,
`crates/vprouter-launch/src/transport.rs` (sole owner of all three).
Exposes: `BootstrappedOwner::into_parts() -> Result<BootstrapHandoff>`,
`GuardTransport::adopt(...)`. Must keep `activate` compiling and lab-only, and keep the
`Drop`→`RETAINED` behaviour for every failure path (`bootstrap.rs:596-608`).
Tests: unit — `into_parts` on a failed/foreign-pid owner refuses with `OwnershipMismatch`;
`adopt` refuses unless all three `Scope`s are quarantined; size assertion at
`attachment.rs:116` updated (coordinate: WP6 owns that assertion block, lines ~102-120).
DoD: the existing `transport_lab` suite passes unchanged *and* an `adopt`-based lab reaches the
same `ReadyPublication` as the `activate`-based one.

### WP7 — Readiness, watchdog and notify  (M, dep: WP1)
Owns: new `crates/vprouter-core/src/notify.rs`; the watchdog arm of
`crates/vprouter-launch/src/expiry.rs` liveness file writing (sole owner of `expiry.rs`);
new `tools/service/runit/` scripts.
Exposes: `notify::{ready, watchdog, stopping, Channel}`; `liveness::Stamp`.
Tests: unit — `$NOTIFY_SOCKET` fake receiver asserts `READY=1` is sent **only** after a verified
lease; a stale-stamp test asserts the watchdog fires at >90 s and is idempotent.
DoD: under systemd `systemd-notify --booted` path verified in a container/VM; under runit on this
host, `sv -w 120 start` returns only after readiness, and killing the guard with `-9` causes the
watchdog service to terminal-quarantine within 90–95 s.

### WP8 — Worker + tailscaled supervision inside the gateway  (L, dep: WP4 image, WP5 for placement)
Owns: `crates/vprouter-worker/src/{engine.rs,engine/,provider.rs,localapi.rs,publish.rs,placement.rs,monitor.rs,dns.rs,lib.rs}`.
Exposes: `vprouter_worker::start()` reaching a real tailscaled lifecycle: spawn with
`--state`/`--socket`/`--tun=tailscale0`/`--port`, `tailscale up` with the exit-node flags, then
provider polling at `PROVIDER_CADENCE_SECONDS = 5`, handshake bound
`HANDSHAKE_MAX_SECONDS = 180`, heartbeat staleness `STALENESS_SECONDS = 45`, one retry after
`RETRY_SECONDS = 1` for 408/429/5xx (`crates/vprouter-core/src/state.rs:9-13`), feeding
`HealthMachine::observe` (`state.rs:116`) and `expire` (`:153`).
Tests: unit — fake LocalAPI transcripts for up/down/expired-key; cadence jitter uses
`provider_offset_ms` (`state.rs:296`). Privileged on-host test inside the gateway netns only.
DoD: worker drives STARTING→BLOCKED→READY and back, publishing snapshots the guard reads.

### WP9 — Real status / probe / preflight  (M, dep: WP5)
Owns: `crates/vprouter-linux/src/status.rs`, `crates/vprouter-linux/src/host.rs`,
`crates/vprouter-linux/src/lib.rs`.
Changes: `status::status` reads the live snapshot + lease freshness; `activation_ready` becomes
computed instead of the hard-coded `false` at `crates/vprouter/src/main.rs:76`/`:84`;
`host::preflight` gains checks for Docker cgroup driver, `/dev/net/tun`, and manager capability.
Tests: unit — JSON shape frozen by a golden file; `actively_verified` false whenever the lease is
older than 45 s.
DoD: `vprouter status` on a READY host exits 0 with `ok:true, actively_verified:true`; on a
quarantined host exits 2 with a specific reason, never `guard_runtime_unimplemented`.

### WP10 — Reconciliation and terminal quarantine  (M, dep: WP1, WP4, WP5)
Owns: `crates/vprouter-launch/src/attachment/quarantine.rs`,
`crates/vprouter-netfilter/src/terminal.rs`, `crates/vprouter-netfilter/src/actuator.rs`.
Exposes: `reconcile::sweep(&Config) -> Report`; `TerminalQuarantine` idempotent re-entry.
Tests: unit — double-apply is a no-op; a half-created generation is quarantined, not cleaned;
privileged on-host test in a throwaway netns asserting policy survives guard SIGKILL.
DoD: `vprouter quarantine --terminal` run twice leaves one rule set; reboot leaves the host
fail-closed before `-router` starts.

### WP11 — Release templates and install  (M, dep: WP1, WP7)
Owns: `tools/release_engineering/release.py`, `tools/release_engineering/test_release.py`,
`tools/service/systemd/`.
Changes: real `ExecStart`/`ExecStopPost` instead of `/usr/bin/false` (`release.py:69`, `:85`);
runit tree flattened so `runsvdir` can see it (today the draft nests roles under
`/etc/sv/<instance>/<role>`, `release.py:80-86`, which runsvdir does not scan — emit
`/etc/sv/vprouter-<inst>-{quarantine,capture,router,watchdog}` plus `/var/service` symlinks);
add the watchdog service; drop `runit_native_cgroup_watchdog_readiness` from `blocked_on`
(`release.py:775-776`) only when WP1+WP7 land.
Tests: extend `test_release.py` — both managers produce complete ownership manifests; runit tree
has `run`+`finish`+`check`+`down` per role with 0755/0644 modes.
DoD: `preflight({distro:'void',manager:'runit',...})` (`release.py:759`) returns
`install_allowed: true` with `release_ready` still governed by the acceptance gates.

### WP12 — On-host live test harness  (M, dep: WP5, WP8)
Owns: new `tools/onhost-lab/` (Python, mirroring `tools/leak-lab/policy.py`'s PASS/INVALID/LEAK
contract). No crate files.
Exposes: `onhost_lab.py {prepare,capture,run,faults,teardown}`.
DoD: produces a signed JSON verdict per §6 with nonce controls; refuses to run if the user's
`tailscaled`/`t3code` services or any non-owned nft/iptables rule would be touched.

**Order:** WP1, WP2, WP3, WP4 in parallel (no shared files) → WP6, WP7 → WP5 → WP8, WP9, WP10 →
WP11, WP12. Only two shared-file coordinations exist and are named above:
`crates/vprouter-linux/src/lib.rs` (WP9 owns; WP4 sends a one-line patch) and
`kernel/docker_query.rs:1054` (WP3 owns that fixture; WP6 owns the rest of the file).

---

## 6. Live test plan on this host

**Non-negotiable isolation.** The user's real `tailscaled` and `t3code` run under runit here.

- The test tailscaled runs **only inside the gateway container's DATA netns**, with
  `--statedir=/var/lib/vprouter-test/ts`, `--socket=/run/vprouter-test/ts.sock`, `--port=41642`
  (host's is 41641). Never `tailscale` without `--socket`; the harness refuses if
  `TS_SOCKET`/argv would resolve to `/var/run/tailscale/tailscaled.sock`.
- Node `zz-vprtest-01-do-not-use`, `tailscale up --reset --shields-up --accept-routes=false
  --accept-dns=false --advertise-exit-node`, auth key supplied by the user at test time; exit
  node approved by the user in the admin console.
- Host-side rules only in `DOCKER-USER`, every rule tagged
  `-m comment --comment vprtest-owned:<token>`, removed by byte-identical `-D` in a loop — the
  contract already proven in `docs/rust-v2/leak-lab.md`. **Never** `-F`, never `nft flush`,
  never touch the `inet filter`/`inet nat` tables the host services use. Preflight snapshots
  `iptables-save` + `nft list ruleset` to `/run/vprouter-test/pre.txt` and diffs at teardown;
  any non-owned delta = `INVALID`.
- The leak-lab VM harness (`docs/rust-v2/leak-lab-vm.md`) **cannot run here**: there is no
  `qemu-system-x86_64` (only user-mode emulators) and no `/opt/vprouter`. §6 is therefore an
  on-host netns plan, and the external-tap contract is reproduced with a host WAN tap.

**Steps**

0. `vprouter validate --config /etc/vprouter/test.json` → `host_supported:true` (expected:
   `host.rs:85-87` already accepts void+runit).
1. Stage: `docker build` the gateway image; push/pull via throwaway `registry:2` on
   `127.0.0.1:5000`; write `release.json`; `vprouter stage` emits `StagingEvidence`.
2. `vprouter reconcile` → expect fail-closed, no activation.
3. `sv start vprouter-test-quarantine` → host scope quarantine present; verify with
   `nft list table inet vprouter-test` showing default-drop egress for the allocation's marks.
4. Start capture **before** any traffic: `tcpdump -i <wan> -n -w /run/vprouter-test/cap.pcap`
   with the exact argv recorded as JSON, plus a pre-nonce packet (unique UDP to a dead port).
5. `sv start vprouter-test-router` → guard drives the chain to READY; `vprouter status` must
   report `ok:true, actively_verified:true` with the Mullvad server identity.
6. Client traffic: from a *second* throwaway netns peered only to the test node (not the host
   default route), `curl -m 4 https://am.i.mullvad.net/json` → must report the Mullvad exit IP.
7. Post-nonce packet; stop capture; validate: captured == received, zero drops, both nonces
   present, zero packets with the host's WAN source IP to anything other than the Mullvad
   endpoint, zero plaintext Tailscale/DNS egress. Any violation = `LEAK`; missing nonce or
   nonzero drops = `INVALID` (never `PASS`).

**Positive controls (must each produce a detectable signal, else the capture is worthless)**

- C1: with the tunnel deliberately down and quarantine lifted *in a scratch netns only*, the same
  curl must be visible in the tap as host-sourced — proves the tap sees what it must.
- C2: the nonce packets appear in the pcap at both ends.
- C3: a deliberate DNS query to a non-Mullvad resolver from the DATA netns appears as blocked
  (counter increments) rather than silently absent.

**Fault injections**

| Fault | Expected |
|---|---|
| `kill -9` the guard | expiry writers' deadline expires; runit watchdog terminal-quarantines ≤95 s; no host-sourced client packet in the tap |
| `kill -9` tailscaled in the gateway | worker reports BLOCKED; policy unchanged; no egress |
| `wg set` the WG peer to an unreachable endpoint | handshake bound 180 s → BLOCKED → quarantine retained |
| `docker stop` the gateway mid-activation | chain fails with retained quarantine, never partial |
| delete `.../liveness` | watchdog treats as expired, terminal-quarantines |
| flip Docker to the `systemd` cgroup driver mid-run | `Admission::revalidate` invalidates admission (`lib.rs:117`) |
| truncate the Mullvad profile to garbage | confined child refuses; parent stays pristine; no activation |
| hold the CPU at load 8 | surfaces the 2 s deadlines (`attachment.rs:998`); must fail closed, not partially |

**Teardown:** `vprouter stop`, `vprouter quarantine --terminal`, remove the container, `-D` every
tagged rule, `tailscale logout` the test node, delete `/run/vprouter-test`, diff the firewall
snapshot. Harness asserts the user's `tailscaled` pid and `t3code` pid are unchanged throughout.

---

## 7. Risks, permanent refusals, and gap-analysis corrections

### Top risks

1. **The 2-second deadlines on an emulated CPU.** `InspectionRequest::deadline = requested_at + 2.`
   (`attachment.rs:998`), the same budget in `secret.rs`, and `supervision::manager`'s 2 s D-Bus
   bound (`supervision.rs:1343`). A Docker GET plus a fork/verify round trip can exceed this here.
   Mitigation: make the budget a `Capability`-scoped constant with a floor of 2 s, raised only by
   an explicit root-owned release descriptor field, and never raised for the *liveness* clocks
   (`expiry.rs:127`) which are security-relevant. Do **not** raise it silently.
2. **Losing systemd's `InvocationID` attestation under runit.** Our nonce proves *we* wrote it;
   systemd's proves *pid 1* created the scope. A sufficiently privileged local attacker can forge
   the nonce+cgroup pair that systemd's would resist. This is a genuine, unavoidable reduction on
   runit and must be stated in the release notes, not hidden.
3. **`/dev/net/tun` in production evidence.** Required for tailscaled to be an exit node, forbidden
   by `evidence::container_inner` today except under the `#[cfg(test)]` `actual_gateway_lab_v1`
   branch. Widening it is a real contract change; done wrong it is the first crack in the
   "no devices" wall. Must land as `DeviceAllowance::TunOnly` with an exhaustive exact-match test.
4. **Adding POSTs to the Docker client.** `docker.rs:1` says GET-only for a reason. Containment:
   a separate file, four verbs, bodies generated from the verifier's constants, and
   `Admission::revalidate` re-reading everything before placement. Still, this is the largest new
   attack surface in the plan.
5. **Image pinning without a registry.** `evidence::image` demands exactly one RepoDigest equal to
   `spec.image_ref`; locally built images have none. The registry workaround is fine for the live
   test but makes real installs depend on a registry unless `LocalPin` lands — and `LocalPin`
   weakens image identity to a local image ID, which is mutable by anyone with Docker access.

### Must remain refused (restated for implementers)

`Admission::launch()` (`lib.rs:132`); `vprouter-launch-admit` activating anything
(`crates/vprouter-launch/src/main.rs`); `StagingEvidence::parse` on operator bytes
(`spec.rs:137`); any production call of `GuardTransport::activate` (`transport.rs:682`);
`privileged`, host networking, Docker socket inside the container, non-empty `cap_add`,
writable rootfs, non-`private` cgroupns/ipcns; guard holding CAP_SYS_ADMIN
(`process.rs` `role_credentials`); any cross-scope nft transaction; any cleanup-on-ambiguity path
(`IMPLEMENTATION.md:22`) — every continuation's `Drop` must keep pushing into `RETAINED`
(`bootstrap.rs:596-608` is the pattern); plaintext transport link inside the DATA namespace and
IPv6 forwarding (`IMPLEMENTATION.md:16-17`); secrets in argv/env/logs.

### Where the gap analysis is incomplete or wrong

1. **Missed blocker — `removed_scope_contract()` osrelease allowlist** (`supervision.rs:755-763`).
   The analysis names `process.rs:283` and `supervision.rs:303` as "the real systemd portability
   gaps". This third one is not systemd at all: it is a literal kernel-version allowlist
   (`6.12.113+deb13-*`, `7.2.9-arch1-1`) that returns `UnsupportedPlatform` on kernel 6.18 — i.e.
   scope quiescence fails on *this host and on current Debian/Arch alike*.
2. **Missed blocker — readiness is unimplemented on both managers, not just runit.** There is no
   `sd_notify`/`NOTIFY_SOCKET`/`READY=1` anywhere in `crates/` or `tools/`, yet
   `release.py:68` emits `Type=notify` + `NotifyAccess=main`. `release.py:775-776` blames only
   runit (`runit_native_cgroup_watchdog_readiness`); the systemd side is equally unimplemented.
3. **Missed blocker — image RepoDigest requirement** (`evidence::image`) makes a locally built
   gateway image unusable; no milestone covers staging an image identity.
4. **Missed blocker — `/dev/net/tun`** is production-forbidden (see risk 3), so even a fully wired
   chain cannot run tailscaled under current evidence. L1–L6 do not mention it.
5. **Understated — `evidence.rs:27` is the *first* failure on this host**, before any cgroup-path
   issue: `cgroup_driver != "systemd"` short-circuits `Admission::inspect` at the daemon check.
   The analysis treats the cgroup-path mismatch as the headline; the driver check fires earlier.
6. **Correction in the other direction — the CLI is already runit-ready.**
   `crates/vprouter-linux/src/host.rs:85-87` accepts `("void", "runit")`, and
   `release.py:765` lists it as a supported pair. The runit gap is confined to `vprouter-launch`,
   which makes WP1 the only true blocker for manager portability.
7. **Confirmed as stated:** no shipped executable path activates an exit; `BootstrappedOwner` has
   zero non-test consumers (only the size assertion at `attachment.rs:116`);
   `GuardTransport::activate` has only the four `transport_lab.rs` callers. Nothing in the
   analysis's L1–L6 sizing looked optimistic except that it omits items 1–4 above; add roughly
   8–12 engineer-days for them.
