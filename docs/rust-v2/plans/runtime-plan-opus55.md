# Runtime plan (opus55): deployable single-Mullvad-exit v2 runtime on systemd and runit

Status: design only, 2026-11-18. No code was changed or built. Citations refer to the
`rust/v2` working tree as read on this date. "Host facts" were observed read-only on the
test host (Void, runit PID 1). Sizes use the gap analysis scale
(`docs/rust-v2/runtime-gap-analysis.md:134`): S ≈1–3, M ≈3–8, L ≈7–15 engineer-days.

## 0. Decisions at a glance

| Topic | Decision |
| --- | --- |
| Activation | **Hybrid, new chain as spine.** A typed continuation `BootstrappedOwner → ActivatedOwner → OperationalExit` lifts the audited *bodies* of the old path (link UP, `bind_links` ordering, handoff, expiry, `ready_with_executors`). `GuardTransport::activate` stays lab-only. |
| Parent secret custody | Kept. The guard parent stays `secret_boundary::pristine()` for its whole life. All WG reads that could include key attributes, all Docker HTTP and all profile parsing happen in confined children. |
| Entry point | New binary `vprouter-owner` (launch crate). Service files run it directly. The `vprouter` CLI never runs the guard; it only reads published status or talks to a root control socket. |
| Service managers | `supervision::Manager` enum with `Systemd` (existing D-Bus code, moved) and `Runit` backends. The Runit backend owns its own cgroup v2 subtree and an independent `ManagerWatchdog` process. sd_notify is native. |
| Docker | Supports both `systemd` and `cgroupfs` drivers through a `DockerCgroupLayout` evidence enum. Native create/start/stop runs in a confined child. The image is pinned by ID and built offline on the host. |
| Host firewall | Only an iptables-nft Docker FORWARD shape is supported (the existing `cooperation.rs` oracle). **iptables-legacy hosts, including this one, refuse** with a typed reason. |
| Live tests | In KVM guests on this host with QEMU user-mode networking: a Void/runit router guest, then a Debian 13/systemd guest, plus a disposable client guest. WAN capture comes from QEMU `filter-dump`. This makes zero changes to host netns, firewall, Docker or the user's tailscaled. |

## 1. Activation path decision

### 1.1 What exists

- **New custody chain (the spine).** `PendingInspection::initial` (`crates/vprouter-launch/src/attachment.rs:433-442`) leads through 17 one-pointer continuation types (`attachment.rs:102-173`): quarantine, provision, movement, host addition, producer binding and assembly. It then reaches `OperationalOwner::new` (`attachment/operational.rs:196-224`), `PendingBootstrap::new/poll` (`attachment/operational/bootstrap.rs:504-586`) and finally `BootstrappedOwner` (`bootstrap.rs:280`). Properties:
  - `start_clock` demands `single_threaded`, `kernel::owner_admission_permitted()` and `secret_boundary::pristine()` (`attachment.rs:916-927`).
  - Planning uses `Plan::from_public` (`crates/vprouter-network/src/plan.rs:23-38`; callers `attachment/provision.rs:70`, `attachment/host_addition.rs:152`).
  - WG secrets stay in the fixed `wireguard_role` jobs `Provision`/`Query` (`crates/vprouter-launch/src/kernel/wireguard_role.rs:1-2,33-34`; `crates/vprouter-network/src/secret_role.rs:1-3`).
  - It explicitly "grants no UP, placement, policy permit or READY" (`attachment/operational.rs:1-3`).
  - Drop retains custody (`bootstrap.rs:588-609`; `operational.rs:290`).
  - Origin is `Origin::ExistingAdmitted` for an already admitted gateway (`attachment.rs:282-314`).
- **Old chain.** `GuardTransport::activate` (`crates/vprouter-launch/src/transport.rs:682-861`) takes `profile: &Profile` (`transport.rs:686`) and calls `create_wireguard_down(profile)` (`transport.rs:790-793`). Parsing a profile marks ingress (`crates/vprouter-core/src/secret_boundary.rs:1-19`; gap analysis `:124`). Its useful, audited parts are:
  - quarantine-first (`transport.rs:749-752`);
  - `transaction.bind_links` before UP (`transport.rs:798-808`);
  - `NativeNetwork::activate_quarantined` (`crates/vprouter-network/src/guarded.rs:1243-1275`);
  - `enforcement.bootstrap()` (`transport.rs:825`);
  - expiry wiring (`transport.rs:929-977`), `lease_health` (`:978-1006`) and `ready_with_executors` (`:1010-1030`);
  - handoff preparation (`transport.rs:1123-1148`) feeding `Handoff::{prepare, launch_daemon, pin_daemon, launch_monitor, serve_operational}` (`crates/vprouter-launch/src/handoff.rs:235,453,468,585,696`).

### 1.2 Decision and justification

Use the **new chain as the only product path**, plus two new consuming continuations. Lift the old path's logic as functions over public receipts, not through `GuardTransport`.

1. **Old-only is invalid.** It needs the private `Profile` in the parent (`transport.rs:686,790-793`). The parent forks native roles after activation (daemon, monitor, expiry, policy children), and native-role preflight rejects a tainted parent (gap `:124`, `crates/vprouter-native-role/src/linux.rs:38`). The contract demands a single-threaded validated launch helper that drops caps before exec (`docs/rust-v2/IMPLEMENTATION.md:17-20`). Custody must not be weakened to make old code fit.
2. **Old observation also taints. This is new evidence the gap analysis understated.** `NativeNetwork::observe` dumps the WG device whenever the plan's WG link is in the namespace (`crates/vprouter-network/src/native.rs:441-449`). `wireguard()` calls `mark_ingress()` before `GetDevice` (`native.rs:402-405`). So `activate_quarantined`'s audit and every `ObservationAudit` check (`transport.rs:174-185`), reached on each handoff verification (`handoff.rs:521-555`), would taint a parent that holds DATA after the WG move. The continuation therefore needs a secret-free observation path (WP4) before any old body can be reused.
3. **New-only is incomplete.** It has no UP/route, daemon, monitor, expiry or Ready stage (`operational.rs:1-3`).
4. **Contract fit:**
   - quarantine before transport and atomic nft (`IMPLEMENTATION.md:21-22`);
   - WG born in TRANSPORT and moved to DATA, with no plaintext link in DATA (`:14-16`);
   - native APIs only (`:23`);
   - timing (`:26-28`);
   - "Runtime must not be activated until prerequisites pass" (`:84-85`).

   The spine already satisfies the first three before `BootstrappedOwner`.

### 1.3 The continuation (WP5 + WP6)

```
BootstrappedOwner (3 scopes in Bootstrap policy; veth + WG exist DOWN; WG keys/peer provisioned in TRANSPORT, moved to DATA)
 └─ PendingActivation::new(&mut Option<BootstrappedOwner>) -> poll() -> Option<ActivatedOwner>
     A1 journal ActivationIntent{lifecycle, ns identities, link indices from chain receipts} (fsync)  [old: transport.rs:798-808]
     A2 three-scope Offline via fixed netfilter_role child + Offline readback                         [guarded.rs:1253 requires Offline]
     A3 forwarding/IPv6 admission readback (host ip_forward==1 read-only; DATA ip_forward==1, DATA IPv6 per kernel.rs:7065)
     A4 activate_bound(receipts): body of activate_quarantined (guarded.rs:1243+) taking chain DownLink/VethPair receipts, not a Profile
     A5 public audit: observe_public (no GetDevice) + WireguardObserver projection (WP4)
     A6 fresh three-scope Bootstrap through kernel/bootstrap.rs release gate; journal ActivationResult
 └─ PendingOperation::new(&mut Option<ActivatedOwner>, bundle, binding) -> poll() -> Option<OperationalExit>
     O1 Handoff::prepare over ActiveAudit (ObservationAudit extracted from transport.rs:174 into audit.rs)
     O2 owner installs 3 expiry executors (owner.rs:2150; expiry.rs:311) and verifies Registered acks BEFORE any Ready
     O3 launch_daemon -> discover_daemon -> pin_daemon (handoff.rs:453,511,468)
     O4 launch_monitor as OperationalMonitor with AuthorizedEnrollment (handoff.rs:585-645; enrollment.rs:45-58)
     O5 serve_operational loop (handoff.rs:696-715); Ready only via ReadyLease (expiry.rs:274-299) -> Enforcement::ready -> lease recheck
         [ready_with_executors body, transport.rs:1010-1030]; on Blocked -> offline -> Bootstrap only via fresh lifecycle (gap :203)
```

The ordering reconciliation the gap analysis asks for (`runtime-gap-analysis.md:111,152`) works like this. Bootstrap is **left** (A2) before any link change and **re-entered** (A6) only after the full public audit. Links never change while a permit is installed. All new handles are one pointer and retain on Drop, extending the size test at `attachment.rs:102-173`.

### 1.4 What stays refused

- `Admission::launch` keeps returning `LaunchUnavailable` (`crates/vprouter-launch/src/lib.rs:132-134`), along with `vprouter-launch-admit` (`src/main.rs`). The product path is `vprouter-owner`, never this lab admit binary.
- `StagingEvidence::parse` (`spec.rs:132-140`) accepts exactly one new kind, `vprouter_gateway_v1`, written by the reviewed staging producer (WP3). `actual_gateway_lab_v1` stays `#[cfg(test)]` (`spec.rs:183-207`).
- `GuardTransport::activate` and every `*_lab` module stay test-only (`lib.rs:4-56`). No product code may call `vprouter_linux::load_configuration` (`crates/vprouter-linux/src/lib.rs:54`) or `NativeNetwork::observe` on a namespace that holds WG.
- `vprouter_worker::start` keeps returning `StructuralGap` (`crates/vprouter-worker/src/lib.rs:55-57`). Workers start only as fixed monitor roles.
- Refusal remains for: direct mode (`plan.rs:36-37` `DirectUnsupported`), multi-exit runtime (`IMPLEMENTATION.md:65`), migration `apply`, client guards, the legacy iptables backend, and any "skip check"/lab marker as authority (gap `:200`).

## 2. Process and runtime model

### 2.1 Binaries and entry points

| Entry | Crate / file | Role |
| --- | --- | --- |
| `vprouter-owner run --manager {systemd,runit} --deployment <digest>` | `vprouter-launch/src/run_main.rs` (new) | The service main process. Runs no tokio and no profile parsing. It aborts if `Threads != 1` or `!pristine()`. |
| `vprouter-owner finish …` / `check …` | same binary | runit `finish`/`check` helpers. Read-only verification of journal, status and quarantine; they never remove policy. |
| `vprouter status|probe [--json]` | `crates/vprouter/src/main.rs` | Reads `/run/vprouter-v2/<digest>/status.json`. `probe` asks the owner control socket for one fresh sample. |
| `vprouter exit enroll --exit <id> --auth-key-file <path>` | `crates/vprouter/src/main.rs` | Moves the key file into protected state and sends `Enroll`. The key never appears in argv or logs (`IMPLEMENTATION.md:42`). |
| start/stop | the service manager | `systemctl start vprouter-v2-owner@<digest>`, or `sv up /var/service/vprouter-v2-owner-<digest>`. No CLI wrapper is needed. |

The CLI keeps `#[tokio::main(flavor="current_thread")]` (`crates/vprouter/src/main.rs:154`). Status must stop calling `load_configuration` (`main.rs`, today every path) and use a public-only loader instead (WP9).

### 2.2 Process tree, all single-threaded

```
[systemd unit vprouter-v2-owner@<d>.service | runsv vprouter-v2-owner-<d>]
 └ vprouter-owner (pristine; poll loop = owner.rs fair bounded loop; owner Watchdog owner.rs:2921)
    ├ guard          (kernel::PendingGuard kernel.rs:3349-3389 via fork_owned_guard :3592 → Manager::place_retained Role::Guard;
    │                 spawn_owned_guard :3575-3577 is #[cfg(test)] "legacy fixed fixtures")
    │  ├ transient confined children: docker_query, docker_lifecycle(new), wireguard_role, netfilter_role, bootstrap, host_link
    │  ├ WireguardObserver (new, long-lived, DATA, public projection only)
    │  ├ tailscaled     (ActualRole::Daemon; private state/socket under exit state_dir; actual.rs:108,204-244)
    │  ├ monitor        (ActualRole::OperationalMonitor; zero caps; handoff.rs:322)
    │  └ publisher      (host status cache writer; publisher.rs:1-2)
    ├ expiry ×3      (ExpiryHost/Transport/Data; own scopes/leaves; expiry.rs:258-271, run_child :642+)
    └ ManagerWatchdog (runit only; own leaf)
```

- The owner spawns expiry actors (`expiry_owner.rs:1-2`; `owner.rs:2150` `install_expiry`).
- The guard owns the attachment chain, the continuation and the operational loop.
- `PendingOwner::spawn` is `#[cfg(test)]` today (`owner.rs:2083-2101`). WP8 productizes it unchanged in semantics.

### 2.3 State and journal locations

| Path | Content | Owner |
| --- | --- | --- |
| `/etc/vprouter/v2/config.json` + profile files (0600) | schema-2 public config and private profiles (`IMPLEMENTATION.md:30-38`) | operator |
| `<exit.state_dir>/` (absolute, from config) | allocation records, lifecycle journals (`owned.rs`), `placement/` (`handoff.rs:253-254`), tailscaled state + `tailscaled.sock` (`actual.rs:108`), enrollment document (`enrollment.rs:16-19`) | guard |
| `/var/lib/vprouter-v2/<digest>/` | LaunchSpec + StagingEvidence per lifecycle, image pin record, invocation ledger | owner / WP3 producer |
| `/run/vprouter-v2/<digest>/` (tmpfs, 0700; `status.json` 0644) | `status.json`, `supervision.json` (runit readiness), `control.sock` (root, SO_PEERCRED uid 0), runit invocation id | owner / publisher |
| `/sys/fs/cgroup/vprouter-v2/<digest>/…` | runit backend leaves (§3.3) | owner |

### 2.4 Lifecycles and reconciliation

- **Container persistence.** There is one gateway container per allocation generation, `RestartPolicy=no`. It is re-admitted on every lifecycle through `Origin::ExistingAdmitted`. A Docker stop/start gives a **fresh DATA netns with the same `container_id`**. That keeps the enrollment binding (`enrollment.rs:32` binds `container_id`, not netns), while LaunchSpec `started_at`/`process_start_time` are refreshed per lifecycle (`spec.rs:10-22`).
- **Start:**
  1. `Manager::capture_owner` + `verify_owner`.
  2. Host-scope quarantine install/readback.
  3. Journal replay (below).
  4. Lifecycle: `docker_lifecycle` start, then staging producer writes LaunchSpec, then the spine, the continuation and operation.
  5. Notify READY once supervision, expiry and quarantine are verified (§3.4).
- **Crash of guard or monitor.**
  - Expiry executors see guard-fd POLLIN or timer and write terminal quarantine (`expiry.rs:695-699`: guard or timer revents → `Error::Deadline`).
  - The owner observes the guard pidfd, terminalizes, and starts a **new** lifecycle only after its fresh host audit. It never resumes (`owner.rs:1`).
- **Crash of the owner.**
  - The guard loses its owner channel and terminalizes. Executors fire on guard death.
  - The manager restarts the owner. The new owner never adopts old processes. It waits a bounded time for old-lifecycle scopes or leaves to be `LiveEmpty`/`RemovedOriginal` (`supervision.rs:584-588`), then kills them only after journal-proven terminal quarantine.
  - It then **restarts the container**, which destroys the stale WG link in DATA together with the old netns. Stale TRANSPORT disappeared with its last FD holder.
- **Ambiguous journal** (intent without result, foreign link, wrong generation): phase `BLOCKED`, reason `ambiguous_resources`. Quarantine and all resources are retained (`IMPLEMENTATION.md:22`; gap `:204`). Clearing needs an explicit operator action (deferred: `exit reset`).
- **Reboot.** Netns, nft tables and processes are gone, and the container is stopped (`RestartPolicy=no`). Even if Docker starts it, its init is `vprouter-gateway-init` (`lib.rs:144-146`) with `NetworkMode none` and no tailscaled. The owner treats the journal from the previous `boot_id` as terminal-by-reboot and starts fresh.
- **Stop (TERM).**
  1. The stop latch is set (`kernel.rs:3008`).
  2. LocalAPI `withdraw` (`crates/vprouter-worker/src/localapi.rs:394`).
  3. `Enforcement` Offline in three scopes + readback.
  4. Monitor stop.
  5. `Executors::finish_terminal` (`expiry.rs:538`).
  6. tailscaled stop (state kept).
  7. Container stop.
  8. Journal terminal, `STOPPING=1`, exit 0.

  Host-scope quarantine is **retained** after stop (release.py's runit finish comment already says so: `tools/release_engineering/release.py:86`).

## 3. Service-manager abstraction

### 3.1 What is systemd- or Docker-systemd-specific today

| Location | Assumption |
| --- | --- |
| `crates/vprouter-launch/src/process.rs:283-294` `cgroup_path` | only `/system.slice/docker-{id}.scope` |
| `process.rs:479` (`PinnedProcess::open_pid`), `:577-598` `producer_ancestry`, `:689` `revalidate`, `:873-894` `verify_producer_links` | `system.slice` → `docker-{id}.scope` edges |
| `process.rs:207` (`lsm.trim()=="unconfined"`), `:276` (reads `attr/current`) | requires an LSM exposing `attr/current` |
| `crates/vprouter-launch/src/evidence.rs:27` | `cgroup_driver != "systemd"` → `UnsupportedPlatform` (**missed by gap analysis**) |
| `supervision.rs:73-126` `OwnerDomain::capture` | D-Bus `Unit.InvocationID`, `Service.MainPID` |
| `supervision.rs:127-161` `OwnerDomain::verify`; `:274-283` `verify_guard` | `/proc/self/cgroup == 0::/system.slice/<unit>` |
| `supervision.rs:257-264` `owner_unit`; `:284-291` `unit(role)` | unit names `vprouter-v2-owner@{d}.service`, `vprouter-v2-{alloc}-{lc}-{suffix}.scope` |
| `supervision.rs:303-363` `verify_owner` | `/proc/1/comm=="systemd\n"` (`:305-306`), `ControlGroup`, `MainPID`, `KillMode=control-group` |
| `supervision.rs:372-470` `place_retained`; `:473-488` properties; `:496-532` `pin_executor` | `StartTransientUnit` with PIDFDs; `Slice=system.slice`, `KillSignal=SIGKILL`, `TimeoutStopUSec=2s` |
| `supervision.rs:958-973` `group_parent`; `:974+` `Scope` | opens `/sys/fs/cgroup/system.slice` |
| `supervision.rs:1269+` | D-Bus manager plumbing (`zbus =6.0.0`, launch `Cargo.toml`) |
| `kernel.rs:3585-3588` (`place_retained(Role::Guard)` in the cfg(test) `spawn_owned_guard`; product `PendingGuard` at `:3349`); `expiry.rs:263` `_scope: Option<supervision::Scope>` | consumers of the above |
| `tools/release_engineering/release.py:55-79` | systemd drafts `ExecStart=/usr/bin/false` (`:69`), `WatchdogSec=90` only on the quarantine role (`:77`), `NoNewPrivileges=yes`/`CapabilityBoundingSet=` (`:70`; these contradict Setup `NoNewPrivs 0` in `process.rs:200-249`) |
| `release.py:80-86`; `:775-776` | runit `run` = `exec /usr/bin/false`; blocked `runit_native_cgroup_watchdog_readiness` |
| whole tree | **no sd_notify / `NOTIFY_SOCKET` anywhere in `crates/`** (grep: zero hits) |

Host facts: `/proc/1/comm`=`runit`, `/proc/self/cgroup`=`0::/`, root `subtree_control` empty, `/sys/kernel/security/lsm`=`lockdown,capability,landlock,yama`, `/proc/self/attr/current` returns EINVAL.

### 3.2 Abstraction (WP1)

`supervision.rs` stays the module root, with new submodules `supervision/{systemd,runit,cgroup,notify}.rs`. The `lib.rs` `mod` line is unchanged.

```rust
pub(super) enum Manager { Systemd(systemd::Systemd), Runit(runit::Runit) }   // enum dispatch, no dyn
impl Manager {
    pub fn detect(expected: ManagerKind) -> Result<Self>;          // PID1 + provenance; mismatch with argv → UnsupportedPlatform
    pub fn capture_owner(&self, d: &Domains) -> Result<OwnerDomainRecord>;   // record type unchanged (supervision.rs:37-44)
    pub fn verify_owner(&self, d: &Domains) -> Result<()>;
    pub fn place_retained(&self, d: &Domains, role: Role, pidfds: &[BorrowedFd]) -> Result<PlacementReceipt>;
    pub fn scope(&self, d: &Domains, role: Role) -> Result<Scope>;            // population via cgroup.events (shared)
    pub fn stop_scope(&self, s: &Scope) -> Result<()>;                         // StopUnit | cgroup.kill
    pub fn notify(&self, n: Notify) -> Result<()>;                             // Ready | Watchdog{seq} | Stopping | Status(&str)
}
```

`Domains` (`supervision.rs:214-219`) gains a `manager: Rc<Manager>` field. `Domains::place_retained`, `verify_owner` and `verify_guard` keep their signatures, so `kernel.rs`, `expiry.rs` and `owner.rs` do not change for this WP.

### 3.3 Runit backend semantics

| Concern | systemd (existing / to wire) | runit (new) |
| --- | --- | --- |
| Owner provenance | D-Bus `InvocationID`, `MainPID`, `ControlGroup` | `/proc/1/comm=="runit"`. Via a pidfd, `getppid()` has comm `runsv` and its exe is root-owned `runsv`. Its cwd resolves to `/etc/sv/vprouter-v2-owner-<d>` and its parent is `runsvdir`. Invocation = 128-bit `getrandom`, journaled and written to `/run/vprouter-v2/<d>/invocation`. |
| Owner cgroup | `/system.slice/vprouter-v2-owner@<d>.service` | The owner creates `/sys/fs/cgroup/vprouter-v2/<d>/owner` (dirfd-relative, O_NOFOLLOW, uid 0), writes its own PID to `cgroup.procs`, and re-reads `/proc/self/cgroup`. **No `subtree_control` writes.** Only core files are used: `cgroup.procs`, `cgroup.events`, `cgroup.kill` (kernel ≥5.14, host is 6.18). |
| Role scopes | transient `.scope` per `unit(role)` | leaves `/vprouter-v2/<d>/<alloc>-<lc>/{guard,expiry-host,expiry-transport,expiry-data}`, named exactly after `unit(role)` |
| Placement | `StartTransientUnit` + PIDFDs | The child waits at the existing placement barrier. The parent holds a pidfd, writes the PID to the leaf's `cgroup.procs`, then verifies through the pidfd-pinned `/proc/<pid>/cgroup` and that the pidfd is still alive. (Later improvement: `clone3(CLONE_INTO_CGROUP)`.) |
| KillMode / stop | `KillMode=control-group`, `KillSignal=SIGKILL`, 2 s | `cgroup.kill`, then wait for `populated 0` (bounded 2 s), then `rmdir` only after journal-terminal → `RemovedOriginal` |
| Readiness | `Type=notify`, `READY=1` | `./check` runs `vprouter-owner check`, which exits 0 iff `supervision.json` has the current invocation, phase ≥ `SUPERVISED`, and a fresh `boot_seconds` timestamp. `sv -w N up` waits on it. |
| Watchdog 90 s | `WatchdogSec=90`; owner sends `WATCHDOG=1` only when its `Watchdog` clock (`owner.rs:2921-2935`) and guard heartbeat are fresh | `ManagerWatchdog`: forked first, in leaf `…/<d>/watchdog`. It holds pidfd(owner), a 90 s CLOCK_BOOTTIME timerfd and a socketpair. Owner pings carry a sequence. On expiry it writes `1` to `…/owner/cgroup.kill`. The poll pattern is reused from `expiry::run_child` (`expiry.rs:642-700`). If the watchdog dies, the owner treats it as fatal. |
| Containment on freeze | expiry executors (independent; manager-agnostic) | same. The ManagerWatchdog only restarts the owner; it is never containment authority. |
| Restart | `Restart=on-failure`, `RestartSec=5` | runsv re-runs `run` after `finish`. `finish` sleeps 5 s on a nonzero exit to match. |
| Stop | `systemctl stop` → TERM → `TimeoutStopSec=30` → KILL | `sv down` → TERM+CONT. The owner runs the §2.4 stop sequence. `sv force-stop` KILLs the owner, and the guard and executors contain independently. |
| Stop-quarantine verification | `ExecStopPost=vprouter-owner finish --manager systemd` | `./finish` → `vprouter-owner finish`. Read-only check that the host-scope quarantine table is present, no owned veth remains up, and the journal is terminal. Otherwise it writes `FAILED/stop_quarantine_unverified` and exits 1. |
| Logging | journald | `./log/run` = `svlogd -tt /var/log/vprouter-v2-<d>` (redacted lines only) |

### 3.4 Readiness meaning (both managers)

Service readiness means **"supervised and contained"**: owner verified, executors registered, three-scope quarantine read back. It does *not* mean exit READY, which can legitimately take minutes or stay BLOCKED. Exit readiness is only `status.json` `phase=READY` with fresh verified fields. `STATUS=` (systemd) and `supervision.json` (runit) carry the phase string.

### 3.5 Docker cgroup driver handling (WP2)

- `evidence.rs:27` becomes `daemon(d) -> Result<(DaemonSecurity, DockerCgroupLayout)>`, with `DockerCgroupLayout::{SystemdScope, Cgroupfs}` minted only from `cgroup_driver ∈ {"systemd","cgroupfs"}` and `cgroup_version=="2"`. The host reports `cgroupfs` and the security options exactly match `BuiltinSeccomp` (`evidence.rs:42`).
- `process::cgroup_path(s, id, layout)`:
  - `SystemdScope` → `/system.slice/docker-{id}.scope` (unchanged);
  - `Cgroupfs` → exactly `/docker/{id}`, and container `HostConfig.CgroupParent` must be empty. Any other `--cgroup-parent` is refused.
- `producer_ancestry`/`verify_producer_links` take `layout.parent()` (`system.slice` | `docker`) and `layout.leaf(id)`.
- The manager × driver matrix:
  - systemd+systemd: supported;
  - systemd+cgroupfs: supported;
  - runit+cgroupfs: supported;
  - runit+systemd: refused.
- Docker cgroupfs on v2 enables controllers in the root `subtree_control` on first container creation. That is Docker's own documented behavior; our leaves contain processes only at leaves, so they remain valid.
- **LSM variant.** `LsmAttr::{Unconfined, NoAttrLsm}`. `NoAttrLsm` is accepted only if `attr/current` returns exactly EINVAL **and** `/sys/kernel/security/lsm` parses to a subset of `{lockdown,capability,landlock,yama,bpf,integrity,ima,evm,safesetid,loadpin}`. If `apparmor|selinux|smack|tomoyo` is present, `"unconfined"` is required as today (`process.rs:207`). Any other error or unreadable securityfs is refused. The host matches `NoAttrLsm`.

## 4. Container lifecycle

### 4.1 Decision

Native Docker API lifecycle in a **confined child** (`kernel/docker_lifecycle.rs`, modelled on `kernel/docker_query.rs`). The parent cannot speak Docker HTTP: raw HTTP ingress taints (`crates/vprouter-linux/src/docker.rs` test `raw_http_ingress_taints_before_invalid_response_is_parsed`; GET-only client at `docker.rs:347-357`). Pre-staged containers are accepted by the **same** admission. Create is just the producer step before admission, so pre-staged remains a dev shortcut and never a separate authority (gap `:145`).

### 4.2 API (vprouter-linux, WP3)

```rust
impl DockerClient {
  pub async fn create_gateway(&self, req: &GatewayCreate) -> Result<ContainerId>;   // POST /v1.45/containers/create?name=
  pub async fn start(&self, id: &ContainerId) -> Result<()>;                         // POST …/start   (204/304 only)
  pub async fn stop(&self, id: &ContainerId, secs: u8) -> Result<()>;                // POST …/stop?t=
  pub async fn remove(&self, id: &ContainerId) -> Result<()>;                        // DELETE …?v=0&force=0 (only stopped, only labeled)
}
```

All calls use the existing 9 s bounded transport (`docker.rs:347-357`) and API `/v1.45` (`docker.rs:21`; host API 1.56 supports min 1.40). `GatewayCreate` is a closed struct with no caller-supplied strings except validated IDs:

- `Image=<pinned image ID>` (`config.rs:19,359`);
- `Entrypoint=["/usr/local/bin/vprouter-gateway-init"]`;
- `NetworkMode="none"`, `Privileged=false`, `CapDrop=["ALL"]`, `ReadonlyRootfs=true`, `SecurityOpt=["no-new-privileges:true"]`;
- `Sysctls={"net.ipv4.ip_forward":"1"}` (DATA forwarding; gap `:110`);
- `RestartPolicy=no`, `Init=false`;
- `Labels={vprouter.deployment, vprouter.allocation, vprouter.generation}`;
- no mounts, env or ports, and **no Docker socket** (`IMPLEMENTATION.md:19-20`).

A `/dev/net/tun` `Devices` entry is added only if the WP3 lab shows Docker's device eBPF filter on `/docker/<id>` blocks the guard-launched tailscaled. That must be verified, not assumed.

### 4.3 Staging producer

After `start`, the child returns public `{id, State.StartedAt, Pid}`. The owner reads the process start time from the pidfd-pinned `/proc/<pid>/stat` and writes LaunchSpec (`spec.rs:10-22`) plus `StagingEvidence{artifact_kind:"vprouter_gateway_v1", …}` (`spec.rs:23-38`) atomically under the allocation lock. `StagingEvidence::parse` (`spec.rs:132-140`) accepts this kind only together with a matching image-pin record (below) and `worker_path == WORKER` (`spec.rs:8`).

### 4.4 Image build and pinning on this host

- `images/gateway/Containerfile` (new) holds the ReviewedBundle program set (`programs.rs`; release `BINARIES` at `release.py:11-12` plus `vprouter-worker-enroll`). tailscaled is copied from the already pinned `tailscale/tailscale@sha256:c507…` (`Dockerfile:1`) on a digest-pinned minimal base. No Python, unlike legacy `Dockerfile:4-12` (contract `:66`).
- Binaries are built with `cargo build --release --locked` on the host. Note the host has Rust 1.99, but `rust-toolchain.toml` pins 1.97 and is ignored: record this as a provenance deviation, not a pass.
- Assembly: `docker pull <base>@sha256:…` (explicit, once), then `docker build --network=none --pull=false`.
- Host fact: Docker uses the **containerd snapshotter** (`DriverStatus driver-type io.containerd.snapshotter.v1`). The image `Id` returned by `/images/{id}/json` may be the manifest/index digest rather than the config digest. WP3 must record which ID `launch_image` (`docker.rs:422`) binds, write `/var/lib/vprouter-v2/<d>/image.json {id, repo_digests, config_digest, bundle_sha256}`, and test both stores.

## 5. Work packages

Rules:
- Every WP merges into an integration branch in dependency order.
- No two WPs edit the same file, except the lines WP0 pre-creates.
- Privileged tests run only in `unshare --net --mount` disposable namespaces, in KVM guests, or with host Docker containers that use `NetworkMode none` and carry the label `vprouter.test=<nonce>`. Test cleanup is by label + ID only.
- Never touch host netns links/rules/nft/iptables, `/var/service/*` other than `vprouter-v2-test-*`, or the user's tailscaled.

### WP0 — Skeleton and frozen interfaces (S, first, integrator)

- **Owns:** one-line `mod` declarations and stubs in `crates/vprouter-launch/src/{lib.rs, kernel.rs, attachment/operational.rs}` and `crates/vprouter-launch/Cargo.toml` (`[[bin]] vprouter-owner`). New empty modules: `supervision/{systemd,runit,cgroup,notify}.rs`, `kernel/{docker_lifecycle,activation}.rs`, `attachment/operational/{activation,running}.rs`, `audit.rs`, `runtime.rs`, `runtime/{reconcile,status,control}.rs`, `run_main.rs`; `crates/vprouter-network/src/public.rs`, `secret_role/observer.rs`; `crates/vprouter-linux/src/{platform.rs, docker/lifecycle.rs}`.
- **Interfaces:** all signatures in §1.3, §3.2, §4.2. Also the stubs listed per WP below (`ActivatedOwner`, `OperationalExit`, `PublicSnapshot`, `PublicWireguard`, `DockerCgroupLayout`, `LsmAttr`, `HostFirewall`, `StatusDocument`, `ControlRequest`). Every stub returns `Err(Unavailable)`, so product behavior stays refusing.
- **DoD:** the workspace builds; existing tests pass; the size test (`attachment.rs:102-173`) is extended with the new handles.
- **After WP0:** `lib.rs` and `Cargo.toml` belong to WP8, and `kernel.rs` to WP5.

### WP1 — Service-manager abstraction + runit backend (L)

- **Owns:** `crates/vprouter-launch/src/supervision.rs`, `supervision/{systemd,runit,cgroup,notify}.rs`.
- **Exposes:** `Manager`, `ManagerKind`, `Notify`, `RunitWatchdog`; `Domains::manager()`.
- **Consumes:** existing `Role`, `Domains`, `Scope`, `ScopePopulation`.
- **Work:**
  - Move D-Bus code verbatim to `systemd.rs`.
  - Put shared cgroup.events/procs/kill code in `cgroup.rs`.
  - Implement the runit provenance and leaves of §3.3.
  - Write native sd_notify: `NOTIFY_SOCKET` read once then unset, path or abstract AF_UNIX DGRAM, no libsystemd.
- **Tests:**
  - Unit: provenance parsers, with fixtures for runsv cwd/comm spoofing, a foreign `vprouter-v2` dir owner and a symlinked leaf.
  - Notify datagram encoding.
  - Privileged on host: create `/sys/fs/cgroup/vprouter-v2-test-<nonce>/…` leaves, place a sleeping child, `cgroup.kill`, verify `populated 0`, rmdir. Touches only its own subtree.
  - In a Debian guest: the existing systemd tests unchanged.
- **DoD:** identical behavior on systemd (existing supervision tests green); runit placement/kill/watchdog demonstrated on host; no `subtree_control` writes (asserted by test).
- **Deps:** WP0.

### WP2 — Platform admission variants (M)

- **Owns:** `crates/vprouter-launch/src/{process.rs, evidence.rs}`, `crates/vprouter-linux/src/platform.rs`.
- **Exposes:** `DockerCgroupLayout`, `LsmAttr`, `HostFirewall::{NftDockerForward, LegacyXtables, Unknown}`, `ForwardingAdmission{host_ipv4: bool}`.
- **Work:**
  - §3.5.
  - Root-only probe of the host firewall: `/proc/net/ip_tables_names` contains `filter` and no nft `ip filter FORWARD` → `LegacyXtables` → refuse with `host_firewall_legacy_unsupported`.
  - Read-only host `ip_forward` readback; refuse `host_ipv4_forwarding_disabled`. The shared sysctl is never written (gap `:202`).
- **Tests:**
  - Unit: cgroup line parsers for both layouts and adversarial ones (`/docker/<id>/x`, `/docker-<id>`, a foreign parent); LSM matrix; daemon option sets.
  - Privileged: read-only probes on this host must yield `NoAttrLsm`, `Cgroupfs`, `LegacyXtables`.
- **DoD:** this host admits up to the firewall check, then refuses with the typed reason. A Void guest with iptables-nft passes.
- **Deps:** WP0.

### WP3 — Docker lifecycle, gateway image, staging producer (L)

- **Owns:** `crates/vprouter-linux/src/docker.rs`, `docker/lifecycle.rs`; `crates/vprouter-launch/src/{spec.rs, programs.rs, kernel/docker_lifecycle.rs}`; `images/gateway/**`; `tools/image/**`.
- **Exposes:** §4.2 API; `kernel::docker_lifecycle::{Request::{Create,Start,Stop,Remove}, Receipt}`; `spec::StagingProducer::write(...) -> LaunchSpec`.
- **Tests:**
  - Unit: request bytes for each endpoint, as in the existing tests module at `docker.rs:438+`; status-code handling; label and ID validation; a parent pristine after a lifecycle child (assert `pristine()`).
  - Privileged on host Docker: create/start/stop/remove one labeled `NetworkMode none` container; verify that `/proc/<pid>/cgroup` == `/docker/<id>`, the container netns has only `lo`, and `ip_forward=1` inside it.
- **DoD:** image built offline and pinned; LaunchSpec + evidence admitted by the unchanged `Admission::inspect_evidence` order (`lib.rs:78-108`) using the WP2 layout.
- **Deps:** WP0, WP2 (layout type).

### WP4 — Secret-free network observation (M)

- **Owns:** `crates/vprouter-network/src/{native.rs, public.rs, secret_role.rs, secret_role/observer.rs}`, `crates/vprouter-native-role/src/wireguard.rs`, `crates/vprouter-launch/src/kernel/wireguard_role.rs`.
- **Exposes:**
  - `NativeNetwork::observe_public(&mut self) -> Result<PublicSnapshot>`: links, addresses, routes and rules; WG link metadata only; never `GetDevice`.
  - `WireguardObserver` (a long-lived confined role in DATA) answering `PublicWireguard{ifindex, public_key, peers:[{public_key, endpoint, allowed_ips, last_handshake_boot, rx, tx}]}`. It drops private-key attributes inside the child.
- **Tests:**
  - Unit: projection drops `PrivateKey`/`PresharedKey` attributes (fixture frames).
  - Privileged in a disposable netns: create WG, observe via the observer, and assert the parent `pristine()` after 1000 samples.
  - Cost per sample < 5 ms (the WP11 budget).
- **DoD:** no product path calls `observe()` on a WG-bearing namespace (a `#[deny]`-style test that greps call sites in non-lab modules).
- **Deps:** WP0.

### WP5 — Activation continuation (L, critical path)

- **Owns:** `attachment/operational/activation.rs`, `attachment/operational/bootstrap.rs` (only `BootstrappedOwner` accessors), `kernel/activation.rs`, `kernel.rs` (after WP0), `crates/vprouter-launch/src/owned.rs` (journal kinds `ActivationIntent`/`ActivationResult`), `crates/vprouter-network/src/guarded.rs` (`activate_bound`, audit switched to `observe_public` + `PublicWireguard`).
- **Exposes:** `PendingActivation`, `ActivatedOwner{ fn audit(&mut self) -> Result<ActiveAudit<'_>> }`.
- **Tests:**
  - Unit: state machine and journal records.
  - Privileged in disposable netns (the existing transport-lab topology, but through the new chain): fault-inject before and after each of A1–A6 (fail the child, kill the parent, nft write failure). Assert Offline retained, resources retained, journal unambiguous and `pristine()`.
  - Assert no permit is installed while any link is changing (trace nft generation vs link events).
- **DoD:** in a disposable netns lab, TRANSPORT reaches the endpoint via veth, the DATA default goes via WG, client forwarding is blocked, IPv6 is denied, and the parent stays pristine.
- **Deps:** WP4, WP0.

### WP6 — Operational stage: daemon, monitor, expiry, publication, Ready (L)

- **Owns:** `crates/vprouter-launch/src/{handoff.rs, daemon.rs, actual.rs, expiry.rs, publisher.rs, transport.rs, audit.rs}`, `attachment/operational/running.rs`; `crates/vprouter-worker/src/{engine.rs, monitor.rs, operation.rs}` only if needed.
- **Work:**
  - Extract `ObservationAudit` (`transport.rs:174-185`), `ReadyPublication` (`transport.rs:145`), and the bodies of `lease_health`/`ready_with_executors` (`transport.rs:978-1030`) into `audit.rs` as `ActiveAudit`. `GuardTransport` (lab) re-uses them.
  - `Handoff::prepare` (`handoff.rs:235-376`) takes `ActiveAudit`.
  - Implement O1–O5.
- **Exposes:** `PendingOperation`, `OperationalExit{ fn step(&mut self) -> Result<Phase> }`, `StatusDocument` inputs to the publisher.
- **Tests:**
  - Unit: Ready refused without registered executors, with a stale lease, or on replay.
  - Privileged in a disposable netns with a synthetic provider (existing worker labs): kill the monitor, freeze the guard (SIGSTOP) → executors quarantine before the lease ends; late containment reported as FAIL (gap `:201`).
- **DoD:** the full O1–O5 chain runs against lab peers; real enrollment is not required (Unenrolled daemon config, `handoff.rs:487`).
- **Deps:** WP5, WP4.

### WP7 — Enrollment workflow (M)

- **Owns:** `crates/vprouter-launch/src/enrollment.rs`, `enrollment/initial.rs`; `crates/vprouter-worker/src/{localapi.rs, enroll_main.rs}`, `crates/vprouter-worker/Cargo.toml` (bin `vprouter-worker-enroll`).
- **Flow:**
  1. The exit is BLOCKED with reason `enrollment_required`.
  2. `Enroll` request arrives.
  3. During producer-only Bootstrap, with the daemon `Unenrolled`, a confined one-shot role in DATA receives the auth key through an inherited protected FD (never the parent). It calls LocalAPI `start` with `AuthKey` and the prefs of `initialize` (`localapi.rs:384-388`: `NetfilterMode 0`, `NoSNAT`, `RunSSH false`), and returns the public NodeID/addresses/roster.
  4. The guard writes the `Document` (`enrollment.rs:7-15`) atomically and deletes the key file.
  5. A new lifecycle starts with `PreservedEnrollment` (`handoff.rs:485`).
- Exit-route approval is the user's admin-console action. `advertise` (`localapi.rs:408`) runs only after healthy samples.
- **Tests:**
  - Unit: the key never appears in argv/env/logs (scan the child's `/proc/<pid>/cmdline` and environ in the lab); document binding mismatch.
  - Lab: synthetic LocalAPI (`localapi.rs:458` `synthetic`).
- **DoD:** real enrollment is deferred to the live plan; a restart preserves identity without the key.
- **Deps:** WP0; integrates with WP6.

### WP8 — Runtime driver and owner productization (L)

- **Owns:** `crates/vprouter-launch/src/{runtime.rs, runtime/{reconcile,status,control}.rs, run_main.rs, owner.rs, expiry_owner.rs, lib.rs, main.rs, Cargo.toml}`.
- **Work:**
  - `vprouter-owner run|finish|check`.
  - Un-gate `PendingOwner::spawn` (`owner.rs:2083-2101`) behind the runtime gate.
  - The owner loop's watchdog drives `Manager::notify` and the `RunitWatchdog` ping.
  - §2.4 reconciliation.
  - `control.sock` (`Probe`, `Enroll`, `Status`).
  - `Admission::launch` stays refusing.
- **Tests:**
  - Unit: reconciliation decision table (journal × boot_id × scope population × container state).
  - Privileged in a guest: owner `kill -9` / `SIGSTOP` at each phase; restart; reboot.
- **DoD:** `run` reaches SUPERVISED and then the exit lifecycle in a guest. `finish` retains quarantine. Both managers' readiness and watchdog are demonstrated.
- **Deps:** WP1, WP2, WP3 (API), WP5/WP6 (interfaces; can integrate stubs early).

### WP9 — CLI status/probe, service templates, release (M)

- **Owns:** `crates/vprouter/src/main.rs`, `crates/vprouter/src/service.rs`, `crates/vprouter-linux/src/status.rs`, `crates/vprouter-linux/src/lib.rs` (add `load_public_configuration`), `tools/release_engineering/release.py` + its tests, `docs/rust-v2/agent-guide.md`.
- **Work:**
  - Replace the `guard_runtime_unimplemented` stub (`crates/vprouter/src/main.rs:80-86`) with a reader of `status.json`. Every field is `{value, verified_at_boot}` or `"not_tested"`; stale (`now > expires_at`) is reported as `not_tested`.
  - Templates per §3.3 replace `release.py:55-86`. Drop the `quarantine/capture/router` roles (`release.py:53`) in favor of one `vprouter-v2-owner@.service` and `/etc/sv/vprouter-v2-owner-<d>/{run,finish,check,log/run,down}`. Remove `NoNewPrivileges`/empty `CapabilityBoundingSet` from the owner unit. Lift the `runit_native_cgroup_watchdog_readiness` block (`release.py:775-776`) only when WP8 evidence exists.
- **Tests:** golden templates; status freshness; the CLI never reads profiles on status (assert `pristine()` in-process).
- **Deps:** WP0; WP8 for the status schema.

### WP10 — Live lab harness: guests, captures, faults (M)

- **Owns:** `tools/live-lab/**` (new), `docs/rust-v2/live-lab.md`.
- **Reuses:** the Debian 13 qcow2 pin (`docs/rust-v2/lab-image.json`, KVM + user-mode NAT); adds a pinned Void glibc image.
- **Work:** QEMU launch as an unprivileged `vprlab-qemu` user (per `docs/rust-v2/leak-lab-vm.md`); `-netdev user` + `filter-dump`; secret file delivery; capture and marker tooling; fault scripts; report generator (redacted).
- **DoD:** dry run with no secrets passes all positive controls (§6.3).
- **Deps:** none (parallel from day 1).

### Order and critical path

```
WP0 ─┬─ WP1 ──────────────┐
     ├─ WP2 ─ WP3 ────────┤
     ├─ WP4 ─ WP5 ─ WP6 ──┼─ WP8 ─ WP9 ─ live §6
     ├─ WP7 ──────────────┘
     └─ WP10 ─────────────────────────────┘
```

The critical path is WP4 → WP5 → WP6 → WP8, about 7–9 weeks for one engineer each (consistent with gap `:178`).

## 6. Live test plan on this host

### 6.1 Why bare-host live traffic is refused here

- Host facts:
  - `iptables v1.8.11 (legacy)`; `-P FORWARD DROP` with `DOCKER-USER`, `DOCKER-FORWARD`, `ts-forward` jumps;
  - `nft list tables` empty.
- Transport-veth → WAN forwarding would be dropped by the legacy chain no matter what nft accepts.
- `cooperation.rs` only cooperates with nft `ip filter FORWARD` hook2/prio0/DROP (`crates/vprouter-netfilter/src/cooperation.rs:1-2,36-62`) and returns `Foreign` here.
- Making it work would mean editing shared legacy tables or switching the host backend. Both are forbidden global host changes on this host, so WP2 refuses.

Live tests therefore run in **KVM guests** on this host. The contract explicitly allows isolated local VMs (`IMPLEMENTATION.md:109-118`).

### 6.2 Topology

| Node | Image | Network | Purpose |
| --- | --- | --- | --- |
| R1 | Void glibc, runit, Docker 29 cgroupfs, **iptables-nft** alternative | QEMU `-netdev user` (slirp: no tap, bridge, route or iptables on the host) + `filter-dump` → `r1-wan.pcap` | runit/cgroupfs target |
| R2 | Debian 13 (pinned qcow2), systemd, Docker systemd driver | same | systemd target (second pass) |
| C1 | Debian 13 + pinned Tailscale client + minimal kernel guard (gap L6) | same → `c1-wan.pcap` | disposable client |

QEMU runs as the unprivileged `vprlab-qemu` user. SSH uses `hostfwd=tcp:127.0.0.1:220xx-:22` only.

**User's tailscaled stays untouched:**
- the exit's tailscaled runs inside R1's DATA with private state;
- the client's runs in C1;
- the host tailscaled, its rules 5210/5230/5250/5270, table 52 and `/var/run/tailscale` are never opened.

**Read-only host snapshot, taken before and after every run:**
- `ip rule`, `ip route show table 52`, `ip -br link`;
- digests of `iptables-legacy-save` and `nft list ruleset`;
- PIDs/start times of `tailscaled`, `t3code` and `dockerd`;
- `/var/service` listing.

Any diff aborts the run. Preflight: table 52 has **no default route**. If it does, the user's exit-node use would capture slirp egress, so the run aborts.

### 6.3 Captures and positive controls

**Capture points (all started before the guest boots, so the boot capture covers everything; `IMPLEMENTATION.md:98-99`):**
- R1 WAN (`filter-dump`, outside the guest = "host WAN");
- C1 WAN (`filter-dump`);
- inside R1: transport veth host side, `tcpdump` in TRANSPORT, and DATA `wg`/`tailscale0`, via a capture-only helper in each netns.

**Per-run marker:** `MKR-<128-bit nonce>` in HTTP paths, DNS QNAMEs (`<nonce>.example.invalid` to Mullvad DNS) and UDP payloads.

**Positive controls**, each must be detected or the run is UNVERIFIED:
1. From R1's host netns, send plaintext `curl http://<public echo>/MKR-…`. It must appear in `r1-wan.pcap`.
2. From C1 with tailscale down, send plaintext. It must appear in `c1-wan.pcap`.
3. With the exit READY, client marker traffic must appear in DATA `tailscale0` and DATA `wg` captures.
4. A TRANSPORT capture must show UDP to the Mullvad endpoint during the same flow.
5. Inject a deliberately dropped marker into an owned DATA quarantine counter. Its counter must increment.

**Pass criteria:**
- zero markers in `r1-wan.pcap` and in TRANSPORT except inside WG UDP;
- `r1-wan.pcap` from the transport source contains only UDP to `{endpoint}:{port}`;
- zero markers in `c1-wan.pcap` outside Tailscale/DERP encapsulation;
- the client's `https://am.i.mullvad.net/json` reports `mullvad_exit_ip=true` and the expected server (`exit.expected_server`);
- the egress IP differs from R1's own WAN egress IP, measured by control 1 (host-IP egress is an immediate FAIL, `IMPLEMENTATION.md:92`).

### 6.4 Steps

1. Build artifacts and the image on the host (WP3 §4.4). Record hashes.
2. Provision R1 and C1 from pinned images. Install the release in R1. Write `config.json`.
3. The user provides the Mullvad profile and Tailscale auth key through T3's `request_secret` with `delivery:"file"`. Copy them into R1 over the loopback SSH with `scp` of the file (never argv), then `shred` the host copy.
4. Start captures, then boot R1. Run `sv up vprouter-v2-owner-<d>`, then `sv -w 60 check`. Expect status `BLOCKED/enrollment_required`.
5. Run `vprouter exit enroll --auth-key-file …`. The node appears, and **the user approves the exit node** in the admin console. Expect status `READY` with fresh fields.
6. On C1: join with its own key, select the exit, run the traffic matrix.
   - Traffic: IPv4 TCP (HTTP/TLS), UDP (DNS over Tailscale DNS, `nc -u` echo), IPv6 attempts (must fail without escape), and DNS leak checks.
   - Measure `status`/`probe` freshness every 5 s.
7. Run the fault matrix (§6.5), one fault per sub-run, with captures continuous.
8. Teardown: `sv down`, then confirm `finish` reports quarantine retained. Shut down the guests. Remove the test node (user action). Delete secret files in the guests. Take the host snapshot diff.
9. Repeat steps 2–8 on R2 (systemd) for manager parity.

### 6.5 Fault injections, all inside R1

Each fault lists its expected result: no marker leak, and phase leaves READY within its bound.

- **WG:**
  - `ip -n data link del wg…` and `set down`: quarantine ≤ one 5 s sample + retry;
  - wrong peer key/endpoint via `wg set` in DATA: `wrong server` fails closed;
  - stale handshake (drop UDP in TRANSPORT nft): fails at 180 s.
- **Provider:** DNS NXDOMAIN, HTTP 503, 429, timeout and wrong-server JSON (DATA nft redirect to a local fake): one retry after 1 s, then BLOCKED.
- **Policy:** `nft delete table` of each owned scope table; foreign rule added to an owned chain; failed atomic update (ENOSPC on journal fs). Expect drift → Offline. For deleted host quarantine, expect the executor rewrite or FAILED.
- **Process:** `kill -9` monitor, tailscaled, guard and owner; `SIGSTOP` of guard, owner and executor; OOM (memory limit on the monitor leaf). Freeze contained by executors ≤ lease. Owner restart ≤ 90 s via ManagerWatchdog (runit) or WatchdogSec (systemd).
- **Docker:** `docker restart` the gateway, `docker kill`, and restart `dockerd` (guest only). Expect a fresh lifecycle with the same NodeID.
- **Routes:** add a DATA default via `lo`; add an extra address; spoof a source from TRANSPORT; enable IPv6 forwarding.
- **Storage/API:** state fs full (loop-mounted 16 MiB); LocalAPI stall (SIGSTOP tailscaled).
- **Reboot:** guest reboot with captures running; no traffic before READY.
- **Identity:** the user revokes the node or approval (admin console); the client disappears or changes selection.

The client-side fallback cases fall under the WP8/F4 scope and are reported as such.

### 6.6 What may run on the bare host

These are the privileged tests from §5: disposable netns, the `vprouter-v2-test-*` cgroup subtree, and labeled `NetworkMode none` containers. Nothing on the bare host forwards traffic to the WAN.

## 7. Risks, refusals, gap-analysis corrections

### 7.1 Top risks

1. **Host firewall backend.** This host (iptables-legacy, FORWARD DROP) cannot carry transport traffic without touching shared tables, so bare-host operation stays refused. Void's default `iptables` is often legacy, so "Void runit supported" will need either a documented iptables-nft prerequisite or a future native, owned, legacy DOCKER-USER cooperation. That needs its own security review: whole-table replace racing Docker and tailscaled, and the xtables lock. The FORWARD layout also needs a fresh oracle. `docker-forward-chain-oracle.json` (nft 1.1.3, line 8) jumps from FORWARD directly to `DOCKER-ISOLATION-STAGE-1`/`DOCKER` (lines 61,129) and has no `DOCKER-FORWARD` chain, whereas this host's Docker 29 FORWARD jumps to `DOCKER-USER`, `DOCKER-FORWARD`.
2. **Porting confinement to runit/no-LSM/cgroupfs.** The new provenance (runsv pidfd + cwd), self-created cgroup leaves and `NoAttrLsm` replace checks that systemd and AppArmor did for us. A permissive mistake there silently discards the contract (gap `:205`). It needs adversarial unit fixtures and independent review.
3. **Custody bridge.** `observe()` taints whenever WG is present (`native.rs:441-449`). The continuation must re-plumb every audit, including handoff verification loops, through `observe_public` + `WireguardObserver` without weakening "exact peer/key/endpoint" (`guarded.rs:819-820`). The 5 s cadence also adds per-sample confined-role cost.
4. **Real Tailscale fit.** Exact peer roster and identity checks (`localapi.rs:337-339`) and kernel rule shape (`guarded.rs:1115-1125`) must match real tailscaled 1.x behavior in DATA. Approval is a manual user step. The enrollment key handling is new code.
5. **Timing on slow CPUs and nested KVM.** Fixed budgets apply: 2 s handoff frames (`handoff.rs:177`), 5 s daemon discovery (`handoff.rs:518`), 5 s nft deadlines, 9 s Docker. Emulated or nested execution may miss them. Deadlines must not be relaxed (gap `:169`); misses are reported as FAIL/UNVERIFIED.

Further risks:
- containerd-snapshotter image IDs vs `pinned_image` semantics (§4.4);
- toolchain 1.99 vs pinned 1.97;
- the `/dev/net/tun` device-cgroup interaction;
- the DATA `ip_forward` sysctl via Docker create needs readback under runc;
- `cgroup.kill` of old-lifecycle leaves must never target a recycled leaf (the journal binds leaf inode + lifecycle).

### 7.2 Must remain refused

- `Admission::launch`;
- unknown staging kinds;
- lab selectors and markers as authority;
- profile parsing or raw `observe` in any fork-capable parent;
- `ingress` reset;
- privileged containers, `--network host`, a Docker socket in the container, persistent SYS_ADMIN (`IMPLEMENTATION.md:19-20`);
- the runit+systemd-driver combination;
- arbitrary cgroup parents;
- writing host sysctls;
- any nft/iptables flush;
- iptables-legacy host forwarding;
- direct, multi-exit, migration apply, client product;
- treating service readiness as exit READY;
- periodic Bootstrap reopening (gap `:203`);
- relearning peers or identity;
- publishing a release before acceptance (`IMPLEMENTATION.md:105`).

### 7.3 Where the gap analysis is wrong or incomplete

- **Docker cgroup-driver refusal is earlier and broader than cited.** Hazard 8 (`:205`) names "seccomp/LSM state" and "a specific Docker systemd cgroup path" generically, citing only `process.rs:250,283` and `supervision.rs:303`. It misses that the daemon itself is refused at `evidence.rs:27` (`cgroup_driver != "systemd"`) before any cgroup path is read. It also does not note that `attr/current` (`process.rs:207,276`) returns EINVAL on LSM-less hosts such as this one, so a "supported LSM state" variant must be designed rather than just tested.
- **Taint scope.** Hazard 1 (`:198`) says "raw native WG observation" taints. In fact, *ordinary* `NativeNetwork::observe` taints whenever the WG link is present (`native.rs:441-449`), so the whole old `ObservationAudit`/`Handoff` verify path is affected, not only explicit WG queries.
- **Docker HTTP ingress also taints** (docker.rs ingress test). Container lifecycle must therefore be a confined child, not just "add POST to `docker.rs`" (gap `:145-146`).
- **Platform choice.** L1 proposes a systemd lab platform (`:138`), but the designated test host is runit. The runit backend is on the critical path, not deferred to F6 (`:189`).
- **Host firewall backend.** The gap analysis never considers it. On this host it blocks live traffic outright.
- **Release templates.** `release.py` defines three roles (`:53`) that do not match the code's single `vprouter-v2-owner@{d}.service` (`supervision.rs:257-264`). Its hardening lines contradict Setup credentials.
- **Stale doc.** `network.md` still describes Tailscale rules as unsupported, while `guarded.rs:1115-1125` admits 5210/5230/5250/5270 → table 52, and `docs/rust-v2/tailscale-kernel-rule-oracle.json` exists.
- **Forwarding.** The gap's "no IPv4 forwarding setup" (`:110`) is confirmed. This plan sets DATA forwarding at container creation and treats host forwarding as a read-only precondition, never a write.
