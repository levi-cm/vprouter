# Service managers (systemd and runit)

The Rust v2 owner runs under exactly one service manager, selected on argv
(`--manager systemd|runit`, parsed by `ManagerKind::parse`) and confirmed
against `/proc/1/comm`. A mismatch is `UnsupportedPlatform`. There is no
autodetection fallback.

Code: `crates/vprouter-launch/src/supervision.rs` (the dispatch layer and
manager-neutral scope pins) and `supervision/{systemd,runit,cgroup,removal,notify}.rs`.

## Common model

| Concept | systemd | runit |
|---|---|---|
| Owner identity | `vprouter-v2-owner@<digest>.service`, `InvocationID` + `MainPID` read from PID1 over D-Bus | runsv for exactly `/etc/sv/vprouter-v2-owner-<digest>` (checked via /proc), plus a 128-bit invocation id minted by the owner |
| Owner cgroup | `system.slice/<owner unit>` | `vprouter-v2/<digest>/owner` |
| Role scopes | transient `vprouter-v2-<alloc>-<lc>-<role>.scope` under `system.slice` (StartTransientUnit with a PIDFD) | leaf `vprouter-v2/<digest>/<same unit name>`, created fresh (EEXIST refused) and the PID of the unreaped retained child written to it |
| Scope stop | `StopUnit(…, "fail")` | `cgroup.kill`, then a 2 s drain on `cgroup.events` |
| Scope removal | PID1 garbage-collects the stopped transient scope | `rmdir`, only after journal-terminal (`Manager::remove_scope`) |
| Readiness | `READY=1` over `NOTIFY_SOCKET` (native sender, no libsystemd) | `supervision.json` phase `supervised`, judged by `./check` |
| Liveness | `WATCHDOG=1`, `WatchdogSec=90` (`WATCHDOG_USEC` must be exactly 90000000) | `ManagerWatchdog` process: a 90 s `CLOCK_BOOTTIME` timerfd, then `cgroup.kill` of the owner leaf |

Readiness always means **supervised and contained**. It never means the exit
is READY. `Notification::Ready` requires a `SupervisedContained` proof. Only
`SupervisedContained::attest(domains, owner_domain)` mints one: it re-verifies
the owner domain and requires the removed-scope probe to have passed. The
caller attests only after guard/executor scopes and quarantine are verified:
`runtime::manager::attest_gate` refuses until steps 5 and 7 have read back,
then reads back every leaf of `leaves(kind)` with `supervision::verify_leaf`
(`/proc/<pid>/cgroup` membership plus the leaf's `cgroup.procs`) and
`verify_executor`, and only then calls `attest` and sends
`Notification::Ready`. The leaves are the same on both managers except that
runit adds the `ManagerWatchdog` leaf (`RunitPaths::watchdog_cgroup`):

| leaf | systemd | runit |
|---|---|---|
| owner domain (`OwnerDomain::verify`) | yes | yes |
| guard scope (`<scope_parent>/<unit(Guard)>`) | yes | yes |
| expiry host / transport / data scopes | yes | yes |
| ManagerWatchdog leaf | no (`WatchdogSec=` is PID 1's) | yes |

Both orders, and a missing or failing leaf on each, are unit-tested
(`step8_attests_only_after_read_back_and_every_leaf_on_both_managers`);
`READY=1` reaching a lab abstract `NOTIFY_SOCKET` only with its proof is
`step8_ready_reaches_a_lab_notify_socket_only_with_its_proof`.

Every scope check after placement is the same code for both managers: the
pinned `cgroup.events`/`cgroup.procs`/parent descriptors, the `/proc/self/fd`
target spelling, and the `RemovedOriginal` proof. Only the parent directory
differs (`Domains::scope_parent`).

## runit specifics

**Provenance** (`runit::provenance`). The checks are:

- `/proc/1/comm` is `runit`;
- the parent's comm is `runsv`;
- its exe is root-owned, not group/other-writable, and named `runsv`;
- all four of its UIDs are 0;
- its cwd is exactly the service directory;
- the grandparent's comm is `runsvdir`.

`getppid()` must be unchanged after the reads, since the parent's death would
reparent us. Each refusal is a `ProvenanceRefusal`.

**Subtree.** The layout is `/sys/fs/cgroup/vprouter-v2/<digest>/{owner,watchdog,<role scopes>}`.
No controller is ever enabled: `cgroup.rs` cannot name the subtree-control
file, and a unit test scans its source. A stale `owner`/`watchdog` leaf is
removed only if it is empty. A populated one (a survivor of an earlier
generation) is refused, never adopted.

**State directory.** `/run/vprouter-v2/<digest>/` is mode 0700 and root-owned.
It holds:

- `invocation` (0600);
- `supervision.json` (0600, written atomically via tmp + rename), with fields
  `{schema:1, manager:"runit", invocation, pid, boot_id, boot_seconds (CLOCK_BOOTTIME), phase: starting|supervised|stopping|stopped, status}`.

**`./check`** (`runit::check`) exits 0 only when all of these hold:

- the stamp's invocation equals the current `invocation` file;
- the boot id matches;
- the phase is `supervised`;
- `0 ≤ now − boot_seconds < 45 s` (the contract's heartbeat bound and
  `STALENESS_SECONDS`);
- the stamped PID is still in the owner leaf.

Otherwise it returns a `CheckRefusal`. The owner should stamp or feed every
`FEED_INTERVAL` (15 s), which is a third of the 45 s bound.

**`./finish <code> <status>`** (`runit::parse_finish_args`, `runit::finish`)
works in this order:

1. It stamps `stopped`.
2. It kills, drains and removes the `owner` and `watchdog` leaves **only**.
   Role scopes belong to the journal. Only the next owner's recovery stops or
   removes them, so a guard keeps holding its fail-closed state across an
   owner restart.
3. It returns a 5 s backoff after an abnormal exit.
4. It exits nonzero when cleanup was not verified.

**ManagerWatchdog** (`runit::feed_pair` in the owner; `ManagerWatchdog::{enter_leaf,adopt,run}` in the spawned watchdog, which receives the feed socket as stdin and pidfd-opens its parent, the owner; `runit::arm` for the in-process form)
runs as a separate process in the `watchdog` leaf. It holds:

- the owner leaf's `cgroup.kill`, opened at arm time;
- the owner pidfd;
- a SEQPACKET feed socket, carrying `VPRWDOG1` + a strictly increasing u64
  sequence.

Expiry (90 s with no valid feed), a protocol violation or a hang-up writes
`cgroup.kill`. If the owner exits, the watchdog just returns and runsv owns
the restart. The period is a constant, and only a `cfg(test)` constructor can
shorten it.

## Removed-scope contract: a behavioural probe

`removed_scope_contract()` used to be an osrelease allowlist. That refused
this 6.18 host and current Debian and Arch kernels. It is now the cached
outcome of `removal::probe`, which `Manager::probe_removal` runs once in the
owner before any fork. The probe:

1. creates `<subtree>/.removal-probe-<random>`;
2. pins its parent, events and procs descriptors;
3. proves live-empty;
4. forks a holder, places it, and proves `populated 1` with exactly its PID and
   membership;
5. releases and reaps the holder, then proves the drain to live-empty;
6. calls `rmdir`;
7. runs **the same `offline_original` function** that
   `Scope::population` uses: an ENODEV pair, ` (deleted)` targets, name
   absence, and a second ENODEV pair.

Any deviation is a typed `RemovalRefusal`, and the probe leaf is cleaned up on
every path. An unprobed or failed process keeps refusing `RemovedOriginal`
(fail closed). Under systemd the probe runs in `vprouter-v2/<digest>` too, so
the owner unit must allow cgroupfs writes there (no `ProtectControlGroups=`).

## Test coverage

- Unit tests cover every typed refusal (`ProvenanceRefusal`, `CheckRefusal`,
  `RemovalRefusal`, finish arguments, feed protocol, notify env/encoding).
- Privileged tests run only under `/sys/fs/cgroup/vprouter-v2-test-<nonce>/`
  and one throwaway runit service `/etc/sv/vprouter-v2-test-<nonce>`.
- **NOT_TESTED:** live systemd (transient scopes, `READY=1`/`WATCHDOG=1`
  against a real PID1, and the probe under the owner unit). WP-J R2 covers
  these. Step 8 over a real product guard and executors on either manager
  is NOT exercised: the product fork does not exist yet
  (`owner-runtime.md`, step 7).
