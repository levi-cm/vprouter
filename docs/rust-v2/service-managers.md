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

## Manager start, stop and admission refusal

The generated unit and runit scripts use the budgets below. Times are in seconds.
The Rust deadlines govern individual operations. The packaging reserves one
feed interval for dispatch, local I/O and publication. A blocked filesystem,
kernel reap or unscheduled process has no proven wall-clock bound.

| Operation | Calculation from the Rust start/stop paths | Manager setting |
|---|---|---|
| First start | systemd calls in detect, capture and invocation: 3 × 2 (`supervision/systemd.rs::manager`), removal-probe `cgroup::DRAIN` 2, first `admission::BOUND` 10, `manager::READINESS_BOUND` 60, dispatch allowance 15 | `TimeoutStartSec=93`; runit client `sv -w 93 start <service>` |
| Inside readiness | `quarantine::BOUND` 10 + `container::WORST_CASE` 35.5 = 45.5. Two inspections at 3.5 and three zero-grace verbs at 9.5 include the failed-start cleanup. Steps that follow have at most 14.5 on this accounting. | Counted once within 60. The clock starts at the admitted verdict. |
| Liveness | `runtime/watchdog.rs` and `supervision/runit.rs` agree on feed 15, heartbeat freshness <45 and watchdog 90. | `WatchdogSec=90` after READY; runit's independent ManagerWatchdog is armed at startup. |
| Guard stop (provisional) | On bf185f3, `STOP_VERB_BUDGET` = 16 and `CONTAINER_STOP` = 28. The review found 9 s for DaemonStop versus its declared 7, and about 15 s for pre-O1 Offline versus its declared 3. Packaging reserves 44 + 2 + 12 = 58. | The declared 44 s and the 45 s heartbeat contract do not bound those paths. W5-B owns the corrected guard total and its proof. |
| Owner stop (provisional) | Reserve an in-flight start turn 60, stop acknowledgement 15, guard 58, executor `finish_terminal` wait 15, fallback Docker stop 28 and 15 for local work including journal/notify. | `TimeoutStopSec=191`. PID 1 times its post-stop verifier separately. Replace the provisional owner arithmetic with W5-F's stop-path total on integration. |
| runit finish (provisional) | Two leaf drains (2 × 2) + quarantine Verify 10 + abnormal restart delay 5 + dispatch 15 = 34. | `./finish` passes both runsv arguments through `timeout --foreground -k 1 34`. On this base the verifier only drains and verifies. Recheck this bound against W5-F’s finish path. |
| runit stop client | Owner 191 + finish 34 + kill grace 1 + client polling margin 1. | `sv -w 227 stop <service>`. Timeout returns a nonzero client status. |

**An admission refusal leaves protected consumers waiting.** The owner
publishes the host reason in `status.json` and re-probes with a 5–60 s backoff.
Only step 8's attestation can send READY or produce a passing runit stamp.

- **systemd** gives each invocation a finite start job. A persistent refusal
  times out at 93 s, followed by the ordinary stop verifier and a 5 s restart
  delay. Three failed starts exhaust the limit. The 1450 s interval covers
  three complete attempts including TERM, the bounded status query and
  ExecStopPost. The unit logs PID 1's last `StatusText` before the finish
  verifier writes the terminal document. After correcting the host, use
  `systemctl reset-failed <unit>` and start it. A dependent requiring and
  ordered after this unit fails its start job on timeout.
  Debian R2 retained `Result=timeout` when the fourth request hit the
  limit. The manager journal and `NRestarts=3` distinguish that final
  state from the earlier restarting invocations.
- **runit** keeps the owner and its independently fed watchdog up while the
  host is refused. `sv -w 93 start <service>` times out for the caller. A
  later successful probe can advance the same invocation. Boot consumers
  must test the command's exit code before launching. A plain `sv up`
  requests a start and provides no containment evidence. The native
  `./check` requires the same invocation and boot, a supervised stamp less
  than 45 s old, and a live owner in its leaf.

Neither template enables the service at installation. Extending every refused
probe forever would leave systemd jobs ordered behind a permanently unsuitable
host pending indefinitely. The packaging instead caps persistent refusals.
One extension **at first successful admission** is needed if a previously
refused host becomes suitable late in a systemd start window. See the
owner request in `deploy.md`. Healthy watchdog feeds alone carry no readiness
or start-extension authority.

The portable operator interface is `status.json` (including `invocation`)
and `control.sock`. The runit stamp also proves native leaf membership for
`./check`. PID 1 owns the systemd invocation and readiness transaction.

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
- In W5-C, R2's owner passed the removal probe in its real systemd unit.
  PID 1 reported the generated deadlines and retained the blocked status.
  R1's owner and independent watchdog occupied their native leaves. A held
  admission refusal outlived the 93 s readiness client in the same PID and
  invocation. The raw documents and commands are in [deploy.md](deploy.md).
- **NOT_TESTED on bf185f3.** Step 8, positive typed readiness and the guard
  and executor leaves on either manager, a live systemd READY and subsequent
  watchdog cycle, and native runit watchdog expiry after lost feeds. The R1
  check returned `Some(NotSupervised)`. The runit release remains blocked.
