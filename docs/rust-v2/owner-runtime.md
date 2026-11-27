# Owner runtime (`vprouter-owner`, WP-H, WP-L)

`vprouter-owner` is the per-deployment owner process. It runs under systemd
(`Type=notify`, `WatchdogSec=90`) or runit (`run` / `finish` / `check`
scripts). Its code lives in `crates/vprouter-launch/src/runtime/`, and the
binary entry is `src/run_main.rs`.

Status today: **every step after host admission is a typed seam**. The
product owner admits the host, then publishes `BLOCKED guard_unavailable`
(host quarantine has no product producer). It stays up, keeps the watchdog
fed, serves `control.sock`, and re-probes on a bounded backoff. It never sends
`READY=1` and never claims containment it has not read back.

WP-L wired the owner side of the owner/guard seam (`guard_link.rs`, frozen):
the product guard fork (`owner::PendingOwner::fork_product`), the owner's
guard slot (`runtime/guard.rs`), the `GuardProgress` → status mapping, the
enrollment hand-off, the guard stop step, the readiness bound, and the WP-A
runit `check`/`finish` verifiers. The guard slot stays **empty in product**:
`PendingOwner::fork` needs a `PlannedAttempt` and an owned `JournalServer`,
and the expiry executors need the attachment netns and policies. All of
these come from a running gateway container's `LaunchSpec`, so steps 5–7
remain typed `Unavailable` and the owner does not reach SUPERVISED.

## Invariants

- **Single-threaded and pristine.** `Threads == 1` and
  `secret_boundary::pristine()` are checked at entry
  (`runtime.rs::pristine_single_threaded`) and again before every fork
  (`child::fork`). No tokio runtime and no helper threads.
- **No configuration loader or profile parsing.** The owner never calls
  `vprouter_linux::load_configuration` and never parses a profile. It reads
  `/etc/vprouter/v2/config.json` through `storage::read(PublicFile)` and only
  validates its structure. It needs only the exit ids, modes and enabled
  flags, plus the deterministic allocation names.
- **No key material** in argv, the environment, logs or `status.json`. An
  enrollment descriptor received on `control.sock` is checked by `fstat`
  only (`verify_auth_key`). It is then handed to the WP-G seam or closed
  unread.
- **Fixed timing**, never relaxed: watchdog 90 s, guard heartbeat 45 s, feed
  every 15 s (`watchdog.rs`).
- **Host quarantine is retained** on every refusal, on BLOCKED and on stop.
  No path releases it.
- **Old processes are never adopted** (see the reconciliation table below).

## argv

```
vprouter-owner run    --manager systemd|runit --deployment <64 hex>
vprouter-owner check  --manager systemd|runit --deployment <64 hex>
vprouter-owner finish --manager runit --deployment <64 hex> "$1" "$2"
vprouter-owner finish --manager systemd --deployment <64 hex>
```

`<64 hex>` is `status_document::deployment_digest(deployment_id)`, and it
must match the configuration. The parser refuses, with exit 2 and a stable
code, any of the following: unknown, missing or duplicate options, non-UTF-8,
uppercase or short digests, and finish arguments on systemd or extra
arguments anywhere (`argv.rs`).

## File layout

```
/run/vprouter-v2/                       0755 root  (created by WP-A Runit::detect)
/run/vprouter-v2/<digest>/              0700 root  opened O_DIRECTORY|O_NOFOLLOW, held as a dirfd
    status.json                         0644 root  WP-I StatusDocument, atomic (.status.json.tmp O_EXCL|O_NOFOLLOW + fchmod + fsync + renameat + dir fsync)
    supervision.json                    WP-A runit stamp (runit only)
    invocation                          WP-A invocation id
    control.sock                        0600 root  SOCK_SEQPACKET, bound via /proc/self/fd/<dirfd>/control.sock

<exit.state_dir>/                       0700 root  host provisioning; never created by the owner
    allocation store                    vprouter_core::allocation::AllocationStore (flock'd)
    records/<member>.journal            0600 root  durable journal, read-only at replay

/var/lib/vprouter-v2/                   0755 root  created by the owner at staging (D1)
/var/lib/vprouter-v2/<digest>/          0700 root
    <exit>.staging.json                 0600 root  StagingEvidence record (written first; never parsed back)
    <exit>.launch.json                  0600 root  LaunchSpec the guard loads via GuardOwner::launch_spec()
```

Every access is relative to the directory fd. The directory is re-verified
(owner, mode, type) before each write, and a symlinked or widened directory
is refused (`dir.rs`). A stale `control.sock` is unlinked only if it is a
socket.

## Start order (`manager.rs::run`)

1. Load the configuration and check its digest against argv. Then
   `Manager::detect`, `install` and `probe_removal` (WP-A).
2. **runit only:** fork the watchdog child first
   (`ManagerWatchdog::enter_leaf` + `adopt` + `run`). It is bound to the
   owner's death, and the owner holds the feed end. If the watchdog child
   dies, the owner exits.
3. Owner capture (`OwnerDomain::capture`/`verify`).
4. Host admission in a **confined child** (`admission.rs`, `child.rs`). The
   child runs with `no_new_privs` and only `CAP_NET_ADMIN` in its sets. It is
   bounded to 10 s and killed at the bound. A death, panic or timeout is
   `Unknown` and maps to `unsupported_platform`. A refusal happens **before
   any host-netns write**: the owner publishes BLOCKED and re-probes with
   backoff from 5 s, doubling, capped at 60 s.
5. Allocation commit, then host quarantine install + readback
   (`ProductStart::quarantine`, `quarantine.rs`). The allocation is
   committed first because its generation is the quarantine marker: the
   store in the primary exit's `state_dir` is opened (never created); a
   stored record must equal the public configuration's derivation at its
   generation (else `ambiguous_resources`); an empty store commits
   generation 1. A confined `NetAdminOnly` child (bounded 10 s) then installs
   the endpoint-free `Policy::host_quarantine` tables of every exit and reads
   them back. Only `Matching` proceeds; `Foreign` is
   `ambiguous_resources`; `Drifted`/`Unknown`, an absent or unsafe records
   directory or a `direct` exit (refused by every v2 layer) is seam
   `HostQuarantine`.
6. Journal replay (`replay.rs`), then the pure reconciliation (below). Each
   exit's `<state_dir>/records/<member>.journal` is read read-only (root,
   0600, one link, regular, NOFOLLOW, bounded) and folded: any ambiguous
   member, or members from different boots, is `ambiguous_resources`; a live
   member dominates a terminal one. Recorded scopes are observed through
   their `cgroup.events`; the container input comes from the staged spec
   (`staging::container`). An absent records directory is "no journal".
6b. (D1, D6) Owner-side container create-or-start and staging
   (`runtime/container.rs`), for the primary exit only. `gateway_image`
   comes from the public configuration and must be `<name>@sha256:<hex>`
   (the guard binds `spec.image_ref == gateway_image`); its content ID is
   that same digest. Per outcome: `Fresh` verifies the image pin through the
   confined inspect child (`kernel/docker_inspect.rs`; a `vprouter-v2-local`
   reference also needs its pin record), then creates (`GatewayCreate`,
   fixed name `vprouter-v2-gw-<digest[..16]>-<exit>`) and starts;
   `RestartContainer` starts the staged container ID; `TerminalByReboot`
   restarts the staged container if there is one and otherwise starts fresh
   (P55 §5: the old generation is terminal; the stopped container is
   restarted and re-inspected, never adopted). The inspect child then yields
   running, the pid, `StartedAt`, the cgroup layout and the image ID; the
   parent pins the pid with a pidfd and reads `/proc/<pid>/stat` and
   `/proc/<pid>/cgroup` itself. `staging.rs` writes the minted pair under
   the allocation lock, loads it back and accepts it against the committed
   allocation; only then is the step `Ok`. A refusal before the create is a
   typed `Blocked` (`ImagePin` for every pin or image failure, else seam
   `Lifecycle`) with no Docker write. After the create the container is
   recorded in `<exit>.created.json` until it is staged. A failure after the
   start stops it at once (zero grace), and the next attempt stops and
   removes a recorded, unstaged container and then refuses. Bound: every
   child has its own deadline; the worst case is
   inspect + create + start + inspect + stop = 3.5 + 9.5 + 9.5 + 3.5 + 9.5
   = 35.5 s (`container::WORST_CASE`). Quarantine (10 s) plus 6b leaves
   14.5 s of `READINESS_BOUND` (60 s), and 15 + 10 + 35.5 < 90 s keeps the
   watchdog fed. No guard exists yet, so no guard heartbeat can be starved.
7. `PendingOwner::fork_product` guard + three expiry executors. The guard
   closure is exactly
   `|owner| guard_lifecycle::run(owner, owner, GuardStart::new(digest))`.
   The product `GuardInputs` are exactly `ProductGuardInputs{attempt}`
   (`GuardInputs::product`, `inventory.rs`): the empty descriptor set, so a
   stray descriptor is refused (D8: the guard's Bootstrap descriptors arrive
   later as guard requests). `ProductStart::executors` first reads the
   staged pair (D6, `ProductStart::staged`): nothing staged is seam
   `GuardExecutors`; a spec for another allocation or generation, or a spec
   without regular-file evidence beside it (torn pair), is
   `ambiguous_resources`. The guard it would fork is handed to the loop
   (`take_guard`) after `advance` settles, and the loop services it.
   *Seam `GuardExecutors`: `fork_product` needs a `PlannedAttempt` plus an
   owned `JournalServer`, and `owned.rs` plans an attempt only in
   `Phase::Bootstrap`, whose links and producer the guard binds after the
   fork (D8). So the step refuses typed after reading the pair; no guard or
   executors are faked.*
8. `attest_and_notify` (`manager.rs::attest_gate`), in this fixed order:
   1. steps 5 and 7 have read back (`ReadBack::complete`; each flag is
      cleared when its step is re-entered);
   2. every leaf of `leaves(kind)` verifies, read back from
      `/proc/<pid>/cgroup` and the leaf's `cgroup.procs`
      (`supervision::verify_leaf`): the owner domain, the guard scope
      (`Slot::verify_leaf`), the three expiry executor scopes
      (`ExternalOwner::verify_leaf` → `verify_executor`), and on runit the
      ManagerWatchdog leaf. systemd has five leaves, runit six;
   3. `SupervisedContained::attest`;
   4. `Notification::Ready(&proof)`: `READY=1` (systemd) or the runit
      `supervised` stamp.
   Any failure stops there and nothing is sent. A guard that is `Blocked`
   (for example at `Staging` or `enrollment_required`) is still a ready
   service: the document says SUPERVISED with the typed reason.
9. Lifecycle driver (`lifecycle.rs`): container create-or-start, then
   `StagingProducer`, bootstrap spine, `PendingActivation`, and finally the
   WP-F seam `lifecycle::activate`. Any `Unavailable` keeps the owner
   supervised but reports the typed reason (for example
   `activation_pending`). A lost quarantine readback is `Failed`.

The main loop ticks every 250 ms. Each tick does the following:
- checks for watchdog death;
- checks for TERM;
- runs the admission re-probe when due;
- runs `advance()`, which publishes and sends a `STATUS=` line on change;
- checks the readiness bound (below);
- services the guard slot, if any, and folds its progress into the
  published condition;
- serves up to 4 pending `control.sock` connections;
- feeds the watchdog on its cadence.

### Readiness bound

Once admission says `Admitted`, the owner must reach SUPERVISED within
`READINESS_BOUND` = 60 s (`manager.rs`), or it exits 1 so the manager restarts
it. The bound is shorter than the 90 s watchdog, so a stuck start is the
owner's own non-zero exit, never a hang or a watchdog kill. An admission
refusal is not a start attempt: the owner stays BLOCKED with the host reason
and re-probes. Time-to-SUPERVISED is measured from admission
(`Readiness::admitted_at`). No product run reaches SUPERVISED yet (step 7's
seam), so there is no measurement; the bound itself is unchanged. The labs
ran at a host load average of about 19–20 (4 cores).

### Guard slot (`guard.rs`, `owner.rs`)

The owner drives its guard through `guard::Slot`, one nonblocking service
turn per tick. The product implementation `guard::Forked` wraps the released
`owner::ExternalOwner` and its `JournalServer`. The guard's side of the frozen
link is `impl OwnerLink for GuardOwner` over the gate channel:
- `report(progress)` is one acknowledged exchange (`Operation::Report`);
- `next_request()` is one `Operation::Take`, answered with nothing, `Stop`,
  or `Enroll{exit}` plus exactly one descriptor (SCM_RIGHTS);
- the owner queues at most 4 requests (`MAX_GUARD_REQUESTS`).

`GuardProgress` maps onto the document by `status::guard_condition`:

| guard progress           | attested | condition                         |
|--------------------------|----------|-----------------------------------|
| `Failed`                 | *        | FAILED `guard_unavailable`        |
| `Running{Stopping}`      | *        | STOPPING                          |
| `Running{..}`            | yes      | SUPERVISED                        |
| `Running{..}`            | no       | STARTING                          |
| `Blocked{reason}`        | yes      | SUPERVISED, BLOCKED `reason`      |
| `Blocked{reason}`        | no       | BLOCKED `reason`                  |

Reader-side codes, `exit_disabled` and `stopping` are narrowed to
`guard_unavailable`. A `Failed` report, guard death, missed heartbeat or
channel loss is terminal: the expiry executors fire and the owner publishes
FAILED (P55 §2.4).

Step 8 asks the slot for the guard-side leaves (`Slot::verify_leaf`): the
guard scope and each expiry executor scope. A terminal owner or a missing
executor refuses, so a dead guard can never be attested.

What happens next is D3 (`guard::classify`, then `manager::after_terminal`):

| guard end                                   | next                                                      |
|---------------------------------------------|-----------------------------------------------------------|
| any, after an owner Stop                    | the stop sequence                                         |
| reaped exit 0, no `Failed` report (e.g. D2) | terminalize, fresh host audit, new lifecycle **now**      |
| `Failed`, nonzero exit, signal, lost link   | terminalize, guard-death path, new lifecycle after backoff |

Terminalize is `finish_terminal` (bounded by `STOP_WAIT`). Only `Verified`
executors allow a new lifecycle (`AfterTerminal::NewLifecycle`, zero delay
for exit 0, the admission backoff otherwise); anything else is
`AfterTerminal::Unproven` and the owner exits 1. A lifecycle is never resumed: the next one starts at
admission with a fresh guard. No new `guard_link` variant was added.

### Watchdog gating (`watchdog.rs`)

- **systemd:** `WATCHDOG=1` is sent only when `WATCHDOG_USEC == 90000000`
  exactly, the owner loop made progress within the last 45 s, and the guard
  heartbeat is fresh (or the guard was never started). Any other
  `WATCHDOG_USEC` withholds feeding, so systemd kills a misconfigured unit
  instead of the owner relaxing its timing.
- **runit:** the owner feeds the watchdog child over its pipe every 15 s,
  with the same gating. The feeds are monotonic 16-byte frames, the WP-A
  wire format. `status.json` is re-published at every feed.

## Crash and reboot reconciliation

Step 6 reads the primary exit’s root-owned, single-link, mode-0600
`namespaces.json` under its private state directory after host quarantine
readback. Replay checks the allocation, primary/member names, owner epoch,
attempt scope names and terminal binding. It compares complete boot UUIDs
across exits. Two different previous boots are ambiguous.
An interrupted writer can leave `.owner-journal.pending` or
`.namespaces-<pid>` beside the committed journal. Either file blocks replay,
including when the first commit never reached rename. Replay leaves both
files in place and checks that the journal name still points to the opened
inode after inspecting the directory.

| Journal and observed resources | Decision |
|---|---|
| Torn, malformed, foreign, mixed boots, unreadable scope or unrecorded allocation scope | BLOCKED `ambiguous_resources` |
| No journal, quiet or absent scopes, no staged container | Fresh |
| No journal, quiet or absent scopes, complete owned stage | RestartContainer |
| Validated previous boot, no surviving scope population | TerminalByReboot |
| Previous boot with a populated scope | BLOCKED `ambiguous_resources` |
| Same boot, old scopes populated | WaitOldScopes |
| Old scopes still populated at the deadline without an authorized stop and verified drain | BLOCKED `ambiguous_resources` |
| Validated quiet same-boot history and no container | Fresh |
| Validated quiet same-boot history and a staged container | RestartContainer |

The first wait atomically records `CLOCK_BOOTTIME` and a digest of the boot
and sorted lifecycle scope names in the deployment’s private
`/run/vprouter-v2/<digest>/old-scopes-wait.json`. A poll returns to the
manager loop immediately. The loop services TERM, control requests and the
15 s watchdog feed, and schedules another probe after 5 s. It logs
`phase=starting reason=waiting_for_old_scopes`. The published status document
currently carries STARTING with no reason. The first poll at or beyond 90 s
refuses further waiting. The 60 s admitted-to-supervised limit still ends
an invocation. A manager restart on the same boot reads the original start
time. A failed admission, busy allocation lock or stopped manager can prevent
a poll from running at the deadline.

**Kill rule.** Live journals never authorize a kill. The writer persists
`BeginTerminal` before executor birth. A populated leaf can defer startup,
and a current-boot guard’s recorded device/inode must match the open cgroup
and its name at readback. Missing original placements, empty leaves without
an original identity and same-name replacements are ambiguous. A stop needs
verified terminal quarantine for all three scopes of the same generation,
a fresh kernel identity check for every target, and readback on the original
objects. The available replay type carries scope names and a boot ID.
Original-owner retirement also requires native reap proofs. Recovery
therefore issues no kill on this base. Histories that require the private
custody validator cannot authorize restart on the strength of a quiet scope
snapshot.

**Container handoff.** Step 6b receives Fresh, RestartContainer or
TerminalByReboot. A staged restart reads both protected files, checks the
current allocation and image pin, and inspects the exact ID, fixed name,
ownership labels and container configuration in a confined child. A running
init receives a zero-grace stop. Another inspect must prove it stopped.
Only a 204 Start can proceed. The final inspect must report a running init
in the expected cgroup with a different Docker StartedAt and different
kernel start ticks from both the old stage and any running pre-stop sample.
The owner rereads the persisted pair under the allocation lock and compares
both values to the ones it minted. A failed readback retains the created
record and attempts a bounded stop.

A create can commit before its ID reaches disk. After an uncertain create,
a confined GET by the deterministic name can recover an unstarted object's
full ID. The reader verifies the exact returned name, image, role, deployment,
exit, generation, Docker's zero StartedAt and static configuration. A name
collision with evidence of a prior start, or a failed inspection, retains
quarantine. A later attempt checks the recorded ID before
cleanup, and clears the leftover record only after a matching Docker 404.
The 35.5 s sum of Docker operation budgets includes Start, post-start
inspect and a possible abort. Synchronous storage and post-timeout reap
still need a measured enclosing deadline.
If a slow stop consumes that reservation, the next attempt resumes from the
stopped object. An executor holding the allocation lease can still prevent
step 5 from reaching replay.

### Fault matrix

`fault_matrix_lab` is a single-threaded `harness = false` target. Run it as
`sudo -n <fault_matrix_lab> --ignored < /dev/null` on the brief’s host. The
component runner forks a fresh network namespace per case, uses the product
quarantine child and records the time from signal injection through recovery
readback. Each case verifies worker reaps, anonymous netns disposal, the
test cgroup and runtime path removal, and the original host link inventory.

| Checkpoint and signal | Observed readback | Signal through resolution on the bare host |
|---|---|---:|
| After host quarantine, SIGKILL | New process reads the committed allocation, matching quarantine and Fresh | 99 ms |
| After replay, SIGKILL | Original and replacement both read Fresh. Malformed, truncated and foreign journals block with Matching quarantine | 179 ms |
| During WaitOldScopes, SIGKILL | New process reads the original deadline, live holder survives, voluntary drain reads empty, same-name replacement blocks | 93 ms |
| During WaitOldScopes, SIGKILL with the holder still live at 90 s | Persisted deadline expires, Blocked, holder remains live until lab release | 90,089 ms |
| During WaitOldScopes, TERM | Owner signal latch, matching quarantine, original holder still live until explicit lab release | 135 ms |
| Simulated reboot after SIGKILL | New process runs product replay on an offline journal with a lab-only historical boot ID, TerminalByReboot, original child reaped | 76 ms |

The wait fixture supplies a historical guard identity and compares it to a
real populated lab cgroup. The reboot fixture supplies historical namespace
identities. These component cases exercise the checkpoints independently of
product admission and service-manager startup. All six cleanup readbacks passed.
The host retained exactly `lo enp3s0 tailscale0 docker0`.

The Docker checkpoint cases use the protected staging writers and readers
under a private mount over `/var/lib`. Each worker confines the Docker
verbs and GETs, and the replacement reads the fixed staging paths. The lab
opens the allocation store for each disk operation and closes it before
the next Docker child. The daemon's nonce-labelled container survives the
worker's death until the replacement or the lab supervisor removes it.

### R1/R2 requests and NOT_TESTED

Run the service-managed cases on both admitted synthetic-Mullvad guests.
The manager must account for every descriptor it holds when 6b forks.
In this base `ProductStart::container` holds an open allocation store
across the call and `inventory::verify` requires every non-stdio fd to
have an exact registration. Scope the store to disk operations or register
its original descriptor through an owning API. The control listener,
runtime directory and manager-specific held fds also need registrations.
At a checkpoint, the guest supervisor must bind the deployment, lifecycle,
PID and start time before delivering a signal via pidfd. Record the signal,
old and new process identities, journal generation and completions, elapsed
time, host quarantine, and per-case process, cgroup, netns, container and
runtime-directory cleanup. Collect service status, watchdog traffic and WAN
capture throughout.

Run `fault_matrix_lab --ignored guest-running-restart < /dev/null` in a
gateway-capable guest. It stages a nonce-labelled gateway, places an
unconfigured WireGuard link in its pinned DATA namespace, kills the owner
component before a journal exists, and requires a replacement init on the
same ID with a new DATA namespace and no stale link. The separate
`data-before` and `data-after` commands below observe the operational WG
link in a W5-C deployment.

The existing `tools/live-lab/ll_faults.py::kill_process` selects by process
name. W5-C needs a guest fault action that signals this single pinned
process at the requested checkpoint.

- Kill the owner after quarantine, after replay, inside 6b and during the
  wait. For 6b, synchronize after the exact ID is recorded and before the
  staging pair is complete. Verify recovery of that ID.
- Kill the released guard after three registered executors. Require three
  timely, generation-bound terminal completions and a fresh lifecycle.
  Kill one executor separately. Require its absence to prevent authorization
  from an incomplete completion set.
- Send TERM to the service during the wait. Check STOPPING, actual exit and
  quarantine retention. Reboot a guest and verify its new boot ID, absence
  of old processes and WAN capture before readiness.
- For the same-boot DATA check, collect the positive control while the WG
  link exists. Pause the replacement after 6b and before the new WG link is
  created. The read-only lab commands below run as guest root in a private
  case directory. Each releases its DATA namespace descriptor on exit.

```sh
umask 077
"$lab" --ignored data-before "$digest" "$exit_id" < /dev/null > "$case_dir/data-before.json"
"$lab" --ignored data-after "$digest" "$exit_id" "$case_dir/data-before.json" < /dev/null
```

The DATA probe binds the staged ID, Docker labels, start time, PID and
`NetworkMode=none`. It enumerates public link kinds through a pinned DATA
namespace and rechecks the init. The second sample requires the same
container, a different init and namespace, and absence of the previously
observed WG link. Actual gateway restart, terminal recovery kill, executor
death, guest reboot, fresh guard admission, and these guest readbacks are
**NOT_TESTED** on the bare host.

## control.sock (`control.rs`)

The socket is root-only `SOCK_SEQPACKET` (`SO_PEERCRED` uid 0). It serves one
request per connection with a 1 s deadline, nonblocking, with no threads and
at most 4 connections per tick. Before reading any request bytes, the server
checks the peer and peeks the frame size (oversize is refused). After the
reply, at most 4 unread datagrams are discarded without decoding, so the peer
can still read the refusal.

| request                 | reply                                                                                   |
|-------------------------|-----------------------------------------------------------------------------------------|
| `Status`                | `Status{document}` (the last published document), else `StatusUnavailable`              |
| `Probe`                 | `Refused{ProbeUnavailable}` (`Stopping` after the latch)                                 |
| `Enroll{exit}` + 1 FD   | `UnknownExit` / `ExitDisabled` / `UnsafeAuthKey`; else, with a live guard, the FD is queued **unread** as `GuardRequest::Enroll` and crosses to the guard by SCM_RIGHTS (`pristine()` stays true). With no guard, or a guard that refuses, it goes to `control::enroll` / is closed unread → `Refused{EnrollmentUnavailable}` |
| non-root peer           | `PeerNotRoot` (nothing read)                                                             |
| bad protocol / garbage  | `UnsupportedProtocol` / `MalformedRequest`                                              |
| FD mismatch             | `MissingAuthKey` / `UnexpectedDescriptor`                                               |

## Stop sequence (`stop.rs`, on TERM)

1. Latch (`control.sock` answers `Stopping`).
2. Guard stop: `GuardRequest::Stop`, then a bounded wait
   (`guard::STOP_WAIT` = 15 s) for `Running{Stopping}` or guard exit. No
   guard: `not_started`. No acknowledgement within the bound: `failed`.
3. LocalAPI withdraw.
4. Three-scope Offline + readback.
5. Monitor stop.
6. `Executors::finish_terminal` (the guard slot's; `not_tested{executors}`
   because `ExternalOwner` keeps its executors private).
7. tailscaled stop.
8. Container stop. Guard-owned; when the guard stop was not verified (dead,
   wedged or never-forked guard) the owner stops the staged container
   itself with one bounded `docker_lifecycle` `Stop` (grace 6 s, the
   guard's). No staged spec: `not_tested{container}`.
9. Journal terminal.
10. `STOPPING=1` (runit: the Stopping stamp), then exit 0.

Host quarantine is retained. A step the lifecycle never reached is
`not_started`. A step without a product producer is `not_tested{seam}`. A
step that ran and failed is `failed`, which makes the owner exit 1. Later
steps still run after a failure.

`check` and `finish` are read-only verifiers:
- `check` (systemd) succeeds only for a fresh, supervised `status.json` of
  this boot and deployment. `check` (runit) calls WP-A
  `runit::check(RunitPaths::product(digest))`: exit 0 only if the current
  invocation stamped `supervised` less than 45 s ago and its owner still
  lives in the owner leaf. Any refusal is printed and exits 1.
- `finish` (runit) first runs WP-A `runit::finish` with the parsed runsv exit
  pair: it stamps `stopped`, kills, drains and removes the owner and watchdog
  leaves (never a role scope), and returns the restart delay. A malformed
  pair touches nothing.
- `finish` (both managers) reads the committed allocation (never commits)
  and runs the quarantine child in `Verify` mode: `Retained`,
  `NeverInstalled` (nothing committed) or `Unverified(readback)`, printed.
  It never removes a table. The veth and journal readers do not exist (seam
  `StopVerifier`), so it still rewrites the last document as
  `FAILED stop_quarantine_unverified`, sleeps the runit delay, and exits 1.

## Status reasons (frozen WP-I set; nothing invented)

| owner condition                                         | `StatusReason`                     |
|---------------------------------------------------------|------------------------------------|
| host refusal: iptables-legacy                           | `host_firewall_legacy_unsupported` |
| host refusal: IPv4 forwarding off                       | `host_ipv4_forwarding_disabled`    |
| other host refusal, admission child unknown             | `unsupported_platform`             |
| reconciliation Blocked                                  | `ambiguous_resources`              |
| image pin                                               | `image_pin_mismatch`               |
| seams HostQuarantine / JournalReplay / GuardExecutors / Lifecycle | `guard_unavailable`      |
| seam Activation (WP-F)                                  | `activation_pending`               |
| seam Enrollment (WP-G)                                  | `enrollment_required`              |
| seam RunitVerifier                                      | `supervision_unverified`           |
| stop seams / StopVerifier                               | `stop_quarantine_unverified`       |

## Tests

```
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib runtime
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --test owner_runtime_lab -- --ignored
```

`owner_runtime_lab` is a `harness = false` single-threaded runner. libtest's
thread would fail the fork gate. It runs 19 fork scenarios, plus 3 staged
scenarios in the sudo form (22):
- admission verdicts: admitted, each refusal, panic, and wedged-then-killed;
- `NetAdminOnly` confinement;
- reaping on drop;
- `pristine()` after every scenario;
- WP-L, each with a real forked guard over the real `GuardOwner` wire:
  - lab admission (`Probe::start_with`) then product start: BLOCKED at host
    quarantine, never supervised, and the readiness bound trips;
  - WP-M's current `guard_lifecycle::run` body: it reports
    `Blocked{Container, guard_unavailable}` (attested: SUPERVISED/BLOCKED),
    then returns `LaunchUnavailable` (guard death: FAILED);
  - enrollment: the descriptor reaches the guard with the same dev/ino at
    offset 0, the owner stays `pristine()`, a dead guard refuses it;
  - TERM: guard stop is acknowledged by `Running{Stopping}` (not by exit),
    the ten steps run in order, quarantine is retained, exit 0;
  - kill -9 of a serving guard: death seen on the next service turn, the
    feed stops, the document is FAILED and not supervised, and D3 takes the
    backoff path;
  - D3: a guard exiting 0 is a new lifecycle now (an owner stop wins), exit
    3 is the backoff path;
- W4-B staged pair (sudo form only, inside a private mount namespace with
  a tmpfs over `/var/lib` and an overlay over `/etc` that holds the lab
  configuration at `manager::CONFIG`; the host's `/etc` and `/var/lib` are
  never written):
  - step 7: nothing staged is seam `GuardExecutors`; after `staging::write`
    the pair loads and binds the committed allocation, the fork still
    refuses typed, nothing is read back, no guard is handed over, step 8
    does not notify; removed evidence is `ambiguous_resources`;
  - the product guard body over the staged pair gets past `Container` and
    parks at `Blocked{Staging, guard_unavailable}` (D7). Unattested it is
    BLOCKED, attested it would be SUPERVISED+BLOCKED. TERM runs the ten
    steps in order with quarantine retained; the guard acknowledges Stop,
    then its ContainerStop verb fails (`ChildFailed`: no reviewed role
    image in the lab) and it exits 4, never a faked clean end;
  - D3 over real ends: kill -9 is the guard-death path; the unverified stop
    end (exit 4) also takes backoff; exit 0 is a new lifecycle now. Without
    proven executors each is `Unproven`.
- host quarantine, after the lab moves itself into a fresh network
  namespace (`unshare(CLONE_NEWNET)`): absent tables refused under Verify,
  install reads back `Matching` (twice: idempotent), `finish` retention
  proven, another generation's tables refused as `Foreign` under Verify and
  Install, ours still `Matching` afterwards.

Run it in a user + network namespace (19 scenarios; the staged ones print
`NOT exercised` because the host root is unmapped there):

```
sudo unshare -Un --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
  --setgroups=allow -S 0 -G 0 target/debug/deps/owner_runtime_lab-<hash> --ignored < /dev/null
```

or as root for all 22: `sudo -n target/debug/deps/owner_runtime_lab-<hash> --ignored < /dev/null`.
It touches no host netns, cgroup, docker or runit state.

## NOT_TESTED

- Every seam in `runtime.rs::Seam`:
  - host quarantine on the host itself (the install/verify child is
    lab-tested in a disposable netns only; the product records directory is
    host provisioning);
  - journal replay over a real product journal (unit-tested on fixtures);
  - owner-side container create-or-start and staging on the host;
  - the owner's container-stop fallback against a real container;
  - guard + executors from product inputs (the fork, link, slot, stop and
    enrollment are lab-tested over a real fork; expiry executors firing on
    guard death are not);
  - lifecycle;
  - WP-F activation;
  - WP-G enrollment;
  - the seven stop steps 2–8;
  - systemd finish verifier / stop-quarantine verification.
- SUPERVISED for real, and therefore time-to-SUPERVISED: the product fork
  (step 7) needs `owned.rs` to plan an attempt outside `Phase::Bootstrap`.
- Expiry executors firing on guard death; step 8 over real guard and
  executor leaves; READY=1 or the runit stamp from a product run (step 8's
  order and READY to a lab `NOTIFY_SOCKET` are unit-tested).
- `Blocked{Staging}` → SUPERVISED+BLOCKED → READY end to end: the guard
  parks at Staging over a real staged pair, but no attest happens without
  step 7.
- The guard's ContainerStop verb succeeding (needs a reviewed role image).
- A privileged runit run of `vprouter-owner`. It is skipped because the
  product service path `/etc/sv/vprouter-v2-owner-<digest>` fails WP-A
  provenance under a `vprouter-v2-test-*` name, and because the run would
  write the production `/run/vprouter-v2/` path.
- A real systemd `Type=notify` run, with `READY`/`WATCHDOG`/`STOPPING`
  observed by PID 1.
- `host/vprouter@.service` still launches the Python orchestrator. Switching
  it to `vprouter-owner` is outside WP-H.
