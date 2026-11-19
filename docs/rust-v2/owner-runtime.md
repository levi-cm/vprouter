# Owner runtime (`vprouter-owner`, WP-H)

`vprouter-owner` is the per-deployment owner process. It runs under systemd
(`Type=notify`, `WatchdogSec=90`) or runit (`run` / `finish` / `check`
scripts). Its code lives in `crates/vprouter-launch/src/runtime/`, and the
binary entry is `src/run_main.rs`.

Status today: **every step after host admission is a typed seam**. The
product owner admits the host, then publishes `BLOCKED guard_unavailable`
(host quarantine has no product producer). It stays up, keeps the watchdog
fed, serves `control.sock`, and re-probes on a bounded backoff. It never sends
`READY=1` and never claims containment it has not read back.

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
5. Host quarantine install + readback. *Seam `HostQuarantine`: unavailable.*
6. Journal replay, then the pure reconciliation (below). *Seam
   `JournalReplay`: unavailable.*
7. `PendingOwner` guard + three expiry executors. *Seam `GuardExecutors`.*
8. Attest `SupervisedContained`, then `READY=1` (systemd) or the runit
   supervised stamp. This happens only after step 5 was read back.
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
- serves up to 4 pending `control.sock` connections;
- feeds the watchdog on its cadence.

### Watchdog gating (`watchdog.rs`)

- **systemd:** `WATCHDOG=1` is sent only when `WATCHDOG_USEC == 90000000`
  exactly, the owner loop made progress within the last 45 s, and the guard
  heartbeat is fresh (or the guard was never started). Any other
  `WATCHDOG_USEC` withholds feeding, so systemd kills a misconfigured unit
  instead of the owner relaxing its timing.
- **runit:** the owner feeds the watchdog child over its pipe every 15 s,
  with the same gating. The feeds are monotonic 16-byte frames, the WP-A
  wire format. `status.json` is re-published at every feed.

## Reconciliation (`reconcile.rs`, pure)

| journal       | boot     | scopes        | container        | outcome                                      |
|---------------|----------|---------------|------------------|----------------------------------------------|
| ambiguous     | *        | *             | *                | Blocked (`ambiguous_resources`)              |
| *             | *        | unreadable    | *                | Blocked                                      |
| *             | *        | *             | foreign          | Blocked                                      |
| none          | *        | populated     | *                | Blocked                                      |
| none          | *        | absent/quiet  | *                | Fresh                                        |
| terminal/live | previous | populated     | *                | Blocked (contradiction)                      |
| terminal/live | previous | absent/quiet  | *                | TerminalByReboot                             |
| terminal      | same     | populated     | *                | WaitOldScopes{kill at deadline}              |
| live          | same     | populated     | *                | WaitOldScopes{no kill}; Blocked at deadline  |
| terminal/live | same     | absent/quiet  | stopped/running  | RestartContainer (fresh guard, same id)      |
| terminal/live | same     | absent/quiet  | absent           | Fresh                                        |

`WaitOldScopes` is bounded by 90 s. Once the deadline has passed, the same
inputs resolve to a terminal decision. No outcome hands a previous
generation's process to this owner. Exhaustive tests cover every input
combination: they check the documented rows and the no-adopt and bounded-wait
invariants.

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
| `Enroll{exit}` + 1 FD   | `UnknownExit` / `ExitDisabled` / `UnsafeAuthKey`, or the FD goes to WP-G `control::enroll`. Today that returns `Err(Unavailable)` → `Refused{Internal}` |
| non-root peer           | `PeerNotRoot` (nothing read)                                                             |
| bad protocol / garbage  | `UnsupportedProtocol` / `MalformedRequest`                                              |
| FD mismatch             | `MissingAuthKey` / `UnexpectedDescriptor`                                               |

## Stop sequence (`stop.rs`, on TERM)

1. Latch (`control.sock` answers `Stopping`).
2. LocalAPI withdraw.
3. Three-scope Offline + readback.
4. Monitor stop.
5. `Executors::finish_terminal`.
6. tailscaled stop.
7. Container stop.
8. Journal terminal.
9. `STOPPING=1` (runit: the Stopping stamp), then exit 0.

Host quarantine is retained. A step the lifecycle never reached is
`not_started`. A step without a product producer is `not_tested{seam}`. A
step that ran and failed is `failed`, which makes the owner exit 1. Later
steps still run after a failure.

`check` and `finish` are read-only verifiers:
- `check` (systemd) succeeds only for a fresh, supervised `status.json` of
  this boot and deployment. `check` (runit) always exits 1, because WP-A's
  `runit::check` is private (seam `RunitVerifier`).
- `finish` cannot verify stop quarantine yet (seam `StopVerifier`). It
  rewrites the last document as `FAILED stop_quarantine_unverified` and exits
  1.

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
thread would fail the fork gate. It runs 12 unprivileged fork scenarios:
- admission verdicts: admitted, each refusal, panic, and wedged-then-killed;
- `NetAdminOnly` confinement;
- reaping on drop;
- `pristine()` after every scenario.

Like every `#[path = "../lib.rs"]` lab in this crate, it currently fails to
compile until `evidence.rs` stops using `crate::` paths.

## NOT_TESTED

- Every seam in `runtime.rs::Seam`:
  - host quarantine;
  - journal replay;
  - guard + executors;
  - lifecycle;
  - WP-F activation;
  - WP-G enrollment;
  - the seven stop steps 2–8;
  - runit check;
  - systemd finish verifier.
- A privileged runit run of `vprouter-owner`. It is skipped because the
  product service path `/etc/sv/vprouter-v2-owner-<digest>` fails WP-A
  provenance under a `vprouter-v2-test-*` name, and because the run would
  write the production `/run/vprouter-v2/` path.
- A real systemd `Type=notify` run, with `READY`/`WATCHDOG`/`STOPPING`
  observed by PID 1.
- `host/vprouter@.service` still launches the Python orchestrator. Switching
  it to `vprouter-owner` is outside WP-H.
