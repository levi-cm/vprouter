# W5-E review: merged wave-4 runtime (independent, Opus 5.5)

Reviewed at `a8dd1dc` (branch `w5-e3-review-opus55`). This is a review only.
No code was changed.

## Scope and method

The priority order follows the brief:

1. `runtime/container.rs`, `runtime/staging.rs`, `kernel/docker_inspect.rs`,
   and the container gate they rely on (`evidence.rs`).
2. `runtime/manager.rs` (steps 6b to 9, the attest gate, the main loop and the
   stop sequence), `runtime/guard.rs`, `runtime/status.rs`, `owner.rs`
   `fork_product`, and `inventory.rs` `ProductGuardInputs`.
3. `attachment/operational/running/stop.rs` and the `daemon.rs` stop verbs:
   idempotence, the creator gate, bounds, and the 44 s ≤ 45 s claim.
4. `guard_lifecycle/chain.rs` and `spine.rs`, at low priority.

The method was to read the code against four invariants: fail-closed, no
forwarding outside Mullvad, never adopt an old process, and no secret read
outside a confined child. It also checked the code against the contracts in
its own module headers, `owner-runtime.md` and `guard-lifecycle.md`. Every
finding below names a concrete path through the code. Targeted unit tests were
run: `cargo test -p vprouter-launch --lib runtime::` gave 68 passed and 0
failed. They pass because no unit test models the failing paths below. There
were no live or privileged labs.

"Latent W5" means the path needs a product guard fork or a written journal.
Wave 4 has neither: `executors()` always refuses (`manager.rs:414-424`) and
the journal is never written, so replay gives `Journal::None` and reconcile
gives `Fresh`. These findings are still in merged code that W5 switches on
unchanged.

## Findings

| # | Severity | Location | Summary |
|---|---|---|---|
| F1 | High (latent W5) | `runtime/container.rs:270-274`, `:302-310` | The `RestartContainer` path adopts a container that is still running: Start 304 is accepted and the old `StartedAt`/process start is staged as new. |
| F2 | Medium (reachable in W4) | `runtime/stop.rs:149-158`, `runtime/manager.rs:158-166`, `:717-724` | A container that 6b started is left running when the start fails before SUPERVISED. Later attempts then collide with it by name and block permanently. |
| F3 | Low | `runtime/manager.rs:951-953` | The owner's fallback container stop reads only the staged spec and ignores `created.json`. `staging::stop_target` exists for this and has no caller. |
| F4 | Medium (latent W5) | `runtime/guard.rs:137-142`, `:146`; `runtime/stop.rs:149-150` | A dead guard, or a bare `Running{Stopping}` acknowledgement, counts as a verified guard stop. That suppresses the owner's container fallback, which the docs promise for a dead guard. |
| F5 | Medium (latent W5) | `runtime/guard.rs:192` | `finish_terminal`'s 15 s bound is shorter than the guard's 44 s stop half. A normal stop under load reports `Failed`, and the guard can be frozen mid-ladder. |
| F6 | Low | `attachment/operational/running/stop.rs:349-358` vs `:103-105` | The DaemonStop worst case is 9 s, not the asserted 7 s, so the stop half is 46 s and not 44 s. |
| F7 | Low | `runtime/manager.rs:717`, `:804-806` | `READINESS_BOUND` is checked only at the top of the loop. A synchronous `advance` started late can reach READY at about 81 s after admission. |

---

### F1. Restart adopts a still-running container (High, latent W5)

**Where**
- `runtime/container.rs:270-274`: `docker.start(&id)` and then `finish`.
- `runtime/container.rs:302-310`: the spec is built from whatever the inspect
  reports.
- `crates/vprouter-linux/src/docker/lifecycle.rs:362`: Start accepts
  `[204, 304]`.
- `evidence.rs:373`: `c.state.started_at != s.started_at`. This compares the
  inspect with the spec that was built from that same inspect.

**Violated**
- The invariant "old processes are never adopted" (`runtime/reconcile.rs:4-7`).
- The module's own contract: "restart, never adopt … a new start time is read,
  and a new spec is staged; nothing of the old process is adopted"
  (`runtime/container.rs:21-24`).

**Scenario (W5, journal written)**
1. A product guard is running with executors Verified, and it dies (crash or
   OOM). The guard's ladder never reaches `ContainerStop`, and nothing else
   stops the container: the expiry executors do not touch Docker. The owner
   takes D3 `GuardDeathBackoff`, then `NewLifecycle` (`manager.rs:759-789`),
   and sets `owner.guard = None`. Alternatively, the owner itself is SIGKILLed.
   Either way the gateway container keeps running.
2. The next probe replays a same-boot `Live`/`Terminal` journal. The role
   scopes are quiet because the container is not in them, and the staged spec
   exists, so reconcile returns `RestartContainer` (`reconcile.rs:131-135`).
3. `stage` skips the create and calls Start on the staged id. Docker answers
   304 (already running), which is accepted.
4. `finish` inspects. `running == true`, and `StartedAt` and
   `process_start_time` are the **old** process's values. A spec carrying them
   is written and accepted. `evidence::container_inner` passes, because it
   compares against that same spec.
5. The new guard is attached to the previous generation's container process
   and every bit of state it holds. The reconcile table exists to forbid
   exactly this.

**Why the tests miss it**
- The unit fake always reports a fresh `STARTED`
  (`2026-11-27T10:00:00.123456789Z`) that differs from `staged_spec`'s start
  time. The restart test never models "already running".
- The lab's `spec.started_at != old.started_at` check
  (`runtime/container.rs:857-859`) compares against a synthetic old spec
  (`"2026-01-01T00:00:00Z"`, `:830-832`) for a container the lab has just
  created and never started. It cannot see the 304 case.
- The product code has no such comparison.

**Fix (minimal)**
- In the `RestartContainer` and `TerminalByReboot` arms, stop the container
  (zero grace) before Start. Alternatively, have `stage` treat a 304 on Start
  as a refusal.
- In `finish`, refuse when `started_at` or `process_start_time` equals the old
  staged spec's.
- Add a fake case where Start returns "already running" with the old start
  time.

**Confidence**: high on the mechanism. The reachability needs the W5 journal
together with a guard death or owner kill that leaves the container up, and
that is the normal D3 path.

### F2. A container started in 6b is left running on any later start failure (Medium, reachable now)

**Where**
- `runtime/manager.rs:158-166`: no cleanup when `executors()` or
  `attest_and_notify()` fails after `container()` succeeded.
- `runtime/manager.rs:813`: `lifecycle_started` becomes true only on
  `Supervised`.
- `runtime/stop.rs:149-158`: the container step runs only if
  `lifecycle_started`; otherwise it is `NotStarted` (test
  `runtime/stop.rs:381-385`).
- `runtime/manager.rs:717-724`: the readiness exit is `return 1`, which skips
  `stop_sequence` entirely.

**Violated**
- Fail-closed cleanup.
- "a failure after the start stops it again before returning, so no
  unsupervised container is left running" (`runtime/container.rs:27-29`).
  `stage` keeps that promise within itself, but the manager drops it one step
  later.

**Scenario (wave 4, every product start that is admitted)**
1. Admission, quarantine and replay succeed. Reconcile returns `Fresh` because
   there is no journal. 6b creates and starts
   `vprouter-v2-gw-<digest16>-<exit>`, stages it, and clears `created.json`.
2. `executors()` returns `Blocked(Seam::GuardExecutors)` (`manager.rs:423`).
   `advance` returns `Blocked`. The container keeps running, unsupervised.
3. After the backoff, the next attempt again reconciles `Fresh` because
   `Journal::None` ignores the container. `stage(Fresh)` creates with the same
   fixed name (`runtime/container.rs:126-130`). Docker returns 409, Create
   accepts only 201 (`lifecycle.rs:361`), and the owner reports
   `Blocked(Lifecycle)`.
4. At 60 s the owner hits `return 1` without running the stop sequence. The
   manager restarts it, and steps 3 and 4 repeat forever. The owner is stuck
   BLOCKED until someone removes the container by hand.
5. An operator stop at any point also leaves the container running:
   `lifecycle_started == false`, so the container step is `NotStarted` and is
   never called.

In W5 the same path applies to any failure in step 7 or 8, such as a fork
error or a failed attest leaf.

**Mitigation**: the container has `NetworkMode=none` and no capabilities (the
HostConfig gate in `evidence.rs:389-460`), so no traffic leaves. The defect is
an unsupervised running container plus a permanent BLOCKED state. It is not an
egress leak.

**Fix (minimal)**
- When `advance` fails after `container()` returned Ok, stop the staged
  container: the same bounded `Stop` as `owner_container_stop`.
- Make the stop sequence's container step depend on "a container was started
  in this invocation" instead of on `lifecycle_started`, and run the stop
  sequence (or at least the container step) on the readiness exit.
- Optionally, have reconcile or `stage` treat `Fresh` with a staged spec as
  stop-then-remove or restart, not as a blind create.

**Confidence**: high.

### F3. The fallback container stop ignores the created-but-unstaged record (Low)

**Where**
- `runtime/manager.rs:951-953`: `owner_container_stop` reads only
  `staging::load` and returns `NotTested(Container)` when it fails.
- `runtime/staging.rs:336-344`: `stop_target` falls back to `created(...)`.
  Its doc says it is "the container the owner's fallback stop (stop step 8)
  must act on". Its only caller is its own unit test (`staging.rs:582`).

**Violated**: the stop step's own contract. A recorded container stays "the
owner's to retry" (`runtime/container.rs:287-289`).

**Scenario**
1. Start or `finish` fails after the create. `abort` calls `docker.stop` and
   ignores the result (`runtime/container.rs:290-292`). Under load the stop
   can time out or fail, so the container keeps running and is recorded only
   in `<exit>.created.json`.
2. The operator stops the owner. The stop step reads no staged spec and
   reports `NotTested(Container)`, or `NotStarted` because of F2. The owner
   exits 0 with the container running.
3. The leftover is cleaned up only on the next start attempt
   (`runtime/container.rs:199-211`).

**Fix**: use `staging::stop_target` in `owner_container_stop`.

**Confidence**: high on the mechanism. It needs a failed `abort` stop.

### F4. A dead guard, or a mere acknowledgement, suppresses the owner's container fallback (Medium, latent W5)

**Where**
- `runtime/guard.rs:137-142`: a terminal guard refuses `Stop`, so
  `service().is_some()` makes the result `Verified`. The test at
  `runtime/guard.rs:413-417` asserts "dead → Verified".
- `runtime/guard.rs:146`: the `Running{Stopping}` acknowledgement alone makes
  the result `Verified`.
- `runtime/stop.rs:149-150`: the owner runs its own container stop only when
  `guard_stopped != Some(Verified)`.

**Violated**
- `runtime/stop.rs:120-122` says the fallback is "used only when the guard stop
  was not verified: a **dead**, wedged or never-forked guard cannot stop the
  container it owned".
- `owner-runtime.md:315-318` says the same.
- Fail-closed teardown.

**Scenario**
1. With a product guard forked, the guard dies (crash or OOM) and the operator
   stop arrives in the same tick. Alternatively, D3 classifies the death as
   `Unproven` (`manager.rs:769-773`) and breaks into the stop sequence.
2. Step 2 sends `Stop`, the dead guard refuses it, and `service()` is `Some`,
   so the step is `Verified`.
3. Step 8 skips the owner fallback and falls through to
   `NotTested(Container)`. The dead guard never ran `ContainerStop`, the last
   stage of its ladder (`engine.rs:149-155`), so the container is still
   running.
4. `NotTested` is not `Failed`. On the operator-stop path the owner can exit
   0 and report a clean stop with the container up.

The same applies to a guard that acknowledges `Stopping` and then fails at an
earlier stage. The engine stops at the first failing stage
(`engine.rs:308-316`) and never reaches `ContainerStop`, but step 2 was
already `Verified`. Together with F1, the next owner then adopts that
container.

**Fix (minimal)**
- Base the container fallback on the guard's *completed* stop half (a clean
  exit 0 after `Stopping`, with no `Failed{Stopping}` report), not on the
  acknowledgement or the death.
- Treat "already dead when asked" as `Verified` for step 2 if you like, but
  never as proof that the container was stopped.

**Confidence**: high on the mechanism. Latent until W5 forks a product guard.

### F5. `finish_terminal`'s 15 s bound is shorter than the guard's 44 s stop half (Medium, latent W5)

**Where**
- `runtime/guard.rs:24`: `STOP_WAIT` = 15 s.
- `runtime/guard.rs:188-204`: `Forked::finish_terminal` waits at most
  `STOP_WAIT`.
- The guard's stop half is budgeted at 44 s (`guard-lifecycle.md:164-172`,
  `running/stop.rs:128-129`). The executors finish only after the owner
  terminalizes, and that happens when the guard exits at the end of its stop
  half.

**Violated**
- The stop sequence's verified teardown.
- Containment of the guard's own `ContainerStop`.

**Scenario**
1. A normal operator stop, under load. Step 2 returns `Verified` almost at
   once on `Running{Stopping}`.
2. Step 5 (`finish_terminal`) gives the executors 15 s. The guard is still in
   DaemonStop or `ContainerStop`: 1 + 3 + 5 + 7 = 16 s of ladder before the
   container stop even starts, plus the container stop's own budget of up to
   28 s. The executors are still `Ok(false)`, the wait times out, and the step
   is `Failed`.
3. Step 8 skips the owner fallback because step 2 was `Verified` (F4). The
   owner exits 1.
4. When `owner` drops at the end of `run`, `ManagedGuard::drop`
   (`kernel.rs:2645-2659`) SIGSTOPs the guard. The guard can be frozen in the
   middle of `docker_stop`. The container may stay running, and the guard
   scope stays populated.
5. The next start sees `Populated` scopes, so reconcile returns
   `WaitOldScopes` and, after 90 s, `Blocked`.

**Fix (minimal)**
- In the stop path, wait for the guard's exit for the whole stop half
  (`STOP_VERB_BUDGET + CONTAINER_STOP` plus slack) before `finish_terminal`.
  Alternatively, give `finish_terminal` a separate stop-path bound sized to
  that.
- Re-check the manager's stop timeout against the larger total.
- Keep the 15 s bound for the D3 path, where the guard is already terminal.

**Confidence**: high on the arithmetic. Medium on the exact consequence after
exit, which depends on how the manager reaps the guard scope.

### F6. The DaemonStop worst case is 9 s, not 7 s (Low)

**Where**
- `attachment/operational/running/stop.rs:349-358`.
- `daemon.rs:809-833`: `stop_target` returns `Ok(false)` after the full grace
  and does no kill of its own.
- The bound `StopVerb::Daemon` = 3 + 1 + 3 = 7 s (`running/stop.rs:103-105`).
- `guard-lifecycle.md:169`.

**Violated**
- The documented and const-asserted stop budget: ladder 16 s, stop half
  44 s ≤ 45 s (`running/stop.rs:125-129`).
- The asserts sum the constants. They do not follow the code path.

**Scenario**
1. tailscaled ignores SIGTERM for 3 s: `DAEMON_GRACE`, so `stopped == false`.
2. The launch child is then given `DAEMON_GRACE` (3 s), not `LAUNCHER_GRACE`,
   and after that `force()`, SIGKILL plus a reap of up to 3 s.
3. The stage takes 3 + 3 + 3 = 9 s, the ladder 18 s, and the stop half 46 s,
   which is more than the asserted 45 s.

The per-stage beat rule still holds (9 + 15 ≤ 45), so the guard is not
declared lost. The documented end-to-end bound, and anything sized from it,
is wrong by 2 s.

**Fix**: always use `LAUNCHER_GRACE` for the launch child, because the
daemon's grace was already spent. Otherwise, make `bound()` and the doc 9 s
and re-check the 45 s sum.

**Confidence**: high.

### F7. The readiness bound is checked only between synchronous attempts (Low)

**Where**
- `runtime/manager.rs:717`: `overdue` at the top of the loop.
- `runtime/manager.rs:804-806`: `advance` runs synchronously.
- `runtime/manager.rs:76-81`: `admitted_at` is set at the first admitted
  attempt.
- `runtime/container.rs:1324-1329` asserts `QUARANTINE + WORST_CASE <
  READINESS_BOUND` for a single attempt that starts at admission.

**Violated**: `owner-runtime.md:197-199`, "must reach SUPERVISED within
`READINESS_BOUND` = 60 s … or it exits 1".

**Scenario**
1. Three quick refusals after admission give backoffs of 5, 10 and 20 s, so
   the fourth attempt starts at about 35 s.
2. That attempt spends up to 10 s in quarantine and 35.5 s in 6b, plus steps
   7–8 in W5. It reaches READY at about 81 s or later, and the overdue check
   never fires because it runs only before `advance`.

The 90 s watchdog is not affected: the last feed is at most 15 s before the
attempt, giving about 61 s. The stated bound does not hold.

**Fix**: pass the remaining readiness budget into `advance` and refuse a step
whose worst case does not fit. Alternatively, do not start an attempt when
`elapsed + QUARANTINE + WORST_CASE (+ steps 7–8) > READINESS_BOUND`.

**Confidence**: high.

## Checked and sound

Each of these was traced and no defect was found:

- **Image pin.** `stage` refuses `ImagePin` when the inspected image id is
  not the plan's `content_id`, and when a staged spec names another
  `image_ref`. Both happen before any write (`container.rs:236-255`).
- **No Docker write before a refusal.** Every refusal up to the create is a
  typed `Blocked` with no write (`container.rs:213-255`).
- **The created record.** `record_created` fails, so the never-started
  container is removed (`container.rs:261-264`). A leftover that was recorded
  but never staged is stopped, removed and refused (`:199-211`).
- **Inspect gate.** `evidence::container_inner` requires: same id, image ==
  `content_id`, the labels, running and not paused, restarting or dead, the
  pid bounds, and the exhaustive HostConfig gate, including `NetworkMode`,
  capabilities and the `RestartPolicy` (`evidence.rs:340-460`).
- **Image facts.** `image()` requires exactly one RepoDigest (or a LocalPin
  through the record) and caps the list length (`evidence.rs:251-286`).
  `security()` requires exact security-option sets (`:142-170`).
- **Docker reads and writes.** Both happen only in confined children
  (`Confined`, `container.rs:320-365`). Each has a deadline of its own budget
  plus slack.
- **Staging.** The spec and evidence pair is written atomically. A torn or
  mismatched pair, or a foreign staged file, folds to `Container::Foreign`,
  which reconcile turns into `Blocked`.
- **Reconcile.** The table is exhaustive. `Populated` never starts.
  `Ambiguous`, `Unreadable` and `Foreign` always block (the
  `runtime/reconcile.rs` tests pass).
- **`attest_gate`.** It checks the read-back first, then every leaf, then
  `attest`, then `ready`, and sends nothing before the proof
  (`manager.rs:235-252`).
- **D3.** A new lifecycle needs executors `Verified`; `NotTested` is never
  proof (`manager.rs:892-903`).
- **`classify`.** Only a reaped exit 0 without a `Failed` report and without
  an owner stop is a clean end (`guard.rs:86-99`).
- **`WORST_CASE` arithmetic.** 35.5 s, and `QUARANTINE + WORST_CASE <
  READINESS_BOUND` for one attempt (`container.rs:1310-1345`).
- **Guard inputs.** `ProductGuardInputs` always gives an empty selected
  descriptor set, and `GuardInputs::product` and `require_product` refuse any
  descriptor (`inventory.rs:525-567`). `fork_product` cannot be reached from
  the product in wave 4.
- **Status.** `guard_condition` and `guard_reason` map guard progress to the
  owner condition, and they filter the reason codes (`status.rs:107-128`).
- **Stop verbs: creator gate.** Every verb calls `require_creator`, and a
  latched failure does not block a stop (`running/stop.rs:377-385`).
- **Stop verbs: idempotence.** The monitor, the daemon and the launch child
  are taken with `take()`, so a second call returns `Absent`. Withdraw returns
  `Absent` once the offer is gone. Offline can be re-entered and reads back
  `Phase::Blocked` each time (`running/stop.rs:249-373`).
- **Signalling.** It goes through the retained pidfd only, with no fallback
  to a PID number (`daemon.rs:809-833`). `stop_and_reap` always forces and
  reaps (`running/stop.rs:196-214`).
- **Engine beats.** The engine takes a forced beat before every stop stage
  (`engine.rs:303-307`). `docker_stop` checks `bound + interval ≤ contract`
  before it forks (`product.rs:781-796`).
- **Host quarantine.** No stop step releases it (`runtime/stop.rs:16`).
- **Docker verb policy.** Create accepts 201 only. Remove accepts 204 only,
  with `force=0`, so a running container is never removed.

## Notes (not findings)

- **`guard_lifecycle/chain.rs`.** `stop` answers `Absent` for every stage
  except DaemonStop, which goes to `spine.stop()`. It also answers `Absent`
  for Offline before any ladder exists. This was skipped at low priority
  because D11 moves the custody spine into the owner (step 6c). Re-review it
  when D11 lands.
- **Main-loop order.** The order in `owner-runtime.md:184-192` differs from
  the code (`manager.rs:705-867`). The code services the guard before the
  probe. This is documentation only.
- **F1 and F4 together.** In W5 these compound. A dead guard skips the
  owner's container stop (F4), and the restarted owner then adopts the
  surviving container through Start 304 (F1). Fix F1 first: it is the
  invariant break.
