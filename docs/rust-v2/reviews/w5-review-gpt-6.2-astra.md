# W5-E independent review of the wave-4 runtime

Reviewed base `a8dd1dc146b78f0cc85136f6bca9147363a513bb`. The review found 12 high-severity issues and 7 medium-severity issues. Confidence is high for each finding based on the cited control flow. The restore scenario assumes a protected record was restored under the wrong exit. Live outcomes and elapsed-time bounds were not measured. The normal owner's descriptor inventory blocks the first Docker inspect (finding 1). Once that blocker is cleared, the remaining 6b paths can run. Step 7 also has an unconditional product refusal at `runtime/manager.rs:423`. The guard and READY findings describe behavior of the merged components when connected across that seam. Source references without a crate prefix are relative to `crates/vprouter-launch/src/`.

## Owner step 6b and recovery

### 1. High · The normal owner cannot pass the Docker child's descriptor inventory.

`kernel/docker_inspect.rs:360` checks every open descriptor. At that point both manager paths retain the runtime directory and control listener (`runtime/manager.rs:665`, `runtime/manager.rs:692`). Their constructors retain bare descriptors (`runtime/dir.rs:99`, `runtime/control.rs:281`). The step also holds the open allocation store (`runtime/manager.rs:411`, `crates/vprouter-core/src/allocation.rs:357`), and runit holds a feed socket (`runtime/watchdog.rs:87`). A correctly pinned image on an admitted host therefore reaches the unexpected-FD refusal at `inventory.rs:677` before the first inspect fork. The operator sees `image_pin_mismatch` (`runtime/container.rs:252`).

**Requested change.** Register the exact descriptors with owner-private RAII registrations for their actual lifetimes, or close and reopen transient store handles around the fork. Preserve rejection of unknown FDs and keep these handles out of the guard's selected set.

### 2. High · A restored created record can remove another exit's container.

At `runtime/container.rs:205` a syntactically valid ID from a protected file authorizes Stop and Remove before Docker identity inspection. The record contains only an ID (`runtime/staging.rs:287`). After a backup restore, exit A's protected created record contains exit B's valid ID, and A has no staged spec. Cleanup stops and deletes B even though its image and deployment/exit labels would fail A's normal readback at `kernel/docker_inspect.rs:198`. A similar ordering starts a staged ID before checking its live labels and stops it on mismatch (`runtime/container.rs:270`).

**Requested change.** Perform confined inspect-by-ID and bind the deployment, exit, generation, image and expected creation identity before the first destructive verb or restart. Keep ambiguous records and quarantine intact.

### 3. High · Restart can adopt the old init and DATA namespace.

A same-boot journal, drained guard scopes and a still-running gateway select `RestartContainer`. Staging presents any matching recorded spec as stopped (`runtime/staging.rs:92`). The owner calls Start at `runtime/container.rs:270`. The fixed writer accepts both 204 and 304 and discards the distinction (`crates/vprouter-linux/src/docker/lifecycle.rs:362`, `crates/vprouter-linux/src/docker/lifecycle/fixed.rs:86`). When Docker returns 304, `runtime/container.rs:309` mints a spec with the same process start and Docker timestamp. The old DATA namespace can still contain the links the restart was supposed to destroy. The same issue applies to a gateway already started after reboot.

**Requested change.** Establish ownership, prove a stopped-to-started transition, and bind the new process identity before staging. Refuse a no-op start and retain quarantine if freshness cannot be proved.

### 4. Medium · Two ordinary interruption points prevent retry from converging.

If 6b staged a gateway before the first journal entry, the next call sees no journal and quiet scopes. Reconcile returns Fresh (`runtime/reconcile.rs:110`), and `runtime/container.rs:214` discards the staged identity and tries to create the same fixed name. Every retry collides, including after an ordinary step 7 refusal. Independently, if Docker successfully removes a leftover and the owner exits before clearing its record at `runtime/container.rs:208`, the next Stop returns 404. The early return at line 206 preserves that record indefinitely.

**Requested change.** Reconcile protected staged identities in the no-journal case. For leftover cleanup, distinguish positively verified absence of the exact ID from an unavailable daemon or an ambiguous response, and finish clearing the record on proved absence.

### 5. High · The owner can stop successfully while its staged gateway keeps running.

After a successful 6b and refused step 7, `lifecycle_started` is false (`runtime/manager.rs:813`). TERM makes the container step report NotStarted without touching Docker (`runtime/stop.rs:149`), and a readiness timeout returns directly (`runtime/manager.rs:723`). Only an explicit Failed step gives the stop report a nonzero exit (`runtime/stop.rs:82`). If a guard exists, even its death or first Stopping report counts as Verified (`runtime/guard.rs:146`), although both precede any proof of ContainerStop. The fallback also loads only the spec (`runtime/manager.rs:952`), and its Docker Stop passes through the admission latch that rejects the operator's TERM (`kernel/docker_lifecycle.rs:109`, `kernel.rs:3012`). A failed abort stop is already discarded at `runtime/container.rs:291`.

**Requested change.** Track the cleanup obligation from create/start, consult both protected records, and route timeout and TERM through bounded cleanup. Require a stopped/absent readback before clearing custody or claiming success. Give the exact owned Stop operation a teardown path after TERM while keeping Create/Start fenced.

### 6. Medium · A valid manifest pin is unusable on a classic Docker image store.

`runtime/container.rs:117` uses the configured repository digest as the image ID. For a pulled image with manifest digest M and config/image ID C, M ≠ C, the child queries `/images/sha256:M/json` and requires the returned image ID to equal the manifest digest (`kernel/docker_inspect.rs:405`, `evidence.rs:266`). A valid RepoDigest therefore fails before creation. The existing local-pin verifier already distinguishes the manifest from the image ID (`image_pin.rs:244`).

**Requested change.** Resolve the validated named digest in the confined query, verify its RepoDigests and platform, and carry the returned immutable ID into create and staging. Preserve the exact local-record binding.

### 7. Medium · Admission omits the runit/Docker-driver compatibility check.

`kernel/docker_inspect.rs:183` calls the manager-independent platform check. On runit, an otherwise admissible daemon reporting the systemd cgroup driver passes image inspection and can receive Create. The binding plan requires refusal of this combination (`docs/rust-v2/plans/runtime-plan.md:20`).

**Requested change.** Carry the detected manager into the image and container requests and use the existing `evidence::platform_for_manager` at `evidence.rs:109` before any Docker write.

### 8. Medium · 6b can provision a disabled exit.

`runtime/container.rs:105` unconditionally selects the first allocation. The allocation preserves configuration order but drops the enabled flag (`crates/vprouter-core/src/allocation.rs:81`), and the owner rereads only the image. With one structurally valid, disabled Mullvad exit and its state directory provisioned, 6b still requests Create and Start. The guard checks enabled only later (`guard_lifecycle/product.rs:122`).

**Requested change.** Carry the explicitly enabled exit selection into the owner domains and plan, and return the disabled status before creating resources when there is no enabled exit.

### 9. Medium · The owner accepts the staged pair without reading its evidence.

`runtime/container.rs:408` validates the reloaded spec against the producer's in-memory evidence. Step 7 accepts any regular evidence file beside the spec (`runtime/manager.rs:349`). A truncated or substituted regular evidence file between the write and readback therefore passes both owner checks. The guard's loader at `runtime/staging.rs:388` can reject the file later.

**Requested change.** At both boundaries, load the protected evidence through `staging::load_evidence`, validate the pair against the committed allocation, and at 6b compare both persisted values with the ones just minted, including content ID and start identity.

### 10. High · The 35.5 s sum does not bound 6b, and a retry can cross the 60 s readiness deadline.

The sum at `runtime/container.rs:77` covers child request budgets. On a collection timeout, inspect still waits up to 1,024 × 10 ms for reap (`kernel/docker_inspect.rs:554`), as does a lifecycle verb (`kernel/docker_lifecycle.rs:305`). Synchronous file and directory fsyncs also have no request deadline (`runtime/staging.rs:214`). A slow storage flush can therefore overrun the claimed 14.5 s headroom. Even with fast storage, a retry admitted at elapsed 58 s can enter synchronous `advance` at `runtime/manager.rs:806` and spend several more seconds before the loop next checks elapsed time. Step 8 has no last deadline check before notify.

**Requested change.** Use one absolute admission deadline, reserve time for cleanup, and drive blocking I/O and reaps resumably with custody retained. Check time at the notification boundary. Treat the stated 14.5 s as unproved until those costs are accounted for.

## Step 8, guard termination and manager status

### 11. High · The attest gate accepts stale quarantine and incomplete role evidence.

`runtime/manager.rs:399` latches the host readback before replay and staging. If a firewall reload removes that table during 6b, successful leaf checks at `runtime/manager.rs:430` cannot detect it. The final attestation verifies the owner and removal probe (`supervision/notify.rs:29`). For roles, `owner.rs:2470` accepts a guard merely listed among multiple PIDs (`supervision/notify.rs:56`), and `owner.rs:2480` enumerates executor identities allocated before their Started/transfer acknowledgement (`expiry_owner.rs:383`, `expiry_owner.rs:830`). Namespace entry precedes release at `kernel.rs:4636`, so the last executor can pass PID, namespace and cgroup checks while still gated.

**Requested change.** Before READY, obtain fresh quarantine evidence for the required scopes, verify the original guard's pinned singleton scope, and require all three registered, live, released executors of this lifecycle. Reuse the native scope and registered-identity verifiers (`supervision.rs:1314`, `expiry_owner.rs:530`).

### 12. Medium · Step 8 looks for valid role leaves under the owner invocation's lifecycle.

`runtime/manager.rs:481` derives an owner-only lifecycle from boot ID and owner PID. That `Domains` is captured once at `runtime/manager.rs:656` and used for role verification at `runtime/manager.rs:270`. Role unit names contain the member lifecycle and allocation digest (`supervision.rs:483`), so a properly forked member with its own lifecycle is looked up under the wrong name. A D3 replacement under the same owner also inherits the stale expectation. The initial owner domains use allocation generation 1 at `runtime/manager.rs:476`.

**Requested change.** Keep the owner domain for owner verification and verify role leaves using the released slot's planned member domains, bound to the owner and current allocation.

### 13. High · Drained executor processes can be reported as proven containment.

`owner.rs:2453` reduces the terminal evidence to `expiry.finished()`. Its `all` predicates are true for an installed, empty factory (`expiry_owner.rs:279`, `expiry_owner.rs:677`). With three actors, a well-formed `TerminalResult::Failed` also passes completion validation (`owned.rs:503`), marks the actor finished (`expiry_owner.rs:874`), and can be reaped without a protocol failure. Either case maps to Verified at `runtime/guard.rs:225`, permitting `after_terminal` to authorize a new lifecycle.

**Requested change.** Require the three original, scope-bound timely containment receipts, durable journal results and native reaps. The existing retirement proof checks cardinality, identities and `VerifiedBeforeDeadline` at `expiry_owner.rs:699`. A live guard also needs separate retirement proof before replacing the slot at `runtime/manager.rs:777`. Dropping its handle freezes it and retains it for later collection at `kernel.rs:2654`.

### 14. High · D3 stops collecting the very completions it waits for.

If the guard exits 0 one tick before its expiry actors deliver their receipts, `service_tick` marks the owner terminal. Every subsequent call returns immediately at `owner.rs:2518`, before `service_completions` can poll and reap those actors. `runtime/guard.rs:194` loops over that unchanged state for 15 s, reports failure, and the manager takes the owner-restart path even if all three actors completed correctly.

**Requested change.** Keep a terminal-only collection turn for journal I/O, original guard status and expiry reaps. Fence new requests and classify the next lifecycle only after terminal evidence is available.

### 15. High · Runit can report supervised after the attested lifecycle is gone.

On D3 restart, `runtime/manager.rs:778` clears the owner's attestation and sends ordinary Starting status. The runit notifier keeps its own supervised flag on Status and Watchdog (`supervision/notify.rs:259`, `supervision/notify.rs:272`). The next stamp stays fresh and supervised while the new lifecycle is still awaiting admission. Runit check accepts that stamp and the unchanged owner membership (`supervision/runit.rs:502`). Also, a failed Ready stamp leaves the notifier flag set before the fallible write (`supervision/notify.rs:249`, `supervision/notify.rs:279`).

**Requested change.** Explicitly invalidate runit readiness on guard loss/replacement, publish the new phase, and commit notifier state only after a successful stamp. Gate the runit check on current attestation.

### 16. Medium · A successful notify is followed by an unconditional product failure.

At `runtime/manager.rs:164` a successful step 8 has already emitted READY. The next call supplies `quarantine: || false` at `runtime/manager.rs:440`. The very first check in `runtime/lifecycle.rs:75` then returns Failed. Wiring a correct step 7 alone consequently announces READY, publishes failure and enters the stop sequence even with intact quarantine.

**Requested change.** Settle the owner as supervised on successful attestation and let the actual guard slot drive post-READY progress under D11.

## Guard stop verbs

### 17. High · A serving guard can freeze itself halfway through orderly shutdown.

The Offline verb at `attachment/operational/running/stop.rs:282` calls the ladder's failure path. `handoff.rs:683` stops its executors, which shuts down their command sockets (`expiry.rs:444`). A released executor observing closure enters terminal containment and sends SIGSTOP through its retained guard pidfd (`expiry.rs:700`, `expiry.rs:756`, `kernel.rs:3862`). If that executor runs first, the guard is frozen before it can stop the monitor, daemon or container. Its earlier Stopping report already suppressed the owner's fallback in finding 5.

**Requested change.** Split the three-scope Offline readback from executor revocation in the orderly path. Keep the independent terminal response armed until the remaining cleanup has been proved or handed to the owner. Preserve the freeze on fault.

### 18. High · Two stop verbs exceed the constants used to prove 44 s ≤ 45 s.

`attachment/operational/running/stop.rs:77` assigns 3 s to Offline. `crates/vprouter-netfilter/src/enforcement.rs:111` attempts all three scopes sequentially, each with a fresh 5 s deadline (`crates/vprouter-netfilter/src/actuator.rs:403`). One netlink timeout already exceeds the stage budget. At `attachment/operational/running/stop.rs:356`, a pinned daemon surviving its 3 s grace grants the launcher another **3 s**, followed by up to 3 s for reap (`kernel.rs:686`). This allows 9 s for a verb counted as 7 s, taking the nominal total to 46 s even before any Offline excess or heartbeat exchanges.

**Requested change.** Propagate absolute per-stage deadlines through the actual calls, share one daemon/launcher budget, and count reap and protocol time. Keep the 45 s contract and 6 s Docker grace.

### 19. High · A failed daemon stop loses the pin needed to finish or retry it.

`attachment/operational/running/stop.rs:338` takes the pin before measuring state or signalling. With the existing remote transaction used as the D11 precedent (`owned.rs:1745`), `LiveDaemon::pin` can produce a remote inspection token (`daemon.rs:379`). Its state-directory accessor returns OwnershipMismatch at `daemon.rs:516`. The first stop drops the pin on that error. The stop loop returns before ContainerStop at `guard_lifecycle/engine.rs:308`. Retrying the same verb takes the child-only arm at `attachment/operational/running/stop.rs:342`, which can report Done without proving the original main process exited or its state survived. Local state measurement or reap failures can similarly consume the evidence.

**Requested change.** Retain a pending stop with the original pin and outstanding readbacks through failure. Provide the remote path with narrowly bound owner-side measurement/stop evidence or explicitly transferred, reverified custody.

## Checks that held

- The product step 7 refusal clears the executor bit and returns before notifying. The pure gate checks both readbacks, visits every configured leaf and requires an attest proof before invoking the notifier (`runtime/manager.rs:242`, `runtime/manager.rs:415`).
- The owner status document publishes untested exit observations. A running guard cannot set the supervised bit before attestation, and a disabled exit retains its own reason (`runtime/status.rs:119`, `runtime/status.rs:227`, `runtime/status.rs:241`).
- The D3 classifier gives owner stop precedence. With verified containment, a clean exit 0 selects immediate readmission and a failed report, signal, nonzero or unknown exit selects backoff (`runtime/guard.rs:91`, `runtime/manager.rs:897`).
- The product fork verifies the owner and attempt binding, adds the gate at fork time, and substitutes inert descriptors for registered, unselected owner FDs before running guard code (`owner.rs:838`, `inventory.rs:538`, `kernel.rs:3621`, `inventory.rs:590`).
- Raw Docker HTTP stays in the confined query child. Its report has fixed width, request binding, shape checks and verified image ID. The parent's pidfd brackets start-time and exact cgroup checks (`kernel/docker_inspect.rs:263`, `kernel/docker_inspect.rs:319`, `kernel/docker_inspect.rs:387`).
- Local image checks compare the protected record, image ID, architecture, repository list and reviewed init bundle. The operator evidence parser refuses product staging authority (`image_pin.rs:226`, `spec.rs:132`).
- The stop dispatcher checks its creator before accessing native resources. The local daemon's LocalAPI offer is latched closed and the local daemon signal uses a retained pidfd (`attachment/operational/running/stop.rs:378`, `daemon.rs:788`, `daemon.rs:813`).
- W4-C pins profile FDs without reading profile contents, distinguishes absent profiles from unsafe paths, and explicitly parks at OwnerCustody. Its held allocation lock is released when the spine stops (`guard_lifecycle/spine.rs:104`, `guard_lifecycle/spine.rs:199`, `guard_lifecycle/spine.rs:210`). D11 already addresses the guard-held lock.

## Integration and verification

D11's owner-side preparation and D13's AppArmor requirement are consistent with retaining custody. Two integration constraints remain. The advertised 14.5 s and 44 s figures are arithmetic over incomplete bounds (findings 10 and 18). Also, the existing operational executor set is installed at O2 after activation and intentionally skipped for unenrolled exits (`attachment/operational/running.rs:508`, `handoff.rs:645`). Step 8 requires three registered executors before activation, including while the guard parks at OwnerCustody. This needs an explicit pre-READY producer and a defined handoff to O2. An empty factory, occupied leaves or an omitted unenrolled lease do not establish that proof. The primary-exit-only scope in `docs/rust-v2/owner-runtime.md:120` leaves the per-enabled-exit contract in `docs/rust-v2/IMPLEMENTATION.md:12` open. Finding 8 also applies to a single disabled exit.

The reviewed operational claims include restart freshness and disk readback in `docs/rust-v2/owner-runtime.md:127`, the 6b bound at line 143, the READY gate at line 163, D3 containment at line 246, the stop budget in `docs/rust-v2/guard-lifecycle.md:167` and daemon state preservation in `docs/rust-v2/operational.md:111`. The reported guest runs at `docs/rust-v2/live-lab.md:225` stopped before SUPERVISED.

### Targeted tests

The first command passed 41 tests, with 0 failed, 0 ignored and 369 filtered out. Cargo reported a 10 min 18 s build and a 0.17 s test run.

```sh
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib runtime::container::tests -- \
  kernel::docker_inspect::tests runtime::staging::tests runtime::manager::tests::step8 \
  runtime::guard::tests::guard_ends running::stop::tests guard_lifecycle::chain::tests \
  guard_lifecycle::spine::tests
```

The second command passed 9 additional tests, with 0 failed, 0 ignored and 401 filtered out. Cargo reported a 0.08 s test run.

```sh
nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib runtime::status::tests -- \
  inventory::tests::product_guard_inputs_are_exactly_the_empty_set \
  runtime::manager::tests::d3_new_lifecycle_needs_proven_executors \
  runtime::manager::tests::product_step7_refuses_typed_and_step8_never_notifies \
  runtime::guard::tests::executor_custody_maps_to_the_stop_step \
  runtime::guard::tests::stop_waits_for_stopping_or_exit_and_is_bounded
```

All 50 selected unit tests passed. The restart test asserts the fake's supplied process identity (`runtime/container.rs:1177`). The timing tests sum declared budgets (`runtime/container.rs:1327`, `attachment/operational/running/stop/tests.rs:186`). The tests exercise those contracts without establishing Docker restart freshness or a wall-clock bound.

Review and verification took approximately 13 minutes, including compilation. The sole deliverable is this review. No API is exposed and no crate was modified. The review used no privileged test, live lab, Docker daemon, real credential or service-manager operation. No host networking was changed and no cleanup or post-lab link listing was required.

**NOT_TESTED.** Product SUPERVISED on runit or systemd, live packet containment, old-process retirement, crash/reboot persistence, live daemon state preservation, and end-to-end readiness and stop time.
