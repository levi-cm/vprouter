# Wave 5 independent review of the wave 4 runtime

Reviewed `a8dd1dc146b78f0cc85136f6bca9147363a513bb` on `w5-e1-review-sol`. The scope was owner step 6b, the guard fork and readiness gate, the guard stop verbs, and the W4-C custody chain. The merged owner still refuses at step 7.

## Findings

### 1. High — Restart can reuse the old gateway process

- **Locations** `crates/vprouter-launch/src/runtime/staging.rs:80`, `crates/vprouter-launch/src/runtime/container.rs:213`, `:235`, `:270`, `:302`, `:356`, and `crates/vprouter-linux/src/docker/lifecycle.rs:357`.
- **Contract** Recovery requires a fresh gateway process and DATA namespace with the same container ID where possible. The staged record must identify a container that the current allocation owns before the owner starts it. See P55 §2.4 and `owner-runtime.md:123`.
- **Scenario** After an owner crash, the journal's scopes drain while Docker's gateway PID 1 stays alive. The staged spec is projected as `Stopped` without consulting Docker. In `RestartContainer`, `POST start` returns 304 for the already-running gateway. The confined writer treats 304 like 204, and step 6b issues a new spec with the old `StartedAt` and process start ticks. The guard can later receive the prior DATA namespace as if it were fresh. The reboot arm takes the same path if the container was started since reboot. Also, a stopped staged container with a stale generation or a changed restart policy gets started before the post-start inspect refuses it.
- **Minimal fix** Before any restart write, bind the staged allocation and validate the exact Docker object and its static configuration in the confined child. For a verified running object, prove stop before start. Preserve a fresh-start result in the internal protocol or prove a changed process incarnation from readbacks, and refuse an unexpected 304. Keep the public Docker verb signatures and the AppArmor gate.
- **Confidence** High. The protocol explicitly accepts 304 and the restart dispatch has no prior container observation or incarnation comparison.

### 2. High — A complete step 6b stage can permanently wedge a journal-less restart

- **Locations** `crates/vprouter-launch/src/runtime/reconcile.rs:109`, `crates/vprouter-launch/src/runtime/container.rs:123`, `:213`, `:274`, and `crates/vprouter-launch/src/runtime/manager.rs:414`.
- **Contract** A restart after an interrupted start must recover proven owned state and retain quarantine while ownership is uncertain. Docker should keep the same container ID where possible.
- **Scenario** The first start successfully persists both files and clears `<exit>.created.json`. Step 7 refuses in this base, or a future owner dies before step 6c opens the journal. The next admitted attempt (including after a reboot) has `Journal::None`, quiet or absent scopes, and a staged container. Reconciliation always returns `Fresh` for that journal state. `Fresh` ignores the staged ID and attempts a second create with the same fixed name. Docker refuses the name conflict. Stopping the first container manually still leaves the name occupied, so later attempts repeat the failure.
- **Minimal fix** Add a recovery arm for a complete owned stage with no journal and no old role scopes. Validate the pair and the exact Docker object, then use the verified restart path. A conflict with unproven ownership must remain ambiguous.
- **Confidence** High. The dispatch follows directly from the inputs above, and the merged step 7 supplies the journal-less case.

### 3. Medium — The created record cannot recover two ordinary crash windows

- **Locations** `crates/vprouter-launch/src/runtime/container.rs:199`, `:256`, `crates/vprouter-launch/src/runtime/staging.rs:270`, and `crates/vprouter-linux/src/docker/lifecycle.rs:357`.
- **Contract** A Docker create with an uncertain result must leave enough durable intent to reconcile it. Cleanup of a recorded container must tolerate interruption between Docker removal and record deletion.
- **Scenario** Docker commits the create and the owner dies before receiving or durably recording the ID. The stopped container occupies the fixed name, and the next owner has neither a stage nor a created record. Alternatively, cleanup successfully removes a recorded container and the owner dies before unlinking the record. The next cleanup starts with `Stop` on that missing ID. Docker's 404 is rejected, so the stale record never clears and no future attempt reaches create. Both paths retain the refusal and require manual recovery.
- **Minimal fix** Persist a unique create intent before the POST and bind it to the closed create request. Resolve an uncertain result using confined readback of the exact name, intent, ownership tuple, image, and configuration. Keep ambiguous objects untouched. Clear the created record after confined proof that its exact ID is absent. Keep daemon-side request completion uncertainty distinct from child reap.
- **Confidence** High from the order of Docker operations and record writes.

### 4. High — Owner stop can leave a step-6b container alive and return success

- **Locations** `crates/vprouter-launch/src/runtime/manager.rs:717`, `:812`, `:951`, `crates/vprouter-launch/src/runtime/stop.rs:82`, `:148`, `crates/vprouter-launch/src/runtime/guard.rs:124`, and `crates/vprouter-launch/src/runtime/staging.rs:338`.
- **Contract** Owner fallback stops a gateway that the guard could not stop. A clean owner stop requires evidence for a started resource and retains quarantine. See `owner-runtime.md:303` and `gateway-image.md:303`.
- **Scenario** Step 6b stages a real running gateway, step 7 returns `GuardExecutors`, and the operator sends TERM. `lifecycle_started` is set only by `Settled::Supervised`. The owner therefore reports the container as `NotStarted`, never calls Docker stop, and can return 0. Readiness expiry also returns directly before the stop sequence. Even if the fallback is called, it loads only the spec, so a successful start followed by staging and abort failure can leave a running container known only by the created record. Once a real guard is wired, reporting `Running{Stopping}` or a terminal service error likewise suppresses fallback even if the guard never reached `ContainerStop`.
- **Minimal fix** Track container custody at step 6b, independent of supervision. Route TERM and readiness failure through verified cleanup where custody exists. Resolve the staged or created ID with the protected readers and validate ownership before mutating Docker. Separate stop acknowledgement, terminal guard status, and proof of container stop. Keep the fallback active until the last of those is established.
- **Confidence** High. The first two cases are reachable with the merged step-7 refusal. The acknowledgement case requires a wired guard slot.

### 5. Medium — Image pinning conflates the repository digest with Docker's image ID

- **Locations** `crates/vprouter-launch/src/runtime/container.rs:98`, `:134`, `crates/vprouter-launch/src/kernel/docker_inspect.rs:403`, `crates/vprouter-launch/src/evidence.rs:266`, and `crates/vprouter-launch/src/image_pin.rs:244`.
- **Contract** A named immutable image pins the manifest or index, while `StagingEvidence.content_id` pins the actual daemon-local image object. The plan requires both local and repository pins and preserves the classic Docker store path. See `gateway-image.md:108` and P55 §4.4.
- **Scenario** A classic-store daemon holds a correctly pinned image with `RepoDigests=[repo@sha256:M]` and `Id=sha256:C`, where the manifest digest `M` and config digest `C` differ. Step 6b asks for image ID `sha256:M`. A daemon that cannot resolve a bare manifest digest refuses the GET. Even if lookup resolves it to `C`, the exact image-ID comparison rejects it. A local pin whose record names a repository digest distinct from its image ID has the same mismatch.
- **Minimal fix** Resolve the immutable reference in the confined child, bind the requested repository digest to the returned image, and carry the exact reported image ID separately into creation and staging. For `LocalPin`, verify the protected record against the resolved image ID. Retain exact post-start identity, architecture, and bundle checks.
- **Confidence** High for the unequal-digest refusal. The classic-store shape is documented in `gateway-image.md` and `deploy.md`. No live daemon was queried for this review.

### 6. Medium — Step 6b and step 7 accept an incomplete verification of the staged pair

- **Locations** `crates/vprouter-launch/src/runtime/container.rs:395`, `crates/vprouter-launch/src/runtime/manager.rs:324`, `:345`, and `crates/vprouter-launch/src/runtime/staging.rs:370`.
- **Contract** D6 hands off the persisted spec and matching evidence. An ambiguous pair must stay blocked before the guard fork. The persisted evidence must satisfy the protected-path, parser and reviewed-artifact checks.
- **Scenario** After a restore or storage fault, `<exit>.launch.json` is complete and matches the allocation while `<exit>.staging.json` is a zero-length regular file. The step-7 check accepts the pair because it only checks the sibling's file type. Today the owner then reports the generic executor seam, masking the ambiguous pair. Step 6b's post-write `load_accept` similarly binds the spec against the caller's in-memory evidence and would report success over damaged persisted evidence. The guard's later `guard_evidence` reader would refuse the same pair.
- **Minimal fix** Use the existing protected `load_evidence` and `accept` checks for both readbacks. For the step-6b transaction also compare the persisted spec and evidence to the values just minted, and leave the created record in place on readback failure.
- **Confidence** High. The only step-7 evidence check is `is_file`, and `load_accept` never opens the evidence file.

### 7. High — The synchronous retry can overrun the 60-second readiness deadline

- **Locations** `crates/vprouter-launch/src/runtime/manager.rs:76`, `:717`, `:804`, `crates/vprouter-launch/src/runtime/container.rs:77`, `:322`, `crates/vprouter-launch/src/kernel/docker_inspect.rs:448`, `:543`, and `crates/vprouter-launch/src/kernel/docker_lifecycle.rs:202`, `:294`.
- **Contract** `READINESS_BOUND` covers admission to supervised readiness. The advertised 35.5-second step-6b budget must leave a guaranteed 14.5 seconds after quarantine for the remaining steps.
- **Scenario** A first admitted attempt takes around 45 seconds through quarantine, near-budget Docker stages and an abort, leaving a recorded container. The next admission probe returns before its 10-second timeout, for example at about 54 seconds since first admission. The loop enters another whole `advance`, during which leftover stop and remove alone can take 19 seconds. The top-of-loop check cannot run at 60 seconds. If the retry instead succeeds after the bound once step 7 is wired, `Readiness::settled` marks it supervised and disables the overdue check. Also, both Docker helpers have a post-timeout reap loop of up to 1,024 separate 10 ms polls. For a child that cannot immediately exit after SIGKILL, those polls consume time outside the advertised verb deadlines. Inspect pins the reported process after its deadline-gated collect.
- **Minimal fix** Start an absolute boot-clock readiness deadline at first admission and pass it through every retry, prerequisite and notification. Refuse to start work whose budget cannot fit, reserve bounded cleanup time, and move remaining reap work to retained, polled custody. Treat the 35.5-second sum as child-operation budgets until the enclosing path has a real bound.
- **Confidence** High for the deadline bypass and independent reap allowance. Numerical timings are source budgets, with no wall-clock measurement.

### 8. High — The ready transition can publish with stale or missing quarantine proof

- **Locations** `crates/vprouter-launch/src/runtime/manager.rs:164`, `:235`, `:392`, `:425`, `:438`, `crates/vprouter-launch/src/runtime/lifecycle.rs:73`, and `crates/vprouter-launch/src/supervision/notify.rs:29`.
- **Contract** Step 8's READY or runit stamp means current supervision and containment. P55 §3.4 requires readback across all three scopes. D11 leaves activation to the guard after readiness.
- **Scenario** With step 7 connected, a firewall service reload removes the host quarantine after step 5's readback and before step 8. The boolean stays true, leaf verification succeeds, and `SupervisedContained::attest` rechecks the owner and removed-scope contract but no firewall. The notifier can publish READY without containment. Even in a healthy run, wiring only step 7 reaches the old step 9 after sending READY. Its `quarantine: || false` makes `advance` immediately return `Failed`, so the build would notify and then fail every successful attestation.
- **Minimal fix** Require current readback of the three intended containment policies and the installed executors at the readiness edge. Finish all owner readiness checks before emitting the notification. Remove the obsolete owner step-9 call from the D11 path and gate the guard's A1 on successful readiness notification.
- **Confidence** High for the gate's inputs and unconditional post-notify failure. Both scenarios require step 7 to be wired.

### 9. High — D3 stops polling the executors it is waiting to verify

- **Locations** `crates/vprouter-launch/src/runtime/guard.rs:188`, `crates/vprouter-launch/src/owner.rs:2449`, `:2514`, `:2593`, `:3050`, `crates/vprouter-launch/src/expiry_owner.rs:549`, `:677`, and `crates/vprouter-launch/src/runtime/manager.rs:763`.
- **Contract** An exit 0 can start a new lifecycle without backoff after terminal containment is proven. The owner must keep collecting independent terminal actors and journal writes while the slot is terminal.
- **Scenario** The clean D2 guard exits 0. At least one expiry executor still has a completion to deliver or has yet to be reaped when `service_tick` observes the exit. It sets `terminal`. `Forked::finish_terminal` then calls the same `service_tick`, which immediately returns on every iteration and never reaches `service_completions`. `finished()` cannot advance. The owner hits the stop timeout and exits 1 instead of honoring the clean D3 restart. A completion collected just before terminalization can also outlive the call unless durable journal completion is checked before discarding the slot.
- **Minimal fix** Reuse the terminal collection and journal drain pattern in `DeploymentOwner::poll_once` for the runtime slot, and require proven completion before clearing it. Reap and classify the guard's own wait status before deciding D3, and keep the existing stop/backoff behavior for unproven exits.
- **Confidence** High. The production `Forked` uses the terminal early return. The pure classifier tests only cover the decision after a status and proof are supplied.

### 10. Medium — Runit can refresh a supervised stamp after losing the guard

- **Locations** `crates/vprouter-launch/src/runtime/manager.rs:740`, `:777`, `crates/vprouter-launch/src/supervision/notify.rs:246`, `:270`, and `crates/vprouter-launch/src/supervision/runit.rs:479`.
- **Contract** `sv check` only succeeds when the current invocation is supervised and contained. Failure or a new lifecycle before attestation revokes that readiness.
- **Scenario** An attested guard dies. The owner sends `STATUS=failed ...` and waits in terminal drain while it remains alive in its owner leaf. Runit's notifier keeps its internal `supervised` latch set on `Status`, so it writes a fresh `Supervised` stamp carrying the failed status text. The runit checker validates the stamp phase and owner membership and returns success. If D3 reaches `Starting`, that message can keep the same latch alive across the new lifecycle. A failed initial READY stamp write has a related result. The notifier sets the latch before the write, so after a transient storage error a later status or watchdog write can stamp `Supervised` after step 8 returned false.
- **Minimal fix** Add explicit internal readiness invalidation for guard loss and new-lifecycle entry. Write a non-supervised runit stamp at invalidation and set the latch only after a successful READY stamp. Define how the systemd service signals or exits when it can no longer uphold readiness.
- **Confidence** High from the latch updates and the runit check predicate. Both cases need a wired step 7.

### 11. High — The guard stop arithmetic understates actual Offline and daemon waits

- **Locations** `crates/vprouter-launch/src/attachment/operational/running/stop.rs:75`, `:95`, `:125`, `:279`, `:348`, `crates/vprouter-launch/src/handoff.rs:680`, `crates/vprouter-launch/src/audit.rs:727`, `crates/vprouter-netfilter/src/enforcement.rs:111`, `crates/vprouter-netfilter/src/actuator.rs:402`, and `crates/vprouter-launch/src/guard_lifecycle/engine.rs:299`.
- **Contract** The whole stop half must fit 45 seconds with the fixed 6-second container grace. See `guard-lifecycle.md:159`.
- **Scenario** A serving ladder enters Offline through `Handoff` and `ActiveAudit`, which call `Enforcement::offline`, as the pre-O1 path also does. HOST, DATA and TRANSPORT run serially, and each `install_quarantine` creates its own 5-second deadline. Three successful installations near those limits can take close to 15 seconds against the advertised 3. If tailscaled then ignores the first TERM for its full 3 seconds, `stop_daemon` gives `stop_and_reap` a second 3-second grace. The budget counts 1 second for this wait. Substituting those actual allowances yields 58 seconds against the stated 44, before extra audit, heartbeat exchanges or Docker timeout cleanup. Per-stage beats bound the intended heartbeat gap. The engine has no deadline for the whole stop sequence.
- **Minimal fix** Thread a shared stop deadline through Offline transactions, their readbacks, and the Docker wait. Give the launch child only the remaining daemon-stage budget after waiting on its main pidfd. Budget the actual exchanges and all reap paths, keeping timed-out containment actors in retained custody. Keep 45 seconds and `STOP_GRACE` fixed.
- **Confidence** High for the two budget mismatches. The envelope is derived from code and was not timed on a live ladder.

### 12. Medium — A repeated daemon stop can erase a failed state-retention check

- **Locations** `crates/vprouter-launch/src/attachment/operational/running/stop.rs:337`, `:348`, `:363`, and `crates/vprouter-launch/src/daemon.rs:627`.
- **Contract** `Absent` means the ladder never acquired the resource or already proved it stopped. State preservation is part of daemon-stop success, and retries must retain a failed proof.
- **Scenario** A parked ladder measures a real `tailscaled.state`, stops and reaps the daemon child, then finds that the state file disappeared. The first `stop_daemon` returns `MountState`, but the daemon and child options were already taken. A second call returns `Absent` and lets the caller proceed as if this ladder never owed the state proof. The current engine aborts the first stop run. The error becomes a false absence for a caller retrying the verb on the retained ladder.
- **Minimal fix** Retain the measured state and daemon pin until both readbacks succeed, or retain a distinct failed stop result once the process has been reaped. Reserve `Absent` for never acquired or fully verified stopped custody.
- **Confidence** High for the retry behavior. The existing idempotence test uses a ladder with no resources behind its handles.

## Checks that held in the reviewed paths

- Host admission and step-5 quarantine refusal short-circuit replay, Docker work, and the notification in `crates/vprouter-launch/src/runtime/manager.rs:139`.
- Fresh create uses a closed, digest-addressed request with `NetworkMode=none`, dropped capabilities, a read-only root, and `RestartPolicy=no` in `crates/vprouter-linux/src/docker/lifecycle.rs:170`. Wrong image evidence refuses before the create in `crates/vprouter-launch/src/runtime/container.rs:224`.
- Raw Docker replies stay in the confined child on the reviewed inspect path. The parent checks the response kind, echo, width and shape, and uses a pidfd with an exact Docker cgroup check for the reported running PID. See `crates/vprouter-launch/src/kernel/docker_inspect.rs:263`, `:312`, `:363`, and `:500`.
- Individual staging file publication uses exclusive no-follow temporary files, file sync and rename, with evidence written first. The guard has a protected, reviewed-artifact evidence loader and the generic parser still refuses operator-supplied staging authority. See `crates/vprouter-launch/src/runtime/staging.rs:199`, `:220`, `:383`, and `crates/vprouter-launch/src/spec.rs:129`.
- Step 7 verifies the staged spec's complete allocation and remains a typed refusal. The gate requires both readback flags and every required leaf on both manager paths before the notifier. Guard progress alone cannot set the attested status bit. See `crates/vprouter-launch/src/runtime/manager.rs:209`, `:235`, `:324`, `:414`, and `crates/vprouter-launch/src/runtime/status.rs:107`.
- The wave-4 fork accepts the owner-bound attempt and selects an empty product descriptor set before adding the guard-only gate. The child checks descriptor identities and replaces unselected registered descriptors with inert slots before invoking the guard body. See `crates/vprouter-launch/src/owner.rs:838`, `crates/vprouter-launch/src/inventory.rs:532`, `:564`, and `crates/vprouter-launch/src/kernel.rs:3621`.
- Stop checks the ladder creator before touching custody and signals the recorded processes through retained pidfds. The LocalAPI verb closes and latches the parked ladder's own stream. The engine orders Offline before process teardown and forces a beat before each stage. See `crates/vprouter-launch/src/attachment/operational/running/stop.rs:196`, `:377`, `crates/vprouter-launch/src/daemon.rs:787`, `:809`, and `crates/vprouter-launch/src/guard_lifecycle/engine.rs:299`.
- W4-C binds the journal and allocation and pins profiles without reading them. A missing profile gives typed `Configuration`, and missing owner custody parks without activation. Its parked lock does starve an independent owner lock, as the brief already records. D11 assigns the lock to the owner and makes that specific W4-C issue superseded. Keep the owner-only journal origin and verify the inherited descriptor identities as part of the new handoff. See `crates/vprouter-launch/src/guard_lifecycle/spine.rs:98`, `:125`, `:185` and `crates/vprouter-launch/src/guard_lifecycle/chain.rs:67`.

## Plan and integrator decisions

- The binding runtime plan covers the single-Mullvad milestone. `IMPLEMENTATION.md:68` and `:70` still require the later multi-exit and direct packages. The local synthetic milestone leaves the real-client acceptance at `IMPLEMENTATION.md:87` pending. Within the reviewed scope I found no conflict between the binding plan and the implementation contract on those gates.
- P55 §2.2 puts the attachment chain in the guard. D11 explicitly supersedes that placement. I support the owner-hosted custody and journal design, preserving the frozen APIs and the confinement and creator checks. The D11 timing claim needs a propagated deadline and a bounded drain before the available headroom is established. Findings 1–12 request the exact changes outside this review's document ownership.

## Verification

| Exact command | Result |
| --- | --- |
| `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib runtime::` | 68 passed, 0 failed |
| `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib 'kernel::docker_inspect::'` | 6 passed, 0 failed |
| `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib 'guard_lifecycle::'` | 37 passed, 0 failed |
| `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p vprouter-launch --lib 'attachment::operational::running::stop::'` | 10 passed, 0 failed |
| `nice -n 10 env CARGO_BUILD_JOBS=2 cargo clippy -p vprouter-launch --all-targets --all-features -- -D warnings` | Passed |

121 unit tests passed. Review and verification took about 38 minutes elapsed, including the 25m 51s Clippy run.

**NOT_TESTED** Live Docker create/restart/crash recovery, either manager's real READY/stop behavior, real guard and executor drain, the ladder with live daemon or netfilter resources, and WAN traffic. No privileged tests ran, so there was no privileged-test cleanup or post-test `ip -br link` result. The reviewed scenarios are based on source paths. Existing unit tests exercise the available pure decisions, codecs, and fakes.

**API** This document introduces no runtime API or code changes.
