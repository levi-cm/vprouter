# Runtime plan (binding): single-Mullvad-exit native runtime on systemd and runit

Status: binding integration plan, 2026-11-18. It merges two independent designs:
- `runtime-plan-opus55.md` ("P55"): the **primary design**. Its §1 activation spine, §2 process
  model, §3 service-manager abstraction, §4 container lifecycle and §7 refusals are adopted
  unless this file says otherwise.
- `runtime-plan-opus5.md` ("P5"): **additional blockers** that P55 missed (see §2 below).

If this file disagrees with either source plan, this file wins. If the source plans disagree with
`docs/rust-v2/IMPLEMENTATION.md`, the contract wins: report the conflict, don't resolve it silently.

## 1. Final decisions

| Topic | Decision |
| --- | --- |
| Activation | P55 §1: the new custody chain is the spine. `BootstrappedOwner → PendingActivation → ActivatedOwner → PendingOperation → OperationalExit`. The parent stays `secret_boundary::pristine()` for life. `GuardTransport::activate` stays lab-only. P5's `GuardTransport::adopt` is **rejected**: the old `ObservationAudit` calls `NativeNetwork::observe`, which taints once WG is in the namespace (`crates/vprouter-network/src/native.rs:402-405,441-449`, verified). Old method *bodies* are lifted into `audit.rs` as functions over public receipts. |
| Entry point | New binary `vprouter-owner` in `vprouter-launch` (`run`, `finish`, `check`). It is single-threaded, has no tokio, and never parses profiles. The `vprouter` CLI only reads published status or talks to the root control socket. |
| Service managers | `supervision::Manager` enum `{Systemd, Runit}` (P55 §3.2–3.4). Runit uses its own cgroup v2 subtree `/sys/fs/cgroup/vprouter-v2/<digest>/…`, runsv provenance, `./check`, `./finish` and a separate `ManagerWatchdog`. Native `sd_notify` with no libsystemd. Service readiness = "supervised and contained", never exit READY. |
| Kernel allowlist | **(P5)** `removed_scope_contract()` (`crates/vprouter-launch/src/supervision.rs:754-763`) is a literal osrelease allowlist and refuses kernel 6.18 (and any non-listed Debian/Arch kernel). Replace it with a behavioural probe: create a throwaway child cgroup, populate it, empty it, `rmdir`, and verify the removed-scope semantics the code relies on. Fail closed if any step deviates. |
| Docker cgroup driver | `DockerCgroupLayout::{SystemdScope, Cgroupfs}`. `Cgroupfs` means exactly `/docker/<id>` with an empty `CgroupParent`. Supported combinations: systemd+systemd, systemd+cgroupfs, runit+cgroupfs. **runit+systemd-driver is refused.** |
| LSM | `LsmAttr::{Unconfined, NoAttrLsm}` exactly as P55 §3.5. This host matches `NoAttrLsm`. |
| `/dev/net/tun` | **(P5)** Measure first: does tailscaled, as launched by the guard (daemon role, its own cgroup leaf, DATA netns), need the gateway container's device allowance? If it does, add `DeviceAllowance::TunOnly` with an exhaustive exact-match test (`c 10:200 rwm`, path `/dev/net/tun`, nothing else). If it doesn't, keep `devices` empty. Record the measurement in the WP report. |
| Image identity | **(P5 + P55 §4.4)** Locally built images have no RepoDigest (`evidence.rs:58-81`). Add `ImagePin::{RepoDigest, LocalPin}`. `LocalPin` binds image ID + config digest + bundle sha256 from a root-owned 0600 record `/var/lib/vprouter-v2/<digest>/image.json` written by the staging producer. It is re-verified on every admission. Do not use a throwaway registry. |
| Staging | P55 §4.3: `StagingEvidence` gains exactly one product kind, `vprouter_gateway_v1`, produced by `spec::StagingProducer` after the confined Docker lifecycle child starts the container. `parse` of operator bytes keeps refusing. |
| Docker writes | Only in a confined child, `kernel/docker_lifecycle.rs`: Docker HTTP ingress taints (`docker.rs` test `raw_http_ingress_taints_before_invalid_response_is_parsed`). Four verbs only: create, start, stop, remove. `GatewayCreate` is a closed struct (P55 §4.2). |
| Host firewall | Supported: hosts whose Docker FORWARD drop lives in nft `ip filter FORWARD` (iptables-nft; Debian 13 and Arch defaults), as cooperated with by `crates/vprouter-netfilter/src/cooperation.rs`. **iptables-legacy hosts get a typed refusal** `host_firewall_legacy_unsupported`. This includes this test host (`iptables v1.8.11 (legacy)`, `-P FORWARD DROP` + `DOCKER-USER`, `DOCKER-FORWARD`, `ts-forward`; verified). Legacy cooperation is follow-up work with its own security review. |
| Host sysctls | Read-only. Host `net.ipv4.ip_forward` must already be 1, otherwise refuse `host_ipv4_forwarding_disabled`. DATA forwarding is set through container create `Sysctls`. Shared sysctls are never written. |
| Live tests | P55 §6: run in KVM guests on this host (QEMU slirp networking, `filter-dump` WAN captures). R1 = Void glibc + runit + Docker cgroupfs + **iptables-nft**; R2 = Debian 13 + systemd; C1 = client. The bare host only runs disposable-netns labs, the `vprouter-v2-test-*` cgroup subtree, labelled `NetworkMode none` containers and a `vprouter-v2-test-*` runit service. Bare-host WAN forwarding is refused (see host firewall). `qemu-system-x86_64` is not installed yet; WP-J installs it with xbps. |
| Timing | Native vprouter binaries run natively here; only Claude agents are emulated. Do **not** relax any deadline. Report misses as FAIL/UNVERIFIED. |

## 2. Blockers P55 missed that this plan adds (from P5, verified)
1. Osrelease allowlist in `removed_scope_contract()` (see §1). Owned by WP-A.
2. `sd_notify` is unimplemented for **both** managers. `release.py` emits `Type=notify` with no sender. Owned by WP-A (sender) and WP-I (templates).
3. RepoDigest requirement → `ImagePin::LocalPin`. Owned by WP-B (`evidence.rs`) and WP-C (record producer).
4. `/dev/net/tun` production evidence. Owned by WP-B (`evidence.rs`) and WP-C (measurement on host Docker).
5. The runit-ready CLI host check already exists (`crates/vprouter-linux/src/host.rs:85-87`). Keep it.

## 3. Work packages, ownership and waves

Each WP runs in its own git worktree branched from `runtime/integration`. The integrator (the parent
session) merges in dependency order and resolves `mod`-line conflicts in shared roots
(`lib.rs`, `kernel.rs`, `attachment/operational.rs`, `Cargo.toml`). If a WP adds a module, it adds
only the single `mod`/`pub mod` line in a shared root and nothing else there.

### Wave 1 (parallel now)

| WP | Scope | Owns (exclusive) | Source plan sections |
| --- | --- | --- | --- |
| **WP-A** Supervision | `Manager` enum; move the systemd D-Bus code verbatim to `supervision/systemd.rs`; runit backend (provenance, leaves, placement, `cgroup.kill`, `ManagerWatchdog`); shared `supervision/cgroup.rs`; native `supervision/notify.rs`; replace `removed_scope_contract` with a behavioural probe | `crates/vprouter-launch/src/supervision.rs`, `supervision/**` | P55 §3.1–3.4, §5 WP1; P5 §3, §7 gap 1–2 |
| **WP-B** Platform admission | `DockerCgroupLayout` + `cgroup_path`/ancestry/producer-link variants; `LsmAttr::NoAttrLsm`; `ImagePin::LocalPin` verifier; `DeviceAllowance::TunOnly` (only if WP-C measures it necessary; implement the type gated by an exact-match verifier either way); `crates/vprouter-linux/src/platform.rs`: `HostFirewall` probe and read-only forwarding admission | `crates/vprouter-launch/src/{process.rs, evidence.rs}`, `crates/vprouter-linux/src/platform.rs` | P55 §3.5, §5 WP2; P5 §5 WP3, §7 risks 3, 5 |
| **WP-C** Docker lifecycle + gateway image + staging | `DockerClient::{create_gateway,start,stop,remove}` (`vprouter-linux/src/docker/lifecycle.rs`); confined child `kernel/docker_lifecycle.rs` (modelled on `kernel/docker_query.rs`); `spec::StagingProducer` + `vprouter_gateway_v1`; image record writer; `images/gateway/Containerfile` + `tools/image/build.sh` (offline build: `--network=none --pull=false`, digest-pinned base); `/dev/net/tun` measurement | `crates/vprouter-linux/src/docker.rs`, `docker/**`; `crates/vprouter-launch/src/{spec.rs, programs.rs, kernel/docker_lifecycle.rs}`; `images/**`; `tools/image/**` | P55 §4, §5 WP3; P5 §4, §5 WP2/WP4 |
| **WP-D** Secret-free observation | `NativeNetwork::observe_public() -> Result<PublicSnapshot>` (never `GetDevice`); `WireguardObserver` long-lived confined role in DATA that returns `PublicWireguard` (private and preshared key attributes dropped inside the child); a guard test that no product path calls `observe()` on a WG-bearing namespace | `crates/vprouter-network/src/{native.rs, public.rs, secret_role.rs, secret_role/**}`, `crates/vprouter-native-role/src/wireguard.rs`, `crates/vprouter-launch/src/kernel/wireguard_role.rs` | P55 §1.2 (2), §5 WP4 |
| **WP-E** Activation continuation | `PendingActivation`/`ActivatedOwner` (A1–A6), journal kinds `ActivationIntent`/`ActivationResult`, `NativeNetwork::activate_bound` (body of `activate_quarantined`, but taking chain receipts, not a `Profile`). The A5 public audit goes through a narrow seam fn in `kernel/activation.rs` that the integrator wires to WP-D's `observe_public` + `PublicWireguard`; until then it returns `Err(Unavailable)` | `crates/vprouter-launch/src/attachment/operational/activation.rs`, `kernel/activation.rs`, `owned.rs` (+ `owned/**`), `crates/vprouter-network/src/guarded.rs`; `attachment/operational/bootstrap.rs` only for `BootstrappedOwner` consuming accessors | P55 §1.3, §5 WP5 |
| **WP-J** Live lab | `tools/live-lab/**`: install `qemu` via xbps; pinned Void glibc guest with runit, Docker cgroupfs and iptables-nft; reuse the Debian 13 pin (`docs/rust-v2/lab-image.json`, `tools/leak-lab/vm/*`); QEMU runs unprivileged, slirp networking + `filter-dump`; read-only host snapshot/diff guard; capture + marker tooling; secret file delivery over loopback SSH; redacted report generator. DoD: secret-less dry run with all positive controls | `tools/live-lab/**`, `docs/rust-v2/live-lab.md` | P55 §6, §5 WP10; P5 §6 positive controls |

### Wave 2 (after wave-1 merges)

| WP | Scope | Owns | Depends |
| --- | --- | --- | --- |
| **WP-F** Operational stage | `audit.rs` (`ActiveAudit`: lifted `ObservationAudit`, `ReadyPublication`, `lease_health`, `ready_with_executors`); `PendingOperation`/`OperationalExit` O1–O5 | `handoff.rs, daemon.rs, actual.rs, expiry.rs, publisher.rs, transport.rs, audit.rs, attachment/operational/running.rs` | WP-D, WP-E |
| **WP-G** Enrollment | Auth key via an inherited protected FD into a confined one-shot DATA role; `Document`; `PreservedEnrollment` | `enrollment.rs, enrollment/**`, `vprouter-worker/src/{localapi.rs, enroll_main.rs}`, worker `Cargo.toml` | WP-F interfaces |
| **WP-H** Owner runtime | `vprouter-owner run/finish/check`; productize `PendingOwner::spawn`; reconciliation (P55 §2.4); `control.sock`; notify/watchdog wiring | `runtime.rs, runtime/**, run_main.rs, owner.rs, expiry_owner.rs, lib.rs, main.rs, launch Cargo.toml` | WP-A, B, C, E, F |
| **WP-I** CLI + release | `status`/`probe` read `status.json` (public-only loader; no `load_configuration`); status schema in `vprouter-core`; release templates: one `vprouter-v2-owner@.service` and `/etc/sv/vprouter-v2-owner-<d>/{run,finish,check,log/run}`; remove `NoNewPrivileges`/empty `CapabilityBoundingSet` from the owner unit | `crates/vprouter/src/**`, `crates/vprouter-linux/src/{status.rs, lib.rs}`, `crates/vprouter-core/src/status_document.rs`, `tools/release_engineering/**`, `docs/rust-v2/agent-guide.md` | WP-A notify semantics |

Wave 3: integration on host → R1 (runit) live run → R2 (systemd) live run → fault matrix → release.

## 4. Rules for every implementer (binding)

**Safety on this shared host.** The user's real `tailscaled`, the `t3code` service, other users'
sessions and processes, and global host networking are off limits. The host has passwordless sudo,
so you must police yourself:
- Never modify host-netns links, addresses, routes, `ip rule`, sysctls, iptables or nft tables
  you did not create. Never `iptables -F/-X`, `nft flush ruleset`, `nft delete table` on a table you
  didn't create in this test, or `ip link del` of a link you didn't create.
- Privileged tests may only use:
  - disposable netns (`unshare` or `ip netns add vprt-<nonce>`), deleted afterwards;
  - cgroups under `/sys/fs/cgroup/vprouter-v2-test-<nonce>/` (no root `subtree_control` writes);
  - Docker containers labelled `vprouter.test=<nonce>` with `NetworkMode none`, cleaned up by
    label + ID only. Never restart dockerd, never edit `/etc/docker`, never prune.
- Kernel module autoload can leak into the host netns: loading `dummy` with its default
  `numdummies=1` creates a host `dummy0`, and dhcpcd then gives it `169.254/16` (this happened
  in wave 1). Before the first `type dummy` link after a reboot, run
  `sudo modprobe dummy numdummies=0`. After any privileged test, check that `ip -br link` in the host
  netns is unchanged.
- No runit service other than `/etc/sv/vprouter-v2-test-*` (linked into `/var/service` only while
  the test runs). Never touch `/var/service/{tailscaled,t3code,docker}` or anything else.
- Kill only PIDs you started. Never open the user's `/var/run/tailscale/tailscaled.sock`.
- No secrets exist yet. Never put key material in argv/env/logs/fixtures. Use synthetic keys
  generated in-test, as existing tests do.

**Build hygiene (4 slow cores shared with other sessions; 15 GiB RAM).**
- Seed your target dir first: `cp -a --reflink=always /home/opsec/.t3/scratch/2026-11-18-you-should-clone-my-bp-ce2d539b/vprouter/target ./target`
  (btrfs reflink: instant and nearly free; deps are reused).
- Run cargo with `nice -n 10` and `CARGO_BUILD_JOBS=2`. Prefer `cargo check -p <crate> --all-targets`
  and targeted `cargo test -p <crate> --lib <filter>`. **Never run the full workspace test suite**;
  the integrator does that.
- Toolchain: system Rust 1.99. `rust-toolchain.toml` (1.97) is ignored here. Don't edit it.
- Before finishing: `cargo fmt` (touched crates) and `cargo clippy -p <crate> --all-targets -- -D warnings`
  for every crate you touched. Keep `Cargo.lock` unchanged unless a new dependency is indispensable;
  if so, justify it in your report.
- On this host the bundled `grep`/`find` crash with "Illegal instruction". Use `/usr/bin/grep`,
  `/usr/bin/find` or `rg`.

**Code organization.**
- Follow the existing style: dense, typed state machines, one-pointer continuation handles that retain
  custody on `Drop`, `Result` errors with typed reasons, and comments that cite the contract.
- Prefer new focused modules over growing `kernel.rs`/`transport.rs`. No `unwrap` on fallible
  runtime paths. No new `unsafe` without a `// SAFETY:` comment and a test.
- Edit only files your WP owns (plus single `mod` lines in shared roots). If you truly need a change
  in a file owned by another WP, don't make it: describe the exact change in your report.
- Update the relevant doc in `docs/rust-v2/` for your area: short, factual, and listing what is
  NOT_TESTED.

**Git.** Commit to your worktree's branch in small logical commits with conventional messages
(`feat(launch): …`, `test(network): …`). Do not push, rebase onto other branches or merge.

**Report (your final message).** Your branch and HEAD SHA. What you built (types/functions with
`file:line`). Exact test commands with pass/fail counts. Privileged tests you ran on the host and their
cleanup. What is NOT_TESTED or deferred. Requests for changes in files you don't own. Any place where
you disagreed with this plan and why.
