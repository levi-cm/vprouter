# Read-only native agent guide

This workspace provides an offline core and native observational preparation.
It does not contain a native guard, worker, activation helper, client guard,
service installer or applicable migration runtime. A schema-2 candidate is a
configuration artifact, not a runtime release. Existing legacy services and
identities are not changed by these commands.

Build from the repository root with the pinned Rust toolchain and Cargo.lock:

```console
cargo build --locked --offline --release -p vprouter
cargo fmt --all -- --check
cargo test --locked --offline --all-targets
cargo test --locked --offline --doc
cargo clippy --locked --offline --all-targets -- -D warnings
target/release/vprouter --help
```

Offline builds require the pinned toolchain and locked crates to have been
downloaded already. The CLI implementation launches no external processes.
The binary uses safe Rust, native files and a Unix-socket HTTP client.

Run the following commands as a user able to read the root-owned protected
configuration and profiles. The paths are operator-provided examples; these
commands do not install or create configuration, keys, directories or services.

```console
target/release/vprouter validate --config /etc/vprouter-v2/debdev.json
target/release/vprouter status --config /etc/vprouter-v2/debdev.json
target/release/vprouter probe --config /etc/vprouter-v2/debdev.json
target/release/vprouter diagnose --config /etc/vprouter-v2/debdev.json
target/release/vprouter migrate inspect --legacy-config /etc/vprouter/max-vprouter.json
target/release/vprouter migrate plan --legacy-config /etc/vprouter/max-vprouter.json --site debdev --expected-server de-fra-wg-404 --deployment-id debdev
target/release/vprouter migrate plan --legacy-config /etc/vprouter/max-vprouter.json --site debdev --expected-server de-fra-wg-404 --deployment-id debdev --output /root/vprouter-migration-plan.json
```

Only the last command can write a file, because `--output` was explicitly
supplied. Its parent must already exist and satisfy the protected-path rules.
The artifact is created exclusively with mode 0600, file fsync and parent fsync.
Existing files, symlinks and symlink parents are refused; no overwrite or
parent-directory creation occurs. A durability failure leaves the artifact for
operator inspection and returns an authored failure code.

Every ordinary success and failure writes JSON to stdout. Parser failures use
`invalid_arguments` without echoing argv. Only explicit help and version requests
write ordinary static text. Schema/profile validation exits 0 when no observed
preflight check fails; unknown checks remain visible and prevent host support
and readiness confirmation. Failed checks and incomplete inspections exit 2.
`diagnose` and all current plans exit 2 because required verification or
runtime implementation remains incomplete. `status` and `probe` exit 2
whenever the answer is not a fresh, verified READY, which includes every case
where no owner is running. Machine-readable
`capabilities` includes `guard_runtime:false`, the implemented command list and
the exact missing command list.

The unavailable operations are `exit add`, `exit remove`, `exit enable`,
`exit disable`, `migrate apply`, `migrate resume`, `migrate rollback`,
`client install`, `client select` and `client status`. Clap rejects them. There
are no deployment, apply or rollback instructions for this implementation.

## Host checks and ownership

Native preflight checks Linux 6.1 or newer; x86_64 or aarch64; Debian 13 with
systemd, Arch/CachyOS with systemd, or Void glibc with runit; a cgroup-v2 mount;
and a root-owned TUN character device with Linux device number 10:200. PID 1
identifies the manager. The binary's GNU/musl compiler target is never used as host
evidence. This package has no reliable native host-libc probe, so Void adds an
explicit `void_host_glibc:NOT_TESTED` check and remains unverified. No glibc host
is rejected merely because the binary was built for musl. A module directory
or module list is not sufficient to
prove usable nftables or WireGuard. Those active kernel probes are always
`NOT_TESTED` here. Unknown checks prevent `host_supported:true` and activation.
The real `/opt/vprouter/current` release directory is checked for ownership
without treating an existing legacy Python release as native runtime proof.

Protected paths are opened from `/` with descriptor-relative `openat`,
`O_NOFOLLOW` and type checks at every component. Ancestor directories and
release directories must be root-owned and not writable by group or other.
Configuration files must be regular root-owned files without group/other
write access. Profiles, enrollment files and legacy configuration require
permissions no broader than 0600 and one hard link. Private state and per-exit
health directories require permissions no broader than 0700. Special mode bits
are rejected. Key files are parsed using the strict core profile parser, and
no key bytes are serialized. Enrollment files and Tailscale state bytes are
never read by this host layer. Protected readers never create or lock paths.

The root-owned Docker socket uses `/run/docker.sock`, the normal resolved
location of `/var/run/docker.sock` on supported hosts. The `/var/run` symlink is
not traversed. Socket and TUN permission bits have their usual device-access
meaning; their root ownership, exact type, trusted parents and TUN device number
are checked. Normal group-writable Docker socket modes are accepted. No
production option bypasses ownership checks or changes diagnostic paths.

Docker requires Engine 26.0 or newer with API 1.45 inside the daemon's supported
minimum/maximum API range. A GET `/version` negotiates compatibility; inventory
then uses explicit `/v1.45/containers/...` GET endpoints. Hyper parses HTTP,
including chunked responses. Redirects and non-200 responses fail. Each response
has a 1 MiB body cap, a 16 KiB HTTP receive buffer bound, 3-second connect,
header and body deadlines and an outer 9-second request deadline. Full inventory
also has a 9-second total deadline and a 128-container bound. Daemon mutations
and Docker exec are absent.

Inventory projects container ID, validated name, image digest, PID/start time,
state/restarts/OOM, mount references, NetworkMode and scoped vprouter ownership
labels. It drops environment variables, raw Config/State, foreign label values
and external error text. Invalid names are redacted. Observing an existing name
does not prove container or namespace ownership.

## Retained legacy snapshot reader

This section describes `vprouter_linux::status::status`, the health-snapshot
reader retained from the pre-owner design. No CLI command calls it: `status` and
`probe` behave as [Operating the deployment owner](#operating-the-deployment-owner)
describes. Its only remaining callers are the privileged live-kernel labs
(`crates/vprouter-launch/src/actual_lab.rs:764,856`), which assert the cached
single-row shape it returns, so the function cannot be removed while they do.
It is documented here because the snapshot format it validates is still the one
the worker publishes.

It performs observational work only. It never quarantines,
stop, rebind, select a node, run an active provider test or write allocation
records. They read only an optional root-owned 0600 health snapshot at
`/run/vprouter-v2/<deployment>/<exit>/health.json`; its per-exit directory must be
0700. Missing, untrusted, stale or mismatched snapshots cannot imply readiness.
Disabled exits report `disabled`. Direct mode always reports `direct-exposed`,
including when disabled or unverified. Mullvad reports `unverified`.

The strict version-1 snapshot envelope binds deployment ID, stable exit ID,
mode, display name, expected server, canonical configuration SHA-256 and current
Linux boot ID. Evidence timestamps use seconds since boot from `/proc/uptime`.
The configured client policies must supply one consistent expected node ID;
the snapshot cannot authorize its own node identity. Core evidence validation
checks freshness, handshake aging, exact server/node, structural/provider
results and negative DNS/IPv6 results. A valid snapshot is identified separately
with `source:"cached"`, `snapshot_valid:true` and an optional cached verification
age. It does not reconstruct a recovery streak or prove current resource
ownership. Status never emits a protected or READY native runtime state, even
from a valid snapshot: native guard liveness and ownership proof do not exist.
DNS and IPv6 verification remain `NOT_TESTED` in command status output. A legacy
Python guard or legacy health snapshot supplies no native readiness evidence.

## Legacy inspection and review plans

Legacy JSON is strict: exactly `name`, `profile`, `state_dir`, `image_ref`,
`compose_dir`, and optional string `tailscale_hostname`. Unknown/duplicate fields,
unsupported versions, invalid names/paths and unpinned images are rejected.
Schema-2 input is reported as `already_v2`. Inspect never reads a WireGuard key
or Tailscale state. Planning reads the operator-selected protected profile using
the explicitly supplied expected server and the core parser. No real credential
files were read during implementation tests.

Inspection inventories protected profile/state metadata, the compose release,
the current real release and bounded release history; hashes an explicit list
of known release code files; inventories known systemd/runit units and bounded
systemd drop-in files; projects the collector's declared `suggestions_compose`
path; and obtains primary/uplink/dependent container metadata from Docker.
Unknown files, unsupported collector fields, missing vendor units, truncated
inventories, undeclared hooks and unknown ownership remain review gaps. No
hook or adapter executes. No broad journal or environment data is collected.

Plans retain the original profile, state directory, pinned image, container and
service names under stable exit ID `primary`. The proposed hostname is validated
using the core formula, such as `mullvad-debdev-exit-de-fra-wg-404`; the old and
new hostnames are separate fields. Paths and identity metadata represent state
without reading or copying identity bytes. Profile binding includes the expected
server, endpoint and a hash of public configuration fields only. A secret file's
opaque hash and private/public key bytes are not serialized. The legacy config
hash is permitted because its strict fields contain configuration references,
not secret contents.

The version-1 plan has strict nested schemas and stable field/vector ordering.
`content_sha256` hashes compact canonical serialization of `content`, excluding
the fingerprint itself. It is an unchanged-content check, not a signature or
proof that a plan is applicable. No current-time field changes repeated plans;
changed observed metadata or container identity correctly changes the plan.
Configuration/profile metadata, public profile binding, release/unit hashes and
container ID/PID/start time are captured as future unchanged preconditions.
The ordered steps describe quarantine, adapter drain/stop, verified identity
shutdown, root-only durable backup, transactional real-directory activation,
same-identity verification before rename, actual-client acceptance, commit and
quarantine-first compatible rollback. These are review requirements, not
implemented commands.

Every plan is `applicable:false` and `verification_complete:false`. Blockers
include the missing apply/guard runtime, kernel feature tests, node identity,
adapters, client coverage, hostname dependency declarations, compatible rollback,
migration interruption tests, immutable native release checksums/provenance and
ownership proof. Missing observations add blockers. No concurrent identity copy,
implicit direct exit or credentials are produced.

`diagnose` emits authored statuses, capabilities, preflight checks and a
`NOT_RUN` acceptance manifest. Single/five/direct/mixed real-client tests,
positive capture controls, fault matrix, boot-capture reboot, 24-hour soak,
performance comparison, second local legacy deployment, independent unsafe-launcher
review and architecture artifacts/SBOM/provenance remain unperformed. Tests of
synthetic profiles and mock APIs provide no runtime or performance claims.

## Operating the deployment owner

One deployment is one owner service, named after the deployment digest
`sha256("vprouter-v2-deployment-owner-v1:" + <deployment-id>)`, 64 lowercase hex
characters, written `<d>` below. `tools/release_engineering/release.py`
generates exactly one owner service per digest per manager; `owner_digest()`
there is the only place that preimage is spelled, and it must stay
byte-identical to `vprouter_core::status_document::deployment_digest` and
`Domains::owner_digest`, or the generated names are not the ones the owner
verifies at runtime.

### Install

Both managers install the same release tree, `/opt/vprouter/releases/<release>/`
(0700 root) holding `release.json` (0444) and each binary at mode 0555.
`ownership_manifest(manager, deployment, release, state_format, hashes)` lists
every owned path with its mode, owner and content hash, and `plan('install', …)`
is a hypothetical transaction only. Nothing in this repository installs,
enables, starts or migrates anything: `release_ready` is false everywhere,
`install_allowed` is false, and `preflight()` still blocks.

systemd gets one template unit:

```text
/etc/systemd/system/vprouter-v2-owner@.service    0644 root:root
```

plus the directory its stdio goes to:

```text
/var/log/vprouter-v2-<d>/                         0700 root:root
```

It carries no `[Install]` section, so `systemctl enable` has nothing to link and
nothing starts at boot. The instance is the digest, and the owner's control group
must be `/system.slice/vprouter-v2-owner@<d>.service` exactly — what
`verify_owner_service` demands. Two directives are load-bearing for that, both
measured on live R2 (Debian 13 trixie, systemd 257.13-1~deb13u1, kernel
6.12.113+deb13-cloud-amd64):

- **`Slice=system.slice`.** systemd derives a template instance's default slice
  from the template prefix, not from `system.slice`. With no `Slice=` line the
  owner landed in `/system.slice/system-vprouter\x2dv2\x2downer.slice/<unit>`
  and exited 1 at `detect: UnsupportedPlatform` before publishing anything.
- **`StandardOutput=`/`StandardError=append:/var/log/vprouter-v2-<d>/owner.log`.**
  `inventory::verify` (`crates/vprouter-launch/src/inventory.rs:610-622`) refuses
  any descriptor ≤ 2 whose mode is `S_IFSOCK` (`rejected_stdio_fd`), and
  `systemd::manager` (`supervision/systemd.rs:247-249`) runs that check before
  its first D-Bus call. systemd's default `journal` stdio is a journald AF_UNIX
  socket on fd 2 (measured: `/proc/self/fd/2=socket`), so the owner exited 1 at
  `detect: DescriptorPolicy`. `append:` gives a regular file, which is admitted.
  `LogsDirectory=` is deliberately not used to create that directory: an exec
  directory may be backed by a mount namespace, and `Domains::verify_owner`
  compares the owner's mnt/net/user/pid namespace identity against PID 1. The
  directory is an ownership-manifest entry instead, exactly as on the runit side.

The unit also
sets no `NoNewPrivileges=`, no empty `CapabilityBoundingSet=`, no seccomp-implying
directive and no `ProtectSystem=`/`ProtectHome=`/`PrivateTmp=`/`UMask=`: the
owner's `HostRole::Setup` credentials require `NoNewPrivs: 0`, `Seccomp: 0`, one
thread and the full host setup capability set, and it must publish a 0644
`status.json` and reach operator-chosen absolute state directories.
`ProtectControlGroups=` is never set, because the removal probe writes cgroupfs.

runit gets one service directory:

```text
/etc/sv/vprouter-v2-owner-<d>/            0755 root:root
/etc/sv/vprouter-v2-owner-<d>/down        0644   nothing starts until `sv up`
/etc/sv/vprouter-v2-owner-<d>/run         0755
/etc/sv/vprouter-v2-owner-<d>/finish      0755
/etc/sv/vprouter-v2-owner-<d>/check       0755
/etc/sv/vprouter-v2-owner-<d>/log/run     0755
/var/log/vprouter-v2-<d>/                 0700 root:root
```

The operator links that directory into `/var/service`; the `down` file means the
link alone starts nothing.

### Start, readiness and stop

| Concern | systemd | runit |
| --- | --- | --- |
| start | `systemctl start vprouter-v2-owner@<d>` | `sv up vprouter-v2-owner-<d>` |
| wait for readiness | `Type=notify`, active on `READY=1` | `sv -w 90 up vprouter-v2-owner-<d>`, which polls `./check` |
| readiness probe | `systemctl is-active vprouter-v2-owner@<d>` | `sv check vprouter-v2-owner-<d>` |
| watchdog | `WatchdogSec=90`; `WATCHDOG=1` only while the owner's own clock and the guard heartbeat are fresh | a separate watchdog process in `vprouter-v2/<d>/watchdog` kills `…/owner` through `cgroup.kill` after 90 s |
| restart | `Restart=on-failure`, `RestartSec=5` | runsv re-runs `run`; `finish` sleeps 5 s after a nonzero exit |
| stop | `systemctl stop …`, SIGTERM then `TimeoutStopSec=30` then SIGKILL | `sv down vprouter-v2-owner-<d>` |
| stop verification | `ExecStopPost=vprouter-owner finish --manager systemd --deployment %i` | `./finish` → `vprouter-owner finish --manager runit --deployment <d> "$1" "$2"` |
| logs | `/var/log/vprouter-v2-<d>/owner.log` (`append:`; **not** journald — see the stdio rule above). `journalctl -u vprouter-v2-owner@<d>` still carries systemd's own messages about the unit | `svlogd -tt`, so `/var/log/vprouter-v2-<d>/current` plus its rotated `@…` files |

runsv calls `./finish` with exactly two arguments, the exit code (or `-1`) and
the wait-status low byte; `parse_finish_args` refuses any other arity. Stopping
is not finished just because the process is gone: `vprouter-owner finish`
re-reads the host-scope quarantine table, checks that no owned veth is still up
and that the journal is terminal, and otherwise publishes `FAILED` with reason
`stop_quarantine_unverified` and exits 1.

### SUPERVISED is not READY

Service readiness means **supervised and contained**: owner provenance verified,
executors registered, three-scope quarantine read back. That is phase
`SUPERVISED`, and it is what `systemctl is-active` and `sv check` answer. It says
nothing about egress.

Exit readiness is only `status.json` `phase=READY` with fresh, verified per-exit
fields. `READY` can legitimately take minutes, and it can stay `BLOCKED`
indefinitely — on `enrollment_required`, `host_firewall_legacy_unsupported` or
`ambiguous_resources`, for example. An operator who needs to know whether
traffic may flow reads the phase, never the service manager.

### status, probe and exit enroll

```console
vprouter status --config /etc/vprouter-v2/debdev.json [--json]
vprouter probe --config /etc/vprouter-v2/debdev.json [--json]
vprouter exit enroll --config /etc/vprouter-v2/debdev.json --exit primary --auth-key-file /etc/vprouter-v2/primary.authkey [--json]
```

These three are public-only by construction. They load the configuration with
`load_public_configuration`, which validates shape and never opens a Mullvad
profile, so the process never crosses the secret boundary; the CLI's own tests
assert `secret_boundary::pristine()` after each one. They report no host
preflight, because that needs the profile-validated configuration — `validate`
and `diagnose` remain the commands that report it.

`status` is passive. It reads `/run/vprouter-v2/<d>/status.json` (0644, written
by the owner) and judges it: a document whose `expires_at` has passed, or whose
`boot_id` is not this boot's, is `not_tested` everywhere and is never reported
READY. With no owner running there is nothing to read, and the command says so
honestly — phase unknown, every per-exit field `not_tested`, a typed reason such
as `status_unavailable`, and a nonzero exit.

`probe` is exactly one round trip on the root-only `control.sock`
(`SOCK_SEQPACKET`, `SO_PEERCRED` uid 0, one request per connection) under a
bounded five-second deadline, asking the owner for one fresh sample. A refusal is
reported as a refusal with its typed reason; anything that is not exactly one
`Sample` is a protocol violation, not an observation.

`exit enroll` never reads the auth key. The CLI checks the file by `fstat` only —
regular file, not a symlink, uid 0, mode 0600 or 0400, exactly one hard link,
size 1 to 1024 bytes — and then hands the open descriptor to the owner with
`SCM_RIGHTS`. The owner does not read it either; it forwards the descriptor to a
confined one-shot enrollment role, so the owner parent stays pristine. The key
therefore cannot appear in argv, the environment, the logs or any output. Only
the path appears in argv.

Exit codes follow the rest of the CLI: 0 only for a fresh, verified READY answer
or an accepted enrollment, 2 otherwise. Every failure is machine-readable JSON
with a typed snake_case reason, even when `--json` was not requested.

### What remains NOT_TESTED

- Live supervision has now been run in the KVM live lab on both managers
  (2026-11-27, WP-T: see [`deploy.md`](deploy.md) for the runs and numbers).
  What that evidence does and does not cover:
  - **R1 (runit):** the service directory was installed, started, observed,
    `kill -9`-crashed and restarted by runsv, stopped with `sv down`, and both
    `check` and `finish` were run. The owner publishes `blocked
    guard_unavailable`, feeds its watchdog at the 15 s cadence, and at
    `READINESS_BOUND` exits 1 with `failed stop_quarantine_unverified`.
    `check` returns 1 (`NotSupervised`) and `finish` returns 1
    (`unverified (StopVerifier)`).
  - **R2 (systemd):** the unit was installed and started, but the owner exits
    ≈24 ms in at `Manager::probe_removal` and publishes nothing, so
    `sd_notify` readiness and the 90 s watchdog are still **NOT_TESTED** on
    systemd. Two product changes are needed before that step is reachable
    (the deployment cgroup subtree is never created on the systemd path, and
    the sd_notify socket is not registered in the descriptor inventory).
  - **SUPERVISED has never been observed on either manager**, and no readiness
    or containment claim follows from these runs. `preflight()` keeps
    `runit_native_cgroup_watchdog_readiness` blocked: R1 evidence of a *typed
    refusal* is not evidence of runit readiness parity.
- The gateway container has never been started: the lab loads and identifies
  the image only. A pin record built on a containerd image store does not
  describe the same image to a classic-store daemon (measured on R2), so a pin
  record has to be produced by the daemon that will run the image.
- `vprouter-owner` and `vprouter-worker-enroll` are declared in `BINARIES`.
  They now build and were installed into the live lab from a locally built
  bundle marked `LAB_DEPLOYMENT_ONLY` (one target, rustc 1.99.0, glibc-static
  instead of the two pinned musl targets on 1.97.0), which is a deviation
  record and not a release.
- Every per-exit field of `status.json` is `not_tested` until a live owner
  verifies it. This bare host runs iptables 1.8.11 in legacy mode and is refused
  with `host_firewall_legacy_unsupported`, so no READY document has ever been
  observed here. In the lab guests (nf_tables) the confined admission probe does
  return `Admitted` on R1, and the document that follows is still
  `blocked guard_unavailable` with every per-exit field `not_tested`: no READY
  document has been observed anywhere.
- Release artifacts remain unsigned and the ELF packaging is fixture-only;
  nothing here certifies a reproducible build, ARM support or release readiness.

## Unreleased service and artifact drafts (Task13)

Task13 adds only [offline release preparation](release-preparation.md), an
[exact current/future migration and recovery guide](release-validation-recovery.md),
[shape schema](configuration.schema.json), [compatibility/unsupported matrix](release-compatibility.md)
and [security-to-test mapping](release-security-tests.md). The existing
[one/five/mixed examples](../../examples/v2/README.md) remain synthetic.
The Python generator/validator is release *preparation* only: it has no
activation CLI and no installation executor, and the v1 Python orchestrator it
replaced (`host/vprouter@.service`) is retired from the product path — see
[host/README.md](../../host/README.md). The files it generates are the owner's
real supervision files, not `/usr/bin/false` drafts, but nothing in them can
start by itself: the systemd template carries no `[Install]` section and the
runit directory ships a `down` file. Startup stays bounded by the named
`OWNER_START_TIMEOUT_SECONDS` (P55 §3.4). Runit native readiness/cgroup/watchdog
parity is unimplemented and `preflight()` keeps
`runit_native_cgroup_watchdog_readiness` blocked; neither manager is qualified.
Unsigned deterministic metadata and fixture ELF packaging cannot certify runtime,
ARM, reproducible binary builds or release readiness. Current exact procedure:
run offline validation only; do not install/enable/start/migrate native services.
Task8c and all mandatory acceptance gates remain binding and OPEN.
