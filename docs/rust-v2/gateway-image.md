# The gateway image (WP-C)

Status: measured on this development host, 2026-11-18. It documents

- what the gateway image is and how it reaches a fresh host without a registry,
- what identity Docker 29.8 reports for it and which identifiers the image pin
  therefore records,
- the `/dev/net/tun` measurement that decides whether the gateway container
  needs a device allowance at all,
- the Docker 29.8 field shapes the evidence verifier is written against,
- what is NOT_TESTED here and why.

Host under measurement: Void Linux, runit, kernel 6.18 (`CONFIG_CGROUP_DEVICE=y`,
`CONFIG_CGROUP_BPF=y`), cgroup v2, Docker 29.8 with the **cgroupfs** driver and
the **containerd image store** (`overlayfs`, `driver-type
io.containerd.snapshotter.v1`), iptables 1.8.11 legacy. Every container below
carried the label `vprouter.test=61fabc577f1d`, ran with `NetworkMode none`, and
was removed by ID afterwards. Nothing was pruned, dockerd was never restarted
and `/etc/docker` was never touched.

## 1. What the image is

`images/gateway/Containerfile` is a reviewed template, not a file Docker is
pointed at directly:

```
FROM scratch
COPY rootfs /
ENV LANG=C PATH=/bin
LABEL io.vprouter.source="@SOURCE_INDEX@" io.vprouter.platform="@SOURCE_PLATFORM@" \
      io.vprouter.programs="@PROGRAM_MANIFEST_SHA256@"
ENTRYPOINT ["/usr/local/bin/vprouter-worker"]
```

**There is no base image and no base digest to pin.** `scratch` is the empty
filesystem, so the image's entire content is the reviewed program bundle that
`tools/build-gateway-context.py` stages into the build context after verifying
every program's path, size, sha256 and static-ELF shape against
`docs/rust-v2/programs-<arch>.json`. The brief asked for a digest-pinned base;
the stronger answer available here is no base at all, which is why `--pull=false`
is a belt-and-braces flag rather than the mechanism.

The one artifact in the image that is not built from this repository is
`tailscaled`, and it is pinned by digest in the program manifest, not by tag:

| Manifest field | Value (`docs/rust-v2/programs-amd64.json`) |
| --- | --- |
| `base_index` | `tailscale/tailscale@sha256:c507f3a2a6ab1cabd8d809b98edeb41edbd5c3fb6ad9632ffd098b4c7d0b4065` |
| `base_platform` | `sha256:08a1bc6c82fee62d1a135788fb67fefa9d22deea3830e8a45ebe1a3cb116e325` |
| `tailscaled` | 42 902 060 bytes, sha256 `b2ec98126c6ee19d…` |
| `gateway_init` (= PID 1, `/usr/local/bin/vprouter-worker`) | 584 096 bytes, sha256 `ad31d4343c4e7b1e…` |
| `worker_observer` | 3 299 544 bytes, sha256 `0ed6eccb1825d30a…` |
| `worker_monitor` | 4 814 272 bytes, sha256 `43ff9662baf0909f…` |

Those two digests are the provenance of the extracted `tailscaled`; they are
recorded in the image's own `io.vprouter.source` / `io.vprouter.platform` labels
so a built image states what it came from.

## 2. How it gets onto a fresh host

No registry is involved at any step, and nothing is pulled.

1. **Stage** (any host that has the reviewed binaries):
   `python3 -I -B tools/build-gateway-context.py --architecture amd64` writes a
   context directory holding `context.tar` (USTAR, directories first,
   root-owned, mode 0555 programs / 0444 data / 0755 directories, no setuid, no
   symlinks), `inventory.json` (archive digest and size, the program-manifest
   hash, the pinned source digests, the full member listing, and
   `identity_state_included: false`) and `programs.json`.
2. **Transport**: copy that directory to the target host. The archive and its
   inventory are the only transport artifact; the inventory is what makes the
   copy verifiable.
3. **Verify and build** on the target:
   `tools/image/build.sh --context <dir> --tag <tag>`. It runs
   `tools/image/verify_context.py` first — which re-hashes the archive against
   its inventory, requires the inventory's program-manifest hash to be the one
   the runtime embeds, and requires the `Dockerfile` *inside* the archive to be
   `images/gateway/Containerfile` with only the inventory's own values
   substituted (comments and blank lines are the only lines allowed to differ)
   — and only then runs
   `docker build --network=none --pull=false --no-cache --iidfile … - < context.tar`,
   feeding the archive on **stdin** so nothing is extracted, re-owned or
   re-permissioned on the way in.
4. **Record the pin**: `build.sh` finishes by printing the one JSON object the
   image-pin record is written from (`tools/image/pin_record.py`).

`tools/image/selftest.py` exercises the verifier and the script end to end
against a synthetic context (see §6 for counts).

## 3. Image identity as Docker 29.8 reports it

Method: build the synthetic image through `build.sh`, then
`docker image inspect`, then `docker image save` and read the OCI layout out of
the export.

| Observation | Value |
| --- | --- |
| `.Id` | `sha256:cade8a8828ce28a2c4a7134ae020ac0ca73242b3d9e5baff8df9901cde6e49af` |
| `.Descriptor` | `application/vnd.oci.image.manifest.v1+json`, digest **equal to `.Id`**, size 533 |
| `.RepoDigests` | `["vprouter-v2-test/61fabc577f1d@sha256:cade8a88…"]` — **non-empty for a locally built, never-pushed image** |
| `.RepoTags` | `["vprouter-v2-test/61fabc577f1d:latest"]` |
| `.Os` / `.Architecture` | `linux` / `amd64` |
| `.Parent` | `null` |
| `.Config.Entrypoint` | `["/usr/local/bin/vprouter-worker"]` |
| export `index.json` manifest digest | `sha256:cade8a88…`, recomputed from the blob and equal |
| manifest `.config.digest` | `sha256:c1aab72df6fbb2735fff64be3f254b23d264702f73098a2f62e460d9fca1f270` |

Two consequences, both load-bearing:

- **`.Id` is the manifest digest here, not the config digest.** Under the
  containerd image store `.Id == .Descriptor.digest`; under the classic store
  `.Id` is the config digest. So "the image ID" is store-dependent, and the
  config digest is **not reachable through the read-only HTTP API at all** on
  this host — it only appears in the manifest blob of an export. That is why
  `image_pin::PinRecord` carries `config_digest` as an *install-time binding*
  that `verify_local_pin` compares against the record rather than re-deriving.
- **A locally built image does get a RepoDigest on this host.** P5 assumed it
  would not. It may still legitimately be empty on another store, so the pin
  keeps all three identifiers (`image_id`, `config_digest`, `repo_digests`)
  instead of trusting any single one, and `verify_local_pin` accepts an empty
  `repo_digests` only when `spec.image_ref` itself ends with `@<content_id>`.

The pin record is `/var/lib/vprouter-v2/<digest>/image.json`, root-owned, 0600,
`{schema: 1, image_id, config_digest, repo_digests, bundle_sha256}`, written
exclusively (`O_CREAT|O_EXCL|O_NOFOLLOW`); a second write of byte-identical
content is accepted, any other content is `ImageMismatch`. Re-verification on
every admission is

```rust
pub(crate) fn verify_local_pin(
    spec: &LaunchSpec,
    stage: &StagingEvidence,
    image: &LaunchImage,
) -> Result<LocalPin>          // LocalPin { record_path: PathBuf, config_digest: String }
```

which binds, in one pass: the record's own shape; `spec.bind_staging(stage)`;
`record.image_id == stage.content_id == image.id`; `record.repo_digests` equal
element-by-element to the live image's; `spec.image_ref` named exactly once by
those pinned digests (or the `@<content_id>` fallback above);
`record.bundle_sha256 == ReviewedBundle::current()?.digest()`; the staged
artifact's sha256 and size equal to the reviewed `GatewayInit` entry; and
`image.os == "linux"` with `image.architecture == stage.architecture`.

## 4. `/dev/net/tun`: does the guard need the container's device allowance?

**Question.** `tailscaled`, as launched by the guard (daemon role, its own
cgroup leaf, DATA netns), opens a tun device. Does that require the gateway
container to carry a `Devices` allowance for `/dev/net/tun`?

**Method.** On host Docker, with the synthetic image built in §3, create
containers that differ only in their device configuration — all of them
`NetworkMode none`, `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges`, `--cgroupns private`, `--ipc private`,
`--runtime runc`, `--restart no`, `--sysctl net.ipv4.ip_forward=1`, labelled
`vprouter.test=<nonce>`. Inside each, a static probe calls
`open("/dev/net/tun", O_RDWR)` as PID 1 and exits 0 on success, 2 on `ENOENT`,
1 on `EPERM`, 13 on `EACCES`. Separately, from the host (the guard's position),
open the same node through `/proc/<container pid>/root/dev/net/tun` with
`O_PATH|O_NOFOLLOW` and then re-open it `O_RDWR` through `/proc/self/fd/N`.
Containers were removed by ID; no prune, no dockerd restart.

**Result — inside the container (PID 1 of the container):**

| Container | `HostConfig.Devices` | `HostConfig.Binds` | `/dev/net` present | `open(O_RDWR)` |
| --- | --- | --- | --- | --- |
| `probe-nodev` | `[]` | none | **no** (`/dev` has no `net`) | exit 2 — `ENOENT` |
| `probe-device` | `/dev/net/tun:/dev/net/tun:rwm` | none | yes, `crw-rw-rw- 10:200` | exit 0 — succeeded |
| `probe-bindmount` | `[]` | `/dev/net/tun:/dev/net/tun` | yes, `crw-rw-rw- 10:200`, mode 0666 | exit 0 — succeeded |

**Result — from the host, through the container's rootfs (the guard's position):**

| Container rootfs | `O_PATH|O_NOFOLLOW` | re-open `O_RDWR` |
| --- | --- | --- |
| plain (no devices) | `ENOENT` (2) | n/a — there is no node |
| tun (device allowance) | ok, char device, `rdev=10:200` | **ok** |

**Conclusion.** The device allowance is *not* a permission grant for the guard.
`tailscaled` runs on the host, in its own cgroup leaf outside
`/sys/fs/cgroup/docker/<id>/`, so the container's device filter never applies to
it; the host-side open of a tun node succeeds. What the allowance changes is
only whether a tun **device node exists inside the container rootfs**, and that
matters solely because `actual.rs:tun()` currently resolves the node through
`/proc/<pid>/root/dev/net/tun`. Hence two viable shapes, and WP-B owns the
choice:

- `DeviceAllowance::TunOnly` (implemented and tested in
  `docker::lifecycle`, absent unless selected): the node exists in the container
  — which also means the container's own PID 1 could open it.
- **Strictly better, and my recommendation:** leave `Devices` empty and have
  `actual.rs:tun()` open the *host* `/dev/net/tun` through
  `storage::Kind::TunDevice`. Then the container has neither a node nor an
  allowance, and the daemon still gets its device. The measurements above show
  nothing is lost: the guard's open does not depend on the container at all.

One result deserves a caveat rather than a conclusion: `probe-bindmount`
succeeded. A bind-mounted node with **no** `Devices` entry was still openable
from inside the container, which is not what a denying device-cgroup filter
would produce. `bpftool` is not installed on this host, so the BPF program
attached to `/sys/fs/cgroup/docker/<id>` could not be inspected and the reason
was not established (NOT_TESTED, §6). The safe reading, and the one the runtime
is written to: **do not rely on a device-cgroup denial for isolation.** Rely on
the node being absent, which was measured directly — a container created
without `Devices` has no `/dev/net` directory at all.

## 5. Docker 29.8 field shapes the verifier is written against

Read back from a container created exactly as `docker::lifecycle::create_gateway`
creates one (synthetic image, same flags):

| Field | Reported value |
| --- | --- |
| `NetworkMode` | `"none"`; the netns holds only `lo` |
| `CgroupParent` | `""`, and `/proc/<pid>/cgroup` is `0::/docker/<full id>` (the cgroupfs layout) |
| `Sysctls` | `{"net.ipv4.ip_forward": "1"}` — the container's own namespace; the host sysctl is never written |
| `ReadonlyRootfs` | `true`; `Privileged` `false`; `Runtime` `"runc"` |
| `CapDrop` / `CapAdd` | `["ALL"]` / `null` |
| `SecurityOpt` | `["no-new-privileges"]` — reported **verbatim**, so the verifier admits this spelling, not P55's `"no-new-privileges:true"` |
| `Binds` / `Mounts` / `VolumesFrom` / `GroupAdd` / `Tmpfs` / `DeviceCgroupRules` / `DeviceRequests` | `null` or `[]` — the gateway has no bind and no mount; PID 1 is the image's own reviewed program |
| `CgroupnsMode` / `IpcMode` | `"private"` / `"private"` |
| `RestartPolicy` / `LogConfig` | `{"Name":"no","MaximumRetryCount":0}` / `{"Type":"json-file","Config":{}}` |
| `AppArmorProfile` / `ProcessLabel` / `MountLabel` | all `""` (no AppArmor on this host) |
| `MaskedPaths` | 12 entries, including `/sys/devices/virtual/powercap` |
| `ReadonlyPaths` | `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys`, `/proc/sysrq-trigger` |
| `Config.Entrypoint` | `["/usr/local/bin/vprouter-worker"]`; `Config.User` `""` |
| `ip_forward` inside | `1`, with networking disabled — create-time sysctls apply before the container runs |

Because the gateway has no binds and no mounts, the staged product's
`artifact_path` *is* `worker_path` (`spec::WORKER`): the staged artifact is the
image's own PID 1. `spec::StagingProducer` emits exactly one product kind,
`vprouter_gateway_v1`, after the confined child reports the started container,
and the bytes it mints are still refused by `StagingEvidence::parse` — only
`decode` accepts them, so operator-supplied declarations keep failing closed.

## 6. Tests, and what is NOT_TESTED

Passing on this host (counts in the WP report):

- `cargo test -p vprouter-linux --lib docker::` — the four write verbs, the
  closed `GatewayCreate` body, the fixed writer's accepted-status set, the
  per-verb time budget, and `device_allowance_is_absent_unless_the_tun_variant_is_selected`.
- `cargo test -p vprouter-launch --lib image_pin` / `spec::` /
  `docker_lifecycle`.
- `python3 -I -B tools/image/selftest.py` — 15 cases offline (one faithful
  context accepted, 14 tampered variants refused), plus
  `--build <nonce>` for a real offline build of a synthetic context, which was
  then removed by tag.

NOT_TESTED, explicitly:

- **The device-BPF program attached to a container cgroup.** `bpftool` is not
  installed; `/sys/fs/cgroup/docker/<id>` existence was confirmed, the attached
  program was not. This is why `probe-bindmount` succeeding is reported as an
  unexplained measurement, not as a property.
- **The real root-owned pin path.** `image_pin::write`/`read` against
  `/var/lib/vprouter-v2/<digest>/image.json` was never exercised on this host:
  the plan's privileged allowlist does not cover creating directories under
  `/var/lib`. The record's encoding, parsing, path derivation and
  `verify_local_pin` logic are unit-tested; the filesystem round trip is not.
- **A production gateway image.** Every image built here was staged from
  synthetic payloads under `vprouter-v2-test/<nonce>`; the reviewed musl release
  binaries and the pinned `tailscaled` are not present on this host, so no
  production context was ever staged.
- **The confined write child against a live daemon.** `docker_lifecycle::run`
  was tested up to the deadline refusals and the request/reply binding; no
  container was created through it (the host-gated verb test drives
  `docker::lifecycle` directly instead).

## 7. Owner staging (D1, WP-P)

The owner, not the guard, stages each exit's launch inputs
(`runtime/staging.rs`):

- **Where.** `/var/lib/vprouter-v2/<digest>/` (root, 0700; the parent is
  0755). The owner creates both directories if absent and refuses one that
  is a symlink, has the wrong owner or mode, or is not a directory. Each
  exit has `<exit>.staging.json` (the `StagingEvidence` record) and
  `<exit>.launch.json` (the `LaunchSpec`).
- **When.** Only under the allocation lock, after the confined inspect child
  has verified the image pin (`image_pin::verify_record` for a local pin,
  `evidence::image` for a repo digest) and after the confined create-or-start (`Origin::ExistingAdmitted`,
  `RestartPolicy=no`, the §4.2 labels). Each file goes to a temporary name
  with `O_EXCL|O_NOFOLLOW`, is fsynced and renamed into place, and the
  directory is fsynced afterwards. Evidence is written first and the spec
  last, so a spec on disk always has its evidence beside it.
- **What is checked.** Before anything is written, the pair must pass the
  checks `Admission::inspect_evidence` applies (`bind_staging`: spec
  validation plus image and worker identity), have the `vprouter_gateway_v1`
  kind, and carry the allocation this owner committed.
- **Who reads it.** The guard reads the spec through
  `GuardOwner::launch_spec()`, which checks it against the journal, and the
  evidence through `GuardOwner::staging()` (`staging::guard_evidence`): a
  missing file is `LaunchUnavailable`, and
  `StagingEvidence::parse_staged` accepts only the `vprouter_gateway_v1`
  kind for the reviewed bundle's own gateway init (path, sha256 and size),
  with no execution policy, before `bind_staging`. The operator entry point
  `StagingEvidence::parse` still refuses every kind. The guard runs as root
  with no filesystem confinement beyond the 0700 directory, and it reads the
  spec from the same directory with the same reader just before. The owner
  reads only the public
  configuration `/etc/vprouter/v2/config.json`, never a private profile, and
  `secret_boundary::pristine()` stays true.
- **Created record.** Between the create and the staged spec, the container
  ID is kept in `<exit>.created.json` (same directory, same atomic write).
  `staging::stop_target` returns the staged spec's container, or failing
  that the created record, so the container is always the owner's to stop.
- **Status.** The confined inspect child (`kernel/docker_inspect.rs`) reads
  Docker inspect in a fork-and-die child under the query seccomp policy and
  returns a fixed 139-byte packet echo-bound to its request. The parent pins
  the pid and reads `/proc` itself, so `secret_boundary::pristine()` stays
  true. The dispatch, the "no Docker write before a refusal" rule and the
  evidence read-back are unit-tested. `container_lab` (privileged) drives the
  children against the live daemon with the lab image. On a host without
  AppArmor `docker-default`, the reviewed init exits at once, so only the
  typed post-start refusal and its cleanup are exercised there. A staged
  run on a real daemon (a KVM guest with AppArmor) is NOT_TESTED.

