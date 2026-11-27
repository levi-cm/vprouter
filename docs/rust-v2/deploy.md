# Deploying v2 into the KVM live lab (WP-T, W4-E)

How a locally built bundle and gateway image are installed into a live-lab
guest, started under its own service manager and measured; and what the live
product actually does when it gets there. Everything below is measured on this
host on 2026-11-27 with run ids and artefact paths, or it is marked
`NOT_TESTED`. No number here was predicted.

W4-E added the synthetic Mullvad exit (integrator decision D9), the host
quarantine readback, and `lab.py measure`. WP-T's measurements are kept below
as the direct-exit baseline. W5-C uses the merged step-6b runtime.

Related: [`live-lab.md`](live-lab.md) (the lab itself),
[`release-preparation.md`](release-preparation.md) (what the bundle and the
manager files are), [`gateway-image.md`](gateway-image.md) (the image and its
pin), [`service-managers.md`](service-managers.md) (runit vs systemd),
[`agent-guide.md`](agent-guide.md) (install layout and operator view).

## Deployment prerequisites

Run these checks on the deployment host (R1 or R2 in the lab).

| Requirement | How to check | Failure visible to the operator |
|---|---|---|
| AppArmor with the Docker default profile enforcing | `cat /sys/kernel/security/lsm` includes `apparmor`; `grep -Fx 'docker-default (enforce)' /sys/kernel/security/apparmor/profiles`; `docker info --format '{{json .SecurityOptions}}'` names AppArmor. The gateway process must itself read `docker-default (enforce)` in `/proc/self/attr/current`. | There is no dedicated AppArmor status reason. The gateway init can exit; a start/inspection refusal can surface as `guard_unavailable` or `image_pin_mismatch`. The three platform readbacks locate this prerequisite independently. |
| Containerd image store for manifest-pinned deployments (provisional, pending wave 6) | Read `docker info --format '{{json .DriverStatus}}'` for `["driver-type","io.containerd.snapshotter.v1"]`. Run `docker image inspect --format '{{.Id}} {{json .RepoDigests}}' "$loaded_tag"` and inspect the pinned digest separately. Verify that the configured manifest digest resolves to the required image ID. | Step 6b expects the configured `@sha256:` suffix to equal Docker's image ID. R2's classic store returned the config digest and no repo digests after load. This independently prevents the check from passing. An earlier inventory failure also publishes `image_pin_mismatch`. |
| Docker using nftables-backed iptables, with host IPv4 forwarding enabled | `iptables --version` says `(nf_tables)`, `nft list chain ip filter FORWARD` shows Docker's compatible FORWARD path, `cat /proc/sys/net/ipv4/ip_forward` returns 1. | An active legacy firewall yields BLOCKED `host_firewall_legacy_unsupported`; Docker's unsupported native nft backend or an unknown firewall yields `unsupported_platform`; disabled forwarding yields `host_ipv4_forwarding_disabled`. |
| Unified cgroup v2 and supported Docker driver | `stat -fc %T /sys/fs/cgroup` returns `cgroup2fs`; `docker info --format '{{.CgroupVersion}} {{.CgroupDriver}}'` shows v2 and cgroupfs on runit, systemd or cgroupfs on systemd. The owner must be able to perform its private leaf removal/readback probe. | Manager detection or removal can exit before the first document (see the owner log, e.g. `probe_removal: UnsupportedPlatform`). There is no guaranteed published reason for a failure before the runtime directory exists. |
| Manager deadlines and readiness gate | On systemd read `systemctl show "$unit" -p TimeoutStartUSec -p TimeoutStopUSec -p WatchdogUSec` (93, provisionally 191, and 90 s). On runit inspect the generated run/finish/check scripts, use `sv -w 93 start "$service"` and `sv -w 227 stop "$service"`. | A short systemd limit produces PID 1's `Result=timeout` and may pre-empt the owner's diagnostic. An admitted owner that reaches its own 60 s deadline logs `not supervised 60s after admission` and exits 1. runit client expiry returns nonzero; its live owner continues to publish. |

See [service-managers.md](service-managers.md) for the arithmetic and the
two managers' treatment of a continuously refused host.

## One command

```sh
python3 -I -B tools/live-lab/lab.py --run RUN_ID deploy r1|r2 \
        --bundle DIR --image gateway.tar --pin pin.json \
        [--release NAME] [--observe SECONDS] [--load N] [--keep]
python3 -I -B tools/live-lab/lab.py measure [RUN_ID] [--guest r1|r2]
```

* `--bundle` is a directory of locally built binaries (the seven program
  names in `tools/release_engineering/release.py`).
* `--image` is a `docker save` tar of the gateway image. It is transferred and
  `docker load`ed; nothing is ever pulled, and the guests have no registry
  route.
* `--pin` is the output of `tools/image/pin_record.py`. Its repo digest (or
  image id) becomes the deployed configuration's `gateway_image`.
* `--load N` runs N self-limiting busy loops in the guest while the owner is
  measured, so the startup numbers are not taken on an idle machine.
* `--keep` leaves the deployment installed; without it the guest is returned
  to how it was found.

Every step runs through `lab.py`'s read-only host snapshot guard, before and
after, and every action is appended to the run's `events.jsonl`.

## What one run does, in order

| step | what happens |
| --- | --- |
| 1 | guest facts: os, kernel, nproc, cgroup fs, docker, iptables/nftables, v1 enable links |
| 1b | **generate this exit's WireGuard key pair inside the guest** and write `/etc/vprouter/v2/private/<server>.conf`; a redacted copy comes back |
| 2 | stage the bundle and image under `/var/tmp/vprlab-deploy`, render a secret-less schema-2 `/etc/vprouter/v2/config.json`, run the installer generated by `release.py`, then verify every installed path, mode and hash |
| 3 | `docker load` the image, then ask the guest's own daemon both whether it resolves the **pinned** reference and what identity it gives the image it just loaded |
| 4 | optional `--load N` synthetic guest load |
| 5 | start the owner (`sv up` / `systemctl start --no-block`) and sample `status.json` from inside the guest for `--observe` seconds (default 100) |
| 6 | collect: runtime dir, `status.json`, `supervision.json`, CLI `status` and `probe` over `control.sock`, process tree, cgroup leaves, the manager's own view, the owner's log, v1 enable links, **`nft list tables` and both host-quarantine tables, the allocation record, the staging directory, the profile's `stat` shape and `vprouter validate`** |
| 7 | crash: `kill -9` the owner **only** after `/proc/<pid>/comm` proves it is `vprouter-owner`, then watch for a new invocation id |
| 8 | stop sequence (`sv down` / `systemctl stop`) and both verifiers, `vprouter-owner check` and `vprouter-owner finish` |
| 9 | cleanup unless `--keep`, then the post-action guard, a verdict and the time-to-state table (`<guest>-measure.txt`) |

## W4-E: the synthetic Mullvad exit (D9)

The deployed configuration carries a single `mullvad` exit, not a direct one.
Two reasons, both load-bearing:

* integrator decision D9 — no direct exits;
* `Policy::quarantine_only` refuses `ExitMode::Direct`
  (`crates/vprouter-netfilter/src/policy.rs:136`), so a direct exit can never
  install the host quarantine, and start **step 5** is exactly what this work
  package has to measure.

The exit's key pair is generated **inside the guest**, at deploy time, by the
guest's own `wireguard-tools`:

```sh
private_key=$(wg genkey)                  # a shell variable in the guest
peer_public_key=$(wg genkey | wg pubkey)   # the peer's private key dies in the pipe
cat > /etc/vprouter/v2/private/zz-lab-wg-001.conf <<VPRLAB_PROFILE
... PrivateKey = $private_key ...
VPRLAB_PROFILE
```

No key is ever a command-line argument (`wg pubkey` reads stdin, so nothing
readable in `/proc/<pid>/cmdline`), the host never reads or hashes the file, and
the only thing that comes back is a `sed`-redacted copy plus the file's `stat`
shape and whether each key field is exactly the 44 base64 characters
`decode_key` accepts. `profile_evidence` requires 0600, `root:root`,
`st_nlink == 1`, the exact expected byte size and a redacted body equal to the
template byte for byte; the directory is 0700, which is what `Kind::SecretFile`
demands of an ancestor. The key dies with the guest's `/etc`: the deployment is
removed again unless `--keep`.

`secret_free()` is asserted on the generated script, on the rendered
configuration bytes before they leave the host, and on everything collected
back. Its patterns match key **values** - a `PrivateKey =` assignment whose
value is a real key, or a bare 44-character base64 key under any name at all -
because a mullvad deployment legitimately names a profile path in every
artefact it produces. The unit tests include a transcript with a leaked key to
prove the check fires.

### The endpoint is TEST-NET, and the product refuses it

The peer endpoint is `198.51.100.11:51820` (RFC 5737 TEST-NET-2);
`profile_template` refuses to render anything that is not one of the three
documentation ranges, so no lab guest can be pointed at a real Mullvad relay.

The product's profile parser requires a **public unicast** address there:
`Profile::parse` calls `public_ipv4()` (`crates/vprouter-core/src/profile.rs:259`,
and `Profile::validate` at `:79`), and `address::DENIED` lists all three
TEST-NET ranges, so this profile is refused with `InvalidProfile`. That is a
genuine conflict between D9 and the validator, and it is **reported, not worked
around** - no validator was weakened, and the lab does not name a relay.

It does not block the deployment being measured, because nothing on the start
path opens the profile: the owner and the guard both use `validate_structure`,
and `vprouter validate` (`crates/vprouter/src/main.rs:128`) is the only command
that parses it. The run therefore collects that refusal on purpose, as the `cli-validate`
section. It prints exactly

```json
{"ok":false,"reason":"invalid_configuration","activation_ready":false,"capabilities":{...}}
```

with rc 2, and no path and no key: `load_configuration` maps **every** profile
failure to `Error::InvalidConfiguration`
(`crates/vprouter-linux/src/lib.rs:59`), and `failure()` prints the reason and
nothing else.

That the endpoint is the gate - and not something else about the synthetic
profile - was isolated on the host with the same binary, parse only, two
configurations differing in one line (a root-owned 0700 directory, both
profiles 0600; the public address was `8.8.8.8`, chosen because it is
unmistakably not a Mullvad relay, and no packet was sent anywhere):

| profile endpoint | `vprouter validate` |
| --- | --- |
| `198.51.100.11:51820` (TEST-NET-2) | `{"ok":false,"reason":"invalid_configuration"}`, rc 2 - the profile never parses |
| `8.8.8.8:51820` | `{"ok":false,"reason":"preflight_failed","schema_valid":true,"exit_count":1,"host_supported":false}`, rc 2 - the profile parsed; only the host preflight fails |

So the synthetic profile is correct in every other respect and the single
remaining objection is `public_ipv4()`. What the exit mode needs for
*admission* - a profile file of the right owner, mode and shape - is proven by
`profile_evidence`, and the owner reached start step 5 with these exact bytes.

### Reading the host quarantine back

On the W4-E binary, start steps 5, 6, 6b and 7 all published the same `guard_unavailable` reason
(`Blocked::reason()` maps `HostQuarantine | JournalReplay | GuardExecutors |
Lifecycle` to `StatusReason::GuardUnavailable`), so the published document
cannot say how far the start got. The side effects can:

| evidence | collected as | meaning |
| --- | --- | --- |
| `table inet vr_<hash>_hq` and `_hq_e` in `nft list tables` | `nft-tables`, `vprouter-nft-tables` | step 5 installed the host quarantine |
| `allocations.json` naming this exit | `allocation-record` | step 5 committed the allocation |
| `<digest>/<exit>.launch.json` / `.staging.json` absent | `staged-pair` | step 6b stopped before staging |

`allocation_names()` mirrors the product's own naming - FNV-1a-64 over
`deployment NUL exit_id`, `vr_<hash>` - so the lab asks the guest for the table
names the product would have created, and a near-miss name is not accepted.
**Missing evidence is a failure:** if both tables are not read back in the
guest, the verdict becomes `BLOCKED_AS_EXPECTED_WITHOUT_QUARANTINE`, which is
outside `lab.py deploy`'s zero-exit set.

### `lab.py measure`

`measure` prints time to each owner state, measured from the first settled
admission result, out of the sampler's own in-guest `T0` (no ssh latency, no
host clock):

The shape of the table (the measured values are in the W4-E runs section
below; `<...>` here is a placeholder, not a number):

```
r1/runit  digest=<digest>  verdict=<verdict>
  exit mullvad-lab kind=mullvad server=zz-lab-wg-001 endpoint=198.51.100.11:51820
  window <observe>s, <n> samples, admission at <t>s
  state               t(T0)   from admission  evidence
  first_status        <...>           <...>   status.json published (start step 3)
  admitted            <...>           +0.00s  first settled document (phase is no longer `starting`)
  host_quarantine   <=<...>          <=<...>  read back in the guest: <tables> in `nft list tables`; upper bound
  blocked             <...>           <...>   document phase=blocked reason=<reason>
  supervised              -                -  NOT REACHED in this window; last typed reason: <reason>
  restarts <n>, invocations <n>, publications <n>, max interval <...>s (feed 15.0s, heartbeat 45.0s)
  after kill -9: replacement pid in <...>s, new invocation in <...>s
  problems: none
```

The host quarantine is reported as an **upper bound** (`<=`): no document says
"installed", so all the run can prove is that step 5 had returned before the
first settled publication. `supervised` is `null` with a reason beginning `NOT`
until a run reaches it - and needs no change to this tool when it does, because
the sampler already reads `supervised: true` out of the published document.
`deploy` writes the same table to `<guest>-measure.txt` as it finishes, so
rerunning `deploy` on a merged tree prints time-to-SUPERVISED without a second
command.

## W5-C live results on bf185f3

The seven programs came from this worktree. The owner SHA-256 was
`395ed4da9124b6901e227f5e307fa2f09001d00d96cccb35d744fad9b20fbb99`
in both guests. The offline build used Rust 1.99 and static glibc on
x86_64. The new lab-only gateway image uses a scratch base, omits tailscaled
and the CA bundle, and carries unreviewed program bytes. This run used D9’s
synthetic Mullvad peer. The reviewed program digests were untouched.

The evidence root on the shared host is `/var/lib/vprlab-live/w5-c/runs/`.
`run-w5c` contains both initial deploys and separate admission and inventory
controls. Each `*-deploy.json` contains the guest samples, owner and manager
readbacks, the loaded image identity, quarantine and staging evidence, and
the crash and stop results. The extracted `*-status.json` files contain the
verbatim owner documents.

Run these commands from the worktree to reproduce the deployments and read the measurements.

```sh
lab() { python3 -I -B tools/live-lab/lab.py --lab-root /var/lib/vprlab-live/w5-c "$@"; }
deploy() (
    run=$1
    guest=$2
    shift 2
    lab --run "$run" deploy "$guest" --bundle target/x86_64-unknown-linux-gnu/release \
        --image target/w5c/gateway.tar --pin target/w5c/pin.json --release lab-w5c "$@"
)
# Each guest was booted and powered off separately. --keep leaves the stopped
# installation for the guest-only control, whose cleanup removes it.
lab --run run-w5c up r1
deploy run-w5c r1 --keep
lab --run run-w5c down r1
lab --run run-w5c up r2
deploy run-w5c r2 --keep
lab --run run-w5c down all
lab --run run-w5c-r1-final up r1
deploy run-w5c-r1-final r1
lab --run run-w5c-r1-final down all
lab measure run-w5c --guest r1
lab measure run-w5c --guest r2
lab measure run-w5c-r1-final --guest r1
```

| Guest and run | First status / first settled BLOCKED from sampler T0 | Quarantine | SUPERVISED |
|---|---|---|---|
| R1 Void/runit, `run-w5c` | 0.11 / 0.74 s, `image_pin_mismatch` | ≤0.74 s | NOT REACHED in 100.42 s |
| R2 Debian/systemd, `run-w5c` | 0.62 / 0.98 s, `image_pin_mismatch` | ≤0.98 s | NOT REACHED in 100.96 s |
| R1 fresh repeat, `run-w5c-r1-final` | 0.10 / 0.69 s, `image_pin_mismatch` | ≤0.69 s | NOT REACHED in 100.55 s |

The unchanged `measure` command labels the first settled publication
“admitted”. It cannot timestamp the Rust admission verdict directly. On both
guests the allocation was committed and both host-quarantine tables were
read back. The owner reached the image inspection in step 6b. Neither
staging file appeared. The first container write, step 7 guard fork, step 8
attestation, activation and operation were NOT REACHED. All three deploys returned
1 (`START_BLOCKED`). At stop the quarantine verifier reported
`host_quarantine=Retained unverified (StopVerifier)` and returned 1.
The host 1/5/15-minute loads at launch were 16.24/14.35/15.66 for R2
and 17.34/19.32/18.07 for the final R1 run.

**Review claim.** Both `run-w5c/*-inspect-check.txt` transcripts record a
separate start with the installed binary under its native manager. An
isolated, guest-only trace recorded the return from `inventory::verify` at
`kernel/docker_inspect.rs:360`. It returned 40 on each guest. The release
call site branches on any value other than 255 before entering the success
path. Neither the success site nor the subsequent fork site fired. The
instructions and load offsets are in `run-w5c/r1-inspect-instructions.txt`.
This locates the first failure in the owner, before the child could send a
Docker request. Neither release owner log names an unexpected descriptor.
The mismatch and missing-registration printouts at `inventory.rs:678`
and `:696` are test-only. The trace does not identify which fd failed.

**Docker identity.** The configured digest for both guests was
`sha256:60c30a0878642c1e9d516e8a701e0ad344d2f4806775c5fae0885a006a2acca9`.
R1's raw `DriverStatus` was `[["driver-type","io.containerd.snapshotter.v1"]]`.
It resolved the manifest to that same image ID with the named repo digest. R2's
classic store reported
`sha256:878e8e2fb2811bff1d0a72d194c4c0881003d08296e2b9b974e72ae20aa4941a []`.
The manifest lookup returned 1. Even after repairing inventory, this R2
identity cannot satisfy the current manifest-as-content-ID contract in
`runtime/container.rs:93` and `:253`. No reviewed local pin was issued.
The unmodified driver and inspect outputs are in
`run-w5c-r1-final/r1-image-store.txt` and `run-w5c/r2-image-store.txt`.

Both LSM lists included AppArmor. Docker advertised
`name=apparmor,profile=default` on R1 and `name=apparmor` on R2. Each
kernel listed `docker-default (enforce)`. R1 booted kernel 6.18.64_1 with
`apparmor=1 security=apparmor`, AppArmor 4.1.8_1 and the Void stage-1
profile loader. R2 booted 6.12.113+deb13-cloud-amd64. Each raw observation
is in `run-w5c/<guest>-apparmor.txt`. These are kernel and daemon checks;
the product did not reach a running gateway for process-label readback.

**Native readiness controls.** R1's owner PID 2636 and watchdog child 2642
occupied their separate native leaves. Its live stamp was `starting`,
status `blocked image_pin_mismatch`. The live check returned 1,
`Some(NotSupervised)`. With forwarding disabled separately in the disposable
guest, `sv -w 93 start` returned 1 after 93.53 s. PID 3690 and invocation
`0cdbfe62327a574168736c5872c26c69` persisted, publishing
`host_ipv4_forwarding_disabled`. A subsequent intentional SIGKILL produced
a verified replacement owner in 5.622 s and a fresh invocation in 5.682 s.
The initial R1 deploy's 0.052 s “replacement pid” was the `timeout`
process running finish. The corrected collector checks the new process name
before recording the timestamp. The final fresh R1 deploy observed a verified
owner replacement in 5.190 s and a new invocation in 5.270 s. The original
samples are preserved.
R2's primary deploy read back `TimeoutStartUSec=1min 33s`,
`TimeoutStopUSec=3min 11s` and `WatchdogUSec=1min 30s`. Its owner logged
`vprouter-owner: not supervised 60s after admission: blocked image_pin_mismatch`.
The status log retained `StatusText=blocked image_pin_mismatch`.
It took 6.437 s to a verified replacement owner and 6.518 s to a fresh
invocation after SIGKILL.

With R2 guest forwarding disabled, the three start jobs expired at 93.127,
93.223 and 93.204 s. At 296.879 s from the first start, PID 1 logged
`Start request repeated too quickly.`. The service was failed/failed,
`NRestarts=3`, `Result=timeout`. Each post-stop log retained
`StatusText=blocked host_ipv4_forwarding_disabled`. The supplemental
control expected the literal `Result=start-limit-hit` and exited 1. The
three journal start/expiry pairs, refused fourth start, final properties and
three preserved log records were then checked directly. See
`run-w5c/r2-admission.txt`, `r2-admission-journal.txt` and
`r2-admission-validation.txt`. Both controls restored guest forwarding
and removed their installations.

The final R1 deployment also removed its installed files. `down all` left
no QEMU process under the lab account. The two run logs contain 28 host
guard records and zero violations. Host link names after teardown were
`lo enp3s0 tailscale0 docker0`. The temporary lab image tag was removed
after verifying its exact content ID. The raw combined timing transcript
is `run-w5c/measure.stdout.txt`.

## W4-E measurements on the earlier runtime, both managers

Bundle: the seven `release.BINARIES` built from this worktree with
`build_recipe()`'s environment (`CARGO_BUILD_JOBS=4` lowered to 2 on this host,
`SOURCE_DATE_EPOCH=0`, `CARGO_NET_OFFLINE=true`,
`RUSTFLAGS=-C relocation-model=static -C target-feature=+crt-static`,
`--target x86_64-unknown-linux-gnu`), 42m33s, all seven static `ET_EXEC`.
Gateway image `vprouter-gateway-lab:w4e`, image id
`sha256:6211a2d49dcc3ad693d3f3e9579f67fec3dfce1067b556061bf9e77bbccb759a`,
bundle manifest `9c6a8ce2b9db…`, context `d021873fea9c…`. Deployment digest
`ae341e497541d72e874e6b17156d7ba89aff76166663caa1345b561f1efacd54`.

The four runs the numbers below come from, all with the final tool:

| run id | guest | load | verdict | rc |
| --- | --- | --- | --- | --- |
| `run-w4e-r1-idle2` | R1 Void/runit | none | `BLOCKED_AS_EXPECTED` | 0 |
| `run-w4e-r1-load2` | R1 Void/runit | 2 busy loops | `BLOCKED_AS_EXPECTED` | 0 |
| `run-w4e-r2-idle4` | R2 Debian 13/systemd | none | `BLOCKED_AS_EXPECTED` | 0 |
| `run-w4e-r2-load3` | R2 Debian 13/systemd | 2 busy loops | `BLOCKED_AS_EXPECTED` | 0 |

Seven earlier runs on the same tree are kept as well
(`run-w4e-r1-idle1`, `run-w4e-r1-load1`, `run-w4e-r2-idle1`..`idle3`,
`run-w4e-r2-load1`, `load2`); they measured the same states, and the tool
changed under them twice (the crash step's wait for a live owner, and the
systemd invocation reader), so only the four above are quoted. **The host
snapshot guard was CLEAN before and after every action of all eleven runs**,
`tailnet_churn_routes` 52 → 52 each time, no section changed.

### Time to each state, from admission

| | R1 idle | R1 load | R2 idle | R2 load |
| --- | --- | --- | --- | --- |
| samples / window | 367 / 100.84s | 334 / 100.98s | 358 / 100.91s | 338 / 101.05s |
| first `status.json` | 0.04s | 0.06s | 0.33s | 0.43s |
| admission result | 0.31s | 0.63s | 0.33s | 0.72s |
| host quarantine | ≤0.31s | ≤0.63s | ≤0.33s | ≤0.72s |
| BLOCKED `guard_unavailable` | 0.31s | 0.63s | 0.33s | 0.72s |
| **SUPERVISED** | never | never | never | never |
| owner gives up | 60.41s | 60.54s | 30.45s | 30.32s |
| replacement BLOCKED | 65.60s | 65.76s | 35.75s | 35.93s |
| restarts in the window | 1 | 1 | 2 | 2 |
| publications / max interval | 15 / 14.83s | 15 / 14.74s | 14 / 14.63s | 17 / 14.44s |
| `kill -9` → replacement pid | 0.024s | 0.023s | 5.614s | 5.441s |
| `kill -9` → new invocation | 5.269s | 5.476s | 5.647s | 5.483s |

Every one of those lines is the tool's own output; `<guest>-measure.txt` in each
run directory is the same table, and `lab.py measure <run id>` reprints it from
the record without touching a guest.

Read off that table:

* **The host quarantine is now proven, not inferred.** Both
  `inet vr_d3d1601882ac9b98_hq` and `inet vr_d3d1601882ac9b98_hq_e` were read
  back inside the guest with `nft list tables` on all four runs, and their
  full 52-line `nft list table` dump is kept in each run record
  (`collected/vprouter-nft-tables`); `allocations.json` carries the committed allocation for
  `mullvad-lab` with the matching `nft_table`, namespaces and interface names.
  The staged launch/staging pair is **absent** on all four, which is where
  `Seam::Lifecycle` (start step 6b) stops. That is the difference WP-T could
  not measure: a direct exit cannot install the quarantine at all
  (`Policy::quarantine_only` refuses `ExitMode::Direct`).
* **The feed holds under load.** Maximum re-publication interval 14.44-14.83s
  against a 15s feed and a 45s heartbeat, on both managers, idle and with two
  busy loops. Load moved admission from 0.31s to 0.63s (R1) and 0.33s to 0.72s
  (R2) and changed nothing else.
* **Both R2 runs record one problem**, unchanged from WP-T and not caused by
  anything W4-E did: the guest's docker knows the loaded gateway image only by
  its config digest `sha256:4e82e323…` with empty repo digests, so
  `image_pin::verify` would refuse the image it was handed. It is recorded on
  the run (`problems`) and does not change the verdict, because the seam that
  would consult the pin is behind the `Seam::Lifecycle` block. `measure`'s own
  `problems: none` line is about the measurement's evidence, not the run's.
* **SUPERVISED is unreachable today**, on both managers, for the same typed
  reason. The measurement is in place for the day it is reachable: `measure`
  reads `supervised: true` out of the published document, and prints the time
  with no change to the tool.

### R2: the wave-3 fixes are verified live

WP-T's R2 died in start step 1 with `probe_removal: UnsupportedPlatform`. On
this tree **it does not**: the owner reaches a settled admission result in
0.33s (idle) / 0.72s (load), publishes `status.json`, installs and commits the
host quarantine, and publishes a typed `guard_unavailable`. The two systemd
owner-start refusals fixed in `7cbdd12` are confirmed by a live run on R2, and
R2 now stops at exactly the same seam as R1.

Where it still differs from R1 is **who gives up first**, and that is a unit
setting, not the product:

`journalctl -u vprouter-v2-owner@<digest> -n 30`, collected by the run itself
(`run-w4e-r2-idle4`, unit instance abbreviated to `ae34…`; the measured start
is 12:15:09, the two failures at +30.5s and +65.9s are the two the table
counts):

```
Nov 27 12:15:09 vprlab-r2 systemd[1]: Starting vprouter-v2-owner@ae34….service - vprouter v2 deployment owner ae34…...
Nov 27 12:15:39 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: start operation timed out. Terminating.
Nov 27 12:15:39 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Control process exited, code=exited, status=1/FAILURE
Nov 27 12:15:39 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Failed with result 'timeout'.
Nov 27 12:15:39 vprlab-r2 systemd[1]: Failed to start vprouter-v2-owner@ae34….service - vprouter v2 deployment owner ae34….
Nov 27 12:15:44 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Scheduled restart job, restart counter is at 1.
Nov 27 12:15:44 vprlab-r2 systemd[1]: Starting vprouter-v2-owner@ae34….service - vprouter v2 deployment owner ae34…...
Nov 27 12:16:14 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: start operation timed out. Terminating.
Nov 27 12:16:14 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Failed with result 'timeout'.
Nov 27 12:16:20 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Scheduled restart job, restart counter is at 2.
Nov 27 12:16:20 vprlab-r2 systemd[1]: Starting vprouter-v2-owner@ae34….service - vprouter v2 deployment owner ae34…...
Nov 27 12:16:50 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: start operation timed out. Terminating.
Nov 27 12:16:50 vprlab-r2 systemd[1]: vprouter-v2-owner@ae34….service: Failed with result 'timeout'.
```

The same excerpt's earlier lines are the crash step's own `kill -9`
(`Main process exited, code=killed, status=9/KILL`, `Failed with result
'signal'`, replacement started 5s later), which is how the restart it measures
is distinguished from a timeout restart. `systemctl show` on the same run
records `TimeoutStartUSec=30s`, `WatchdogUSec=1min 30s`, `Result=timeout`,
`NRestarts=2`, `ExecMainStatus=0`.

`Type=notify` plus `TimeoutStartSec=30`
(`release.OWNER_START_TIMEOUT_SECONDS`, `tools/release_engineering/release.py:67`)
means systemd terminates the start job at **30.3-30.5s**, while the product's
own `READINESS_BOUND` is **60s** - which is what R1 is seen to use, failing at
60.41s / 60.54s with `stop_quarantine_unverified`. So on systemd the owner's own
readiness-bound exit is never reached: a shorter external timeout fires first,
and the measured restart cadence is 30s rather than 60s. The comment on that
constant already calls it "a placeholder bound, not a measured budget", to be
set by the integrator once time-to-SUPERVISED is measured; this is the measured
input to that decision, and nothing here was changed to make a run pass.

### Two manager-dependent facts the lab had to learn

* **`invocation` and `supervision.json` are runit-only.** On R2 the runtime
  directory holds `status.json` and `control.sock` and neither of the other
  two: they are written by `crates/vprouter-launch/src/supervision/runit.rs`,
  while under systemd the invocation id comes from the `OwnerDomain` record
  (`crates/vprouter-launch/src/runtime/manager.rs:468-474`) and is published
  only inside the document. The crash step therefore reads the id from the
  file on runit and out of `status.json` on systemd
  (`invocation_reader`); before that fix every systemd invocation read as
  `none` and a restart could not be shown to be a new owner lifecycle.
* **The crash step waits for a live owner.** An owner that is restarted every
  30s is often between invocations, and the manager's recorded main pid then
  names a process that has exited - which the step correctly refused to kill,
  and so skipped itself (`crash_skipped=pid-is-not-the-owner`, observed on
  `run-w4e-r2-idle1` and `idle2`). It now polls for up to 30s for a live
  process whose `comm` really is `vprouter-owner`, and the two R2 runs above
  killed it 1.0-2.5s into that wait. The skip reasons are kept, and a skipped
  crash prints `after kill -9: NOT MEASURED (<reason>)` rather than nulls.

### Stop, and the retained quarantine

`sv down` / `systemctl stop` returned 0 on all four runs, `finish` returned 1,
and `finish` printed, on R1:

```
vprouter-owner: finish: Clean stamped=true owner_removed=true watchdog_removed=true code=0
vprouter-owner: finish: host_quarantine=Retained unverified (StopVerifier)
```

So the quarantine **is** retained across the stop, as D9 requires, and the
owner says so in the same breath as it publishes
`phase=FAILED reason=stop_quarantine_unverified`. Those two statements
contradict each other: `Retained` is the good outcome, and
`stop_quarantine_unverified` is published anyway. See the request to W4-A..D at
the end of this document.

## Measured: R1 (Void, runit) — WP-T baseline, direct exit

`run-wpt-r1-idle3` and `run-wpt-r1-load3`, artefacts under
`/var/lib/vprlab-live/runs/<id>/r1-deploy.json`. Guest: Void, docker 29.8.0,
cgroup2fs, `iptables v1.8.11 (nf_tables)`, 2 vCPU. Guard **CLEAN** before and
after both runs; `problems: []`.

| measurement | idle | `--load 2` |
| --- | --- | --- |
| first `status.json` | 0.02 s | 0.28 s |
| admission result (first non-`starting` document) | 0.27 s | 0.28 s |
| SUPERVISED | never (null) | never (null) |
| `failed stop_quarantine_unverified`, exit 1 | 60.51 s | 60.57 s |
| runsv restart (new invocation publishes) | 65.46 s | 65.48 s |
| publications / max re-publish interval | 16 / 15.02 s | 15 / 15.03 s |
| `kill -9` → replacement pid | 11 ms | 23 ms |
| `kill -9` → new invocation id published | 5.14 s | 5.20 s |
| guest loadavg while measuring | 0.21 peak | 1.90 |

The product's own stop point, unchanged by load: the confined admission probe
returns `Verdict::Admitted`, then the owner publishes
`blocked guard_unavailable`, stays up and feeds its watchdog at the 15 s
cadence until `READINESS_BOUND` (60 s), where it publishes
`failed stop_quarantine_unverified` and exits 1. runsv restarts it one
`RESTART_DELAY` (5 s) later. That is a typed refusal from an unlanded seam, and
it is the expected result of this deployment.

Stop sequence: `sv down` returns 0,
`finish` prints `Clean stamped=true owner_removed=true watchdog_removed=true
code=0` and then `unverified (StopVerifier)` and returns 1; `check` returns 1
with `Some(NotSupervised)`. Both are honest refusals of an unverifiable stop,
not failures of the stop itself.

## Measured: R2 (Debian 13, systemd) — WP-T baseline, first boot and first deployment

`run-wpt-r2-idle5` and `run-wpt-r2-load4`. Guest: Debian 13 trixie, kernel
6.12.113+deb13-cloud-amd64, systemd 257 (257.13-1~deb13u1), docker
26.1.5+dfsg1, cgroup2fs, `iptables v1.8.11 (nf_tables)`, nftables 1.1.3,
2 vCPU. Guard **CLEAN** before and after both runs. This is the first time R2
was built, booted and deployed to.

The owner **publishes nothing at all** on R2. It exits about 24 ms into
`Manager::run`, three times, 5 s apart (`RestartSec=5s`), and the unit then
hits `StartLimitBurst=3`:

```
systemd[1]: vprouter-v2-owner@<d>.service: Main process exited, code=exited, status=1/FAILURE
systemd[1]: vprouter-v2-owner@<d>.service: Scheduled restart job, restart counter is at 3.
systemd[1]: vprouter-v2-owner@<d>.service: Start request repeated too quickly.
```

```
# /var/log/vprouter-v2-<d>/owner.log, this run only
vprouter-owner: probe_removal: UnsupportedPlatform
vprouter-owner: finish: unverified (StopVerifier)
```

Measured with `--load 2` (guest loadavg 1.99) the result is identical, and
`TimeoutStartSec` stays at WP-O's bounded 30 s constant
(`TimeoutStartUSec=30s`, `WatchdogUSec=1min 30s` read back from the manager):
the owner dies long before the bound is relevant, so no admission result and no
SUPERVISED time exist to measure on this guest. `systemctl stop` returns 0,
`check` returns 1, `finish` returns 1 with `unverified (StopVerifier)`, and the
crash step records `crash_skipped: pid-is-not-the-owner` because there is no
owner process to kill.

### The four R2 stop points, in the order they were found

Each was fixed or isolated in turn; every entry is a live measurement, and the
first two were defects in the **release unit**, which this WP owns and has
fixed.

1. `detect: UnsupportedPlatform` — a template instance with no `Slice=` is
   placed by systemd in a slice derived from the template prefix
   (`/system.slice/system-vprouter\x2dv2\x2downer.slice/<unit>`), while
   `verify_owner_service` requires `ControlGroup == /system.slice/<unit>`.
   Fixed: the unit pins `Slice=system.slice`.
2. `detect: DescriptorPolicy` — journald stdio gives the owner a **socket on
   fd 2**, and `inventory::verify` refuses any socket on fd ≤ 2
   (`crates/vprouter-launch/src/inventory.rs:610-622`), before any D-Bus work
   (`supervision/systemd.rs:247-249`). Fixed: the unit uses
   `StandardOutput=append:` / `StandardError=append:` into a 0700
   `/var/log/vprouter-v2-<d>/` directory carried by the release manifest.
   `LogsDirectory=` is deliberately not used: an exec directory may be backed
   by a mount namespace, and `Domains::verify_owner` compares mnt/net/user/pid
   identity against PID 1.
3. `probe_removal: UnsupportedPlatform` — **the current stop point on a clean
   guest.** The systemd arm of `Manager::probe_removal`
   (`crates/vprouter-launch/src/supervision.rs:139-148`) probes
   `/sys/fs/cgroup/vprouter-v2/<digest>`, and `removal::probe` only *opens*
   that directory (`supervision/removal.rs:138-156`, `cgroup::open` never
   creates). Only `RunitPaths::ensure_base()` creates the subtree, and it is
   called from the runit path alone (`supervision/runit.rs:372`). Needs a
   product change; the WP-T report carries the exact request.
4. `owner_domain: DescriptorPolicy` — reached only with that cgroup subtree
   created by hand (`run-wpt-r2-probe-cgroup`, `--keep`, documented in its own
   `owner-fd-table.txt`). `Manager::notifier` builds the sd_notify socket
   (`supervision/notify.rs:110-153`) without registering it in the descriptor
   inventory, so the next `inventory::verify()` — reached from
   `OwnerDomain::capture` → `domains.verify_owner()` → `systemd::manager()` —
   finds an unregistered fd > 2 and refuses. Proven with an in-guest
   `/proc/<pid>/fd` sampler: the live set at the moment of death is
   `0=/dev/null, 1,2=owner.log, 3=socket:[41419]`. Needs a product change; the
   report carries the exact request.

Stop points 3 and 4 are not ordered by severity: 4 is simply what 3 hides.

## W4-E: the release leftovers (item 4), re-checked

Both halves of WP-O request 4 are closed on this tree; nothing was deleted.

* `host/vprouter@.service` still carries `[Install] WantedBy=multi-user.target`,
  and that is deliberate: the file is a **pinned v1 artefact**.
  `sha256sum host/vprouter@.service` is
  `6e978aaf0c00858089a74f8dfd02f1379b08f7e7a1793e965beee233c33d551d`, which
  equals both `release.py::V1_RETIRED_UNIT_SHA256`
  (`tools/release_engineering/release.py:1115`) and the `base_sha256` /
  `runtime_sha256` pinned for it in `docs/rust-v2/baseline-source-inventory.json`
  (`equal: true`). `tools/leak-lab/vm/guest.py:122` consumes those same bytes.
  Editing the unit would break the inventory and the leak lab, so the quarantine
  is a **record**, not a patch: `quarantine_v1_unit()`
  (`tools/release_engineering/release.py:1140`) emits the defect
  (`enable_section: true`, the `wanted_by` target, `bytes_pinned`, remediation
  steps) and `v1_enable_link()` names the symlink the defect would create.
* The inventory half is the live-lab `v1-enable-links` collector section, which
  asks each guest for the enable symlinks that unit would leave behind. It is
  collected on every `deploy` run, idle and under load, on both managers.
* `host/` is the retired v1 Python orchestrator path (`host/orchestrate.py`,
  `host/collector_services.py`, `host/vprouter@.service`), and
  `host/vprouter@.service` is the only unit in it that launches the old
  orchestrator. **v2 ships no unit file in `host/`**: the v2 owner unit is
  *generated* by `release.py::services()` as
  `/etc/systemd/system/vprouter-v2-owner@.service`, with no `[Install]`
  section, so it can only ever be started explicitly; the runit equivalent is
  `/etc/sv/vprouter-v2-owner-<digest>/` shipped with a `down` file. See
  `host/README.md`. No v1 unit was removed.

## Deviations, recorded as provenance rather than as passes

* **The bundle is not a release.** `deploy_bundle` writes
  `status: LAB_DEPLOYMENT_ONLY`, `release_ready: false`, `reviewed: false`,
  `signature: UNSIGNED`, and a deviation record: rustc 1.99.0 instead of the
  pinned 1.97.0, `x86_64-unknown-linux-gnu` instead of both pinned musl
  targets, statically linked against glibc instead of musl, and no aarch64
  artefact. This host has one target and one toolchain; relaxing the release
  path to accept that would have turned a deviation into a pass.
* **The gateway image pin is store-specific.** The pin record was built on
  this host's docker 29.8 with the containerd image store, where the image id
  is the OCI *manifest* digest. R1 (docker 29.8.0, containerd store) resolves
  that reference and reports exactly the pinned id. R2 (docker 26.1.5, classic
  store) knows the loaded image only by its **config** digest
  (`sha256:7356aa4a…`, which the pin record carries as `config_digest`) and
  synthesizes no repo digest at all, so the pinned reference does not exist
  there. `image_pin::verify` compares the record's `image_id` with the live
  daemon's content id and the spec's reference against the record's repo
  digests (`crates/vprouter-launch/src/image_pin.rs:200-233`), so this
  deployment's image would be refused on R2 — correctly. The deployment
  procedure, not the product, is what has to change: **the pin record must be
  produced by the daemon that will run the image**, i.e. in the guest after
  `docker load`. `lab.py deploy` records this as a run problem rather than
  silently passing; it is `NOT_TESTED` whether an in-guest pin record then
  satisfies `verify_local_pin`, because the owner never reaches image
  verification on either guest.
* **The image pin, re-confirmed on W4-E's own image.** The paragraph above was
  written about WP-T's image; nothing changed. W4-E's gateway image
  `vprouter-gateway-lab:w4e` has image id
  `sha256:6211a2d49dcc3ad693d3f3e9579f67fec3dfce1067b556061bf9e77bbccb759a`
  and config digest
  `sha256:4e82e3233c385ee6f7708d8270294e10ae3f8e50de6521c39939ae1c5317ff93`,
  and R2's docker again knows it only by the config digest with `repo_digests
  []`. Both W4-E R2 runs carry that as a run problem.
* **`systemctl reset-failed` before the measured start.** `StartLimitBurst=3`
  over `StartLimitIntervalSec=60` means a unit that already failed three times
  fast refuses to start at all, and that refusal would otherwise be recorded as
  this run's startup behaviour. The limit itself is untouched.
* **The owner log is read by byte offset.** The systemd unit's stdio file is
  append-mode and undated, so the collector records its length before the start
  and reads only the bytes after it. Nothing truncates or rotates the product's
  log. Before this, a stale line from the hand-made-cgroup probe run was read
  as a clean run's stop point; the run artefacts now say `# this run only:
  bytes after N`.

## WP-T and W4-E limitations

* **SUPERVISED, on either manager.** No run has reached it, in WP-T or in
  W4-E: both managers are blocked on the guard seam (`Seam::Lifecycle`, start
  step 6b). `supervised_s` is null in every run record, and no readiness or
  containment claim is made from any of them. `lab.py measure` prints the
  time-to-SUPERVISED the day the seam lands, with no change to the tool.
* **The gateway container.** No container is ever started by these runs: the
  image is loaded and identified only.
* ~~**R2 past `probe_removal`**~~ — **now tested.** On this tree (`7cbdd12`)
  R2 reaches a settled admission result in 0.33 s, publishes `status.json`,
  and installs and commits the host quarantine; see *W4-E measured* above.
  What remains untested on R2 is the same thing as on R1: anything past
  `Seam::Lifecycle`.
* ~~**A crash restart on R2.**~~ — **now measured**, 5.614 s / 5.441 s from
  `kill -9` to a replacement pid and 5.647 s / 5.483 s to a new invocation id,
  once the crash step learned to wait for a live owner instead of reading a
  pid left over from systemd's restart backoff.
* **The enrollment ladder, Mullvad, Tailscale.** No credential exists in this
  WP; nothing was enrolled, and no tunnel or exit node was brought up.
* **An in-guest pin record** (above), and therefore `verify_local_pin` against
  a live daemon.
* **aarch64**, and any *release* reproducibility claim about these binaries:
  the musl targets the release pins cannot be built on this host. A
  **candidate** gnu-static reproducibility result for `worker_enroll` is
  recorded below; it is not a release claim.

## Requests to the runtime WPs (W4-A..D), from live evidence

Every crate is read-only to this WP; these are the exact changes the deployment
evidence asks for, with the file and line, and nothing was changed here.

1. **`stop_quarantine_unverified` is published even when the stop verifier
   reports the quarantine as `Retained`.**
   `crates/vprouter-launch/src/runtime/manager.rs:900` publishes that reason
   unconditionally on the write-failed path, while `finish` on the same stop
   prints `host_quarantine=Retained unverified (StopVerifier)`. Measured on all
   four W4-E runs and on WP-T's. Retention is the fail-closed outcome D9 asks
   for, so the published reason should distinguish *retained but unverified*
   from *not retained*; as it stands an operator reading `status.json` cannot
   tell a safe stop from an unsafe one.
2. **A TEST-NET peer endpoint cannot be expressed in a profile.**
   `Profile::validate` (`crates/vprouter-core/src/profile.rs:79`) requires the
   endpoint to be `public_ipv4()` (`:259`), and `address::DENIED` lists all
   three TEST-NET ranges, so `198.51.100.11` is rejected and `vprouter
   validate` reports `invalid_configuration`. The brief forbids pointing a lab
   guest at a real relay, and this WP did not weaken the validator: the deploy
   path is unaffected because the owner and the guard use `validate_structure`,
   and only the operator-facing `validate` subcommand refuses. If a lab or test
   profile is to be validatable at all, the runtime needs an explicit,
   opt-in-at-the-type-level allowance (e.g. a documentation/test range accepted
   only under a `lab` profile kind) rather than a relaxed `public_ipv4`.
3. **`parse_configuration` erases which part of a profile was bad.**
   `crates/vprouter-linux/src/lib.rs:59-62` maps every profile failure to
   `Error::InvalidConfiguration`, so `validate` prints
   `reason: invalid_configuration` with no path and no field. That is the right
   *secrecy* behaviour — no path, no key material — but it leaves an operator
   with no way to tell a bad endpoint from a bad mode or a wrong file owner.
   A typed, value-free discriminator (which check failed, never the value)
   would be enough.
4. **`invocation` and `supervision.json` exist only under runit.**
   `crates/vprouter-launch/src/supervision/runit.rs:37-38` writes them; under
   systemd the invocation id lives only inside the published document
   (`crates/vprouter-launch/src/runtime/manager.rs:468-474`). Any tool that
   identifies an owner lifecycle from the filesystem is therefore
   manager-specific. If the runtime dir is meant to be the stable interface,
   the systemd path should write the same two files.

   **W5-C disposition of request 4.** The public document already carries
   `invocation` on both managers. Packaging uses that interface and each
   manager's native readiness proof. No systemd copies of runit-private files
   are required.

5. **W5-C resolved the 30 s systemd timeout packaging request.** The generated
   93 s start covers immediate admission and the 60 s runtime bound. A late
   transition out of refused admission needs the one-shot extension below.

### W5-C runtime requests on bf185f3

- At `attachment/operational/running/stop.rs:111` and `:123`, W5-B
  owns the checked guard stop totals. At `runtime/stop.rs:141`, W5-F
  should expose the total from entering owner teardown to returning its
  report. Specify whether that total includes the terminal executor wait,
  fallback Docker stop and terminal journal. At `runtime/manager.rs:1083`
  report any change to the separate finish verifier. On integration, use
  the named aggregate(s) in the release budget test and retire the interim
  14 s reserve. This base has no Rust aggregate for the full owner teardown.

- Preserve the strict inventory check at `kernel/docker_inspect.rs:360`.
  In the owner path, lifetime-register and drop its long-lived descriptors
  with their exact identities, including resources created at
  `runtime/manager.rs:628`, `:665`, `:692` and the allocation store in
  `vprouter-core/src/allocation.rs:297`. Re-run the pinned R1 case to
  establish which registrations are missing, and distinguish a descriptor
  refusal from a digest mismatch at `runtime/container.rs:252`. A typed,
  value-free reason would keep descriptor contents out of release logs.
  The R1 trace in the W5-C results localizes the refusal to inventory before the fork.

- At `runtime/manager.rs:804` (first admitted verdict before synchronous
  `advance`), give a late successful systemd admission one fresh readiness
  window, using a typed main-PID `EXTEND_TIMEOUT_USEC` in
  `supervision/notify.rs:64`. Send it before the existing manager deadline;
  give the clock 60 s plus one 15 s dispatch allowance. Send it once per
  initial start transaction. Continuous refusals and later admitted retries
  must never renew it. Keep READY gated on step 8.
- At `runtime/manager.rs:717` and `:806`, apply the same absolute
  admission deadline to retries and to attestation itself. A synchronous
  retry entering just before expiry can occupy another 10 + 35.5 s before
  the loop checks its clock. Split/poll long steps or refuse when insufficient
  budget remains. `runtime/replay.rs:71` always supplies
  `deadline_passed: false`; the 90 s old-scope wait in
  `runtime/reconcile.rs:31` also cannot elapse in one admitted 60 s window.
  Carry recovery time across invocations or handle it before starting the
  admitted clock.
- At `runtime/guard.rs:146`, distinguish acknowledgement from a terminal,
  verified stop. `guard_lifecycle/engine.rs:299` reports Stopping *before*
  the five verbs. `runtime/guard.rs:188` then gives executor completion only
  15 s, while review found up to about 58 s in the guard on this base. Service the guard through
  terminal evidence before starting the executor wait. At
  `runtime/manager.rs:914` keep polling and feeding the independent runit
  watchdog on verified progress during this sequence. Journal terminal at
  `runtime/stop.rs:161` still needs a bounded producer. Exercise the whole
  stop on both managers without increasing a runtime deadline.

### Operator guide

Update `agent-guide.md:283` to give the 93 s systemd start job and
`sv -w 93 start`. At `agent-guide.md:287` give 191 s for systemd owner stop
and `sv -w 227 stop` for the runit caller.

## W4-E item 5: a reproducibility **candidate** for `worker_enroll`

This is a candidate, not a reproducibility claim for the release, and it is
deliberately not written into `programs-*.json`.

**What the release path asks for** is a static **musl** build
(`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`,
`tools/release_engineering/release.py`'s pinned targets with
`RUSTUP_TOOLCHAIN=1.97.0`). This host cannot produce it: there is no musl std
for the installed toolchain, no musl cross-gcc, and the build must stay offline.
That half is **NOT_TESTED** and is the reason this is a candidate.

**What was actually built, twice**, from this worktree at the commit this
document is committed in, with the release recipe's environment and only the
target dir changed:

```
nice -n 10 env CARGO_BUILD_JOBS=2 SOURCE_DATE_EPOCH=0 CARGO_NET_OFFLINE=true \
  RUSTFLAGS='-C relocation-model=static -C target-feature=+crt-static' \
  cargo build --locked --offline -j 2 --release \
    --target x86_64-unknown-linux-gnu --bin vprouter-worker-enroll
```

| | build A | build B |
| --- | --- | --- |
| target dir | the worktree's own `target/` | `/tmp/w4e-build/t2` |
| wall clock | inside the 42m33s bundle build | 22m48s |
| sha256 | `5ea4d41a50ae3552f6eceaea35dfb2f61c68f36a2099a98499713f113018c9f2` | `5ea4d41a50ae3552f6eceaea35dfb2f61c68f36a2099a98499713f113018c9f2` |
| size | 2291328 | 2291328 |
| BuildID | `f599a09d50a2c96f812d656db93f64f3b9efae8b` | `f599a09d50a2c96f812d656db93f64f3b9efae8b` |
| ELF | static `ET_EXEC`, GNU/Linux 3.2.0, not stripped | identical |

**Byte-identical**, including across two different absolute target-dir paths,
so nothing in this binary records where it was built. Toolchain: `rustc 1.99.0
(b940084d7 2026-09-28) (Void Linux)`, `cargo 1.99.0`, host
`x86_64-unknown-linux-gnu`, `Cargo.lock` as committed, `SOURCE_DATE_EPOCH=0`.

Scope of the candidate, stated so it cannot be read as more than it is:

* It is **one** binary, **one** host, **one** toolchain, **one** target, and
  the target is the glibc-static deviation target, not a pinned musl target.
* It says nothing about a different machine, a different rustc, or aarch64.
* The pinned toolchain is 1.97.0; this is 1.99.0.
* No reviewed digest was produced or edited. `docs/rust-v2/programs-*.json` is
  untouched, and recording a digest there from an unpinned toolchain on an
  unpinned target would be a forged acceptance marker.

What would turn it into a claim: the same comparison on the pinned 1.97.0
toolchain for both musl targets, on two different hosts, with the release
tooling driving both builds end to end.
