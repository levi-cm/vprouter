# KVM live lab (WP-J)

Status: scaffolding in place and exercised with a secret-less dry run on
2026-11-18; since 2026-11-27 it also installs and measures a real v2
deployment on R1 and R2 (`deploy`, see [`deploy.md`](deploy.md)).
Sources: `plans/runtime-plan.md` §4 (binding rules), P55 §6 and §5 WP10, P5 §6.

The live lab boots disposable KVM guests whose **only** network is QEMU user-mode
networking (slirp). A `filter-dump` on that netdev records the guest's whole
WAN (everything it sends to or receives from the outside world) into a pcap
before the first guest instruction runs. A read-only snapshot guard checks that
the host did not change around every action. Product runtime tests (Wave 3)
plug into this scaffolding. No WireGuard key, Tailscale auth key or other
secret has been used yet.

```
host (untouched)            QEMU process (user vprlab-qemu, KVM)
  127.0.0.1:2204x  <-ssh--  slirp 10.0.2.0/24 --- guest eth0 10.0.2.15
                            filter-dump -> runs/<id>/<guest>-wan-N.pcap
```

| guest | image | role | ssh |
| --- | --- | --- | --- |
| R1 | Void glibc, runit, Docker 29.8 (cgroupfs driver, cgroup v2), iptables 1.8.13 (nf_tables), kernel `linux6.18-6.18.64_1`; built with `xbps-install -r` + `mkfs.ext4 -d`, direct kernel boot | runit router | 127.0.0.1:22041 |
| R2 | Debian 13 genericcloud (pin from `lab-image.json`) + apt from a fixed snapshot.debian.org timestamp; built and booted for the first time on 2026-11-27: Debian 13 trixie, kernel `6.12.113+deb13-cloud-amd64`, systemd 257 (257.13-1~deb13u1), Docker 26.1.5+dfsg1 (systemd cgroup driver, **classic** image store), iptables 1.8.11 (nf_tables), nftables 1.1.3, 2 vCPU | systemd router | 127.0.0.1:22042 |
| C1 | Debian 13 genericcloud, the same pin, a fresh overlay on every boot | client | 127.0.0.1:22043 |

Code lives in `tools/live-lab/`, stdlib Python only, always run as `python3 -I -B`:

| file | content |
| --- | --- |
| `lab.py` | CLI. The guard wraps every action. Run directories, up/down/ssh/capture/control/report |
| `ll_guard.py` | read-only host snapshot, diff and verdict |
| `ll_qemu.py` | QEMU argv (slirp + filter-dump + loopback hostfwd only), launch as `vprlab-qemu`, QMP, stop |
| `ll_images.py` | pinned fetch (Void lock, Debian sha256+sha512), R1 rootfs build, NoCloud seed |
| `ll_ssh.py` | locked-down ssh/scp argv, secret delivery |
| `ll_pcap.py` | pcap reader, frame classifier, control and protected verdicts |
| `ll_markers.py` | nonce markers `MKR-<32 hex>` and the ledger, including never-sent canaries |
| `ll_faults.py` | validated guest-side fault templates: kill-process, drop-wg, block-handshake, reboot |
| `ll_deploy.py` | installs one built bundle + gateway image into a guest, starts, observes, crashes, stops and verifies it |
| `ll_report.py` | redacted JSON + Markdown run report |
| `manifest.json`, `void-lock.json` | pins: packages, sha256 of all 171 `.xbps` files, guest specs |
| `test_live_lab.py` | unit tests (no root, no QEMU, no network) |

## Commands

```sh
python3 -I -B tools/live-lab/lab.py prereq [--apply]   # checks; --apply creates the QEMU user and lab root
python3 -I -B tools/live-lab/lab.py fetch [--lock] [--only void|debian]
python3 -I -B tools/live-lab/lab.py build r1|c1|r2
python3 -I -B tools/live-lab/lab.py [--run ID] up r1|c1|r2 [--keep-disk]
python3 -I -B tools/live-lab/lab.py ssh r1 -- 'command'
python3 -I -B tools/live-lab/lab.py control r1 deliver --file PATH --name NAME [--shred-source]
python3 -I -B tools/live-lab/lab.py control r1 remove-secret --name NAME
python3 -I -B tools/live-lab/lab.py control r1 positive [--http http://...]
python3 -I -B tools/live-lab/lab.py control r1 fault block-handshake --param netns=N \
        --param endpoint_ip=IP --param endpoint_port=P [--revert] [--dry-run]
python3 -I -B tools/live-lab/lab.py capture r1 [--endpoint IP:PORT ...]
python3 -I -B tools/live-lab/lab.py snapshot
python3 -I -B tools/live-lab/lab.py --run ID deploy r1|r2 --bundle DIR \
        --image gateway.tar --pin pin.json [--load N] [--observe S] [--keep]
python3 -I -B tools/live-lab/lab.py measure [RUN_ID] [--guest r1|r2]
python3 -I -B tools/live-lab/lab.py down r1|all
python3 -I -B tools/live-lab/lab.py report [--forbid-file PATH]
python3 -I -B -m unittest discover -s tools/live-lab     # 201 tests
```

The lab root defaults to `/var/lib/vprlab-live`; `--lab-root` or `VPRLAB_LIVE_ROOT`
overrides it. A run is `<root>/runs/<id>/`. Without `--run`, the last run
(`<root>/current-run`) is reused, or a new timestamped run is created.

## Host footprint and revert

QEMU needs `/dev/kvm` (root:kvm 0660). The operator is not in `kvm`, and the
operator's groups are not changed. Instead QEMU runs as a dedicated system user:

| change | how | revert |
| --- | --- | --- |
| packages `qemu-system-amd64`, `qemu-img` + 28 dependencies (list in the WP-J report) | `sudo xbps-install -y qemu-system-amd64 qemu-img` | `sudo xbps-remove -R qemu-system-amd64 qemu-img`, then `xbps-remove -o` for orphans |
| user `vprlab-qemu` (system, no home, `/bin/false`, groups `kvm`) | `prereq --apply` | `sudo userdel vprlab-qemu` (and `groupdel vprlab-qemu` if left) |
| `/var/lib/vprlab-live` (`opsec:vprlab-qemu` 2770 setgid, about 1.4 GiB) | `prereq --apply` | `sudo rm -rf --one-file-system /var/lib/vprlab-live` |

Notes:
- `brltty` came in as a dependency and installed `/etc/sv/brltty`. It is **not** enabled.
- `qemu-common` installs the setuid `/usr/libexec/qemu-bridge-helper`. The lab never uses it,
  and with no `/etc/qemu/bridge.conf` it denies everything.

While a guest runs, the lab's only host-visible state is the QEMU process and
its listening socket `127.0.0.1:2204x`. There is no tap, bridge, veth, route,
rule, sysctl, nft/iptables change or runit service. The guard proves this on
every action.

Directory sharing: the operator is deliberately **not** a member of
`vprlab-qemu`, and a non-member's `chmod` silently clears setgid. So
`ll_common.lab_dir` creates directories with `mkdir` under umask 007, letting
them inherit group and setgid from the root, and refuses directories that lost
setgid. QEMU runs under umask 000. `-daemonize` then resets it to 027, so after
launch the lab opens `qemu.pid`, `qmp.sock`, `serial.log` and the pcap to the
operator, acting as the QEMU user. The 2770 directories still gate access.
Keys (`keys/`, 0700) never leave the operator.

## Host guard

`ll_guard.take_snapshot` runs before and after every action except `prereq`.
Each `post` result is checked against the action's `pre` snapshot and against
the run baseline (`guard-baseline.json`, the first snapshot of the run). It is
read-only:
- `ip -j link/addr/route (table all)/rule`;
- `ip netns list`;
- `sudo -n nft list ruleset`, `iptables-legacy-save`, `ip6tables-legacy-save`
  (normalized for counters/comments, stored as sha256 + line count);
- 11 forwarding/rp_filter/bridge sysctls;
- `/var/service` entries and their targets;
- the supervise pid + start time of `tailscaled`, `t3code` and `docker`.

A unit test asserts that no write verb is ever issued.

Abort conditions (exit 3, `guard-violation-*.json` written):
- any difference in those sections;
- a default route in table 52;
- a protected service that is not running.

`down` is the one action that still runs on a dirty host (stopping our own
guests is always safe). The drift is still recorded and the command still
exits 3.

**One deliberate exception (deviation, see below):** `/32` and `/128` host routes inside
100.64.0.0/10 / fd7a:115c:a1e0::/48 in table 52 on `tailscale0` are counted
(`tailnet_churn_routes`), not diffed. The user's tailscaled rewrites them
whenever a tailnet peer joins or leaves. Any other table-52 route, including
any default, is still fatal.

Observed on 2026-11-18: during run `run-dod-1`, a `dummy0` link appeared in the
host netns. The kernel `dummy` module was autoloaded by another process on this
shared host, and autoloading creates `dummy0`. The lab cannot load modules
(slirp, unprivileged QEMU). The guard aborted the next action as designed. The
link was left alone because the lab did not create it, and the DoD was rerun
from a fresh baseline (`run-dod-3`).

## Secret delivery

`control <guest> deliver --file F --name N`:
1. Checks the host file: regular, not a symlink, owned by the operator, no group/other
   bits, 1 B to 1 MiB.
2. `scp` copies it over the pinned-host-key loopback forward to
   `/run/vprlab-secrets/.N.part` (tmpfs, dir 0700).
3. In the guest it is set to 0600 root and renamed, then sha256 and mode/owner/size are
   checked. The digest comparison happens in-process.

The content and its digest never appear in argv, env, logs, events or reports
(unit test plus an artifact scan).

`report --forbid-file F` refuses to write a report that contains F's content.
`--shred-source` shreds the host copy, and `remove-secret` shreds the guest
copy. A reboot also clears it, since the destination is tmpfs.

## Captures, markers and controls

The classifier works from the guest's point of view (guest MAC = egress) and
assigns each frame one class:
- `link`: ARP, IPv6 ND/MLD, DHCP 67/68, DHCPv6.
- `mgmt`: TCP guest:22 ↔ 10.0.2.2, the SSH forward only.
- `tunnel`: UDP to an `--endpoint`.
- `outside_tunnel`: everything else, including unknown ethertypes.

Markers are searched in the raw frame bytes. Hits are bucketed as outside the
tunnel or inside the tunnel/mgmt class.

Verdicts:
- `protected_verdict` (needs `--endpoint`): **LEAK** if a run marker is outside the
  tunnel, **FAIL** on any other non-tunnel egress, **INVALID** if the capture is empty,
  otherwise **PASS**.
- `control positive` sends a fresh marker in clear text from the guest's host netns: UDP to
  192.0.2.1:9, a DNS lookup of `<marker>.example.invalid` through the slirp resolver and,
  optionally, an HTTP path. It also issues a canary marker that is never sent. **DETECTED**
  requires every sent marker to be seen outside the tunnel and the canary seen nowhere.

Limitation: markers split across TCP segments or IP fragments are not
reassembled (counted, and reported under `limitations`).

## Faults

Faults are guest shell commands built only from validated parameters (names
`[A-Za-z0-9_.-]`, IP literals, port ranges, fixed signal set). They never run on
the host:
- `kill-process`
- `drop-wg` (`down` or `delete`)
- `block-handshake`: a lab-owned `inet vprlab_fault` table in the given netns. Revert
  deletes only that table.
- `reboot`: waits for SSH again and records the time to return.

Wave 3 supplies the runtime-specific names (DATA/TRANSPORT netns, WG link,
owner process).

## DoD dry run (2026-11-18, `run-dod-3`, secret-less)

Exact sequence: `tools/live-lab/dod-dry-run.sh`. Every step ran under the guard, and the guard was **CLEAN** for all 13 checks.

| step | result |
| --- | --- |
| `build r1` (run-dod-1) | 4 min 26 s. rootfs.raw 6 GiB apparent / 980 MiB allocated, sha256 `d5a3772d…be51`; vmlinuz 15 MB `321ca0be…2183`; initrd 57 MB `61b3db68…a105` (digests recorded, not claimed bit-reproducible) |
| `build c1` | Debian image verified: 342294528 B, sha256 `d3a5c93c…8e90` + sha512 per `lab-image.json` |
| `up r1` | KVM enabled; SSH ready 32.4 s (51.6 s / 58.0 s on earlier runs with a loaded host). Docker `cgroupfs`, cgroup v2, `iptables v1.8.13 (nf_tables)` |
| `up c1` | KVM enabled; SSH ready 53.5 s (64.9 s earlier); cloud-init NoCloud seeded from a vvfat `CIDATA` disk |
| `deliver` dummy file to R1 | `digest_match: true`, `/run/vprlab-secrets/dummy.key` 0600 root on tmpfs; content found in 0 of 38 artifact files |
| PC1, R1 host netns | **DETECTED** (UDP/9 + DNS/53), canary not seen |
| PC2, C1 clear | **DETECTED** (UDP/9). DNS is not exercised on C1: systemd-resolved answers `.invalid` locally (RFC 6761) |
| `capture` | R1: only the 3 control packets outside the tunnel. C1: 12, the control plus Debian chatter (timesyncd NTP, LLMNR, IGMP) |
| faults on R1 (run-dod-2) | block-handshake in netns `vprlab-t`: apply → table present → revert → none left; reboot back after 50.8 s; kill-process dry-run |
| `down all` | both powered off from inside the guest (17 s total); no `vprlab-qemu` process left |

## Router guest AppArmor (W5-C)

R1 boots the locked Void kernel with `apparmor=1 security=apparmor`. The
`apparmor` dependency `runit-void-apparmor` installs
`/etc/runit/core-services/09-apparmor.sh`. Stage 1 mounts securityfs and
runs the profile loader before stage 2 starts Docker. The lock adds 29 signed
package downloads to the original 142 without changing an existing package
digest. Rebuild R1 after updating the lock; an older raw image carries its
old boot command line in `build.json`.

Both deploy collectors retain the raw LSM list, the kernel's
`docker-default (enforce)` line and Docker's JSON SecurityOptions. They also
save DriverStatus and inspect the image loaded by tag for its ID and repo digests. The
command requires all three before returning a successful deploy verdict.
These readbacks are independent of how far the product owner advanced.
The step-6b runs and their raw records are in [deploy.md](deploy.md).

## Product deployment (2026-11-27, WP-T)

Full detail, with every measurement and its provenance, is in
[`deploy.md`](deploy.md). In short, on this host:

| run | guest | result |
| --- | --- | --- |
| `run-wpt-r1-idle3` | R1 (runit) | `BLOCKED_AS_EXPECTED`. Admission result 0.27 s, `blocked guard_unavailable`, watchdog fed at 15 s, `failed stop_quarantine_unverified` + exit 1 at 60.51 s, runsv restart at 65.46 s. `kill -9` → replacement pid in 11 ms, new invocation 5.14 s later |
| `run-wpt-r1-load3` | R1, `--load 2` (loadavg 1.90) | identical shape: admission 0.28 s, failed 60.57 s, restart 65.48 s, crash restart 23 ms |
| `run-wpt-r2-idle5` | R2 (systemd), first ever boot and deployment | `NO_ADMISSION_RESULT`. The owner publishes nothing: it exits ≈24 ms in with `probe_removal: UnsupportedPlatform`, 3 times 5 s apart, then `StartLimitBurst=3` |
| `run-wpt-r2-load4` | R2, `--load 2` (loadavg 1.99) | identical |

Both guests ran the stop sequence, both verifiers (`check` 1, `finish` 1 with
`unverified (StopVerifier)`), and the guard was **CLEAN** before and after every
run. `SUPERVISED` was never reached on either manager, so no readiness or
containment claim comes out of these runs. Two product changes are needed for
R2 to get past its first step; they are requests in the WP-T report, not edits,
because every Rust crate is read-only to this WP.

## Deviations from the plan

- **Table-52 churn tolerance** (above). Without it, the guard would abort
  whenever a tailnet peer joined or left during a multi-minute action.
- **QEMU sandbox:** QEMU installs seccomp before `-daemonize` forks, so
  `elevateprivileges=deny` (blocks `setsid`) and `spawn=deny` (blocks `fork`)
  make daemonizing fail. The lab uses `-sandbox on,obsolete=deny,resourcecontrol=deny`
  with an unprivileged QEMU user instead.
- **R2 Docker cgroup driver:** R2 uses the systemd driver (the Debian default
  with systemd), so R1 (cgroupfs) and R2 (systemd) cover both.
- **Deployed bundle is not a release** (`status: LAB_DEPLOYMENT_ONLY`): one
  target and rustc 1.99.0 on this host instead of both pinned musl targets on
  1.97.0. Recorded as a deviation record, never as a pass.
- **The gateway image pin is store-specific.** R1 (containerd image store)
  resolves the pinned manifest digest; R2 (classic store) knows the loaded
  image only by its config digest and has no repo digest, so the pinned
  reference does not exist there and `deploy` records a run problem.
  Step 6b on bf185f3 derives the content ID from the configured manifest digest.
  The provisional platform requirement and the independent pre-fork inventory
  refusal on both stores are documented in [deploy.md](deploy.md).
- **`systemctl reset-failed` before the measured start**, so an earlier
  burst-limited failure is not recorded as this run's startup behaviour. The
  limit itself is untouched.

## NOT_TESTED

- `drop-wg` and a live `kill-process` fault: still no tunnel in the guests.
  (`deploy`'s own crash step does kill a live owner on R1; see
  [`deploy.md`](deploy.md).)
- Capturing the WAN across a QEMU restart. Each `up` starts a new
  `<guest>-wan-N.pcap`; captures continue across in-guest reboots, which
  were tested.
- `--http` positive-control variant, `--shred-source`, `protected_verdict` with
  a real tunnel endpoint.
- Boot-time tuning: R1's generic (`--no-hostonly`) initrd spends about 25 s
  loading modules on this CPU.
