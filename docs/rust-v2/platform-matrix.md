# Platform support matrix (runtime v2, WP-B)

Which hosts the v2 runtime admits, and the typed refusal it mints for every
other host. Source of truth: `docs/rust-v2/plans/runtime-plan.md` §1 and
`runtime-plan-opus55.md` §3.5; `IMPLEMENTATION.md` requires Linux 6.1+,
cgroup v2, nftables, kernel WireGuard and TUN on Debian 13, systemd
Arch/CachyOS and Void glibc runit.

Every probe in this matrix is read-only. Nothing here writes a sysctl, an
nftables table/chain/rule, an iptables rule, a cgroup or a Docker object; the
nf_tables code path has no encoder for any `NEW*`/`DEL*` message and no batch
framing, so it cannot mutate a ruleset.

Admission is evidence-only: each verdict below is minted from an exact match on
a kernel or daemon projection. No caller-supplied boolean or string can assert
a supported state, and every refusal carries a stable snake_case reason.

## 1. Service manager × Docker cgroup driver

`evidence::DockerCgroupLayout` (`crates/vprouter-launch/src/evidence.rs`),
enforced by `process::cgroup_path_in` and `process::verify_producer_links`.

| Service manager | Docker `CgroupDriver` | Admitted cgroup v2 path | Verdict | Reason |
| --- | --- | --- | --- | --- |
| systemd | `systemd` | `/system.slice/docker-<id>.scope` | supported — `SystemdScope` | — |
| systemd | `cgroupfs` | `/docker/<id>` | supported — `Cgroupfs` | — |
| runit | `cgroupfs` | `/docker/<id>` | supported — `Cgroupfs` | — |
| runit | `systemd` | — | **refused** | `runit_requires_cgroupfs_driver` |
| any | anything else | — | **refused** | `unsupported_cgroup_driver` |
| any | `CgroupVersion != "2"` | — | **refused** | `unsupported_cgroup_version` |
| any | `OSType != "linux"` | — | **refused** | `unsupported_os_type` |

Rules that hold under both admitted layouts:

- `HostConfig.CgroupParent` must be empty. Neither layout admits a container
  nested below its own parent group.
- The `/proc/<pid>/cgroup` line must be exactly `0::` + the one path for the
  admitted layout. `/docker/<id>/x`, `/docker/<id>x`, `/docker-<id>`,
  `/sub/docker/<id>`, a second line and a missing `0::` prefix are refused
  (`cgroup_mismatch`).
- A layout never accepts the other layout's path, so a cgroupfs placement
  cannot be admitted by a systemd-driver daemon projection, or the reverse.
- The producer ancestry edges are `(parent, "..", root)`,
  `(root, <parent>, parent)` and `(parent, <leaf>, container)`, where
  `<parent>/<leaf>` is `system.slice`/`docker-<id>.scope` or `docker`/`<id>`.
  A replaced directory of the same name, a symlink of the same name and a
  nested group are refused.

`runit + systemd driver` is refused rather than worked around: nothing on a
runit host creates or owns `/system.slice`, so a `docker-<id>.scope` leaf there
cannot be attested to any producer.

## 2. Host LSM

`process::LsmAttr` (`crates/vprouter-launch/src/process.rs`), from
`/proc/self/attr/current` plus `/sys/kernel/security/lsm`.

| `attr/current` | `/sys/kernel/security/lsm` | Verdict |
| --- | --- | --- |
| exactly `unconfined` | any | supported — `Unconfined` |
| `EINVAL` | every module in the allowlist below | supported — `NoAttrLsm` |
| `EINVAL` | contains `apparmor`, `selinux`, `smack` or `tomoyo` | **refused** |
| `EINVAL` | unknown module, duplicate, empty or spaced entry | **refused** |
| `EINVAL` | unreadable (securityfs absent) | **refused** |
| any other label (e.g. `docker-default (enforce)`) | any | **refused** |
| any other errno (`EACCES`, `ENOENT`, `EPERM`, …) | any | **refused** |

Allowlist of modules that do not manage `attr/current`: `bpf`, `capability`,
`evm`, `ima`, `integrity`, `landlock`, `loadpin`, `lockdown`, `safesetid`,
`yama`. The list is an allowlist, so an unfamiliar module refuses instead of
being assumed harmless; an unreadable securityfs is never read as absence.
Refusals map to `unsupported_platform`.

## 3. Image pin

`evidence::ImagePin` (`crates/vprouter-launch/src/evidence.rs`). The variant is
selected from the launch spec's own `image_ref` name, never from what the
daemon reports, so a daemon that simply omits `RepoDigests` cannot downgrade
the pin.

| `image_ref` name | Verdict | Binding |
| --- | --- | --- |
| anything except `vprouter-v2-local` | `RepoDigest` | image ID, OS and architecture equal the staging evidence; exactly one `RepoDigests` entry equal to `image_ref`; at most 32 entries |
| `vprouter-v2-local` | `LocalPin` | image ID, OS and architecture equal the staging evidence, then `image_pin::verify_local_pin` (WP-C): image ID + config digest + bundle sha256 from the root-owned 0600 build record |

Until WP-C lands, `LocalPin` dispatches to a private shim with that exact
signature which refuses with `launch_unavailable`. A locally built image is
therefore classified, never admitted, in this branch.

## 4. Container device allowance

`evidence::DeviceAllowance` (`crates/vprouter-launch/src/evidence.rs`), with
the host node checked by `process::tun_device_identity`.

| Variant | `Devices` | `DeviceCgroupRules` | `DeviceRequests` | Host node |
| --- | --- | --- | --- | --- |
| `None` (production default) | empty | absent or empty | absent or empty | — |
| `TunOnly` | exactly one entry, `{"PathOnHost":"/dev/net/tun","PathInContainer":"/dev/net/tun","CgroupPermissions":"rwm"}` and no other key | absent, or exactly `["c 10:200 rwm"]` | absent or empty | `/dev/net/tun` is a char device, major 10, minor 200 |

The comparison is an exact key-set equality on the whole array, so an extra or
missing key, a second entry (even a duplicate of the admitted one), `rw`
instead of `rwm`, a different path, a wider rule (`c 10:* rwm`, `a *:* rwm`) or
any `DeviceRequests` entry is refused (`unsupported_configuration`, with the
diagnostic rows `devices`, `device_cgroup_rules`, `device_requests`).
`c 10:200 rwm` is admitted under `TunOnly` only because it grants exactly the
device the `Devices` entry already carries and nothing more.

Production selects `None`. Widening to `TunOnly` waits on WP-C measuring that
the gateway needs `/dev/net/tun` inside the container; the type and its
verifier exist either way.

## 5. Host firewall and IPv4 forwarding

`platform::HostFirewall` and `platform::ForwardingAdmission`
(`crates/vprouter-linux/src/platform.rs`). Facts: `/proc/net/ip_tables_names`
(root-only), a read-only nf_tables dump over `NETLINK_NETFILTER`
(`NFT_MSG_GETTABLE`, `NFT_MSG_GETCHAIN`), and `/proc/sys/net/ipv4/ip_forward`.

| nft `ip filter FORWARD` base chain, policy drop | Docker-owned nft table | Legacy `filter` table | Verdict | Reason |
| --- | --- | --- | --- | --- |
| present | no | no | supported — `NftDockerForward` | — |
| any | yes | any | **refused** — `DockerNftables` | `host_firewall_docker_nftables_unsupported` |
| absent | no | yes | **refused** — `LegacyXtables` | `host_firewall_legacy_unsupported` |
| anything else (both stacks, neither stack, either side unobserved, `EPERM`) | — | — | **refused** — `Unknown` | `host_firewall_unknown` |

The admitted base chain must match the shape the netfilter oracle already
requires: family `ip`, table `filter`, chain `FORWARD`, type `filter`, hook
`forward` (2), priority 0, policy `drop` (0). A Docker-owned nft table is any
of `docker`, `docker-bridges`, `docker-filter` in `ip`, `ip6` or `inet`.

`net.ipv4.ip_forward` must read back exactly `1`
(`host_ipv4_forwarding_disabled` otherwise, `host_ipv4_forwarding_unreadable`
if the file cannot be read). It is a shared host sysctl: the runtime reads it
and never writes it.

An unprivileged process gets `EPERM` on the nf_tables dump and `EACCES` on
`/proc/net/ip_tables_names`; that yields `Unknown`, i.e. refused, never
"no firewall".

## 6. This host (probed read-only, 2026-11-18)

Void Linux, runit, kernel 6.18, cgroup v2, Docker 29.8 with the `cgroupfs`
driver, iptables 1.8.11 legacy:

| Dimension | Observation | Verdict |
| --- | --- | --- |
| manager × driver | runit + `cgroupfs`, cgroup v2 | supported — `Cgroupfs` |
| LSM | `attr/current` → `EINVAL`; `/sys/kernel/security/lsm` = `lockdown,capability,landlock,yama` | supported — `NoAttrLsm` |
| `/dev/net/tun` | char device 10:200 | admits `TunOnly` |
| host firewall | legacy `filter` table present, no nft `ip filter FORWARD` drop | **refused** — `host_firewall_legacy_unsupported` |
| `net.ipv4.ip_forward` | `1` | supported |

So this host passes items 1–4 and is refused by item 5: the runtime cannot run
fail-closed here until the host's Docker FORWARD drop lives in nf_tables. That
refusal is the intended behaviour, not a gap.

## 7. NOT_TESTED

- **systemd hosts.** There is no systemd on the development host, so
  `systemd + systemd` and `systemd + cgroupfs` are covered by unit tests over
  daemon-projection fixtures and temporary cgroup-shaped directories only, not
  against a live systemd-driver daemon.
- **`Unconfined` LSM path.** No AppArmor/SELinux/Smack/Tomoyo host was
  available; the `unconfined` branch is fixture-tested only.
- **`NftDockerForward`.** No nft-backed Docker host was available. The
  classification is tested against synthetic netlink streams only; a live
  iptables-nft host has not been probed.
- **`DockerNftables`.** Same: detection of `docker*` nft tables is tested from
  synthetic streams only.
- **`ImagePin::LocalPin` end to end.** WP-C owns the build-record producer
  (`image_pin.rs`); only the dispatch and the refusing shim are tested.
- **`DeviceAllowance::TunOnly` in a live container.** WP-B started no
  containers; whether the gateway needs the device at all is WP-C's
  measurement.
- **Privileged firewall classification on other hosts.** The `LegacyXtables`
  verdict was confirmed on this host as root; no other host was probed.
