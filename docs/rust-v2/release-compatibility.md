# Draft release compatibility and unsupported environments

UNRELEASED / PREPARATION ONLY. Every platform's release/runtime/service acceptance
is NOT_RUN in Task13. This table describes intended eligibility, not support.
Static musl ELF packaging does not establish a host's libc or runtime compatibility.

| Host / manager | x86_64 artifact | ARM64 artifact | Native service/runtime acceptance | Current disposition |
| --- | --- | --- | --- | --- |
| Debian13 glibc / systemd, Linux6.1+ | builder/verifier fixture coverage; real release build NOT_RUN | same; no execution | NOT_RUN | declaration eligible; install blocked |
| Arch/CachyOS glibc / systemd, Linux6.1+ | same | same | NOT_RUN | declaration eligible; install blocked |
| Void glibc / runit, Linux6.1+ | same | same | NOT_RUN; native cgroup/watchdog/readiness parity absent | declaration eligible; install blocked |
| Void musl / runit | may be ELF-compatible, unqualified | unqualified | unsupported | preflight refuses |
| Other distributions/managers, kernel<6.1, non-Linux, non-x86_64/ARM64 | unqualified | unqualified | unsupported | preflight refuses |

## Confined role images must be static

The four `ROLE_BINARIES` images (`vprouter-gateway-init`,
`vprouter-worker-observe`, `vprouter-worker-monitor`,
`vprouter-worker-enroll`) are `execve`'d with an empty environment, zero
capabilities, uid 65534 and an AF_UNIX-only seccomp filter, so no dynamic loader
could be found or allowed to run. `role_image()` refuses a non-ET_EXEC image or
one carrying PT_INTERP/PT_DYNAMIC during release preparation, and
`process::elf` (crates/vprouter-launch/src/process.rs) refuses the same shapes
at launch. The release targets are `*-linux-musl`, where `+crt-static` is the
default; the recipe states it explicitly anyway.

A glibc static link of these roles is possible but produces the standard
warnings that `getaddrinfo` (reached from `std::sys::net::…::lookup_host`) and
`getpwuid_r` (reached from `std::env::home_dir`) "in statically linked
applications require at runtime the shared libraries from the glibc version used
for linking". Neither entry point is reachable in a role: name resolution is the
crate's own bounded UDP DNS (`crates/vprouter-worker/src/dns.rs`, "no libc
resolver, host resolver sockets or env proxy"), the roles' uid/gid are numeric
values the launcher sets, and no role calls `home_dir`, `getpwnam`, `getpwuid`,
`getgrnam` or `initgroups` anywhere in this tree. A local glibc
`+crt-static` build of `vprouter-worker-enroll` confirms this: both warnings are
emitted by the linker and `nm` then finds no `getaddrinfo`, `getpwuid`,
`lookup_host` or `home_dir` symbol in the linked image, which is exactly the
garbage collection the linker's own follow-up note allows for. This still does
not qualify a glibc host: it only shows the warnings do not describe a runtime
NSS dependency for these images.

All eligible declarations require cgroupv2, usable nftables, kernel WireGuard and
TUN. Actual Docker/API/security/cgroup hierarchy, LSM/seccomp/capability, NSFS/FD,
provider/Tailscale/client and host-libc observations remain separate native gates.
The current native CLI's Void host-glibc check is NOT_TESTED; a supplied public
Python declaration cannot close it. The currently reviewed producer authority
requires its tested systemd Docker cgroup hierarchy; runit has no equivalent
accepted native placement/enforcement path. Host-launched children's confinement
must be directly reviewed, not inferred from container inspect settings.

Unsupported/unverified: cgroupv1/hybrid, rootless/userns gateway execution, privileged
Docker, host-network gateway, Docker socket inside gateway, persistent SYS_ADMIN,
unknown namespace/identity/resource ownership, mutable image tags, state-format
conversion, missing exact-compatible backup, undeclared hostname dependencies,
foreign/unmanaged policy cleanup, remote installation acceptance in this local-only
scope, unmanaged/non-Linux clients, host-shared client namespaces/sockets/resolver,
proxy settings without native enclosure, automatic direct/server/DNS/IPv6 fallback.
Unsupported or unknown prerequisites block changes before any installation.

Real release cross builds are NOT_RUN: pinned C wrappers/Zig/musl-gcc absent;
no network permitted, shared nested-guest memory constrained. Both Rust musl
standard targets being installed is compile infrastructure only. The deterministic
metadata/fixture checks cover two target names and ELF machines62/183. They do
not prove either actual binary build, reproducible compilation or ARM execution.
See [redacted evidence](release-preparation-evidence.json) and the unchanged
[acceptance ledger](acceptance.json).
