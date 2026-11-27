# Native route and WireGuard component

`vprouter-network` is a bounded WP3/4 library. It does not add a CLI capability,
guard, namespace owner/launch helper, watchdog, provider/server authentication,
Tailscale integration, migration, or activation. No library result means READY.

`Plan::new` validates the **entire** allocation record and exact caller exit
membership, rejects Direct, and takes peer key/endpoint/IPv4 only from the reviewed
Profile. Names derive solely from allocation. Alias format is
`vprouter-v2:{deployment}:{generation}:{exit}`. MTU is explicitly 1420. The plan
contains public facts only, including the X25519 device public identity derived
from the private scalar. Alias markers detect foreign/drifted cooperative state;
they are not authentication against privileged host writers.

## DOWN provisioning, retained quarantine and namespace trust

The crate provides DOWN provisioning and guarded activation through retained
netfilter enforcement authority. Guarded activation checks three-scope Offline
quarantine before each owned mutation; ambiguity retains quarantine. These APIs
provide no readiness or application-forwarding authority. The guard establishes
IPv6 suppression before its baseline; bootstrap requires exact IPv4 routes and
no IPv6 addresses or routes. See [current validation](testing-2026-10-26.md).
The plan exposes allocated host/transport IPv4 addresses (subnet +1/+2);
computing them does not install an address or a route. WG and both
veth ends are created DOWN, MTU1420, with the exact ownership alias, unaddressed.
Linux may ignore IFLA_IFALIAS in NEWLINK. Only after this operation's successful
exclusive-create ACK, private initialization verifies newly created DOWN links,
exact kinds/hardware/MTU, empty-or-matching aliases and absence of addresses/routes;
veth ends must already be reciprocal. It then sets missing aliases by native
SETLINK and verifies them. This private path cannot adopt an existing unlabeled
link: pre-existing names are refused before the exclusive create. An ambiguous
initialization failure may leave an unlabeled DOWN link for operator reconciliation.
WG receives exactly one public IPv4 UDP peer endpoint and IPv4 allowedIP0/0 in a
native request. No key is sent to a command, file or log. Veth is created in the
caller-established host namespace with its peer directly in caller-supplied
transport namespace. WG is created/configured in caller-established transport,
then moved DOWN to caller-supplied data namespace with IFLA_NET_NS_FD. Linux
defines the WireGuard UDP socket's birth namespace to survive this move. The
harness verifies create/move ordering and link placement; it does not independently
verify UDP socket birth or packet-level transport isolation.

`NativeNetwork::open` captures `/proc/thread-self/ns/net` identity and opens two
reusable sockets there; they remain bound to that namespace. There is no setns,
async task, shared connection pool or namespace switch in production code.
**The caller must first prove** that this is the allocated host/transport/data
namespace. This component cannot prove PID/container/cgroup/namespace ownership.
The later trusted single-threaded launch helper must supply that authorization
and exclude concurrent lifecycle operations.

`NamespaceTarget::from_trusted_network_namespace` pins an owned duplicate FD,
checks nsfs magic and requires its proc-FD link to have direct `net:[inode]` form.
It does not mint proof of allocation/PID/container authorization. Persisted
`/run/netns/name` bind-mount FDs are deliberately unsupported in this constructor;
a trusted helper must validate/enter the namespace synchronously, then reopen
`/proc/thread-self/ns/net`. The target identity must match the supplied destination
socket handle and differ from the source. Plan identities must match exactly.
No caller boolean can manufacture quarantine evidence.

Handles have private fields. A veth pair retains its original host and transport
namespace identities together; endpoint getters only borrow, so callers cannot
recombine tokens from different pairs. Cleanup binds both caller namespaces to
that pair before any netlink request; reciprocal numeric ifindices alone cannot
identify a peer across namespaces. Before moving or cleaning up, the library checks
ifindex, exact name/kind/MTU/alias/DOWN state, absence of addresses and routes,
and expected device/peer identity and endpoint. Veth cleanup checks both endpoint
indices/names/aliases/kinds and reciprocal peer indices. It deletes only the
selected owned link; kernel veth deletion removes its verified peer. No route or
rule is flushed. Address/route/ownership drift refuses cleanup. Incomplete or
ambiguous mutation failures can leave a DOWN resource; reopening and reconciling
is required. `reconcile_wireguard_down` recovers a handle only for the complete
matching configuration, still DOWN and unaddressed.

These checks and rtnetlink mutations are **not an atomic alias/ifindex CAS**.
Cooperative lifecycle/allocation locking must exclude concurrent writers. Hostile
privileged writers can recreate interfaces, forge aliases, or bring links UP
between inspection and mutation; this library supplies no protection against
that race. Independent nft quarantine and the future guard are required before
any usable transport, address, route or activation is installed. DOWN-only
methods are not a replacement for that enforcement boundary.

## Observation and strict structural audit

`observe_with_wireguard` (native.rs:613, formerly `observe`) dumps links,
IPv4+IPv6 addresses, **all tables** of routes and all policy rules in both
families, then the selected WG device. It projects name/index/kind,
UP/MTU/alias, address/prefix/scope, complete supported route semantics, rules,
device and peer public identities, endpoint, allowedIPs and handshake timestamp.
Raw WG GET replies contain private/preshared keys: they never leave the private
codec boundary and are never serialized, formatted or logged. Public projections
contain no such fields and have no Serialize implementation. Extra peers and
split/multiple WG response chunks fail closed rather than lose continuation data.

Unknown functional attributes, multipath, nexthop IDs, encapsulation, via,
source-routing, marks, metrics/redirect attributes, nontrivial rules and rule
flags fail closed. Empty DEVLINK_PORT and DPLL_PIN nests, explicit XDP Attached
None, kernel counters/statistics/queue/AF statistics and route cache info are
accepted bookkeeping. Populated hardware associations, attached XDP or controller
links are refused. FRA_SUPPRESS_PREFIXLEN=u32::MAX is accepted only as the
kernel disabled-suppression sentinel; every functional threshold is refused.
Unknown kernel features can therefore make observation
unsupported; they do not become a partial valid snapshot.

Audit accepts only UP loopback of ARPHRD_LOOPBACK, the exact owned UP WG device
of ARPHRD_NONE/index/MTU1420, and optional UP tailscale0 of kind tun/ARPHRD_NONE.
No extra interfaces are accepted. The WG IPv4 source must be exactly the profile
/32; IPv6 is forbidden on WG. Loopback accepts only 127.0.0.1/8 and optional ::1/128.
Optional local Tailscale addresses must be 100.64/10 /32 or fd7a:115c:a1e0::/48 /128.
Duplicate entries and missing required source/default/local routes fail.

IPv4 policy rules must be exactly 0:local255,32766:main254,32767:default253;
IPv6 must be exactly 0:local255,32766:main254. Extra rules, including actual
Tailscale fwmark/table52 rules, are **unsupported** in this bounded component.
Real Tailscale integration remains unimplemented and must not expose traffic
based on these observations.

Expected IPv4 kernel local routes are local 127.0.0.0/8, local 127.0.0.1/32,
broadcast 127.255.255.255/32 on lo with preferred source 127.0.0.1; and local /32
routes for WG and any admitted Tailscale IPv4 address with the matching preferred
source. These have protocol kernel, table 255, metric 0 and no gateway. Local routes
have scope host; broadcast has scope link. A /32 does not create a main connected
route. The sole nonlocal IPv4 route is main 254 default, scope link, protocol static,
metric 0, exact WG index and profile preferred source, no gateway. Ordinary,
restored host defaults, endpoint exceptions, Docker routes and table52 escape
paths are refused. The later native activation component must deliberately
install this exact default protocol/source; legacy defaults are not assumed equal.

The restricted IPv6 kernel profile permits local ::1/128 on lo (table 255,
protocol kernel, metric 0), local Tailscale ULA/128 (same table/protocol/metric),
and that ULA's main 254 connected /128 route (kernel, metric 256). WG UP and an
IPv6-addressed tailscale0 each have the kernel ff00::/8 local-table multicast
route (metric 256). These routes have universe scope, no gateway/preferred source,
and no route flags. IPv6 destinations/prefixes beyond those local records fail.
This deliberately does not admit auto link-local FE80 addresses, anycast,
Tailscale table 52 routes, or forwarding-related IPv6 rules; ordinary real
Tailscale namespace state is therefore currently unsupported. The later guard
must resolve that integration contract under independent IPv6 nft drop.

The handshake must be present, finite and positive, not in the future, and its age
strictly below 180s against the caller's trusted realtime `now_unix` clock argument.
Invalid/nonfinite clocks fail. Missing snapshots are Unverified, missing WG is
Absent, errors/drift are Rejected. StructurallyValid is **observational only**:
these multiple kernel dumps are not atomic and supply no no-race enforcement
claim. Repetition does not substitute for closed nft policy.

## Secret-free observation and the long-lived WireGuard observer

`observe_with_wireguard` is the only observation that issues a WireGuard
`GetDevice`, and a `GetDevice` reply is secret ingress: `device_reply`
(native.rs:526) calls `vprouter_core::secret_boundary::mark_ingress`, after
which `vprouter_native_role::linux::preflight` (linux.rs:38) refuses to prepare
any confined role in that process for the rest of its life. An owner that must
keep forking roles therefore never calls it.

Exact API (WP-E A5 wires its activation audit to these):

| Item | Location |
| --- | --- |
| `NativeNetwork::observe_public() -> Result<PublicSnapshot>` | native.rs:586 |
| `NativeNetwork::observe_with_wireguard() -> Result<Snapshot>` (renamed from `observe`) | native.rs:613 |
| `PublicSnapshot` (links, addresses, routes, rules, `wireguard_link`) | public.rs:91 |
| `PublicSnapshot::wireguard_index` / `metadata` / `with_observed_wireguard` | public.rs:102 / 106 / 117 |
| `PublicWireguard` (`device`, `counters`) | public.rs:42 |
| `PublicWireguard::index` / `public_key` / `peers` / `counters_of` | public.rs:48 / 51 / 54 / 58 |
| `PublicCounters` (`public_key`, `rx`, `tx`) | public.rs:26 |
| `MAX_PUBLIC_PEERS` | public.rs:19 |
| `WireguardObserver` | secret_role/observer.rs:107 |
| `WireguardObserver::adopt` | secret_role/observer.rs:121 |
| `WireguardObserver::read` / `sample` / `retire` | secret_role/observer.rs:196 / 221 / 213 |
| `WireguardObserver::link` / `namespace_identity` / `samples` / `next_request` | secret_role/observer.rs:165 / 169 / 173 / 188 |
| `WireguardObserver::start_sample` (launch-driven entry) | secret_role/observer.rs:250 |
| `PendingWireguardObservation` | secret_role/observer.rs:336 |
| `SAMPLE_WINDOW` (1.5 s per sample) | secret_role/observer.rs:34 |
| `RENEWAL_WINDOW` (1.5 s per renewal) / `SAMPLE_HORIZON` (4.5 s) | secret_role/observer.rs:38 / 47 |
| `PendingWireguardObservation::deadline` / `renew` / `renew_if_due` | secret_role/observer.rs:493 / 509 / 545 |
| `WireguardChild::deadline` / `renew` (parent half) | native-role wireguard.rs:1403 / 1378 |
| `ConfinedWireguard::deadline` / `renew` (child half) | native-role wireguard.rs:807 / 819 |

The widened secret-free audit (WP-N collected it, WP-R closed O1 over it):

| Item | Location |
| --- | --- |
| `BoundLinks::observe_public_evidence(host, transport, data, samples)` | guarded/activation.rs:270 |
| `PublicEvidence` (`samples`, `audited_host`) | guarded/activation.rs:659 / 673 / 677 |
| `MAX_EVIDENCE_SAMPLES` (2) / `MAX_EVIDENCE_ROWS` (4096) | guarded/activation.rs:640 / 644 |
| `PublicEvidence::from_public_parts` (`cfg(test)` / feature `lab`) | guarded/activation.rs:738 |
| `PublicBaseline` (socket-free projection of the A4 baseline) | guarded/activation.rs:441 |
| `PublicBaseline::from_public_parts` | guarded/activation.rs:519 |
| `PublicBaseline::audit_observed` / `audit_identity` | guarded/activation.rs:459 / 474 |
| `PublicBaseline::pin_daemon_observed` | guarded/activation.rs:480 |
| `PublicBaseline::audit_daemon_observed` / `_health` | guarded/activation.rs:488 / 496 |
| `BoundLinks::audit_observed` / `pin_daemon_observed` / `audit_daemon_observed` / `_health` (each delegates to its `baseline()`) | guarded/activation.rs:374 / 379 / 387 / 396 |
| `DaemonLinks` (the pinned daemon shape) | guarded.rs:775 |
| `activation_lab::activation_chain()` / `ladder_chain(tun)` | guarded/activation/lab.rs:296 / 303 |
| `activation_lab::{LadderPair, TunHook}` | guarded/activation/lab.rs:277 / 293 |

`PublicBaseline` is the projection that makes O1 answerable at all: it carries
the baseline's own structural expectations with no socket and no namespace FD,
so a launch-side consumer can hold it past the lifetime of the `BoundLinks`,
`HostAuthority` and `Enforcement` that produced it and still re-derive every
verdict. The verdict itself is never carried -- only the parts it is derived
from.

`observe_public` dumps exactly what `observe_with_wireguard` dumps minus the
device query, and additionally returns `wireguard_link`: the planned device's
own link record, name/index/kind/alias checked against the plan
(`owns_wireguard_link`, native.rs:900). It never opens the generic netlink
device query, so it cannot taint its caller. `PublicSnapshot::metadata` and
`with_observed_wireguard` rejoin a secret-free read with an observed device so
the existing strict audit still sees one `Snapshot`.

`WireguardObserver` is the long-lived parent-side handle. `adopt` takes the
namespace's `NativeNetwork` out of its caller's slot, re-verifies the namespace
FD against the sockets' own namespace identity, and pins the adopted link.
Every `sample` then runs one confined one-shot child in that namespace: the
child enters the role, issues the `GetDevice`, drops device attribute 3
(private key) and peer attribute 2 (preshared key) inside itself and returns
only a `PublicWireguard` plus the link it re-read and its end sequence numbers.
The private and preshared attributes never cross the boundary, so the owner
stays `secret_boundary::pristine()` and keeps its right to fork further roles.

One child per sample, not one child per observer: a role's window is capped at
`linux::INTERVAL` (2 s, linux.rs:20) per grant, re-checked by
`ConfinedWireguard::require` on every operation, and the role's seccomp policy
permits `recvfrom` on its gate only, never on the result channel, so a live
child cannot be asked for a second sample. The long-lived part is the handle:
it retains the namespace's sockets, the verified namespace FD, the adopted link
identity and the sample count. Acceptance is the only path that returns the
sockets: the child must complete its own protocol (status 0, EOF, one bounded
report), the report's link must equal the adopted link exactly, the child's end
sequences must be accepted onto both sockets with empty receive queues, and the
window must still be open. Anything else poisons the handle for life and
retains the sockets, so a child that may still hold them never has them reused.
A poisoned handle cannot `retire`.

### Renewable sample window (WP-D request 3)

The operational loop needs an observer that outlives one 2 s grant: provider
checks run at `PROVIDER_CADENCE_SECONDS` (5 s, core state.rs:12) and the
handshake horizon is `HANDSHAKE_MAX_SECONDS` (180 s, state.rs:9). Neither was
relaxed. Instead a grant stays small and is renewed, each renewal bounded and
authenticated over the same gate that releases the child:

1. `PendingWireguardObservation::renew` (observer.rs:509) grants
   `now + RENEWAL_WINDOW`, refuses past `started + SAMPLE_HORIZON`, and applies
   the same per-interval cap the first window was built under.
2. `WireguardChild::renew` (native-role wireguard.rs:1378) re-arms the role's
   own kill timerfd FIRST, before the child is told anything: the child's
   seccomp policy has no `timerfd_settime`, so only the parent can move that
   timer, and a child therefore never holds an end its timer would cut short.
3. `WireguardReleaseGate::renew` (native-role gate.rs:187) sends one 41-byte
   `RENEWAL || request || end.to_le_bytes()` packet on the authenticated gate.
   It refuses unless the caller is the creating process, the `Origin` is the
   same `Rc`, the request digest matches, the end is finite and strictly
   forward, `end <= created_at + linux::LIFE` (180 s from gate creation,
   linux.rs:24) and fewer than `MAX_RENEWALS` (256, gate.rs:26) renewals have
   been counted. The counter is incremented before the send, and a short or
   failed send cancels the gate.
4. `ConfinedWireguard::renew` (native-role wireguard.rs:819) drains the gate
   non-blocking, and adopts an end only through `linux::deadline`, which still
   requires `now < end` and `end - now <= INTERVAL` (2 s). A `RELEASE` byte
   latches once; anything else - wrong length, foreign digest, a backwards or
   non-finite end, EOF, a second release - is `Error::Protocol` and the child
   dies.
5. The parent then requires the gate's own view of the end to equal the one it
   granted, and only then moves its own sockets' cleanup binding forward with
   `Socket::extend_cleanup_deadline` (socket.rs:398): the same timer `Arc`
   (`Arc::ptr_eq`), a finite strictly-forward end, no read in flight, and the
   old bound still open, so an expired window is never reopened. Any
   disagreement or refusal fails the sample, which kills the child.

A gate that has renewed can never birth a child (`take` refuses while
`renewals != 0`), so renewal cannot be replayed into a second role. At the
sample level `renew_if_due` (observer.rs:545) renews with `RENEWAL_WINDOW / 3`
left, and the sample's whole life is capped at `started + SAMPLE_HORIZON`
(4.5 s), strictly below the 5 s provider cadence. A renewal that never arrives
is not a stall: the child's armed timer fires, it calls `linux::die(122)` (raw
wait status 31232), and the observer is poisoned with its sockets retained for
the life of the process.

### Guard test

`public::tests::declared_tainting_observations_stay_off_secret_free_paths`
(public.rs:464) parses every Rust source in `crates/` and fails unless each
call to the tainting observation is on the declared list, with the exact
per-file receiver counts. It asserts there is exactly one definition of
`observe_with_wireguard`, that `mark_ingress` is reached from exactly
`vprouter-core/src/profile.rs` and `vprouter-network/src/native.rs`, that the
secret-free paths (`public.rs`, `secret_role/observer.rs`) never call the
tainting observation and never reach `device_reply`, and that the only
WG-bearing product reads left are the three declared WP-E A5 migration
targets (`guarded.rs` transport and data, `vprouter-worker/src/engine.rs:60`).
Adding a call anywhere else, or changing a count, fails the test.

### Isolated observation harness

`observation_lab::sampled_observation(samples)`
(secret_role/observation_lab.rs:341) is the live-device regression: synthetic
keys from `/dev/urandom`, a plan built from public facts only
(`Configuration::validate_structure` -> `AllocationRecord::from_structure` ->
`PublicProfile::parse_public` -> `Plan::from_public`, so no `Profile::parse`
ever taints the process), one WireGuard device configured through `ip`/`wg`
with the private key passed in a 0600 file, then `samples` iterations of
`observe_public` + confined sample, each one checked for the planned device and
peer identity, zero counters, absence of the private key in the serialized
report, and `pristine()` afterwards. It then retires the observer, reads again
through the returned sockets, and requires every retained child reaped. The
link is deleted by `Device::drop`; destroying the namespace is the runner's own
cleanup.

It is a lab entry rather than a `#[test]` because `linux::preflight`
(linux.rs:70-89) requires exactly one entry in `/proc/self/task` before any
role is prepared, and libtest runs every test body on a thread it spawns: a
libtest process always has two tasks and can never fork a confined role.
`secret_role::observer::tests::the_isolated_entry_refuses_an_ordinary_test_process`
asserts that refusal, and the privileged
`secret_role::observer::tests::pristine_owner_reads_a_live_device_a_thousand_times`
covers the half libtest can carry: 1000 secret-free reads of a live device with
`pristine()` after each, adoption of that device, a `sample` that fails closed
with `NamespaceUnverified` without attempting an unconfined read, and a handle
that still reads and retires after that refusal.

Build the harness runner and the privileged test, then run both as root in a
disposable network namespace:

```
cargo test --locked --offline --release -p vprouter-network --features lab \
  --test observation_lab --no-run
cargo test --locked --offline -p vprouter-network --lib --no-run
unshare -n -- <observation_lab binary> --ignored 1000
unshare -n -- <test binary> --ignored --exact \
  secret_role::observer::tests::pristine_owner_reads_a_live_device_a_thousand_times --nocapture
```

The runner is the `harness = false` target `observation_lab`
(`crates/vprouter-network/src/observation_lab_main.rs`, `required-features =
["lab"]`): a single-threaded `fn main` that never spawns a thread. Without
`--ignored` it prints `observation_lab: ignored (...)` and exits 0, so an
unprivileged `cargo test --features lab` stays green. With `--ignored [N]`
(default 1000) it calls
`vprouter_network::observation_lab::renewal_scenarios()` and then
`vprouter_network::observation_lab::sampled_observation(N)`, prints each one's
evidence, exits 2 when the sample budget is missed and 1 on a lab failure.

`renewal_scenarios` (secret_role/observation_lab.rs:459) runs first because it
is short and a renewal regression should be reported before the long
measurement. It builds the same synthetic device and drives two cases over a
deliberately short 0.4 s window (`SHORT_WINDOW`, observation_lab.rs:418):

- renewal: prepare the gate, birth and identify the child, renew BEFORE
  releasing it, wait past the end the child was born with, then release and
  complete the sample. The returned `RenewalEvidence` (observation_lab.rs:424)
  carries the initial and final ends, the renewal count and
  `survived_initial_end`, and the sample is still checked against the planned
  device and peer identity with `pristine()` afterwards, one counted sample, a
  clean `retire` and a read through the returned sockets.
- missed renewal: the same short window with no renewal and no release. The
  child dies on its own armed timer; `lab_child_status` reports the raw wait
  status (31232 = 122 << 8, `linux::die(122)`), `renew`, `release` and `poll`
  all refuse afterwards, the observer is poisoned for `read`, `sample` and
  `retire`, every retained child is reaped, and the owner is still `pristine()`.

Measured on the development host (AMD Athlon II X4 640, kernel 6.18, release
build, 1000 samples, `unshare -n`):

```
5 x 1000 samples, 1-minute load average 6.6-12 on 4 cores shared with other
builds, so these include real scheduling delay:
  {"samples":1000,"sample_p50_ms":6.761,"sample_p99_ms":20.304,"sample_max_ms":27.613,"read_p50_ms":1.172,"read_p99_ms":6.268}
  {"samples":1000,"sample_p50_ms":3.799,"sample_p99_ms":19.227,"sample_max_ms":30.981,"read_p50_ms":1.158,"read_p99_ms":6.306}
  {"samples":1000,"sample_p50_ms":4.138,"sample_p99_ms":15.960,"sample_max_ms":36.657,"read_p50_ms":1.167,"read_p99_ms":4.857}
  {"samples":1000,"sample_p50_ms":6.053,"sample_p99_ms":18.827,"sample_max_ms":23.982,"read_p50_ms":1.178,"read_p99_ms":5.235}
  {"samples":1000,"sample_p50_ms":5.404,"sample_p99_ms":23.748,"sample_max_ms":48.879,"read_p50_ms":1.166,"read_p99_ms":9.852}

per-sample p50 3.8-6.8 ms (median of the five medians 5.4 ms), p99
16.0-23.7 ms; observe_public p50 ~1.17 ms, p99 ~5-10 ms. The same 1000 samples in a debug build on the same host:
  {"samples":1000,"sample_p50_ms":66.510,"sample_p99_ms":162.216,"read_p50_ms":68.328}
```

Per-sample p50 is the WP-D budget (`SAMPLE_BUDGET`, 5 ms,
secret_role/observation_lab.rs:33); the p99 bound is deliberately loose because
a fork's tail on a contended host is not this component's to own.
`Evidence::within_budget` reports both, and the runner, not the library,
decides that a regression is fatal.

The 5 ms median is met in two of the five runs and is marginal at the load
above:
a sample is one fork, one confined device query and one report, so its median is
dominated by how quickly the scheduler runs the child. The p99 stays a quarter
of its bound throughout.

Re-measured 2026-11-26 after the renewable window landed, same host, release
build, 5 x 1000 samples, each line tagged with the 1-minute load average it ran
under (4 cores shared with other implementers' builds):

```
load 12.4-13.2 (6 `rustc` from an unrelated build), budget MISSED, runner exit 2:
  {"samples":1000,"sample_p50_ms":7.441,"sample_p99_ms":17.881,"sample_max_ms":26.773,"read_p50_ms":1.168,"read_p99_ms":4.676}
  {"samples":1000,"sample_p50_ms":6.019,"sample_p99_ms":14.894,"sample_max_ms":18.022,"read_p50_ms":1.185,"read_p99_ms":4.537}
  {"samples":1000,"sample_p50_ms":7.606,"sample_p99_ms":16.790,"sample_max_ms":23.782,"read_p50_ms":1.178,"read_p99_ms":5.231}
load 9.5-9.7, budget MET, runner exit 0:
  {"samples":1000,"sample_p50_ms":4.250,"sample_p99_ms":12.752,"sample_max_ms":15.448,"read_p50_ms":1.169,"read_p99_ms":4.272}
  {"samples":1000,"sample_p50_ms":4.843,"sample_p99_ms":13.709,"sample_max_ms":31.484,"read_p50_ms":1.183,"read_p99_ms":4.288}
```

Same verdict as WP-D's, for the same reason: the 5 ms median is met inside the
load band WP-D measured (6.6-12) and missed above it, and p99 12.8-17.9 ms stays
well inside its loose bound throughout. `observe_public` p50 1.17-1.19 ms is
unchanged from WP-D's ~1.17 ms. The renewal work adds no syscall to a sample
that is not renewed: `renew_if_due` is a `CLOCK_BOOTTIME` read and two
comparisons per poll iteration, and the role's kill timer is the one validation
already retained, not a new one. The three misses are reported as misses, not
reinterpreted. The same 1000 samples in a debug build, same day, load 12-13:
sample_p50 42.7 ms, p99 93.4 ms, read_p50 55.2 ms (WP-D's debug baseline was
66.5 / 162.2 / 68.3).

Re-measured 2026-11-27 (WP-R), same host, release build, 3 x 1000 samples, on a
quiet box for once (1-minute load average 2.4-2.7, no other implementer's build
running):

```
budget MET, runner exit 0 on all three:
  {"samples":1000,"sample_p50_ms":3.075,"sample_p99_ms":4.748,"sample_max_ms":9.009,"read_p50_ms":1.161,"read_p99_ms":1.255}
  {"samples":1000,"sample_p50_ms":3.009,"sample_p99_ms":3.626,"sample_max_ms":6.181,"read_p50_ms":1.180,"read_p99_ms":1.280}
  {"samples":1000,"sample_p50_ms":3.069,"sample_p99_ms":5.123,"sample_max_ms":8.366,"read_p50_ms":1.169,"read_p99_ms":1.272}
```

This is the first measurement below the load band WP-D and WP-N had to work in,
and it settles what those runs could not: per-sample p50 3.01-3.08 ms is 60% of
the 5 ms `SAMPLE_BUDGET` with no renewal regression, and p99 3.6-5.1 ms collapses
by a factor of three once the scheduler is not oversubscribed. That is the
evidence that the earlier misses were contention rather than component cost --
`observe_public` p50 1.16-1.18 ms is unchanged across all thirteen runs now on
record, while the fork-dominated sample median moves with the load. The debug
build is still far outside the budget (p50 25.4 ms, p99 34.2 ms at load 1.9 on
the same day), so the budget is only ever a release-build statement.

### Daemon-shape ladder half (WP-R)

`guarded::activation::lab` (feature `lab`) exposes two entries over one chain
body. `activation_chain()` is the A1-A6 chain as before. `ladder_chain(tun)`
takes a `TunHook` -- `&dyn Fn() -> Result<OwnedFd, String>` -- and runs the same
chain plus a daemon-shape half, returning the `LadderPair`s (stage name,
`PublicBaseline`, `PublicEvidence`, optional `DaemonLinks`) it collected so a
caller in another crate can re-judge them after the chain's custody is gone.

The split exists because neither crate can do the whole job. `HostModel` is not
exported, so nothing outside `vprouter-network` can build a `HostAuthority`,
`Enforcement` or `BoundLinks`: real collection must happen here. But a
`tailscale0` with `PERSIST=0` requires a live `ioctl(TUNSETIFF)` holder, and
this crate is `forbid(unsafe_code)`: the fd must come from outside. The hook is
that seam, and it is a hook rather than a helper so that no unsafe code and no
persistent link is ever created on behalf of a caller that did not ask.

The half runs four cases against a live kernel:

- `r1_public_evidence`: `observe_public_evidence` yields exactly
  `MAX_EVIDENCE_SAMPLES` agreeing samples with the host audited; `audit_observed`
  and `audit_identity` both accept; `pin_daemon_observed` refuses, because there
  is no tun to pin; the owner is still `pristine()`.
- `r2_daemon_pin`: the hook's fd is held for the whole case, `tailscale0` is
  brought UP at MTU 1280 and `daemon_rules`' four IPv4 rules are installed in
  DATA. `audit_observed` now refuses with `DataDrift` -- that refusal is the
  whole point, it is the wall that made O3/O4/O5 unreachable -- while
  `audit_identity` accepts the same bytes, `pin_daemon_observed` pins the shape
  and `audit_daemon_observed` re-verifies it.
- `r3_daemon_refusals`: with the tun DOWN the shape is neither pinnable nor
  re-verifiable, and identity still holds.
- `r4_daemon_released`: closing the fd and deleting the four rules puts DATA back
  at its A4 bootstrap shape, so `audit_observed` accepts again.

`audit_daemon_observed_health` is reported as a refusal, not a pass:
`handshake_age` requires `peers[0].handshake_unix` inside 0..180 s and a
synthetic WireGuard device has no peer to handshake with. O5 health is NOT
exercised by this lab and is not faked.

Each collection is timed into `ActivationEvidence::ladder_micros`. Those are
whole-collection wall times (host and transport metadata plus two confined DATA
samples), 0.30-0.34 s per collection in a debug build at load 1.7-2.0 -- not the
per-sample `SAMPLE_BUDGET`, which only `observation_lab` measures.

```
cargo test -p vprouter-network --features lab --test activation_lab --no-run
sudo -n unshare -Un --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
  --setgroups=allow -S 0 -G 0 <activation_lab binary> --ignored < /dev/null
```

The launch-side consumer of `ladder_chain` is the `ladder_lab` target described
in `operational.md`; it supplies the TUN hook from its own crate root and
re-judges each pair through `PublicAudit`.

### Guard custody inputs (W4-C)

`RetainedCustody::new` needs a `HostAuthority` and an `Enforcement` that the
guard builds itself. It cannot borrow them from `host_admission`'s poll, which
this host refuses (`host_firewall_legacy_unsupported`, intended).

- **`HostAuthority::admit_member(host, record, declared, member)`**
  (`guarded.rs:675`). Admission for a process that did not create the HOST
  link. It runs the same protected-declaration and allocation checks as
  `admit_declared`, and adds checks on the baseline and the member:
  - The baseline has no deployment-prefixed alias and does not collide with
    the member by index or name.
  - `member` is in `host.namespace`, has a nonzero index, carries the plan's
    ownership alias, is a down veth, and has a nonzero peer index.
  - Two `observe_with_wireguard()` reads must both equal baseline+member
    exactly. Otherwise the result is `HostDrift`.

  Nothing is created and nothing is learned from the observation. The
  secret-free read declaration for `guarded.rs` on "host" is therefore 9
  (`public.rs:409`, `activation/tests.rs:664`).
- **`vprouter_netfilter::Enforcement::adopt`** (netfilter.md, "Restart and
  adoption").

`activation_lab` uses both. The chain's HOST authority is now
`admit_member` (case `admit_member`), not a struct literal. After
`a6_bootstrap`, fresh actuators adopt the Bootstrap stage the chain installed
(`adopt_bootstrap`, then `verify(Bootstrap)`). An Offline adoption over the
same Bootstrap tables is refused `Drifted` (`adopt_offline_refused`, run
last because a refusal re-quarantines). Recorded 2026-11-27 in a disposable
netns: every case passed, `ActivationEvidence { offline_readbacks: 18,
audits: 2, bootstrap: true, ladder_micros: [1309184] }`, and host
`ip -br link` was unchanged (`lo enp3s0 tailscale0 docker0`).

## Transport, dependencies and secret handling

Maintained rust-netlink codecs are exact pinned: netlink-packet-core0.9.0,
route0.33.0, generic0.5.0, wireguard0.5.0 (MIT). Native sockets/poll use existing
rustix1.1.4. Async rtnetlink0.23.0 was investigated; background streams/pooling
were avoided in favor of a synchronous explicitly bounded socket wrapper using
the maintained payload codecs. X25519-dalek3.0.0 (BSD-3-Clause, MIT-compatible)
derives only the public identity; zeroize1.9.1 (Apache-2.0 OR MIT) scrubs owned raw
buffers and typed private/preshared key temporaries after projection/serialization.
All exact direct pins and transitive resolutions are committed in Cargo.lock.

Core adds only `Profile::with_private_key`, a minimal borrowed closure accessor
for trusted provisioning. It cannot sandbox malicious callers from copying the
borrow. Profile still has no Debug/Serialize. Existing ordinary fill-on-drop in
Profile is **not a guaranteed zeroization mechanism**. No claim is made about all
compiler/stack/OS copies or codec decode-failure temporaries being erased.

Every public native operation has one 5s total deadline shared across its sends,
dumps and checks. One datagram/request is at most 256 KiB, each exchange 4 MiB and
4096 messages; attribute framing caps 2048 attributes and nested depth 8 before
payload parsing. Unsupported NET_BYTEORDER flags fail closed. A snapshot needs
at most 9 exchanges (36 MiB aggregate); the largest create/verify operation needs
at most 21 exchanges (84 MiB aggregate), sharing the same total 5s deadline.
Sender, seq and embedded ACK request identity, positive ACK, multipart/DONE/error,
truncation, overflow and interruption are checked. Data cannot substitute for an
ACK. A failed exchange poisons its socket; no sequence wrap/reuse occurs. Fixed
redacted errors contain no raw kernel/codec errors or payloads.

Production crate forbids unsafe, has no direct FFI or subprocesses. Native syscall
dependencies contain their own unsafe/platform implementations; this is
not an assertion that transitive dependencies contain no unsafe. Only test code
uses external ip/wg and safe rustix synchronous namespace entry.

## Verification and guest-only harness

Default tests use deterministic synthetic keys/public facts and never open a
mutating socket. Unit tests exercise structural escape faults, exact membership,
mode/ownership/handshake rejection, secret redaction and bounded malformed frames.
Independent literal route expectations use the controller's disposable-kernel
route oracle rather than calling the expected-route implementation in fixtures.

Build the guest test executable without running it:

```
cargo test --locked --offline --release --target x86_64-unknown-linux-musl -p vprouter-network --lib --no-run
```

Controller copies that executable into the isolated disposable guest, then runs:

```
unshare --net /root/native-network-test --ignored --exact lab::native_acceptance --nocapture
```

Admission matches the netfilter lab: euid0, distinct self/PID1 network namespace,
root-owned non-writable ancestors, root0700 `/var/lib/vprouter-v2-lab`, and regular
root:root0600 single-link NOFOLLOW `isolated-acceptance` marker. That marker is an
operator assertion; actual guest isolation remains the controller's responsibility.
No kernel changes or subprocesses occur before admission.

The test creates only disposable named namespaces and a sentinel; test-only sync
threads enter them and open namespace-local sockets/direct proc FDs. Independent
ip/wg controls verify kind/alias/DOWN state/peer/endpoint/allowedIPs, move presence
and absence of any data veth, duplicate/foreign refusal and owned-only cleanup.
A test-only IPv4 address addition while WG remains DOWN proves native address
projection and cleanup refusal; it **does not test a production address mutator**.
Removing that control address permits exact cleanup. No real key/provider,
handshake, connectivity, packet delivery, Tailscale, fault or deployment proof is
provided. It leaves the unrelated sentinel until outer netns destruction. Final
pass JSON has case `native_network_isolated_acceptance`, guard_runtime:false and
activation:false; failed/missing final pass does not count as acceptance.
