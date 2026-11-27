# Initial enrollment (WP-G, plan P55 WP7)

A Tailscale auth key is the only secret in this runtime that a *public* process
could otherwise see, so enrollment is built around one rule: **exactly one
process ever reads the key, it is confined, it is one-shot, and it holds no
other secret.** Everything else — the owner, the guard, the daemon supervisor —
stays `secret_boundary::pristine()` for its whole life.

## The flow

| Step | Where | What happens |
| --- | --- | --- |
| 1 | guard | The exit is `BLOCKED` with reason `enrollment_required`. No daemon identity exists. |
| 2 | owner | An `Enroll { exit }` request arrives on `control.sock` carrying the key as an `SCM_RIGHTS` descriptor. **The owner never reads it**; its only job is to hand the descriptor to the guard. |
| 3 | guard | `PendingEnrollment::start` refuses unless the exit matches the live allocation, no `enrollment.json` exists yet, the single-enrollment slot is free, and the descriptor passes `control_message::verify_auth_key` (metadata only — no byte is read). |
| 4 | guard → role | `kernel::enrollment_role::spawn` forks and `execveat`s the reviewed `vprouter-worker-enroll` image in the DATA network namespace. |
| 5 | role | Reads the key from fd 0 into a `Zeroizing` buffer, proves the daemon has *no* identity at all, `POST`s `{"AuthKey":…}` with the `initialize` preferences, polls for `Running`, re-reads prefs, and sends one public report on fd 1. |
| 6 | guard | Binds the report into a `Document`, writes it atomically under `<exit.state_dir>`, reads it back through the ordinary authorization path, then unlinks the key file through its validated dirfd. |
| 7 | guard | A new lifecycle starts with `DaemonConfiguration::PreservedEnrollment`. A restart repeats step 7 only — there is no key left to use. |

Exit-route **approval** is not part of this flow: it is the user's action in the
Tailscale admin console. The runtime never approves its own routes, and
`localapi.rs::advertise` still runs only after healthy samples (WP-F's loop).

## Custody of the key descriptor

The key never exists as:

* an **argv** word — the role's argv is exactly `["vprouter-worker-enroll"]`;
* an **environment** variable — the role is exec'd with an *empty* environment
  after `clearenv()`;
* a **path the role resolves** — the role has no filesystem name for it, only
  descriptor 0, and under its seccomp profile cannot usefully open one;
* a value in the **parent** — the guard holds an `OwnedFd` and calls only
  `fstat`-class checks on it. `secret_boundary::pristine()` is asserted in both
  `PendingEnrollment::start` and `enrollment_role::spawn`;
* a **log line** — see below.

The role inherits exactly four descriptors and nothing else:

| fd | What | Notes |
| --- | --- | --- |
| 0 | the protected key file | regular file, uid 0, mode `0600`/`0400`, `nlink == 1`, 1..=1024 bytes |
| 1 | `SOCK_SEQPACKET` report channel | one datagram of public JSON, ≤ 64 KiB |
| 2 | a connected tailscaled LocalAPI stream | connected and peercred-checked by the guard |
| 4 | the reviewed role image | `CLOEXEC`, consumed by `execveat(AT_EMPTY_PATH)` |

**There is deliberately no diagnostic channel.** Descriptor 2 is the daemon's
control socket, not a log, so a panic message or an `eprintln!` in the role
would write attacker-chosen — possibly key-derived — bytes into tailscaled.
`enroll_main.rs` installs a silencing panic hook and only the process exit
status leaves the role.

Confinement, in the order it is applied in the child:

`PR_SET_PDEATHSIG` → `clearenv` → stage all four descriptors above 110 and
`dup` them onto their fixed numbers → `close_except([0,1,2,4])` → network
namespace entry (needs `CAP_SYS_ADMIN`, so it precedes the credential drop) →
`drop_identity(65534)` (locked securebits, every bounding capability dropped,
ambient cleared, `setgroups(0)`) → `PR_SET_DUMPABLE 0` → structural descriptor
check → seccomp → empty signal mask → `execveat(4, "", argv, [], AT_EMPTY_PATH)`.

Two consequences of that profile shaped the role's own code, and both are
exercised by the lab, not merely argued for:

* the profile admits **no `ioctl` at all** (only the pinned daemon gets one), so
  the role sets `O_NONBLOCK` on its LocalAPI descriptor with `fcntl`;
  `UnixStream::set_nonblocking` would reach the kernel through `ioctl(FIONBIO)`
  and fail with `EPERM` (`localapi.rs`, `localapi_stream`);
* `tokio::net::UnixStream::from_std` registers with the reactor and panics
  outside a runtime context, so the role converts its inherited socket inside
  `block_on`, never before building the runtime.

The reviewed image is a **static `ET_EXEC`**: `process::elf` refuses `PT_INTERP`
and `PT_DYNAMIC`, so the role binary is built with
`RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static'` (or the
musl target with `-C relocation-model=static`). The lab builds, copies, strips
(a debug image with its debug info exceeds `bootstrap::MAX_PROGRAM`) and
`chmod 0555`s its own copy — a reviewed program carries no write bit for anyone.

The seccomp profile is the reviewed **operational-monitor** profile — the role is
a tokio+hyper AF_UNIX client exactly like that role, and it is the only reviewed
profile that admits `shutdown` — with its socket gate *replaced* by an
AF_UNIX-`SOCK_STREAM`-only gate. The operational gate also admits provider TCP
and DNS UDP, which the one process holding an auth key has no business owning.
The length to skip is computed from the same generator the kernel module uses,
so the two cannot drift silently; `the_role_profile_is_the_operational_profile_with_an_af_unix_only_gate`
asserts byte equality of the shared tail.

The LocalAPI socket is connected by the **guard**, not the role. Connecting is
not secret ingress, so the parent stays pristine, and it means the role needs no
identity of its own: tailscaled authorized the peer at connect time. This is a
deviation from the brief's "only the key FD and one result channel" — it is
recorded here and in the WP-G report.

## What is persisted

`<exit.state_dir>/enrollment.json`, mode `0600`, uid 0, `nlink == 1`:

```json
{ "version": 1,
  "container_id": "<64 hex>",
  "allocation_sha256": "<64 hex>",
  "manifest_sha256": "<64 hex>",
  "enrollment": { "version": 1, "binding": { … }, "ips": [ … ], "peers": [ … ] } }
```

* **No key material, and nothing key-derived.** The role's report carries only
  the control-plane NodeID, the node's Tailscale addresses and the peer roster
  (node ids, addresses, `expired`, `in_network_map`), capped at 256 peers.
* The document is bound, before it is written, to the container id, the exact
  serialized allocation, the reviewed program manifest, and the full
  `health::Binding` (deployment, exit, mode, generation, display name, expected
  server, NodeID, config fingerprint, boot id). A document this guard would
  refuse to *load* never reaches the disk.
* The write is `openat(O_EXCL, 0600)` → `pwrite` → `fstat` re-check → `fsync` →
  `renameat` → `fsync(dir)`. `storage::write_plan` is `O_EXCL`-only with no
  rename, so the atomic replace lives in `enrollment/initial.rs`.
* It is then read back through `AuthorizedEnrollment::load` — the same path a
  restart uses — and the digest compared. Nothing is trusted because this
  process just wrote it.
* **Only then** is the key file unlinked, through a dirfd opened `NOFOLLOW`,
  after `verify_auth_key` confirms the file's identity again without reading it,
  followed by `fsync(dir)` and an absence check. A surviving key could enroll a
  second identity for the same exit. When the key arrived as a bare descriptor
  with no path the guard owns (`KeyCustody::Retained`), there is nothing to
  unlink and `PreservedEnrollment::key_removed()` reports `false` so the caller
  can surface it.

## Descriptor custody at the seam (what WP-H must do)

`inventory::verify()` runs inside `enrollment_role::spawn`, so at the moment of
the fork *every* descriptor this process holds must be registered, and nothing
registered may already be closed. That gives the owner of `control.sock` two
rules:

1. **Register the received key descriptor on a `Registration` of its own**, and
   drop that registration as soon as `PendingEnrollment::start` returns — either
   way, `start` has consumed and closed the guard's copy by then, and a stale
   registration for a freed fd number breaks the next `Registration::owned` for
   that number and the next `verify()`.
2. The state directory descriptor is **not** the caller's business:
   `PendingEnrollment::start` opens it and registers it itself, and it stays
   registered for exactly the life of the handle.

A guard whose stdin, stdout or stderr is a socket is refused by `verify()` by
design, so the lab runs with `< /dev/null`.

## The guard caller (WP-Q)

`PendingEnrollment::start` takes one `EnrollmentContext<'a, 'f>`
(`enrollment/initial.rs:150`): `'a` is what the running role borrows (the
spec, the reviewed bundle, the parked daemon's `UnenrolledDaemon` descriptors),
`'f` is what only the fork borrows (the image descriptor and the key
registration). What the durable commit needs is copied into `Commit<'a>`
(`initial.rs:163`).

The product guard (`guard_lifecycle/product.rs:675`, see guard-lifecycle.md)
builds the context only while the O-ladder is parked at O2:
`Placement::DataNamespace(daemon.data)`, `localapi: daemon.localapi`,
`KeyCustody::Retained` for an `Enroll` descriptor, and the image from
`ReviewedBundle::enroll_image()` opened and revalidated under the reviewed
root, never a caller digest. `seconds` is 120 (const-asserted within
`enrollment_role::MAX_WINDOW`, now `pub(crate)`). The parked ladder's
`service_parked()` runs every tick while the role is polled. A durable
`Document` makes the guard run the stop half and exit 0 (D3).

When the configuration names an `enrollment_key_file`, the guard opens it only
through `initial::open_configured_key` (`initial.rs:390`), the protected
root-owned `0600` secret reader, and enrolls with `KeyCustody::Configured`,
so the key file is unlinked after commit.

## Failure behaviour

* One enrollment at a time per guard (`Error::LockBusy`). A second `Enroll`
  while a role is alive is refused, not queued — two roles would race for one
  document and burn two keys.
* A second `Enroll` for an exit that already has `enrollment.json` is refused
  before the key reaches any child (`Error::OwnershipMismatch`).
* The role has a bounded `CLOCK_BOOTTIME` deadline (90 s by default, 300 s
  maximum). On expiry the guard `shutdown`s the channel and `SIGKILL`s through
  the pidfd; `Drop` on `PendingEnrollment` does the same, then reaps.
* A report is honoured only from a role that sent exactly one datagram and then
  exited 0.
* The role owns no socket path, so it cannot reconnect. If tailscaled closes the
  pinned connection mid-enrollment the role fails with `Error::Transport` and
  the guard reports a failed enrollment; the key file is **not** deleted.

## NOT_TESTED

* **Real Tailscale enrollment.** Every test in this work package uses a
  synthetic key and a synthetic LocalAPI. No real auth key exists in this tree.
  Deferred to the wave-3 live run.
* **The `/localapi/v0/start` wire shape against a real tailscaled 1.102.5** —
  notably `NoStatefulFiltering`, which is an `opt.Bool` in Go, and the
  deliberate omission of `ControlURL` so the daemon default applies.
* **The role under the real daemon's LocalAPI peer-credential check.** The lab
  serves HTTP on a socketpair the guard created, which exercises descriptor
  custody, confinement and the full HTTP exchange of a real forked, seccomp'd,
  uid-65534 role — but not tailscaled's own authorization.
* **`Role::WorkerEnroll` in the reviewed bundle.** `programs.rs` has the
  variant and `ReviewedBundle::enroll_image()` (`programs.rs:205`), but the
  shipped `programs-{amd64,arm64}.json` have no `worker_enroll` entry, so the
  lookup is `ExecutableMismatch` and the product guard answers
  `enrollment_required` before any root, key or fork is used. The guard never
  takes a caller-supplied digest; the lab tests still pass their own image to
  `PendingEnrollment::start` directly.
* **The owner's `SCM_RIGHTS` receive path** (WP-H) and the state-machine
  transition from `enrollment_required` to a `PreservedEnrollment` lifecycle
  (WP-F). This work package provides and tests the seam, not its callers.
* **Zeroization of hyper's body copy.** `client::Http::request` copies the body
  into a `Full<Bytes>`, so one non-zeroized copy of the key exists for the
  lifetime of the one-shot, non-dumpable role process. Fixing this needs a
  `client.rs` change (accept an already-owned `Bytes`), which WP-G does not own.
