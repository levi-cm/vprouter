# Activation continuation (WP-E)

`BootstrappedOwner -> PendingActivation -> ActivatedOwner` (P55 §1.3).

## Steps

| Step | What | Where | Product state |
| --- | --- | --- | --- |
| A1 | journal `ActivationIntent{lifecycle, namespace identities, link indices}` (durable before any change) | `owned/preparation/activation.rs` | wired to the journal service |
| A2 | three-scope Offline + readback | `kernel/activation.rs::enter_offline` over `Parts::offline` | real: `restore_offline` then `verify_offline(Baseline)`; product witness is `vprouter_network::EnforcementOffline` |
| A3 | read-only forwarding/IPv6 admission | `kernel/activation.rs::admit_forwarding` | real: host `ip_forward == 1`, DATA `ip_forward == 1`, DATA IPv6 disabled; never writes a sysctl |
| A4 | `NativeNetwork::activate_bound` over chain receipts | `kernel/activation.rs::bind_links` | real: receipts must equal the journalled A1 identities, else `Refused` |
| A5 | secret-free public audit | `kernel/activation.rs::audit_public` | real: `ObservedData` (adopted on first audit) + `BoundLinks::audit_public`, `pristine()` asserted before and after |
| A6 | fresh three-scope Bootstrap, then journal `ActivationResult` | `Custody::fresh_bootstrap` -> `Outcome::fresh` | wired (WP-M): `RetainedCustody` installs and reads back Bootstrap; the three `FreshScope{policy, completed_at}` are journalled inside `ActivationResult` (the `bootstrap` cap stays 3) |

The producers borrow everything through `Custody::parts()`
(`attachment/operational/activation.rs`): move receipts
(`BoundReceipts::from_moves`), the three scope networks, DATA's namespace fd,
the Offline witness and the `HostAuthority`. `RetainedCustody`
(`attachment/operational/custody.rs`, WP-M) is the owning implementation; its
witness `OwnedOffline` is `EnforcementOffline`'s identical check over an owned
`Enforcement` (see `guard-lifecycle.md`). The guard does not yet receive a
chain, so the product reports `Blocked{Activation, activation_pending}`.

## Invariants

- The parent stays `secret_boundary::pristine()`. `activate_bound` and the
  settle/audit readbacks use `observe_metadata` only and never send `GetDevice`.
- Bootstrap is left at A2 before any link change. Every A4 mutation is preceded
  by an `OfflineWitness::verify_offline` call. The permit is re-entered at A6
  only after A5.
- Any failure at or after A2, or a Drop of either handle, restores Offline. A
  failed restore is reported as `OfflineLost` (launch) or `Drifted` (network).
- Both handles are one pointer and retain custody on Drop. Nothing is deleted,
  released or reused.
- An intent without a result is ambiguous progress. Recovery may only restore
  Offline and audit again.
- `activate_bound` waits up to 5 s, read-only, for linkwatch-deferred carrier
  and IPv6 multicast routes before the exact final check.

## Tests

- `cargo test -p vprouter-network --lib guarded::activation`: unit tests.
- Privileged (disposable user+net namespaces only):
  `unshare -Urn <test binary> guarded::activation --ignored --test-threads=1`.
  These cover the ordering, a fault at all 17 steps with rollback, kernel
  refusal naming the step, and foreign receipts (fake witness).
- `cargo test -p vprouter-launch --lib activation`: fake-driver ordering,
  pending and fault-at-every-step tests, journal schema and validation, seam
  tests (foreign receipts refused, Offline restore failure is `OfflineLost`,
  forwarding refusals mapped and the producer has no write path, error
  mapping).
- Activation chain lab (`vprouter-network`, `harness = false`, prints
  `ignored` unless given `--ignored`):

  ```sh
  cargo test -p vprouter-network --features lab --test activation_lab --no-run
  sudo unshare -Un --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
       --setgroups=allow -S 0 -G 0 <activation_lab binary> --ignored
  ```

  Three child namespaces are created and killed in the lab. Confined role
  children call `setgroups(0, NULL)`, which `unshare -Ur` forbids
  (`setgroups` = `deny`), so the lab refuses under plain `unshare -Urn`.
  Recorded 2026-11-19, all `pass`, host `ip -br link` unchanged:
  `chain_down`, `a2_offline`, `a3_forwarding`, `a4_activate_bound` (18 real
  netfilter readbacks), `a5_public_audit` (2 bounded samples),
  `a5_drift_detected`, `a6_bootstrap`, `cleanup`.

## Guard seam (WP-Q, W4-C)

The product guard reaches activation through `Chain::activation`. The product
chain is now `guard_lifecycle::chain::ProductChain` (W4-C;
guard-lifecycle.md, "The product chain").

Its Bootstrap runs the guard-side spine and stops at the custody entry with
the store lock held, `Blocked{Bootstrap, guard_unavailable}`. Activation
therefore still answers `Unavailable(Custody)`, which reports as
`Blocked{Activation, activation_pending}`, because no `BootstrappedOwner`
reaches the guard.

The three `RetainedCustody::new` inputs that were missing now exist. None has
a product caller yet:

- `Verified::take_move` on `kernel::host_link` and `kernel::wireguard_role`
  hands over the `VerifiedVethHostMove` / `VerifiedWireguardMove` exactly once,
  after acknowledgement. Both moves still retain the resource on their own
  `Drop`. The Verified records are held in `attachment/host_addition` and
  `attachment/movement`, which W4-C does not own (request G2).
- `vprouter_netfilter::Enforcement::adopt` (netfilter.md, "Restart and
  adoption").
- `HostAuthority::admit_member` (network.md, "Guard custody inputs").

The network `activation_lab` drives A1-A6 with `admit_member` and adopts the
Bootstrap stage afterwards. When the spine entry (request G1) and the move
handover (G2/G3) land, `Chain::activation` builds
`PendingActivation::new(slot, RetainedCustody)` and polls it to A6.

## NOT_TESTED

- `RetainedCustody` against a live chain. It exists (WP-M), and its three
  inputs now have constructors (W4-C), but no product path hands them to the
  guard (requests G1-G3 in guard-lifecycle.md), so the launch producers have
  never run against a live chain. The lab drives the
  same network calls directly.
- The launch `admit_forwarding` producer in a live namespace. Its verdict
  mapping is unit-tested; the lab's A3 is an equivalent read-only procfs
  readback in the network crate (refused at 0, admitted at 1).
- A6 against a live chain. The lab proves `Enforcement::bootstrap` plus
  `verify(Stage::Bootstrap)` after A5 on the same three scopes; the launch
  side is unit-tested with a fake custody
  (`the_fresh_bootstrap_is_journalled_in_the_result_not_the_capped_chain`).
- A dedicated netfilter Offline job (`netfilter_role` `Pending::Offline`).
  Deliberately not introduced: `OwnedOffline` re-installs and reads back
  through `Enforcement` directly, as `EnforcementOffline` does.
- `start/poll_activation_{intent,result}` against a live journal writer. Only
  the history schema and validation are unit-tested.
- A veth born in TRANSPORT. The tests create it in HOST via
  `create_veth_pair_down`. WireGuard is created in TRANSPORT and moved to DATA,
  as in the chain.
- The old `activate_quarantined` has the same linkwatch readback race; it was
  not changed here.
