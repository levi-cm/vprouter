# Activation continuation (WP-E)

`BootstrappedOwner -> PendingActivation -> ActivatedOwner` (P55 §1.3).

## Steps

| Step | What | Where | Product state |
| --- | --- | --- | --- |
| A1 | journal `ActivationIntent{lifecycle, namespace identities, link indices}` (durable before any change) | `owned/preparation/activation.rs` | wired to the journal service |
| A2 | three-scope Offline + readback | `kernel/activation.rs::enter_offline` | `Unavailable` (netfilter_role job) |
| A3 | read-only forwarding/IPv6 admission | `kernel/activation.rs::admit_forwarding` | `Unavailable` (WP-B) |
| A4 | `NativeNetwork::activate_bound` over chain receipts | `vprouter-network/src/guarded/activation.rs` | implemented; launch wiring `Unavailable` (WP-D receipts) |
| A5 | secret-free public audit | `kernel/activation.rs::audit_public` | `Unavailable` (WP-D `observe_public` + `PublicWireguard`) |
| A6 | fresh three-scope Bootstrap, then journal `ActivationResult` | `kernel/activation.rs::rebootstrap` | `Unavailable` (kernel/bootstrap.rs) |

The receipts themselves (`kernel/activation.rs::chain_receipts`) are also
`Unavailable` until WP-D exposes the moved `DownLink`s. So the product
continuation refuses before A1 and changes nothing.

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
  refusal naming the step, and foreign receipts.
- `cargo test -p vprouter-launch --lib activation`: fake-driver ordering,
  pending and fault-at-every-step tests, journal schema and validation, and
  seam refusal.

## NOT_TESTED

- A real netfilter Offline witness (the network tests use a fake witness).
- Product receipt wiring from `VerifiedWireguardMove`/`VerifiedVethHostMove`.
- A5 public audit (`observe_public`, `PublicWireguard`).
- A6 fresh Bootstrap. The journal currently caps `bootstrap` at 3 entries, so
  a fresh lifecycle needs its own slot.
- `start/poll_activation_{intent,result}` against a live journal writer. Only
  the history schema and validation are unit-tested.
- A veth born in TRANSPORT. The network test creates it in HOST via
  `create_veth_pair_down`. WireGuard is created in TRANSPORT and moved to DATA,
  as in the chain.
- The old `activate_quarantined` has the same linkwatch readback race; it was
  not changed here.
