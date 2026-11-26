# `host/` — retired v1 product path (migration evidence only)

Everything in this directory belongs to the **v1 Python orchestrator**. It is
**not** part of the v2 product path and nothing a v2 release installs or starts
comes from here.

| file | v1 role | status |
| --- | --- | --- |
| `orchestrate.py` | the router runtime: provisioned the namespace, WireGuard link, nftables and the Tailscale container, and served systemd readiness | retired |
| `vprouter@.service` | the systemd template that ran `python3 .../orchestrate.py serve --config /etc/vprouter/%i.json` | retired |
| `collector_services.py`, `collector-services.conf` | v1 collector drop-ins | retired |
| `containerd-tmp.conf` | v1 containerd drop-in | retired |

## What runs instead

The v2 runtime is the Rust deployment owner. Its supervision files are
*generated*, never shipped from this directory, by
`tools/release_engineering/release.py::services()`:

- systemd: `/etc/systemd/system/vprouter-v2-owner@.service`, instantiated as
  `vprouter-v2-owner@<deployment-digest>.service`. It has **no `[Install]`
  section**, so `systemctl enable` has nothing to link.
- runit: `/etc/sv/vprouter-v2-owner-<deployment-digest>/`, shipped with a
  `down` file, so linking it into `/var/service` starts nothing.

Both are reproduced byte-for-byte by the goldens in
`tools/release_engineering/test_release.py` (`class Services`), and
`release.py::require_product_path()` refuses to emit any generated file whose
path or content names `orchestrate.py`, `python3`, `/etc/vprouter/`,
`vprouter@` or `docker-compose`. A regression that tried to revive this
directory as the product path would fail release preparation, not a live host.

## Why the files are still here

They are inputs to the migration and leak work, not deliverables:

1. **Migration detection.** `crates/vprouter-core/src/migration/mod.rs:222-231`
   and `crates/vprouter-linux/src/migration.rs:15-24` list these paths as the
   legacy installed tree that `vprouter migrate` discovers and hashes on a v1
   host.
2. **Pinned baseline evidence.** `docs/rust-v2/baseline-source-inventory.json`
   pins the bytes of each file (`host/vprouter@.service` is
   `6e978aaf0c00858089a74f8dfd02f1379b08f7e7a1793e965beee233c33d551d`). Editing
   a file here invalidates that inventory.
3. **Leak-lab v1 input.** `tools/leak-lab/vm/guest.py:122` reads
   `host/vprouter@.service` as `UNIT_SOURCE` and the provisioner refuses the
   run if it is missing; the lab installs it at
   `/etc/systemd/system/vprouter@.service` *disabled* to measure v1 leak
   behaviour (`docs/rust-v2/leak-lab-vm.md:428,442,1117`).

## Known defect, deliberately not fixed here

`vprouter@.service` still carries `[Install] WantedBy=multi-user.target`, so a
host that ever ran `systemctl enable vprouter@<name>` keeps a symlink that can
start the v1 orchestrator at boot. Removing that section would change the bytes
pinned by `baseline-source-inventory.json` and the leak lab's v1 input, so the
fix belongs with the owners of those files; see the WP-O report.

Nothing in the v2 tree disables that symlink for you: `vprouter migrate` only
*observes* `/etc/systemd/system/vprouter@.service` and its drop-ins
(`crates/vprouter-linux/src/migration.rs:223-235`) and reports them in the
inspection. Stopping, disabling and removing the v1 unit stays an operator step.

**Do not add a new file to this directory.** v2 host integration lives in
`crates/vprouter-launch/src/supervision.rs` and in the generated files above.
