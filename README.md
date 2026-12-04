# Fail-closed Tailscale exit router

Current first-site results: [revision 3 verification](VERIFICATION-FIRST-SITE-2026-09-27.md).

![Conceptual vprouter traffic flow](overview.png)

This Linux-only router advertises a Tailscale exit node after it verifies a
Mullvad WireGuard tunnel. The router container starts with **no ordinary
network interface**. A root-owned host service creates WireGuard in a separate
transport namespace and moves only `wg0` into the router namespace. The
WireGuard UDP socket stays in the transport namespace. The router has an nftables
default-drop policy for input, output, and forwarded traffic; the host guard
allows the transport container to contact only the pinned provider IPv4/UDP
endpoint. IPv6 exit forwarding is blocked. Tailscale state persists separately
at each site. The WireGuard profile file remains on the host; after setup its
private key is also held by the kernel WireGuard interface and is readable by
an actor with network-administration privileges in the router namespace.

This reduces the chance of disclosing the host's public IP if the tunnel,
Tailscale credentials, routing, DNS, the container, or the supervisor fails.
It does **not** provide a mathematical guarantee against Linux kernel defects,
compromised host root/Docker, physical interception, or a client that switches
to direct internet when its exit node disappears. Each client must have its own
fail-closed policy and be tested during exit-node loss. Two locations provide
availability only if clients have a tested failover policy; they do not create
one automatically.

## Site installation

Use one independent site configuration, Tailscale identity/state directory,
WireGuard key/profile, and exit-node name at each location. Do not clone one
site's state or keys to the other. The dedicated bridge name and subnet are
fixed, so this release supports one router per Linux host.

1. Review the release and run the verification commands below. Build the
   container image and record its immutable local image ID with
   `docker image inspect --format '{{.Id}}' vprouter-hardened:staged`.
   A later build may resolve different Alpine packages; retest any new image.
   To use the same tested image at a second site, transfer an OCI image archive
   or publish it under an immutable registry digest rather than rebuilding a
   mutable tag independently.
2. Install the reviewed source under `/opt/vprouter/current`, owned by root and
   not group/user writable. Keep each parent directory root-owned and not
   group/user writable. Install `python3`, Docker with Compose, `nftables`,
   `iproute2`, `util-linux` (`nsenter`), and `wireguard-tools` (`/usr/bin/wg`)
   on the host. The host's Docker bridge must not collide with
   `10.255.240.0/29` or `br-vpr-uplink`.
3. Place a provider profile at `/etc/vprouter/<site>.conf` and a JSON file at
   `/etc/vprouter/<site>.json`. Both must be root-owned and mode `0600`. The
   JSON `name` must match `<site>` so systemd can stop the exact containers.
   Use a numeric IPv4 endpoint, a single WireGuard peer, a `/32` tunnel IPv4
   address, and `AllowedIPs = 0.0.0.0/0`. Example JSON:

   ```json
   {
     "name": "max-vprouter",
     "profile": "/etc/vprouter/max-vprouter.conf",
     "state_dir": "/var/lib/vprouter/max-vprouter",
     "image_ref": "sha256:<64-hex-character-local-image-id>",
     "compose_dir": "/opt/vprouter/current"
   }
   ```

4. Run `python3 /opt/vprouter/current/host/orchestrate.py validate --config
   /etc/vprouter/max-vprouter.json`. Install `host/vprouter@.service` as
   `/etc/systemd/system/vprouter@.service`; run `systemctl daemon-reload`,
   then `systemctl enable --now vprouter@max-vprouter.service`. The host service
   installs a higher-priority host quarantine before Docker cleanup, then
   applies the endpoint guard. It releases quarantine only after checking the
   bridge, complete router nftables policy, and WireGuard interface. On stop it
   reinstalls quarantine before attempting Docker cleanup. Docker restart is
   deliberately disabled.
5. Enroll the new Tailscale node through the normal protected session if its
   state directory is new. Approve the exit-node advertisement in the Tailscale
   admin console. READY requires Tailscale `Self.ExitNodeOption=true`, online
   state, advertised default routes, a fresh provider check, and the WireGuard
   handshake. Pending approval remains BLOCKED and can be approved without
   restarting the host. Verify `docker inspect` reports `network_mode=none` for the
   router and verify its only non-loopback interfaces are `wg0` and
   `tailscale0`. A healthy container status alone is insufficient: send
   traffic from a **test client using this exit node**, confirm the provider
   egress IP, inspect DNS and IPv6 behavior, and test tunnel/credential loss.

For a trusted unattended exit node, decide in the Tailscale admin console
whether to disable node-key expiry. If expiry remains enabled, monitor its
deadline and arrange out-of-band reauthentication before it expires. An
expired or revoked identity must reduce availability, never permit direct
router egress. Keep a separate method to reach the host if Tailscale stops.

Do not switch production clients to a new deployment until the real client
failure tests and independent security review have passed. When replacing the
legacy `max-vprouter` container on a host, stop and disable its Docker restart
policy first; use a distinct new container name during validation to avoid a
name collision. Roll back only to a previously verified hardened release;
otherwise leave the exit node offline. Do not restore the legacy router for
protected client traffic.

## Verification in an isolated lab

```bash
python3 -m unittest discover -s tests -v
sudo env VPROUTER_LAB_ISOLATED=1 unshare --net python3 tests/host_packet_probe.py
sudo env VPROUTER_LAB_ISOLATED=1 unshare --net python3 tests/wireguard_namespace_probe.py
# On an empty lab host without the production bridge or guard:
sudo env VPROUTER_LAB_ISOLATED=1 ROUTER_TEST_IMAGE=vprouter-hardened:staged python3 tests/compose_provision_probe.py
# Run tests/leak_probe.py through stdin in a disposable --network none
# container after loading router.nft. It rejects a pre-existing uplink.
```

`tests/host_packet_probe.py` verifies that only the provider tuple crosses the
dedicated bridge and that its reply returns. `tests/leak_probe.py` injects
synthetic traffic into the router namespace and checks that no plaintext
appears on an added ordinary interface under route, endpoint, bridge, and IPv6
faults. These checks are necessary but do not replace live end-to-end tests.

## Operations

### Keep runtime temporary files off shared tmpfs

On hosts with a RAM-backed `/tmp`, install `host/containerd-tmp.conf` as
`/etc/systemd/system/containerd.service.d/vprouter-tmp.conf`, then run
`systemctl daemon-reload` and restart `containerd`. This gives new runtime
shims a root-only, disk-backed `/var/lib/containerd-tmp` for their `runc-process`
exec specifications. Check that `/var/lib` has free disk space and is not on
the same temporary filesystem. Before restarting, verify the containerd unit
uses `KillMode=process` so existing shims and unrelated containers survive.
Restarting only Docker or changing only
Docker's `DOCKER_TMPDIR` does not change the existing containerd shims.

Existing containers keep their old shim environment. Drain router dependents
and recreate the router through its host service under the site's gateway
lock; rebind dependents to the new namespace before resuming them. Do not
restart unrelated containers just to apply this setting. Verify the new
router shim's `TMPDIR` and actual `runc-process` file path before considering
the mitigation deployed. Monitor free space on both filesystems. A full disk
can still prevent runtime operations; this isolates them from shared tmpfs
exhaustion rather than making storage unlimited.

An October 2026 incident exhausted shared `/tmp`; Docker exec failed with
`no space left on device`, the router could not pass its firewall-ready check,
and systemd repeatedly recreated it. Its no-network boot and host quarantine
remained the intended failure behavior. Absence of historical packet captures
means this incident alone cannot establish that no historical IP leak occurred.

`router-runtime --status` requires a fresh READY heartbeat. The host checks
the full live router nftables table against the policy compiled from the
root-owned release on every monitor cycle and in its status command. It
quarantines transport traffic and restarts on policy drift, malformed health,
or a heartbeat older than 45 seconds. A fresh BLOCKED state during provider
or authentication trouble stays blocked without a restart. systemd restarts a
host monitor that misses its 90-second watchdog. Monitor the systemd unit,
both containers, WireGuard handshake, approval state, and a real test client's
provider egress. Keep a verified hardened image for rollback.

Until Tailscale is serving (at startup and after every withdrawal), the
provider is checked every 5 seconds and three consecutive confirmations are
required. A transient provider-check failure (HTTP 408, 429, or 5xx, a
connection error, a broken HTTP exchange, or a timeout) gets one retry after
one second, after interfaces, routes, and the WireGuard handshake are
revalidated. Each HTTPS attempt has a 12-second timeout, and a second failure
blocks.

While serving, interfaces, routes, and the handshake are checked every 5
seconds, and any drift withdraws Tailscale at once. The provider gets one
10-second request every 30 seconds. After a transient failure the tunnel is
rechecked and the request is repeated about 10 seconds later. This is
tolerated only until the last confirmed request is 60 seconds old. An
unreadable Tailscale status (timeout or malformed output) is tolerated until
the last good read is 25 seconds old, and a status that reads not-ready
withdraws at once. The following withdraw immediately, as before:
- a negative or malformed provider answer
- a permanent HTTP error
- a certificate failure
- unsafe tunnel state

Worst case from the last positive result to a completed withdrawal:
- provider: 75 seconds
- Tailscale: 40 seconds

Each figure also includes a few local `ip` and `wg` commands. The 10-second
request limit is wall-clock time for the whole request (DNS, connect, TLS,
and body), enforced with an alarm, because urllib's own timeout restarts on
every socket operation and a slowly trickling answer could outlast it. Strict
startup and recovery probes get 12 seconds per attempt the same way. A DNS
lookup only sees the alarm once it returns, but musl gives up on it after
5 seconds. A command that hangs past its own timeout stops the heartbeat, and
the host quarantines after 45 seconds. Logs include HTTP status codes and
error type names, never response bodies, URLs, or command output. The host
prints the router's block reason as one short printable line.
The WireGuard-only firewall stays active throughout. The grace only makes
observation more patient and never accepts an observed bad state.

On the host, a monitor pass whose Docker, nsenter, or nft read times out has
observed nothing. It is retried without the watchdog ping until 45 seconds
after the end of the last fully verified pass. A command that completes with
an error, and any observed drift, fails immediately. Monitor `docker inspect`
calls and the quarantine read time out after 10 seconds, and the health read
after 5. The monitor therefore pings or exits within about 77 seconds, inside
the 90-second watchdog.

`python3 /opt/vprouter/current/host/orchestrate.py status --name <site>` exits
nonzero unless both containers, the dedicated bridge, host guard, router
firewall, WireGuard tunnel, and fresh READY record are present. Use it as one monitoring signal; a
real protected-client egress probe is still required.

The older `bootstrap.sh` and `load-wireguard-env.sh` are retained as historical
code but are not used by the hardened image or Compose deployment.
