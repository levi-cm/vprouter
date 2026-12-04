#!/usr/bin/env python3
"""Supervise the exit node only inside its WireGuard-only network namespace."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request


POLICY = "/usr/local/share/vprouter/router.nft"
HEALTH = Path("/run/vprouter-health.json")
PROVIDER_CHECK = "https://am.i.mullvad.net/json"
# WireGuard starts rekeying at 120s but accepts the session until 180s.
# Rejecting at the rekey boundary disconnects a healthy, renewing tunnel.
HANDSHAKE_MAX_AGE = 180
# While serving, the nft policy keeps forwarding on wg0 and the tunnel state is
# verified every tick. The web check only re-confirms that the peer is Mullvad,
# so it runs less often, and losing *contact* with it (never a wrong answer) is
# tolerated for a bounded time after the last confirmation.
PROVIDER_INTERVAL = 30
PROVIDER_RETRY_INTERVAL = 10
PROVIDER_TIMEOUT = 10  # one request per check while serving; the cadence retries
PROBE_TIMEOUT = 12  # each of the two strict-mode attempts
PROVIDER_GRACE = 60
# An unreadable Tailscale status while serving; a False answer still withdraws.
TAILSCALE_TIMEOUT = 10  # both reads of one status check together
TAILSCALE_GRACE = 25
# Worst case from the last positive result to a completed withdrawal. Both
# deadlines are checked before every serving step and after the last, so one is
# overrun by at most one step: the provider step (one request) or the Tailscale
# read, each <= 10 s; `tailscale down` then takes <= 5 s:
#   provider:  60 + 10 + 5 = 75 s after the last confirmed request started
#   Tailscale: 25 + 10 + 5 = 40 s after the last good status read ended
# plus up to 8 local ip/wg commands. The request limit is wall-clock time
# (provider_limit), because urllib's timeout applies to each socket operation
# separately. A DNS lookup runs in C and only sees the limit once it returns;
# musl gives up on it after 5 s, so it ends inside the 10 s anyway. A call that
# overruns its own timeout stops the heartbeat, and the host quarantines after
# 45 s.
RUNNING = True


class RuntimeErrorClosed(RuntimeError):
    pass


# http.client errors (IncompleteRead, BadStatusLine) are not OSErrors.
CHECK_ERRORS = (OSError, ValueError, subprocess.SubprocessError, RuntimeErrorClosed, http.client.HTTPException)


def run(*args, timeout=10):
    return subprocess.run(args, capture_output=True, text=True, check=True, timeout=timeout).stdout


def verify_interfaces(names):
    if "lo" not in names or "wg0" not in names or names - {"lo", "wg0", "tailscale0"}:
        raise RuntimeErrorClosed("unexpected or missing router interface")


def verify_boot_interfaces(names):
    if names != {"lo"}:
        raise RuntimeErrorClosed("router must boot with loopback only")


def verify_egress_response(data):
    if not isinstance(data, dict) or data.get("mullvad_exit_ip") is not True:
        raise RuntimeErrorClosed("VPN provider did not confirm protected egress")


def interface_names():
    return {link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))}


def verify_default_route():
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
    if len(routes) != 1 or routes[0].get("dev") != "wg0":
        raise RuntimeErrorClosed("default route is not exclusively WireGuard")
    if json.loads(run("ip", "-j", "-6", "route", "show", "default")):
        raise RuntimeErrorClosed("public IPv6 default route is prohibited")


def wait_for_tailscaled(daemon, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise RuntimeErrorClosed("tailscaled exited during startup")
        try:
            run("tailscale", "status", "--json", timeout=3)
            return
        except (OSError, subprocess.SubprocessError):
            time.sleep(1)
    raise RuntimeErrorClosed("tailscaled control socket did not become ready")


def verify_handshake():
    rows = run("wg", "show", "wg0", "latest-handshakes").splitlines()
    now = time.time()
    if len(rows) != 1 or not 0 <= now - int(rows[0].split()[-1]) < HANDSHAKE_MAX_AGE:
        raise RuntimeErrorClosed("WireGuard handshake is stale")


def verify_local_integrity():
    verify_interfaces(interface_names())
    verify_default_route()
    verify_handshake()


def transient_http(code):
    return code in {408, 429} or 500 <= code < 600


class ProviderTimeout(TimeoutError):
    """The provider request ran past its wall-clock limit."""


@contextlib.contextmanager
def provider_limit(seconds):
    """Bound one provider request in wall-clock time.

    urllib's timeout restarts for every socket operation, so a slow trickle of
    bytes, or several addresses that each time out, could outlast it. The
    runtime is single-threaded, so the main thread receives SIGALRM, and the
    TimeoutError it raises is a transient failure. If the alarm lands just as
    the request finishes, the check counts as failed, which is the safe side.
    """
    def expire(_signum, _frame):
        raise ProviderTimeout("provider request exceeded its wall-clock limit")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def transient_provider_error(exc):
    """True when the check got no answer; never for a wrong or refused answer."""
    if isinstance(exc, urllib.error.HTTPError):
        return transient_http(exc.code)
    if isinstance(exc, urllib.error.URLError):
        # A certificate failure may be interception, not an outage.
        return not isinstance(exc.reason, ssl.SSLCertVerificationError)
    return isinstance(exc, (TimeoutError, ConnectionError, http.client.HTTPException))


class ServingWindow:
    """Serving-phase cadence and grace. Only positive results move the anchors."""

    def __init__(self):
        # Never verified means no grace and an immediate provider check.
        self.confirmed = self.ready = self.next_probe = float("-inf")

    def expired(self, now):
        """A block reason once either confirmation is older than its grace."""
        if now - self.confirmed >= PROVIDER_GRACE:
            return "provider confirmation expired"
        if now - self.ready >= TAILSCALE_GRACE:
            return "Tailscale confirmation expired"
        return None

    def provider_due(self, now):
        return now >= self.next_probe

    def provider_confirmed(self, now):
        self.confirmed, self.next_probe = now, now + PROVIDER_INTERVAL

    def provider_failed(self, transient, now):
        """Return the grace left for this failure, or None when it must block."""
        self.next_probe = now + PROVIDER_RETRY_INTERVAL
        left = PROVIDER_GRACE - (now - self.confirmed)
        return left if transient and left > 0 else None

    def ready_confirmed(self, now):
        self.ready = now

    def ready_failed(self, now):
        left = TAILSCALE_GRACE - (now - self.ready)
        return left if left > 0 else None


def serving_check(window):
    """Local integrity on every tick, the provider request when due."""
    try:
        verify_local_integrity()
        started = time.monotonic()
        if not window.provider_due(started):
            return None
        try:
            provider_request()
        except CHECK_ERRORS as exc:
            transient = transient_provider_error(exc)
            if transient:
                verify_local_integrity()  # an unreachable check, never a drifted tunnel
            left = window.provider_failed(transient, time.monotonic())
            if left is None:
                return failure_reason(exc)
            print(f"provider check failed while serving: {failure_reason(exc)}; "
                  f"{left:.0f}s grace left", file=sys.stderr, flush=True)
        else:
            # Anchor at the start: the answer is no fresher than the request.
            window.provider_confirmed(started)
    except CHECK_ERRORS as exc:
        return failure_reason(exc)
    return None


def serving_ready(window):
    """The Tailscale read while serving. Only an unreadable status gets grace."""
    try:
        ready = tailscale_ready()
    except CHECK_ERRORS as exc:
        left = window.ready_failed(time.monotonic())
        if left is None:
            return "Tailscale health check failed"
        print(f"Tailscale health check failed while serving: {failure_reason(exc)}; "
              f"{left:.0f}s grace left", file=sys.stderr, flush=True)
        return None
    if not ready:
        return "Tailscale is not ready"
    window.ready_confirmed(time.monotonic())
    set_health("READY", "protected egress verified")
    return None


def serving_tick(window):
    """One tick while serving. Return a block reason, or None to keep serving.

    Both deadlines are checked before every step and after the last one, so a
    deadline is overrun by at most one step (bounds: see the constants)."""
    for step in (serving_check, serving_ready):
        reason = window.expired(time.monotonic()) or step(window)
        beat()  # a step can take ~10 s; the host calls a 45 s old heartbeat a stall
        if reason is not None:
            return reason
    return window.expired(time.monotonic())


def provider_request():
    """One serving-phase request: the cadence retries, so a stall costs one timeout."""
    try:
        with provider_limit(PROVIDER_TIMEOUT):
            with urllib.request.urlopen(PROVIDER_CHECK, timeout=PROVIDER_TIMEOUT) as response:
                data = json.load(response)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise
    verify_egress_response(data)
    verify_handshake()
    return data


def provider_probe():
    for attempt in range(2):
        verify_interfaces(interface_names())
        verify_default_route()
        if attempt:
            verify_handshake()
        try:
            with provider_limit(PROBE_TIMEOUT):
                with urllib.request.urlopen(PROVIDER_CHECK, timeout=PROBE_TIMEOUT) as response:
                    data = json.load(response)
            verify_egress_response(data)
        except urllib.error.HTTPError as exc:
            exc.close()
            if attempt or not transient_http(exc.code):
                raise
            reason = failure_reason(exc)
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as exc:
            if attempt:
                raise
            reason = failure_reason(exc)
        else:
            verify_handshake()
            return data
        # The namespace and firewall still allow only WireGuard egress. A
        # failed web check alone gets one retry, never an unbounded grace period.
        verify_interfaces(interface_names())
        verify_default_route()
        verify_handshake()
        print(f"provider check transient failure: {reason}; retrying once", file=sys.stderr, flush=True)
        time.sleep(1)


def collector_probe():
    data = provider_probe()
    if not tailscale_ready():
        raise RuntimeErrorClosed("Tailscale exit is not approved and online")
    return {"public_exit": data["ip"], "relay": data["mullvad_exit_ip_hostname"],
            "tunnel_healthy": True, "dns_guard": True, "ipv6_guard": True}


def tailscale_ready(timeout=TAILSCALE_TIMEOUT):
    # Both reads share one budget, so a stalled LocalAPI costs one timeout, not two.
    deadline = time.monotonic() + timeout
    status = json.loads(run("tailscale", "status", "--json", timeout=timeout))
    node = status.get("Self")
    if (status.get("BackendState") != "Running" or not isinstance(node, dict)
            or node.get("Online") is not True or node.get("ExitNodeOption") is not True):
        return False
    prefs = json.loads(run("tailscale", "debug", "prefs", timeout=max(deadline - time.monotonic(), 0.1)))
    return set(prefs.get("AdvertiseRoutes", [])) == {"0.0.0.0/0", "::/0"} and prefs.get("NetfilterMode") == 0


def set_health(state, reason):
    HEALTH.parent.mkdir(parents=True, exist_ok=True)
    temp = HEALTH.with_suffix(".tmp")
    now = int(time.time())
    temp.write_text(json.dumps({"state": state, "reason": reason, "time": now, "heartbeat": now}) + "\n")
    temp.replace(HEALTH)


def beat():
    data = json.loads(HEALTH.read_text())
    data["heartbeat"] = int(time.time())
    temp = HEALTH.with_suffix(".tmp")
    temp.write_text(json.dumps(data) + "\n")
    temp.replace(HEALTH)


def withdraw_exit_node(reason):
    set_health("BLOCKED", reason)
    # If LocalAPI is unavailable, let the failure escape. The outer finally
    # stops tailscaled and the host service reprovisions the namespace.
    run("tailscale", "down", timeout=5)


def block_failed_provider(up, reason):
    stop_process(up)
    withdraw_exit_node(reason)


def failure_reason(exc):
    # Internal check messages are safe; external errors can contain URLs.
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTPError (HTTP {exc.code})"
    return str(exc) if isinstance(exc, RuntimeErrorClosed) else type(exc).__name__


def on_signal(_signum, _frame):
    global RUNNING
    RUNNING = False


def tailscale_up_command():
    return [
        "tailscale", "up", "--reset", "--advertise-exit-node",
        "--hostname=" + os.environ.get("TS_HOSTNAME", "max-vprouter"),
        "--accept-dns=false", "--accept-routes=false", "--netfilter-mode=off",
        "--ssh=false", "--snat-subnet-routes=false", "--timeout=30s",
    ]


def stop_process(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--status":
        try:
            data = json.loads(HEALTH.read_text())
            heartbeat = data["heartbeat"]
            return 0 if (data["state"] == "READY" and type(heartbeat) is int
                         and 0 <= time.time() - heartbeat < 45) else 1
        except (OSError, ValueError, KeyError):
            return 1

    if len(sys.argv) > 1 and sys.argv[1] == "--probe":
        print(json.dumps(collector_probe(), sort_keys=True))
        return 0

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    set_health("STARTING", "firewall")
    verify_boot_interfaces(interface_names())
    run("nft", "-f", POLICY)
    Path("/run/vprouter-firewall-ready").touch()
    set_health("BLOCKED", "waiting for WireGuard")
    while RUNNING and not Path("/run/vprouter-provisioned").is_file():
        beat()
        time.sleep(1)
    if not RUNNING:
        return 0
    verify_interfaces(interface_names())
    verify_default_route()
    daemon = subprocess.Popen(["tailscaled", "--statedir=/var/lib/tailscale"], close_fds=True)
    up = None
    serving = False
    successes = 0
    previous_check = 0.0
    next_up_at = 0.0
    up_backoff = 30.0
    window = ServingWindow()
    try:
        # A persisted node may resume automatically. Clear its advertised exit
        # state before considering this run healthy.
        wait_for_tailscaled(daemon)
        run("tailscale", "down", timeout=20)
        while RUNNING:
            beat()
            if daemon.poll() is not None:
                raise RuntimeErrorClosed("tailscaled exited")
            now = time.monotonic()
            # Serving without a running `tailscale up` has bounded grace.
            # Startup and recovery stay strict: every failure blocks.
            relaxed = serving and up is None
            reason = None
            if relaxed:
                reason = serving_tick(window)
            elif now - previous_check >= 5:
                previous_check = now
                try:
                    provider_probe()
                    window.provider_confirmed(now)
                    successes += 1
                except CHECK_ERRORS as exc:
                    reason = failure_reason(exc)
                beat()  # two 12 s attempts use much of the heartbeat budget
            if reason is not None:
                # Every withdrawal needs three fresh strict confirmations again.
                serving, successes = False, 0
                block_failed_provider(up, reason)
                up = None
            if successes >= 3 and up is None and not serving and now >= next_up_at:
                up = subprocess.Popen(tailscale_up_command(), close_fds=True)
                set_health("RECOVERING", "starting Tailscale")
            if up and up.poll() is not None:
                if up.returncode != 0:
                    set_health("BLOCKED", "Tailscale authentication or control is unavailable")
                    run("tailscale", "down")
                    next_up_at = time.monotonic() + up_backoff
                    up_backoff = min(up_backoff * 2, 300.0)
                else:
                    next_up_at = time.monotonic() + up_backoff
                up = None
            if not relaxed and (serving or successes >= 3):
                # Strict read: only the read is guarded, so a failing
                # `tailscale down` below escapes and stops the runtime.
                try:
                    ready = tailscale_ready()
                except CHECK_ERRORS:
                    ready = None
                beat()
                if ready:
                    serving = True
                    window.ready_confirmed(time.monotonic())  # grace runs from a good read's end
                    up_backoff = 30.0
                    set_health("READY", "protected egress verified")
                elif serving:
                    serving, successes = False, 0
                    withdraw_exit_node("Tailscale is not ready" if ready is False
                                       else "Tailscale health check failed")
            time.sleep(5)
    finally:
        set_health("BLOCKED", "stopping")
        stop_process(up)
        try:
            run("tailscale", "down", timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        stop_process(daemon)
    return 0


def entry():
    try:
        return main()
    except CHECK_ERRORS as exc:
        # --probe and --status run beside the live runtime and must not
        # overwrite its health record.
        if len(sys.argv) < 2 or sys.argv[1] not in ("--probe", "--status"):
            set_health("BLOCKED", type(exc).__name__)
        print(f"router stopped safely: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry())
