import contextlib
import io
import json
import ssl
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock
from urllib.error import HTTPError, URLError

import router_runtime as runtime
from router_runtime import (beat, block_failed_provider, failure_reason, provider_probe, set_health, tailscale_ready,
                            verify_boot_interfaces, verify_interfaces, verify_egress_response,
                            withdraw_exit_node, RuntimeErrorClosed)


def http_error(code):
    return HTTPError("https://secret.invalid/", code, "secret", {}, None)


def cert_error():
    return URLError(ssl.SSLCertVerificationError(1, "secret certificate detail"))


def raising(exc_factory, when):
    """A scripted check that raises exc_factory() while when(now) holds."""
    def check(now):
        if when(now):
            raise exc_factory()
        return True
    return check


class RuntimePreflight(unittest.TestCase):
    def test_failure_reason_preserves_check_detail_without_external_error_data(self):
        self.assertEqual(failure_reason(RuntimeErrorClosed("WireGuard handshake is stale")),
                         "WireGuard handshake is stale")
        self.assertEqual(failure_reason(OSError("sensitive external error")), "OSError")

    def test_provider_probe_allows_wireguard_renewal_window(self):
        for age in (0, 119, 120, 121, 165, 179):
            with self.subTest(age=age):
                self.assertEqual(self.probe_at_age(age), {"mullvad_exit_ip": True})

    def test_provider_probe_rejects_expired_or_invalid_handshakes(self):
        for age in (180, 181, 2000000000, -1):
            with self.subTest(age=age), self.assertRaises(RuntimeErrorClosed):
                self.probe_at_age(age)

    def probe_at_age(self, age):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"mullvad_exit_ip": true}'
        with patch("router_runtime.interface_names", return_value={"lo", "wg0"}), \
                patch("router_runtime.verify_default_route"), \
                patch("router_runtime.urllib.request.urlopen", return_value=response), \
                patch("router_runtime.time.time", return_value=2000000000), \
                patch("router_runtime.run", return_value=f"peer\t{2000000000-age}\n"):
            return provider_probe()

    def test_exit_node_approval_required_for_ready_and_revocation_blocks(self):
        prefs = {"AdvertiseRoutes": ["0.0.0.0/0", "::/0"], "NetfilterMode": 0}
        for approval, ready in ((None, False), (False, False), (True, True)):
            status = {"BackendState": "Running", "Self": {"Online": True}}
            if approval is not None:
                status["Self"]["ExitNodeOption"] = approval
            with self.subTest(approval=approval), patch(
                "router_runtime.run", side_effect=[json.dumps(status), json.dumps(prefs)] if approval is True else [json.dumps(status)]
            ):
                self.assertIs(tailscale_ready(), ready)
        with patch("router_runtime.run", return_value=json.dumps({"BackendState": "Running", "Self": "bad"})):
            self.assertFalse(tailscale_ready())

    def test_heartbeat_updates_atomically_without_changing_blocked_state(self):
        with tempfile.TemporaryDirectory() as temp, patch("router_runtime.HEALTH", Path(temp) / "health.json"):
            set_health("BLOCKED", "awaiting approval")
            with patch("router_runtime.time.time", return_value=2000000000):
                beat()
            data = json.loads((Path(temp) / "health.json").read_text())
            self.assertEqual(data["state"], "BLOCKED")
            self.assertEqual(data["heartbeat"], 2000000000)
            self.assertFalse((Path(temp) / "health.tmp").exists())

    def test_provider_failure_withdraws_even_without_active_up_process(self):
        with patch("router_runtime.stop_process") as stop, patch("router_runtime.withdraw_exit_node") as down:
            block_failed_provider(None, "RuntimeErrorClosed")
        stop.assert_called_once_with(None)
        down.assert_called_once_with("RuntimeErrorClosed")

    def test_control_failure_withdraws_exit_advertisement(self):
        with patch("router_runtime.set_health") as health, patch("router_runtime.run") as run:
            withdraw_exit_node("Tailscale health check failed")
        health.assert_called_once_with("BLOCKED", "Tailscale health check failed")
        run.assert_called_once_with("tailscale", "down", timeout=5)

    def test_boot_waits_with_loopback_only_and_rejects_ordinary_uplink(self):
        verify_boot_interfaces({"lo"})
        with self.assertRaises(RuntimeErrorClosed):
            verify_boot_interfaces({"lo", "eth0"})

    def test_ordinary_interface_causes_closed_failure(self):
        with self.assertRaises(RuntimeErrorClosed):
            verify_interfaces({"lo", "wg0", "eth0"})
        with self.assertRaises(RuntimeErrorClosed):
            verify_interfaces({"lo", "tailscale0", "wg0", "veth2"})

    def test_expected_interfaces_are_accepted(self):
        verify_interfaces({"lo", "wg0"})
        verify_interfaces({"lo", "wg0", "tailscale0"})

    def test_egress_must_be_confirmed_by_provider(self):
        verify_egress_response({"mullvad_exit_ip": True})
        for response in ({"mullvad_exit_ip": False}, {}, {"mullvad_exit_ip": "true"}):
            with self.assertRaises(RuntimeErrorClosed):
                verify_egress_response(response)


class ServingPolicy(unittest.TestCase):
    def test_only_lost_contact_with_the_provider_check_is_transient(self):
        for exc in (*(http_error(code) for code in (408, 429, 500, 502, 503, 599)),
                    URLError("secret"), URLError(TimeoutError()), TimeoutError(), ConnectionResetError()):
            with self.subTest(exc=repr(exc)):
                self.assertTrue(runtime.transient_provider_error(exc))
        for exc in (*(http_error(code) for code in (400, 401, 403, 404, 418)), cert_error(),
                    ssl.SSLCertVerificationError(1, "secret"), RuntimeErrorClosed("x"), ValueError("x"),
                    json.JSONDecodeError("x", "", 0), OSError("x"), PermissionError("x"),
                    subprocess.TimeoutExpired(["ip"], 10), subprocess.CalledProcessError(1, ["wg"])):
            with self.subTest(exc=repr(exc)):
                self.assertFalse(runtime.transient_provider_error(exc))

    def test_probe_cadence_is_30s_after_success_and_10s_after_transient_failure(self):
        window = runtime.ServingWindow()
        self.assertTrue(window.provider_due(0))
        window.provider_confirmed(100)
        self.assertFalse(window.provider_due(129.9))
        self.assertTrue(window.provider_due(130))
        self.assertEqual(window.provider_failed(True, 131), 29)
        self.assertFalse(window.provider_due(140.9))
        self.assertTrue(window.provider_due(141))

    def test_grace_is_bounded_by_the_last_positive_result_not_failure_counts(self):
        window = runtime.ServingWindow()
        self.assertIsNone(window.provider_failed(True, 0))
        self.assertIsNone(window.ready_failed(0))
        window.provider_confirmed(100)
        window.ready_confirmed(100)
        self.assertEqual(window.provider_failed(True, 159), 1)
        self.assertIsNone(window.provider_failed(True, 160))
        self.assertIsNone(window.provider_failed(False, 101))
        self.assertEqual(window.ready_failed(114), 1)
        self.assertIsNone(window.ready_failed(115))


class ServingCheck(unittest.TestCase):
    """serving_check() on a fake clock with scripted local and provider results."""

    def setUp(self):
        self.clock = 1000.0
        self.window = runtime.ServingWindow()
        self.window.provider_confirmed(self.clock)
        self.outcomes = []
        self.local_faults = []
        self.probes = self.local_checks = 0
        self.logs = io.StringIO()
        for replacement in (
            patch.object(runtime.time, "monotonic", side_effect=lambda: self.clock),
            patch.object(runtime, "provider_probe", side_effect=self.probe),
            patch.object(runtime, "verify_local_integrity", side_effect=self.local),
            contextlib.redirect_stderr(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def probe(self):
        self.probes += 1
        duration, outcome = self.outcomes.pop(0)
        self.clock += duration
        if outcome is not None:
            raise outcome

    def local(self):
        self.local_checks += 1
        fault = self.local_faults.pop(0) if self.local_faults else None
        if fault is not None:
            raise fault

    def tick(self, at, *outcomes):
        self.clock = at
        self.outcomes = [item if isinstance(item, tuple) else (0, item) for item in outcomes]
        return runtime.serving_check(self.window)

    def test_local_integrity_runs_every_tick_and_provider_only_when_due(self):
        for at in (1005, 1010, 1025):
            self.assertIsNone(self.tick(at))
        self.assertEqual((self.local_checks, self.probes), (3, 0))
        self.assertIsNone(self.tick(1030, None))
        self.assertEqual(self.probes, 1)
        self.assertIsNone(self.tick(1059))
        self.assertIsNone(self.tick(1060, None))
        self.assertEqual(self.probes, 2)

    def test_transient_failure_is_tolerated_within_grace_and_blocks_after(self):
        self.assertIsNone(self.tick(1030, http_error(503)))
        self.assertIsNone(self.tick(1035))
        self.assertEqual(self.probes, 1)
        self.assertIsNone(self.tick(1040, URLError("secret")))
        self.assertIsNone(self.tick(1050, TimeoutError("secret")))
        self.assertEqual(self.tick(1060, http_error(503)), "HTTPError (HTTP 503)")
        self.assertEqual(self.probes, 4)
        logs = self.logs.getvalue()
        self.assertIn("HTTPError (HTTP 503); 30s grace left", logs)
        self.assertIn("URLError; 20s grace left", logs)
        self.assertIn("TimeoutError; 10s grace left", logs)
        self.assertNotIn("secret", logs)

    def test_a_confirmation_renews_the_grace(self):
        self.assertIsNone(self.tick(1030, http_error(502)))
        self.assertIsNone(self.tick(1040, None))
        self.assertIsNone(self.tick(1070, ConnectionResetError()))
        self.assertIsNone(self.tick(1090, http_error(429)))
        self.assertEqual(self.tick(1100, http_error(429)), "HTTPError (HTTP 429)")

    def test_grace_is_measured_after_a_slow_failure(self):
        # Two 12 s timeouts plus the retry pause end outside the window.
        self.assertEqual(self.tick(1036, (25, URLError("secret"))), "URLError")

    def test_wrong_or_refused_answers_block_immediately_within_grace(self):
        for outcome, reason in (
                (RuntimeErrorClosed("VPN provider did not confirm protected egress"),
                 "VPN provider did not confirm protected egress"),
                (json.JSONDecodeError("secret", "", 0), "JSONDecodeError"),
                (http_error(403), "HTTPError (HTTP 403)"),
                (cert_error(), "URLError"),
                (PermissionError("secret"), "PermissionError"),
                (subprocess.TimeoutExpired(["ip"], 10, output="secret"), "TimeoutExpired")):
            with self.subTest(reason=reason):
                self.window.provider_confirmed(1000)
                checks = self.local_checks
                self.assertEqual(self.tick(1030, outcome), reason)
                # A definitive failure does not wait for another local check.
                self.assertEqual(self.local_checks - checks, 1)

    def test_local_integrity_failure_blocks_immediately(self):
        self.local_faults = [RuntimeErrorClosed("WireGuard handshake is stale")]
        self.assertEqual(self.tick(1005), "WireGuard handshake is stale")
        self.assertEqual(self.probes, 0)
        self.local_faults = [subprocess.TimeoutExpired(["ip"], 10, output="secret")]
        self.assertEqual(self.tick(1010), "TimeoutExpired")

    def test_transient_failure_requires_local_integrity_right_then(self):
        self.local_faults = [None, RuntimeErrorClosed("default route is not exclusively WireGuard")]
        self.assertEqual(self.tick(1030, http_error(503)), "default route is not exclusively WireGuard")
        self.assertEqual(self.local_checks, 2)


class MainLoop(unittest.TestCase):
    """main() on a fake clock; only processes, checks and time are scripted."""

    def setUp(self):
        self.clock = 1000.0
        self.stop_at = 1200
        self.health = []
        self.commands = []
        self.up_started = []
        self.up_exits = True
        self.probe = lambda now: None
        self.local = lambda now: None
        self.ready = lambda now: True
        self.probe_times = []
        self.logs = io.StringIO()
        self.addCleanup(setattr, runtime, "RUNNING", True)
        for replacement in (
            patch.object(runtime.sys, "argv", ["router_runtime.py"]),
            patch.object(runtime.signal, "signal"),
            patch.object(runtime, "Path"),
            patch.object(runtime, "beat"),
            patch.object(runtime, "set_health", side_effect=lambda *state: self.health.append((self.clock, *state))),
            patch.object(runtime, "verify_boot_interfaces"),
            patch.object(runtime, "interface_names", return_value={"lo", "wg0"}),
            patch.object(runtime, "verify_default_route"),
            patch.object(runtime, "wait_for_tailscaled"),
            patch.object(runtime, "run", side_effect=lambda *args, **_: self.commands.append((self.clock, args)) or ""),
            patch.object(runtime.subprocess, "Popen", side_effect=self.popen),
            patch.object(runtime, "provider_probe", side_effect=self.fake_probe),
            patch.object(runtime, "verify_local_integrity", side_effect=lambda: self.local(self.clock)),
            patch.object(runtime, "tailscale_ready", side_effect=lambda: self.ready(self.clock)),
            patch.object(runtime.time, "monotonic", side_effect=lambda: self.clock),
            patch.object(runtime.time, "sleep", side_effect=self.sleep),
            contextlib.redirect_stderr(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def popen(self, args, **_):
        proc = MagicMock()
        if args[0] == "tailscale":
            self.up_started.append(self.clock)
            proc.poll.side_effect = lambda: 0 if self.up_exits else None
            proc.returncode = 0
        else:
            proc.poll.return_value = None
        return proc

    def fake_probe(self):
        self.probe_times.append(self.clock)
        return self.probe(self.clock)

    def sleep(self, seconds):
        self.clock += seconds
        if self.clock >= self.stop_at:
            runtime.RUNNING = False

    def run_main(self):
        runtime.RUNNING = True
        self.assertEqual(runtime.main(), 0)

    def downs(self):
        return [at for at, args in self.commands if args == ("tailscale", "down")]

    def blocked(self):
        return [(at, reason) for at, state, reason in self.health if state == "BLOCKED" and reason != "stopping"]

    def test_not_serving_keeps_strict_5s_checks_and_three_successes(self):
        self.stop_at = 1035
        self.probe = raising(lambda: http_error(503), lambda now: now == 1010)
        self.run_main()
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1015, 1020, 1025])
        self.assertEqual(self.blocked()[1:], [(1010, "HTTPError (HTTP 503)")])
        self.assertEqual(self.up_started, [1025])
        self.assertEqual([at for at, state, _ in self.health if state == "READY"], [1025, 1030])

    def test_strict_checks_continue_while_tailscale_up_is_running(self):
        self.up_exits = False
        self.probe = raising(lambda: URLError("secret"), lambda now: now == 1025)
        self.stop_at = 1030
        self.run_main()
        self.assertEqual(self.up_started, [1010])
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1015, 1020, 1025])
        self.assertEqual(self.blocked()[-1], (1025, "URLError"))

    def test_serving_tolerates_transient_provider_failure_then_withdraws_at_grace(self):
        # Serving from 1010; last confirmation 1010; probes at 1040, 1050, 1060, 1070.
        self.probe = raising(lambda: http_error(503), lambda now: now >= 1040)
        self.stop_at = 1080
        self.run_main()
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1040, 1050, 1060, 1070, 1075])
        self.assertEqual(self.blocked()[1:2], [(1070, "HTTPError (HTTP 503)")])
        self.assertEqual(self.downs()[:2], [1000, 1070])
        ready = [at for at, state, _ in self.health if state == "READY"]
        self.assertEqual(ready, list(range(1010, 1070, 5)))
        self.assertEqual(self.logs.getvalue().count("grace left"), 3)
        self.assertNotIn("secret", self.logs.getvalue())

    def test_serving_local_failure_withdraws_immediately(self):
        self.local = raising(lambda: RuntimeErrorClosed("WireGuard handshake is stale"), lambda now: now == 1020)
        self.stop_at = 1025
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1020, "WireGuard handshake is stale")])
        self.assertEqual(self.downs()[:2], [1000, 1020])

    def test_tailscale_status_errors_are_tolerated_for_less_than_15s(self):
        def ready(now):
            if now >= 1015:
                self.clock += 10 if now == 1015 else 0  # one full status timeout
                raise subprocess.TimeoutExpired(["tailscale"], 10, output="secret")
            return True
        self.ready = ready
        self.stop_at = 1040
        self.run_main()
        # Read at 1015 started 5 s after the good one; the next starts at 1030.
        self.assertEqual(self.blocked()[1:], [(1030, "Tailscale health check failed")])
        self.assertIn("TimeoutExpired; 10s grace left", self.logs.getvalue())
        self.assertNotIn("secret", self.logs.getvalue())

    def test_quick_tailscale_status_errors_withdraw_15s_after_the_last_good_read(self):
        self.ready = raising(lambda: ValueError("secret"), lambda now: now >= 1015)
        self.stop_at = 1035
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1025, "Tailscale health check failed")])
        self.assertEqual(self.logs.getvalue().count("grace left"), 2)

    def test_tailscale_status_errors_get_no_grace_while_tailscale_up_is_running(self):
        self.up_exits = False
        self.ready = raising(lambda: ValueError("secret"), lambda now: now >= 1015)
        self.stop_at = 1020
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1015, "Tailscale health check failed")])

    def test_tailscale_not_ready_still_withdraws_immediately(self):
        self.ready = lambda now: now < 1015
        self.stop_at = 1020
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1015, "Tailscale is not ready")])
        self.assertIn((1015, ("tailscale", "down")), self.commands)


if __name__ == "__main__":
    unittest.main()
