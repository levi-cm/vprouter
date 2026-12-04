import contextlib
import http.client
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


def first_after(at, outcome):
    """A scripted fault that returns outcome once, for the first call at or after at."""
    fired = []

    def fault(now):
        if now >= at and not fired:
            fired.append(now)
            return outcome
        return None
    return fault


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
                    URLError("secret"), URLError(TimeoutError()), TimeoutError(), ConnectionResetError(),
                    http.client.IncompleteRead(b"secret"), http.client.BadStatusLine("secret"),
                    http.client.RemoteDisconnected("secret")):
            with self.subTest(exc=repr(exc)):
                self.assertTrue(runtime.transient_provider_error(exc))
        for exc in (*(http_error(code) for code in (400, 401, 403, 404, 418)), cert_error(),
                    ssl.SSLCertVerificationError(1, "secret"), RuntimeErrorClosed("x"), ValueError("x"),
                    json.JSONDecodeError("x", "", 0), OSError("x"), PermissionError("x"),
                    subprocess.TimeoutExpired(["ip"], 10), subprocess.CalledProcessError(1, ["wg"])):
            with self.subTest(exc=repr(exc)):
                self.assertFalse(runtime.transient_provider_error(exc))

    def test_http_client_errors_are_reported_by_type_only(self):
        self.assertEqual(failure_reason(http.client.IncompleteRead(b"secret")), "IncompleteRead")
        self.assertIsInstance(http.client.IncompleteRead(b""), runtime.CHECK_ERRORS)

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
        self.assertEqual(window.ready_failed(124), 1)
        self.assertIsNone(window.ready_failed(125))

    def test_either_confirmation_expires_after_its_grace(self):
        window = runtime.ServingWindow()
        self.assertEqual(window.expired(0), "provider confirmation expired")
        window.provider_confirmed(100)
        self.assertEqual(window.expired(100), "Tailscale confirmation expired")
        window.ready_confirmed(130)
        self.assertIsNone(window.expired(154.9))
        self.assertEqual(window.expired(155), "Tailscale confirmation expired")
        window.ready_confirmed(155)
        self.assertIsNone(window.expired(159.9))
        self.assertEqual(window.expired(160), "provider confirmation expired")


class ServingCheck(unittest.TestCase):
    """serving_check() and serving_tick() on a fake clock with scripted results."""

    def setUp(self):
        self.clock = 1000.0
        self.window = runtime.ServingWindow()
        self.window.provider_confirmed(self.clock)
        self.window.ready_confirmed(self.clock)
        self.outcomes = []
        self.local_faults = []
        self.local_time = 0
        self.read_time = 0
        self.probes = self.local_checks = self.reads = 0
        self.beats = []
        self.logs = io.StringIO()
        for replacement in (
            patch.object(runtime.time, "monotonic", side_effect=lambda: self.clock),
            patch.object(runtime, "provider_request", side_effect=self.probe),
            patch.object(runtime, "provider_probe", side_effect=AssertionError("serving makes one attempt")),
            patch.object(runtime, "verify_local_integrity", side_effect=self.local),
            patch.object(runtime, "tailscale_ready", side_effect=self.read),
            patch.object(runtime, "set_health"),
            patch.object(runtime, "beat", side_effect=lambda: self.beats.append(self.clock)),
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
        self.clock += self.local_time
        fault = self.local_faults.pop(0) if self.local_faults else None
        if fault is not None:
            raise fault

    def read(self):
        self.reads += 1
        self.clock += self.read_time
        return True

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
        self.assertIsNone(self.tick(1050, http.client.IncompleteRead(b"secret")))
        self.assertEqual(self.tick(1060, http_error(503)), "HTTPError (HTTP 503)")
        self.assertEqual(self.probes, 4)
        logs = self.logs.getvalue()
        self.assertIn("HTTPError (HTTP 503); 30s grace left", logs)
        self.assertIn("URLError; 20s grace left", logs)
        self.assertIn("IncompleteRead; 10s grace left", logs)
        self.assertNotIn("secret", logs)

    def test_a_confirmation_renews_the_grace(self):
        self.assertIsNone(self.tick(1030, http_error(502)))
        self.assertIsNone(self.tick(1040, None))
        self.assertIsNone(self.tick(1070, ConnectionResetError()))
        self.assertIsNone(self.tick(1090, http_error(429)))
        self.assertEqual(self.tick(1100, http_error(429)), "HTTPError (HTTP 429)")

    def test_grace_is_measured_after_a_slow_failure(self):
        # The request starts inside the grace but its timeout ends outside it.
        self.assertEqual(self.tick(1051, (10, URLError("secret"))), "URLError")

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

    def test_expired_confirmation_blocks_before_any_check(self):
        self.clock = 1060
        self.assertEqual(runtime.serving_tick(self.window), "provider confirmation expired")
        self.assertEqual((self.local_checks, self.probes, self.reads), (0, 0, 0))

    def test_deadlines_are_rechecked_between_and_after_steps_with_a_beat_after_each(self):
        self.window.next_probe = 2000  # no provider request in these ticks
        self.window.ready_confirmed(1050)
        self.local_time = 1
        self.clock = 1059.5
        # The provider deadline passes during the local check: no Tailscale read.
        self.assertEqual(runtime.serving_tick(self.window), "provider confirmation expired")
        self.assertEqual((self.reads, self.beats), (0, [1060.5, 1060.5]))
        # It passes during a slow but good Tailscale read: blocked after the read.
        self.window.provider_confirmed(1000)
        self.window.next_probe, self.local_time, self.read_time = 2000, 0, 9.9
        self.clock, self.beats = 1055, []
        self.assertEqual(runtime.serving_tick(self.window), "provider confirmation expired")
        self.assertEqual((self.reads, self.beats), (1, [1055, 1064.9]))
        # A normal tick beats after each step.
        self.window.provider_confirmed(1060)
        self.clock, self.beats = 1065, []
        self.assertIsNone(runtime.serving_tick(self.window))
        self.assertEqual(self.beats, [1065, 1074.9])


class MainLoop(unittest.TestCase):
    """main() on a fake clock; only processes, checks and time are scripted."""

    def setUp(self):
        self.logs = io.StringIO()
        self.reset()
        self.addCleanup(setattr, runtime, "RUNNING", True)
        for replacement in (
            patch.object(runtime.sys, "argv", ["router_runtime.py"]),
            patch.object(runtime.signal, "signal"),
            patch.object(runtime.signal, "setitimer"),  # no real alarm under a fake clock
            patch.object(runtime, "Path"),
            patch.object(runtime, "beat"),
            patch.object(runtime, "set_health", side_effect=lambda *state: self.health.append((self.clock, *state))),
            patch.object(runtime, "verify_boot_interfaces"),
            patch.object(runtime, "interface_names", return_value={"lo", "wg0"}),
            patch.object(runtime, "verify_default_route"),
            patch.object(runtime, "wait_for_tailscaled"),
            patch.object(runtime, "run", side_effect=self.fake_run),
            patch.object(runtime.subprocess, "Popen", side_effect=self.popen),
            patch.object(runtime, "provider_probe", side_effect=self.fake_probe),
            patch.object(runtime, "provider_request", side_effect=self.fake_probe),
            patch.object(runtime, "verify_local_integrity", side_effect=lambda: self.local(self.clock)),
            patch.object(runtime, "tailscale_ready", side_effect=lambda: self.ready(self.clock)),
            patch.object(runtime.time, "monotonic", side_effect=lambda: self.clock),
            patch.object(runtime.time, "sleep", side_effect=self.sleep),
            contextlib.redirect_stderr(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def reset(self):
        self.clock = 1000.0
        self.stop_at = 1200
        self.health = []
        self.commands = []
        self.up_started = []
        self.up_exits = True
        self.probe = lambda now: None
        self.local = lambda now: None
        self.ready = lambda now: True
        self.down_fault = lambda now: None
        self.probe_times = []
        self.logs.seek(0)
        self.logs.truncate()

    def fake_run(self, *args, **_):
        self.commands.append((self.clock, args))
        if args == ("tailscale", "down") and self.down_fault(self.clock):
            raise self.down_fault(self.clock)
        return ""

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

    def ready_times(self):
        return [at for at, state, _ in self.health if state == "READY"]

    def test_not_serving_keeps_strict_5s_checks_and_three_successes(self):
        self.stop_at = 1035
        self.probe = raising(lambda: http_error(503), lambda now: now == 1010)
        self.run_main()
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1015, 1020, 1025])
        self.assertEqual(self.blocked()[1:], [(1010, "HTTPError (HTTP 503)")])
        self.assertEqual(self.up_started, [1025])
        self.assertEqual(self.ready_times(), [1025, 1030])

    def test_strict_checks_continue_while_tailscale_up_is_running(self):
        self.up_exits = False
        self.probe = raising(lambda: URLError("secret"), lambda now: now == 1025)
        self.stop_at = 1030
        self.run_main()
        self.assertEqual(self.up_started, [1010])
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1015, 1020, 1025])
        self.assertEqual(self.blocked()[-1], (1025, "URLError"))

    def test_serving_tolerates_transient_provider_failures_until_the_confirmation_expires(self):
        # Serving and confirmed at 1010; failing requests at 1040, 1050, 1060; at
        # 1070 the confirmation is 60 s old and blocks before any request.
        self.probe = raising(lambda: http_error(503), lambda now: now >= 1040)
        self.stop_at = 1080
        self.run_main()
        self.assertEqual(self.probe_times, [1000, 1005, 1010, 1040, 1050, 1060, 1075])
        self.assertEqual(self.blocked()[1:2], [(1070, "provider confirmation expired")])
        self.assertEqual(self.downs()[:2], [1000, 1070])
        self.assertEqual(self.ready_times(), list(range(1010, 1070, 5)))
        self.assertEqual(self.logs.getvalue().count("grace left"), 3)
        self.assertNotIn("secret", self.logs.getvalue())

    def test_http_client_errors_block_when_strict_and_get_grace_while_serving(self):
        self.probe = raising(lambda: http.client.IncompleteRead(b"secret"), lambda now: now in (1005, 1050))
        self.stop_at = 1060
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1005, "IncompleteRead")])
        self.assertEqual(self.up_started, [1020])
        self.assertIn("IncompleteRead; 30s grace left", self.logs.getvalue())
        self.assertNotIn("secret", self.logs.getvalue())

    def test_serving_local_failure_withdraws_immediately(self):
        self.local = raising(lambda: RuntimeErrorClosed("WireGuard handshake is stale"), lambda now: now == 1020)
        self.stop_at = 1025
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1020, "WireGuard handshake is stale")])
        self.assertEqual(self.downs()[:2], [1000, 1020])

    def test_a_stalled_tailscale_read_is_tolerated_once(self):
        def ready(now):
            if now >= 1015:
                self.clock += 10  # each read runs into its full timeout
                raise subprocess.TimeoutExpired(["tailscale"], 10, output="secret")
            return True
        self.ready = ready
        self.stop_at = 1045
        self.run_main()
        # The good read ended at 1010. The read failing at 1025 is 15 s later and
        # tolerated; the one failing at 1040 is 30 s later and withdraws.
        self.assertEqual(self.blocked()[1:], [(1040, "Tailscale health check failed")])
        self.assertIn("TimeoutExpired; 10s grace left", self.logs.getvalue())
        self.assertNotIn("secret", self.logs.getvalue())

    def test_quick_tailscale_errors_withdraw_once_the_last_good_read_is_25s_old(self):
        self.ready = raising(lambda: ValueError("secret"), lambda now: now >= 1015)
        self.stop_at = 1040
        self.run_main()
        self.assertEqual(self.blocked()[1:], [(1035, "Tailscale confirmation expired")])
        self.assertEqual(self.logs.getvalue().count("grace left"), 4)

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

    def test_a_failed_withdrawal_after_not_ready_stops_the_runtime(self):
        for up_running in (False, True):  # the serving and the strict read
            with self.subTest(up_running=up_running):
                self.reset()
                self.up_exits = not up_running
                self.ready = lambda now: now < 1015
                self.down_fault = lambda now: subprocess.TimeoutExpired(["tailscale"], 5) if now >= 1015 else None
                runtime.RUNNING = True
                with self.assertRaises(subprocess.TimeoutExpired):
                    runtime.main()
                self.assertEqual(self.ready_times(), [1010])
                self.assertEqual(self.health[-2:], [(1015, "BLOCKED", "Tailscale is not ready"),
                                                    (1015, "BLOCKED", "stopping")])
                self.assertNotIn("grace left", self.logs.getvalue())

    def test_every_withdrawal_needs_three_fresh_strict_confirmations(self):
        for cause, withdrawn in (
                ("tolerated 503, then Tailscale not ready", 1045),
                ("local integrity failure", 1045),
                ("Tailscale confirmation expired", 1065),
                ("provider confirmation expired", 1070)):
            with self.subTest(cause=cause):
                self.reset()
                self.stop_at = withdrawn + 20
                if cause.startswith("tolerated"):
                    self.probe = raising(lambda: http_error(503), lambda now: now == 1040)
                    self.ready = lambda now: now != 1045
                elif cause.startswith("local"):
                    self.local = raising(lambda: RuntimeErrorClosed("WireGuard handshake is stale"),
                                         lambda now: now == 1045)
                elif cause.startswith("Tailscale"):
                    self.ready = raising(lambda: ValueError("secret"), lambda now: 1045 <= now < 1070)
                else:
                    self.probe = raising(lambda: http_error(503), lambda now: 1040 <= now < 1070)
                self.run_main()
                self.assertEqual(self.blocked()[1][0], withdrawn)
                # One strict success after the withdrawal must not start `tailscale up`.
                self.assertEqual(self.up_started, [1010, withdrawn + 15])


STATUS = json.dumps({"BackendState": "Running", "Self": {"Online": True, "ExitNodeOption": True}})
PREFS = json.dumps({"AdvertiseRoutes": ["0.0.0.0/0", "::/0"], "NetfilterMode": 0})
WALL = 2_000_000_000


class ServingBounds(unittest.TestCase):
    """main() with the real checks. Only commands, HTTPS and time are faked, and
    every fake call advances the monotonic clock by a realistic duration."""

    CMD = 0.25  # one ip, wg or tailscale command on a loaded host
    LOCAL = 8 * CMD  # the local checks around one serving-phase request

    def setUp(self):
        self.addCleanup(setattr, runtime, "RUNNING", True)
        self.logs = io.StringIO()
        for replacement in (
            patch.object(runtime.sys, "argv", ["router_runtime.py"]),
            patch.object(runtime.signal, "signal"),
            patch.object(runtime.signal, "setitimer"),  # no real alarm under a fake clock
            patch.object(runtime, "Path"),
            patch.object(runtime, "beat", side_effect=lambda: self.heartbeats.append(self.clock)),
            patch.object(runtime, "set_health", side_effect=self.set_health),
            patch.object(runtime, "verify_boot_interfaces"),
            patch.object(runtime, "wait_for_tailscaled"),
            patch.object(runtime, "run", side_effect=self.fake_run),
            patch.object(runtime.urllib.request, "urlopen", side_effect=self.urlopen),
            patch.object(runtime.subprocess, "Popen", side_effect=self.popen),
            patch.object(runtime.time, "monotonic", side_effect=lambda: self.clock),
            patch.object(runtime.time, "time", side_effect=lambda: WALL + self.clock),
            patch.object(runtime.time, "sleep", side_effect=self.sleep),
            contextlib.redirect_stderr(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def simulate(self, provider=lambda now: None, status=lambda now: None, ts_time=CMD):
        """provider(now) -> None, "stall" or (seconds, exception); status(now) ->
        None, "stall", "garbage" or "prefs" (status reads, then the prefs read
        stalls). Stalls run into the caller's full timeout."""
        self.clock, self.provider, self.status, self.ts_time = 1000.0, provider, status, ts_time
        self.heartbeats, self.health, self.requests, self.reads, self.downs = [], [], [], [], []
        self.timeouts, self.ts_fault = [], None
        self.withdrawn, self.stop_at = None, 1400
        self.logs.seek(0)
        self.logs.truncate()
        runtime.RUNNING = True
        self.assertEqual(runtime.main(), 0)
        self.assertNotIn("secret", self.logs.getvalue())

    def set_health(self, state, reason):
        self.heartbeats.append(self.clock)
        self.health.append((self.clock, state, reason))
        if (state == "BLOCKED" and self.withdrawn is None and reason != "stopping"
                and any(item[1] == "READY" for item in self.health)):
            self.withdrawn = self.clock
            self.stop_at = self.clock + 35  # include strict double-timeout probes

    def fake_run(self, *args, timeout=10):
        output, fault = "", None
        if args[:2] == ("tailscale", "down"):
            self.downs.append(self.clock)
            duration = 4.9  # slow, within its 5 s timeout
        elif args[:2] == ("tailscale", "status"):
            fault = self.ts_fault = self.status(self.clock)
            duration = timeout if fault == "stall" else self.ts_time
            output = "garbage" if fault == "garbage" else STATUS
        elif args[:2] == ("tailscale", "debug"):
            duration = timeout if self.ts_fault == "prefs" else self.ts_time
            output = PREFS
        else:
            duration = self.CMD
            output = {("ip", "-j", "link", "show"): json.dumps([{"ifname": "lo"}, {"ifname": "wg0"}]),
                      ("ip", "-j", "-4", "route", "show", "default"): json.dumps([{"dev": "wg0"}]),
                      ("ip", "-j", "-6", "route", "show", "default"): "[]",
                      ("wg", "show", "wg0", "latest-handshakes"): f"peer\t{WALL + int(self.clock) - 5}\n",
                      ("nft", "-f", runtime.POLICY): ""}[args]
        if duration >= timeout:
            self.clock += timeout
            raise subprocess.TimeoutExpired(list(args), timeout, output="secret")
        self.clock += duration
        if args[:2] == ("tailscale", "debug"):
            self.reads.append(self.clock)  # a complete good read ends here
        return output

    def urlopen(self, url, timeout):
        start, fault = self.clock, self.provider(self.clock)
        self.requests.append((start, fault is None))
        self.timeouts.append(timeout)
        if fault == "stall":
            self.clock += timeout
            raise TimeoutError("secret")
        duration, error = fault or (0.5, None)
        self.clock += duration
        if error is not None:
            raise error
        return io.BytesIO(b'{"mullvad_exit_ip": true}')

    def popen(self, args, **_):
        proc = MagicMock()
        proc.poll.return_value = 0 if args[0] == "tailscale" else None
        proc.returncode = 0
        return proc

    def sleep(self, seconds):
        self.clock += seconds
        if self.clock >= self.stop_at:
            runtime.RUNNING = False

    def withdrawal_end(self):
        return min(at for at in self.downs if at >= self.withdrawn) + 4.9

    def max_gap(self, start, end):
        beats = [at for at in self.heartbeats if start <= at <= end]
        return max(b - a for a, b in zip(beats, beats[1:]))

    def check_heartbeats(self):
        # The host treats a heartbeat older than 45 s as a stalled runtime.
        serving = next(at for at, state, _ in self.health if state == "READY")
        self.assertLessEqual(self.max_gap(serving, self.withdrawn), runtime.PROVIDER_TIMEOUT + self.LOCAL)
        self.assertLess(self.max_gap(1000, self.clock), 30)

    def test_provider_outage_withdraws_within_the_documented_bound(self):
        bound = runtime.PROVIDER_GRACE + runtime.PROVIDER_TIMEOUT + 5 + self.LOCAL
        worst = 0
        for ts_time in (self.CMD, 1.6, 3.2, 4.9):
            for mode in ("stall", (0.5, http_error(503)), (9.9, http_error(503))):
                for onset in (1100, 1113, 1127):
                    with self.subTest(ts_time=ts_time, mode=str(mode), onset=onset):
                        self.simulate(provider=lambda now: mode if now >= onset else None, ts_time=ts_time)
                        confirmed = max(start for start, good in self.requests if good and start < self.withdrawn)
                        taken = self.withdrawal_end() - confirmed
                        self.assertLessEqual(taken, bound)
                        worst = max(worst, taken)
                        self.check_heartbeats()
        self.assertGreater(worst, bound - 3)  # the sweep reaches the worst case

    def test_tailscale_outage_withdraws_within_the_documented_bound(self):
        bound = runtime.TAILSCALE_GRACE + runtime.TAILSCALE_TIMEOUT + 5 + self.LOCAL
        worst = 0
        for ts_time in (self.CMD, 2.6, 4.9):
            # "prefs": the second read must use what is left of the shared 10 s.
            for mode in ("stall", "garbage", "prefs"):
                for provider_stalls in (False, True):
                    for onset in (1100, 1113, 1127):
                        with self.subTest(ts_time=ts_time, mode=mode, provider_stalls=provider_stalls, onset=onset):
                            self.simulate(status=lambda now: mode if now >= onset else None, ts_time=ts_time,
                                          provider=lambda now: "stall" if provider_stalls and now >= onset else None)
                            last_read = max(at for at in self.reads if at < self.withdrawn)
                            taken = self.withdrawal_end() - last_read
                            self.assertLessEqual(taken, bound)
                            worst = max(worst, taken)
                            self.check_heartbeats()
        self.assertGreater(worst, bound - 3)

    def test_strict_phase_keeps_the_heartbeat_fresh_through_double_timeouts(self):
        # Before the first READY every probe is strict: two 12 s attempts.
        self.simulate(provider=lambda now: "stall" if now < 1100 else None, ts_time=4.9)
        first_ready = next(at for at, state, _ in self.health if state == "READY")
        self.assertGreater(first_ready, 1100)
        self.assertIsNone(self.withdrawn)
        strict = [t for (start, _), t in zip(self.requests, self.timeouts) if start < first_ready]
        self.assertGreater(len(strict), 6)
        self.assertEqual(set(strict), {runtime.PROBE_TIMEOUT})
        # Both attempts, the 1 s pause, and 11 ip/wg commands around them.
        self.assertLessEqual(self.max_gap(1000, first_ready), 2 * runtime.PROBE_TIMEOUT + 1 + 11 * self.CMD + 1e-6)
        self.assertLess(self.max_gap(1000, self.clock), 30)

    def test_serving_grace_runs_from_the_last_strict_confirmation(self):
        # The provider dies the moment the node first goes READY, so the only
        # confirmations are the strict startup probes. Grace must neither be
        # skipped (no anchor) nor run longer than the documented bound.
        bound = runtime.PROVIDER_GRACE + runtime.PROVIDER_TIMEOUT + 5 + self.LOCAL
        for ts_time in (self.CMD, 4.9):
            with self.subTest(ts_time=ts_time):
                ready = lambda: any(state == "READY" for _, state, _ in self.health)
                self.simulate(provider=lambda now: "stall" if ready() else None, ts_time=ts_time)
                first_ready = next(at for at, state, _ in self.health if state == "READY")
                confirmed = max(start for start, good in self.requests if good and start < self.withdrawn)
                self.assertLess(confirmed, first_ready)
                self.assertGreaterEqual(self.withdrawn - confirmed, runtime.PROVIDER_GRACE - self.LOCAL)
                self.assertLessEqual(self.withdrawal_end() - confirmed, bound)
                self.check_heartbeats()

    def test_a_single_stalled_request_and_status_read_are_tolerated(self):
        self.simulate(provider=first_after(1100, "stall"), status=first_after(1180, "stall"))
        self.assertIsNone(self.withdrawn)
        logs = self.logs.getvalue()
        self.assertIn("provider check failed while serving: TimeoutError", logs)
        self.assertIn("Tailscale health check failed while serving: TimeoutExpired", logs)
        self.assertLessEqual(self.max_gap(1000, self.clock), runtime.PROVIDER_TIMEOUT + self.LOCAL)


if __name__ == "__main__":
    unittest.main()
