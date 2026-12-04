import contextlib
import http.client
import io
import json
import os
import signal
import socket
import threading
import time
import unittest
import urllib.request
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import router_runtime as runtime


class Truncated(io.BytesIO):
    """A response whose body breaks off mid-read."""

    def read(self, *_):
        raise http.client.IncompleteRead(b"secret")


class ProviderProbe(unittest.TestCase):
    def setUp(self):
        self.responses = [b'{"mullvad_exit_ip": true}']
        self.requests = 0
        self.timeouts = []
        self.interfaces = ["lo", "wg0", "tailscale0"]
        self.route = [{"dev": "wg0"}]
        self.handshake = 1999999990
        self.logs = io.StringIO()
        # Only external commands, HTTPS, and the clock are replaced. The
        # provider, interface, route, and handshake validation remain real.
        for replacement in (
            patch.object(runtime, "run", side_effect=self.run_command),
            patch.object(runtime.urllib.request, "urlopen", side_effect=self.request),
            patch.object(runtime.time, "time", return_value=2000000000),
            patch.object(runtime.time, "sleep"),
            contextlib.redirect_stderr(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def run_command(self, *args, **kwargs):
        if args == ("ip", "-j", "link", "show"):
            return json.dumps([{"ifname": name} for name in self.interfaces])
        if args == ("ip", "-j", "-4", "route", "show", "default"):
            return json.dumps(self.route)
        if args == ("ip", "-j", "-6", "route", "show", "default"):
            return "[]"
        if args == ("wg", "show", "wg0", "latest-handshakes"):
            return f"public-key\t{self.handshake}\n"
        raise AssertionError(args)

    def request(self, url, timeout):
        self.assertEqual(url, "https://am.i.mullvad.net/json")
        self.assertLessEqual(timeout, 12)
        self.requests += 1
        self.timeouts.append(timeout)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response if isinstance(response, io.BytesIO) else io.BytesIO(response)

    def test_transient_http_error_recovers_with_provider_confirmation(self):
        for code in (408, 429, 500, 502, 503, 504):
            with self.subTest(code=code):
                self.responses = [HTTPError("https://secret.invalid/", code, "secret", {}, None),
                                  b'{"mullvad_exit_ip": true}']
                runtime.provider_probe()
                self.assertEqual(self.responses, [])
        self.assertNotIn("secret", self.logs.getvalue())
        self.assertIn("HTTP 429", self.logs.getvalue())

    def test_collector_probe_returns_provider_data_after_transient_failure(self):
        data = {"mullvad_exit_ip": True, "ip": "192.0.2.10",
                "mullvad_exit_ip_hostname": "test-relay"}
        self.responses = [HTTPError("https://secret.invalid/", 503, "secret", {}, None),
                          json.dumps(data).encode()]
        with patch.object(runtime, "tailscale_ready", return_value=True):
            result = runtime.collector_probe()
        self.assertEqual(result["public_exit"], data["ip"])
        self.assertEqual(result["relay"], data["mullvad_exit_ip_hostname"])
        self.assertEqual(self.requests, 2)

    def test_transient_transport_error_recovers_once(self):
        for error in (URLError("secret"), TimeoutError("secret"), ConnectionResetError("secret")):
            with self.subTest(error=type(error).__name__):
                self.responses = [error, b'{"mullvad_exit_ip": true}']
                runtime.provider_probe()
                self.assertEqual(self.responses, [])

    def test_http_client_errors_are_retried_once_like_transport_errors(self):
        for error in (http.client.IncompleteRead(b"secret"), http.client.BadStatusLine("secret"),
                      http.client.RemoteDisconnected("secret"), Truncated()):
            with self.subTest(error=type(error).__name__):
                self.logs.seek(0)
                self.logs.truncate()
                self.responses = [error, b'{"mullvad_exit_ip": true}']
                runtime.provider_probe()
                self.assertEqual(self.responses, [])
                logs = self.logs.getvalue()
                self.assertIn("transient failure: ", logs)
                self.assertNotIn("secret", logs)
        self.assertIn("transient failure: IncompleteRead; retrying once", logs)

    def test_repeated_http_client_error_fails_closed_after_two_requests(self):
        self.responses = [http.client.IncompleteRead(b"secret"), Truncated(), b'{"mullvad_exit_ip": true}']
        with self.assertRaises(http.client.IncompleteRead) as caught:
            runtime.provider_probe()
        self.assertEqual(self.requests, 2)
        self.assertEqual(runtime.failure_reason(caught.exception), "IncompleteRead")

    def test_serving_request_is_a_single_10s_attempt(self):
        for error in (URLError("secret"), TimeoutError("secret"), http.client.IncompleteRead(b"secret"),
                      Truncated(), HTTPError("https://secret.invalid/", 503, "secret", {}, None)):
            with self.subTest(error=type(error).__name__):
                self.requests, self.timeouts = 0, []
                self.responses = [error, b'{"mullvad_exit_ip": true}']
                with self.assertRaises(type(error) if not isinstance(error, Truncated)
                                       else http.client.IncompleteRead):
                    runtime.provider_request()
                self.assertEqual((self.requests, self.timeouts), (1, [10]))
        self.responses = [b'{"mullvad_exit_ip": true}']
        self.assertEqual(runtime.provider_request(), {"mullvad_exit_ip": True})
        self.assertEqual(self.logs.getvalue(), "")

    def test_serving_request_still_requires_confirmation_and_fresh_handshake(self):
        self.responses = [b'{"mullvad_exit_ip": false}']
        with self.assertRaises(runtime.RuntimeErrorClosed):
            runtime.provider_request()
        self.handshake = 1999999800
        self.responses = [b'{"mullvad_exit_ip": true}']
        with self.assertRaisesRegex(runtime.RuntimeErrorClosed, "handshake"):
            runtime.provider_request()

    def test_repeated_failure_still_fails_closed_after_two_requests(self):
        self.responses = [HTTPError("https://secret.invalid/", 503, "secret", {}, None),
                          URLError("secret"), b'{"mullvad_exit_ip": true}']
        with self.assertRaises(URLError):
            runtime.provider_probe()
        self.assertEqual(self.requests, 2)
        self.assertEqual(len(self.responses), 1)

    def test_permanent_http_error_is_not_retried(self):
        for code in (400, 401, 403, 404):
            with self.subTest(code=code):
                self.responses = [HTTPError("https://secret.invalid/", code, "secret", {}, None),
                                  b'{"mullvad_exit_ip": true}']
                with self.assertRaises(HTTPError):
                    runtime.provider_probe()
                self.assertEqual(len(self.responses), 1)

    def test_negative_or_malformed_provider_confirmation_is_not_retried(self):
        for body in (b'{"mullvad_exit_ip": false}', b'{}', b'[]', b'invalid json'):
            with self.subTest(body=body):
                self.responses = [body, b'{"mullvad_exit_ip": true}']
                with self.assertRaises((runtime.RuntimeErrorClosed, ValueError)):
                    runtime.provider_probe()
                self.assertEqual(len(self.responses), 1)

    def test_stale_handshake_prevents_retry(self):
        self.handshake = 1999999800
        self.responses = [URLError("temporary"), b'{"mullvad_exit_ip": true}']
        with self.assertRaisesRegex(runtime.RuntimeErrorClosed, "handshake"):
            runtime.provider_probe()
        self.assertEqual(self.requests, 1)

    def test_route_or_interface_drift_during_retry_fails_closed(self):
        for fault in ("route", "interface", "handshake"):
            with self.subTest(fault=fault):
                self.route = [{"dev": "wg0"}]
                self.interfaces = ["lo", "wg0", "tailscale0"]
                self.handshake = 1999999990
                before = self.requests
                def drift(_delay):
                    if fault == "route":
                        self.route = [{"dev": "eth0"}]
                    elif fault == "interface":
                        self.interfaces.append("eth0")
                    else:
                        self.handshake = 1999999800
                self.responses = [URLError("temporary"), b'{"mullvad_exit_ip": true}']
                with patch.object(runtime.time, "sleep", side_effect=drift):
                    with self.assertRaises(runtime.RuntimeErrorClosed):
                        runtime.provider_probe()
                self.assertEqual(self.requests - before, 1)

    def test_retry_cannot_override_negative_provider_confirmation(self):
        self.responses = [URLError("temporary"), b'{"mullvad_exit_ip": false}']
        with self.assertRaises(runtime.RuntimeErrorClosed):
            runtime.provider_probe()
        self.assertEqual(self.requests, 2)

    def test_handshake_accepts_normal_rekey_window_but_rejects_expiry(self):
        for age, accepted in ((0, True), (119, True), (179, True), (180, False), (-1, False)):
            with self.subTest(age=age):
                self.handshake = 2000000000 - age
                self.responses = [b'{"mullvad_exit_ip": true}']
                if accepted:
                    runtime.provider_probe()
                else:
                    with self.assertRaises(runtime.RuntimeErrorClosed):
                        runtime.provider_probe()

    def test_success_response_still_requires_fresh_handshake(self):
        self.handshake = 1999999800
        with self.assertRaisesRegex(runtime.RuntimeErrorClosed, "handshake"):
            runtime.provider_probe()

    def test_each_strict_attempt_has_its_own_wall_clock_limit(self):
        limits = []

        @contextlib.contextmanager
        def record(seconds):
            limits.append(seconds)
            yield

        self.responses = [URLError("secret"), b'{"mullvad_exit_ip": true}']
        with patch.object(runtime, "provider_limit", record):
            runtime.provider_probe()
        self.assertEqual(limits, [runtime.PROBE_TIMEOUT] * 2)
        self.assertEqual(self.timeouts, [runtime.PROBE_TIMEOUT] * 2)

    def test_http_failure_reason_includes_status_without_url(self):
        error = HTTPError("https://secret.invalid/", 429, "secret", {}, None)
        self.assertEqual(runtime.failure_reason(error), "HTTPError (HTTP 429)")



class ProviderWallClock(unittest.TestCase):
    """The real request path against a local server that never finishes.

    urllib's own timeout restarts on every socket operation, so it is set far
    above the wall-clock limit here: only the limit can end these requests."""

    LIMIT = 0.5
    SOCKET_TIMEOUT = 5

    def setUp(self):
        real = urllib.request.urlopen
        for replacement in (
            patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}),
            patch.object(runtime, "PROVIDER_TIMEOUT", self.LIMIT),
            patch.object(runtime.urllib.request, "urlopen",
                         side_effect=lambda url, timeout: real(url, timeout=self.SOCKET_TIMEOUT)),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)
        self.handler_before = signal.getsignal(signal.SIGALRM)

    def serve(self, handler):
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(5)
        self.addCleanup(server.close)
        done = threading.Event()

        def accept():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                handler(conn, done)

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(done.set)  # runs first: release the handler, then join
        return server.getsockname()[1]

    def request(self, url):
        start = time.monotonic()
        with patch.object(runtime, "PROVIDER_CHECK", url):
            with self.assertRaises(runtime.CHECK_ERRORS) as caught:
                runtime.provider_request()
        elapsed = time.monotonic() - start
        self.assertTrue(runtime.transient_provider_error(caught.exception))
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), self.handler_before)
        return elapsed, caught.exception

    def test_a_trickling_response_body_is_cut_off_at_the_limit(self):
        def trickle(conn, done):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         b"Content-Length: 1000\r\n\r\n{")
            while not done.wait(0.05):
                conn.sendall(b" ")

        elapsed, error = self.request(f"http://127.0.0.1:{self.serve(trickle)}/json")
        self.assertIsInstance(error, runtime.ProviderTimeout)
        self.assertLess(elapsed, self.LIMIT + 1)

    def test_a_tls_handshake_that_never_completes_is_cut_off_at_the_limit(self):
        elapsed, error = self.request(f"https://127.0.0.1:{self.serve(lambda conn, done: done.wait(5))}/json")
        self.assertIsInstance(error, URLError)
        self.assertIsInstance(error.reason, runtime.ProviderTimeout)
        self.assertLess(elapsed, self.LIMIT + 1)

    def test_the_limit_is_cleared_after_a_fast_answer(self):
        def answer(conn, _done):
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\n{\"mullvad_exit_ip\": true}")

        url = f"http://127.0.0.1:{self.serve(answer)}/json"
        with patch.object(runtime, "PROVIDER_CHECK", url), patch.object(runtime, "verify_handshake"):
            self.assertEqual(runtime.provider_request(), {"mullvad_exit_ip": True})
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), self.handler_before)
        time.sleep(self.LIMIT + 0.2)  # a stray alarm would end the test run here


class ProbeEntry(unittest.TestCase):
    """--probe runs beside the live runtime (docker exec) and must leave the
    runtime's own health record alone when it fails."""

    def test_a_failed_probe_does_not_overwrite_live_health(self):
        with patch.object(runtime.sys, "argv", ["router_runtime.py", "--probe"]), \
                patch.object(runtime, "collector_probe", side_effect=URLError("secret")), \
                patch.object(runtime, "set_health") as set_health, \
                contextlib.redirect_stderr(io.StringIO()) as logs:
            self.assertEqual(runtime.entry(), 1)
        set_health.assert_not_called()
        self.assertEqual(logs.getvalue(), "router stopped safely: URLError\n")

    def test_a_failed_runtime_still_records_blocked(self):
        with patch.object(runtime.sys, "argv", ["router_runtime.py"]), \
                patch.object(runtime, "main", side_effect=runtime.RuntimeErrorClosed("secret")), \
                patch.object(runtime, "set_health") as set_health, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(runtime.entry(), 1)
        set_health.assert_called_once_with("BLOCKED", "RuntimeErrorClosed")


if __name__ == "__main__":
    unittest.main()
