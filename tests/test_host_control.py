import contextlib
import io
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from test_host_policy import fake_key
import host.orchestrate as orchestrate
from host.orchestrate import (SiteError, cleanup_owned, failure_detail, load_site, monitor, render_wg_config,
                              router_health,
                              runtime_health_state, startup, stop_owned_container, unobservable,
                              verify_router_policy, verify_router_tunnel, wait_for_firewall)


SITE = SimpleNamespace(name="max-vprouter")
EXEC = ("docker", "exec", "max-vprouter", "cat", "/run/vprouter-health.json")
INSPECT = ("docker", "inspect", "--format", "{{.State.Running}}", "max-vprouter")
NSENTER_NFT = ("/usr/bin/nsenter", "-t", "123", "-n", "/usr/sbin/nft", "-j", "list", "table", "inet", "vprouter")
GUARD_NFT = ("/usr/sbin/nft", "-j", "list", "table", "inet", "vprouter_guard")


def timeout(cmd):
    return subprocess.TimeoutExpired(cmd, 5, output="secret-output", stderr="secret-error")


def failed(cmd):
    return subprocess.CalledProcessError(1, cmd, output="secret-output", stderr="secret-error")


ROOT = Path(__file__).resolve().parents[1]


class HostControlContract(unittest.TestCase):
    def test_firewall_wait_reports_runtime_storage_exhaustion_without_retrying(self):
        # A failed exec is not evidence that the firewall is absent. Retrying
        # it for 30 seconds concealed the host's exhausted /tmp during boot.
        failure = SimpleNamespace(returncode=1, stderr=(
            'OCI runtime exec failed: write /tmp/runc-process123: '
            'no space left on device'), stdout='')
        with patch('host.orchestrate.command', return_value='true'), patch(
            'host.orchestrate.subprocess.run', return_value=failure
        ) as execute, patch('host.orchestrate.time.sleep') as sleep:
            with self.assertRaisesRegex(SiteError, 'temporary storage exhausted'):
                wait_for_firewall(SimpleNamespace(name='max-vprouter'), timeout=.01)
        execute.assert_called_once()
        sleep.assert_not_called()

    def test_monitor_restarts_after_status_command_quarantines(self):
        with patch("host.orchestrate.STOP", False), patch(
            "host.orchestrate.quarantine_active", return_value=True
        ), self.assertRaisesRegex(SiteError, "quarantine is active"):
            monitor(SimpleNamespace(name="max-vprouter"), "guard", "router")

    def test_status_reports_blocked_while_quarantine_is_active(self):
        with patch("host.orchestrate.quarantine_active", return_value=True), patch(
            "host.orchestrate.owned_running"
        ) as running, self.assertRaisesRegex(SiteError, "quarantine is active"):
            router_health("max-vprouter")
        running.assert_not_called()

    def test_monitor_requires_real_up_wireguard_and_its_default_route(self):
        good_link = json.dumps([{"ifname": "wg0", "flags": ["UP"],
                                 "linkinfo": {"info_kind": "wireguard"}}])
        good_route = json.dumps([{"dev": "wg0"}])
        with patch("host.orchestrate.inspect_pid", return_value=123), patch(
            "host.orchestrate.in_netns", side_effect=[good_link, good_route]
        ):
            verify_router_tunnel("max-vprouter")
        for bad_link in ("[]", json.dumps([{"ifname": "wg0", "flags": ["UP"],
                                            "linkinfo": {"info_kind": "dummy"}}]),
                         json.dumps([{"ifname": "wg0", "flags": [],
                                      "linkinfo": {"info_kind": "wireguard"}}])):
            with self.subTest(link=bad_link), patch("host.orchestrate.inspect_pid", return_value=123), patch(
                "host.orchestrate.in_netns", return_value=bad_link
            ), self.assertRaises(SiteError):
                verify_router_tunnel("max-vprouter")
        with patch("host.orchestrate.inspect_pid", return_value=123), patch(
            "host.orchestrate.in_netns", side_effect=[good_link, "[]"]
        ), self.assertRaises(SiteError):
            verify_router_tunnel("max-vprouter")

    def test_cleanup_never_stops_a_container_from_another_project(self):
        info = {"Config": {"Labels": {"com.docker.compose.project": "legacy-project"}},
                "State": {"Running": True}}
        with patch("host.orchestrate.container_info", return_value=info), patch(
            "host.orchestrate.command"
        ) as command, self.assertRaises(SiteError):
            stop_owned_container("max-vprouter", "hardened-project")
        command.assert_not_called()

    def test_cleanup_is_idempotent_after_container_stops(self):
        info = {"Config": {"Labels": {"com.docker.compose.project": "max-vprouter"}},
                "State": {"Running": False}}
        with patch("host.orchestrate.container_info", return_value=info), patch(
            "host.orchestrate.command"
        ) as command:
            stop_owned_container("max-vprouter", "max-vprouter")
        command.assert_not_called()

    def test_cleanup_rejects_container_replacement_during_stop(self):
        owned = {"Config": {"Labels": {"com.docker.compose.project": "max-vprouter"}},
                 "State": {"Running": True}}
        foreign = {"Config": {"Labels": {"com.docker.compose.project": "other"}},
                   "State": {"Running": False}}
        with patch("host.orchestrate.container_info", side_effect=[owned, foreign]), patch(
            "host.orchestrate.command", return_value=""
        ), self.assertRaisesRegex(SiteError, "ownership changed"):
            stop_owned_container("max-vprouter", "max-vprouter")

    def test_docker_api_failure_during_cleanup_keeps_quarantine_and_reports_failure(self):
        with patch("host.orchestrate.install_quarantine") as quarantine, patch(
            "host.orchestrate.container_info", side_effect=OSError("Docker unavailable")
        ), patch("host.orchestrate.release_quarantine") as release, self.assertRaisesRegex(
            SiteError, "cleanup unverified"
        ):
            cleanup_owned("max-vprouter")
        quarantine.assert_called_once()
        release.assert_not_called()

    def test_router_policy_drift_or_unreadable_table_quarantines(self):
        for snapshot in ("changed", OSError("nft unavailable"), KeyError("nftables")):
            with self.subTest(snapshot=snapshot), patch(
                "host.orchestrate.router_snapshot", side_effect=snapshot if isinstance(snapshot, Exception) else None,
                return_value=snapshot if isinstance(snapshot, str) else None
            ), patch("host.orchestrate.install_quarantine") as quarantine, self.assertRaises(
                (SiteError, OSError, KeyError)
            ):
                verify_router_policy(SimpleNamespace(name="max-vprouter"), "expected")
            quarantine.assert_called_once()

    def test_fresh_blocked_and_recovering_are_not_stalls(self):
        with patch("host.orchestrate.time.time", return_value=100):
            self.assertEqual(runtime_health_state({"state": "BLOCKED", "heartbeat": 99}), "BLOCKED")
            self.assertEqual(runtime_health_state({"state": "RECOVERING", "heartbeat": 99}), "RECOVERING")
            for data in ({"state": "READY", "heartbeat": 54},
                         {"state": "BLOCKED", "heartbeat": "99"},
                         {"state": "UNKNOWN", "heartbeat": 99}, []):
                with self.subTest(data=data), self.assertRaises(SiteError):
                    runtime_health_state(data)

    def test_validate_does_not_print_private_key(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            profile = base / "profile.conf"
            profile.write_text(
                f"[Interface]\nPrivateKey = {fake_key()}\nAddress = 10.1.2.3/32\n"
                f"[Peer]\nPublicKey = {fake_key()}\nAllowedIPs = 0.0.0.0/0\n"
                f"Endpoint = 192.0.2.77:51820\n"
            )
            profile.chmod(0o600)
            site = base / "site.json"
            site.write_text(json.dumps({
                "name": "max-vprouter", "profile": str(profile),
                "state_dir": str(base / "state"),
                "image_ref": "sha256:" + "a" * 64,
                "compose_dir": str(ROOT),
            }))
            result = subprocess.run(
                [sys.executable, str(ROOT / "host" / "orchestrate.py"), "validate", "--config", str(site)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(fake_key(), result.stdout + result.stderr)

    def test_wireguard_configuration_contains_only_peer_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            profile = base / "profile.conf"
            profile.write_text(
                f"[Interface]\nPrivateKey = {fake_key()}\nAddress = 10.1.2.3/32\nDNS = 9.9.9.9\n"
                f"[Peer]\nPublicKey = {fake_key()}\nAllowedIPs = 0.0.0.0/0\n"
                f"Endpoint = 192.0.2.77:51820\n"
            )
            profile.chmod(0o600)
            site_path = base / "site.json"
            site_path.write_text(json.dumps({
                "name": "max-vprouter", "profile": str(profile),
                "state_dir": str(base / "state"),
                "image_ref": "sha256:" + "a" * 64,
                "compose_dir": str(ROOT),
            }))
            result = render_wg_config(load_site(site_path))
            self.assertIn("Endpoint = 192.0.2.77:51820", result)
            self.assertIn("AllowedIPs = 0.0.0.0/0", result)
            self.assertNotIn("DNS", result)
            self.assertNotIn("Address", result)

    def test_only_timeouts_are_unobservable(self):
        for exc in (timeout(EXEC), timeout(INSPECT), timeout(NSENTER_NFT), timeout(GUARD_NFT)):
            with self.subTest(exc=repr(exc)):
                self.assertTrue(unobservable(exc))
        # A Docker command that ended ("No such object", cat's exit status) reported state.
        for exc in (failed(EXEC), failed(INSPECT), failed(NSENTER_NFT), failed(GUARD_NFT),
                    failed(("/usr/bin/ip", "link")), failed("docker exec"), SiteError("router firewall changed"),
                    OSError("x"), ValueError("x"), KeyError("x"), subprocess.SubprocessError()):
            with self.subTest(exc=repr(exc)):
                self.assertFalse(unobservable(exc))

    def test_quarantine_read_is_bounded(self):
        absent = SimpleNamespace(returncode=1, stderr="Error: No such file or directory", stdout="")
        with patch("host.orchestrate.subprocess.run", return_value=absent) as execute:
            self.assertFalse(orchestrate.quarantine_active())
        self.assertEqual(execute.call_args.kwargs["timeout"], 10)

    def test_failure_detail_names_the_command_without_its_output(self):
        self.assertEqual(failure_detail(timeout(EXEC)), "TimeoutExpired (docker exec)")
        self.assertEqual(failure_detail(failed(NSENTER_NFT)), "CalledProcessError (nsenter)")
        self.assertEqual(failure_detail(failed(GUARD_NFT)), "CalledProcessError (nft)")
        self.assertEqual(failure_detail(SiteError("host firewall guard changed")), "host firewall guard changed")
        self.assertEqual(failure_detail(OSError("secret")), "OSError")

    def test_router_policy_read_timeout_leaves_quarantine_to_the_monitor(self):
        for error, quarantined in ((timeout(NSENTER_NFT), False), (timeout(("docker", "inspect")), False),
                                   (failed(("docker", "inspect")), True), (failed(NSENTER_NFT), True),
                                   (SiteError("router firewall changed"), True), (ValueError("x"), True)):
            with self.subTest(error=repr(error)), patch(
                "host.orchestrate.router_snapshot", side_effect=error
            ), patch("host.orchestrate.install_quarantine") as quarantine, self.assertRaises(type(error)):
                verify_router_policy(SITE, "expected")
            self.assertEqual(quarantine.called, quarantined)

    def test_a_failed_quarantine_after_observed_drift_is_a_site_error(self):
        # A quarantine that times out must not pass as an unobservable (tolerated) read.
        for snapshot, cause in (("changed", "router firewall changed"),
                                (failed(NSENTER_NFT), "CalledProcessError (nsenter)"),
                                (failed(INSPECT), "CalledProcessError (docker inspect)")):
            for broken in (timeout(("/usr/sbin/nft", "-f", "-")), failed(("/usr/sbin/nft", "-c", "-f", "-"))):
                with self.subTest(cause=cause, broken=repr(broken)), patch(
                    "host.orchestrate.router_snapshot", side_effect=None if snapshot == "changed" else snapshot,
                    return_value=snapshot
                ), patch("host.orchestrate.install_quarantine", side_effect=broken), self.assertRaises(
                    SiteError
                ) as raised:
                    verify_router_policy(SITE, "expected")
                self.assertEqual(str(raised.exception), f"quarantine failed ({failure_detail(broken)}) after {cause}")
                self.assertFalse(unobservable(raised.exception))
                self.assertNotIn("secret", str(raised.exception))

    def test_startup_logs_sanitized_root_cause_before_cleanup_can_mask_it(self):
        for root, detail in ((timeout(EXEC), "TimeoutExpired (docker exec)"),
                             (SiteError("host firewall guard changed"), "host firewall guard changed")):
            logs = io.StringIO()
            cleanup = SiteError("container stop unverified: max-vprouter: TimeoutExpired")

            def stop(_site):
                # The root cause is already in the journal when cleanup fails.
                self.assertIn(f"max-vprouter: stopping after {detail}", logs.getvalue())
                raise cleanup
            runtime_dir = MagicMock()
            runtime_dir.stat.return_value = SimpleNamespace(st_uid=0, st_mode=0o40700)
            with self.subTest(detail=detail), contextlib.ExitStack() as stack:
                for name in ("assert_host_ownership", "command", "install_guard", "compose", "verify_bridge",
                             "wait_for_firewall", "verify_router_policy", "provision_wireguard",
                             "verify_router_tunnel", "release_quarantine", "notify_systemd",
                             "fcntl.flock", "signal.signal"):
                    stack.enter_context(patch("host.orchestrate." + name))
                quarantine = stack.enter_context(patch("host.orchestrate.install_quarantine"))
                for name, value in (("os.geteuid", 0), ("runtime_path", runtime_dir),
                                    ("expected_router_policy", "router"), ("guard_snapshot", "guard")):
                    stack.enter_context(patch("host.orchestrate." + name, return_value=value))
                stack.enter_context(patch("host.orchestrate.monitor", side_effect=root))
                stack.enter_context(patch("host.orchestrate.stop_containers", side_effect=stop))
                stack.enter_context(contextlib.redirect_stderr(logs))
                with self.assertRaises(SiteError) as raised:
                    startup(SimpleNamespace(name="max-vprouter", state_dir=MagicMock(), image_ref="sha256:x"),
                            Path("/etc/vprouter/max-vprouter.json"))
                self.assertIs(raised.exception, cleanup)
                self.assertEqual(quarantine.call_count, 2)
                self.assertNotIn("secret", logs.getvalue())


class MonitorGrace(unittest.TestCase):
    """monitor() on a fake clock with scripted passes of realistic duration."""

    WATCHDOG_SEC = 90  # host/vprouter@.service
    FAST = 1.5  # the quick commands of a pass before one of them stalls

    def setUp(self):
        self.clock = 1000.0
        self.notes = []
        self.logs = io.StringIO()
        for replacement in (
            patch("host.orchestrate.STOP", False),
            patch("host.orchestrate.time.monotonic", side_effect=lambda: self.clock),
            patch("host.orchestrate.time.sleep", side_effect=self.sleep),
            patch("host.orchestrate.notify_systemd", side_effect=lambda note: self.notes.append((self.clock, note))),
            contextlib.redirect_stdout(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def sleep(self, seconds):
        self.clock += seconds

    def drive(self, *steps):
        """Each step is (seconds the pass takes, exception or None for a verified pass)."""
        steps = list(steps)

        def once(*_):
            duration, error = steps.pop(0)
            self.clock += duration
            if not steps:
                orchestrate.STOP = True
            if error is not None:
                raise error
            return "READY", "protected egress verified"
        orchestrate.STOP = False
        with patch("host.orchestrate.monitor_once", side_effect=once):
            monitor(SITE, "guard", "router")

    def watchdogs(self):
        return [at for at, note in self.notes if note == "WATCHDOG=1"]

    def test_stalls_are_tolerated_within_grace_without_watchdog(self):
        self.drive((3, None), (1 + 5, timeout(EXEC)), (1 + 30, timeout(NSENTER_NFT)), (3, None))
        # Each failure is measured from the end of the verified pass at 1003.
        self.assertEqual(self.watchdogs(), [1003, 1049])
        logs = self.logs.getvalue()
        self.assertIn("check unobservable (TimeoutExpired (docker exec)); 37s grace left", logs)
        self.assertIn("check unobservable (TimeoutExpired (nsenter)); 4s grace left", logs)
        self.assertNotIn("secret", logs)

    def test_grace_runs_from_the_end_of_the_last_verified_pass(self):
        # A slow verified pass from 1000 to 1008: the failure ending at 1052 is
        # 44 s after its end (tolerated) though 52 s after its start.
        self.drive((8, None), (30, timeout(NSENTER_NFT)), (10, timeout(INSPECT)), (1, None))
        self.assertEqual(self.watchdogs(), [1008, 1055])
        self.assertIn("1s grace left", self.logs.getvalue())

    def test_two_consecutive_30s_stalls_raise(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.drive((3, None), (30, timeout(NSENTER_NFT)), (30, timeout(GUARD_NFT)), (3, None))
        self.assertEqual(self.watchdogs(), [1003])
        self.assertEqual(self.clock, 1067)

    def test_worst_case_stays_within_the_documented_budget_and_the_watchdog(self):
        budget = orchestrate.MONITOR_GRACE + 2 + 30 + self.FAST  # see the comment at MONITOR_GRACE
        stalls = [(self.FAST * fast + limit, timeout(INSPECT if limit == 10 else EXEC if limit == 5
                                                     else NSENTER_NFT))
                  for fast in (0, 1) for limit in (5, 10, 30)]
        worst = 0
        for length in range(1, 5):
            for failures in itertools.product(stalls, repeat=length):
                self.clock, self.notes = 1000.0, []
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.drive((3, None), *failures, (3, None))
                pings = self.watchdogs()
                # The last gap runs to a raise when the final pass never ran.
                gaps = [b - a for a, b in zip(pings, pings[1:])] + [self.clock - pings[-1]]
                worst = max(worst, *gaps)
                self.assertLessEqual(max(gaps), budget, failures)
        self.assertGreaterEqual(worst, budget - 3)
        self.assertLess(budget, self.WATCHDOG_SEC - 10)

    def test_a_fully_verified_pass_resets_the_grace(self):
        self.drive((3, None), *[(10, timeout(INSPECT))] * 3, (3, None), *[(10, timeout(INSPECT))] * 3, (3, None))
        self.assertEqual(len(self.watchdogs()), 3)

    def test_no_grace_before_the_first_verified_pass(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.drive((5, timeout(EXEC)), (3, None))
        self.assertEqual(self.notes, [])

    def test_observed_or_failed_command_results_raise_immediately_within_grace(self):
        for error in (SiteError("host firewall guard changed"), SiteError("router firewall changed"),
                      SiteError("host quarantine is active"), SiteError("quarantine failed (TimeoutExpired (nft))"),
                      failed(EXEC), failed(INSPECT), failed(NSENTER_NFT), failed(GUARD_NFT),
                      ValueError("malformed health"), OSError("x"), subprocess.SubprocessError()):
            with self.subTest(error=repr(error)):
                self.clock, self.notes = 1000.0, []
                with self.assertRaises(type(error)):
                    self.drive((3, None), (1, error), (3, None))
                self.assertEqual(self.watchdogs(), [1003])
                self.assertEqual(self.clock, 1006)


STALL = object()


class MonitorPass(unittest.TestCase):
    """Real monitor_once() and verify_router_policy() against scripted host
    commands. Each command takes CMD seconds; a STALL runs into the caller's
    own timeout, so the per-command timeouts set the durations."""

    CMD = 0.2
    GOOD = {
        "guard": '{"nftables": []}',
        "bridge": json.dumps([{"linkinfo": {"info_kind": "bridge"}}]),
        "pid": "123",
        "running": "true",
        "router_nft": '{"nftables": []}',
        "link": json.dumps([{"ifname": "wg0", "flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}]),
        "route": json.dumps([{"dev": "wg0"}]),
    }

    def setUp(self):
        self.clock = 1000.0
        self.script = []
        self.faults = {}
        self.notes = []
        self.timeouts = []
        self.logs = io.StringIO()
        self.quarantine = MagicMock()
        for replacement in (
            patch("host.orchestrate.STOP", False),
            patch("host.orchestrate.command", side_effect=self.command),
            patch("host.orchestrate.quarantine_active", side_effect=self.next_pass),
            patch("host.orchestrate.install_quarantine", self.quarantine),
            patch("host.orchestrate.time.monotonic", side_effect=lambda: self.clock),
            patch("host.orchestrate.time.sleep", side_effect=self.sleep),
            patch("host.orchestrate.notify_systemd", side_effect=lambda note: self.notes.append((self.clock, note))),
            contextlib.redirect_stdout(self.logs),
        ):
            replacement.__enter__()
            self.addCleanup(replacement.__exit__, None, None, None)

    def sleep(self, seconds):
        self.clock += seconds

    def next_pass(self):
        self.faults = self.script.pop(0)
        if not self.script:
            orchestrate.STOP = True
        return self.result("quarantine", ("/usr/sbin/nft", "list", "table", "inet", "vprouter_quarantine"), 10)

    def command(self, *args, timeout=30, **_):
        if args[0] == "/usr/bin/nsenter":
            key = "router_nft" if args[4] == "/usr/sbin/nft" else "link" if "link" in args else "route"
        elif args[0] == "docker":
            key = "health" if args[1] == "exec" else "pid" if "{{.State.Pid}}" in args else "running"
        else:
            key = "guard" if args[0] == "/usr/sbin/nft" else "bridge"
        return self.result(key, args, timeout)

    def result(self, key, args, timeout):
        self.timeouts.append((key, timeout))
        value = self.faults.get(key)
        if value is STALL:
            self.clock += timeout
            raise subprocess.TimeoutExpired(list(args), timeout, output="secret-output", stderr="secret-error")
        self.clock += self.CMD
        if isinstance(value, Exception):
            raise value
        if value is not None:
            return value
        if key == "quarantine":
            return False
        if key == "health":
            return json.dumps({"state": "READY", "heartbeat": int(time.time()), "reason": "ok"})
        return self.GOOD[key]

    def drive(self, *passes):
        self.script = list(passes)
        self.clock, self.notes[:], self.timeouts[:] = 1000.0, [], []
        self.quarantine.reset_mock()
        orchestrate.STOP = False
        monitor(SITE, '{"nftables":[]}', "[]")

    def watchdogs(self):
        return [at for at, note in self.notes if note == "WATCHDOG=1"]

    def test_router_supplied_reason_is_one_short_printable_journal_line(self):
        forged = "x\nvprouter other: READY (forged)\x1b[31m" + "y" * 300
        self.drive({"health": json.dumps({"state": "BLOCKED", "heartbeat": int(time.time()), "reason": forged})})
        line = next(line for line in self.logs.getvalue().splitlines() if "BLOCKED" in line)
        self.assertNotIn("\x1b", self.logs.getvalue())
        self.assertNotIn("other: READY (forged)\n", self.logs.getvalue())
        self.assertIn("x?vprouter other", line)
        self.assertLess(len(line), 200)
        for missing in ({"state": "BLOCKED", "heartbeat": int(time.time())},
                        {"state": "BLOCKED", "heartbeat": int(time.time()), "reason": ["list"]}):
            self.assertEqual(orchestrate.journal_safe(missing.get("reason")), "unspecified")

    def test_monitor_commands_have_short_timeouts(self):
        self.drive({})
        self.assertEqual(sorted(set(self.timeouts)), [
            ("bridge", 30), ("guard", 30), ("health", 5), ("link", 30), ("pid", 10), ("quarantine", 10),
            ("route", 30), ("router_nft", 30), ("running", 10)])
        self.assertEqual([key for key, _ in self.timeouts].count("pid"), 2)
        self.assertEqual([key for key, _ in self.timeouts].count("running"), 2)

    def test_stalled_reads_are_retried_within_grace_without_quarantine(self):
        for stall in ("quarantine", "guard", "bridge", "pid", "router_nft", "running", "link", "route", "health"):
            with self.subTest(stall=stall):
                self.drive({}, {stall: STALL}, {})
                self.assertEqual(len(self.watchdogs()), 2)
                self.quarantine.assert_not_called()
        self.drive({}, {"health": STALL}, {"running": STALL}, {"pid": STALL}, {})
        self.assertEqual(len(self.watchdogs()), 2)
        self.quarantine.assert_not_called()
        logs = self.logs.getvalue()
        self.assertIn("check unobservable (TimeoutExpired (docker exec))", logs)
        self.assertIn("check unobservable (TimeoutExpired (docker inspect))", logs)
        self.assertNotIn("secret", logs)

    def test_two_stalled_namespace_reads_exhaust_the_grace_before_the_watchdog(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.drive({}, {"router_nft": STALL}, {"link": STALL}, {})
        pings = self.watchdogs()
        self.assertEqual(len(pings), 1)
        self.assertLess(self.clock - pings[0], 77 + 12 * self.CMD)
        self.quarantine.assert_not_called()  # startup's handler quarantines on the way out

    def test_observed_drift_and_command_failures_still_raise_immediately(self):
        stale = json.dumps({"state": "READY", "heartbeat": 1, "reason": "ok"})
        for faults, error, quarantined in (
                ({"guard": '{"nftables": [{"rule": {}}]}'}, "host firewall guard changed", True),
                ({"router_nft": '{"nftables": [{"rule": {}}]}'}, "router firewall changed", True),
                ({"quarantine": True}, "host quarantine is active", False),
                ({"running": "false"}, "essential container exited", False),
                ({"link": "[]"}, "WireGuard interface is missing", False),
                ({"health": stale}, "stalled or returned malformed", True),
                ({"router_nft": failed(NSENTER_NFT)}, None, True),
                ({"pid": failed(INSPECT)}, None, True),
                ({"running": failed(INSPECT)}, None, False),
                ({"health": failed(EXEC)}, None, False),
                ({"route": failed(("/usr/bin/nsenter", "-t", "123", "-n", "ip"))}, None, False),
                ({"guard": failed(GUARD_NFT)}, None, False),
                ({"health": "not json"}, None, False)):
            with self.subTest(faults=faults):
                with self.assertRaises((SiteError, subprocess.CalledProcessError, ValueError)) as raised:
                    self.drive({}, faults, {})
                self.assertNotIsInstance(raised.exception, subprocess.TimeoutExpired)
                if error:
                    self.assertIn(error, str(raised.exception))
                self.assertEqual(len(self.watchdogs()), 1)
                self.assertEqual(self.quarantine.called, quarantined)

    def test_a_failed_quarantine_after_observed_drift_raises_immediately(self):
        stale = json.dumps({"state": "READY", "heartbeat": 1, "reason": "ok"})
        self.quarantine.side_effect = timeout(("/usr/sbin/nft", "-f", "-"))
        self.addCleanup(setattr, self.quarantine, "side_effect", None)
        for faults, cause in (({"guard": '{"nftables": [{"rule": {}}]}'}, "host firewall guard changed"),
                              ({"router_nft": '{"nftables": [{"rule": {}}]}'}, "router firewall changed"),
                              ({"pid": failed(INSPECT)}, "CalledProcessError (docker inspect)"),
                              ({"health": stale}, "router runtime stalled or returned malformed health")):
            with self.subTest(cause=cause):
                with self.assertRaises(SiteError) as raised:
                    self.drive({}, faults, {})
                self.assertEqual(str(raised.exception), f"quarantine failed (TimeoutExpired (nft)) after {cause}")
                self.assertEqual(len(self.watchdogs()), 1)
                self.assertNotIn("grace left", self.logs.getvalue())


if __name__ == "__main__":
    unittest.main()
