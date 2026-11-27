"""Offline behaviour tests; all filesystem mutations stay in TemporaryDirectory."""
import ast
import importlib.util
import operator
from pathlib import Path
import re
import unittest

SPEC = importlib.util.spec_from_file_location('release', Path(__file__).with_name('release.py'))
r = importlib.util.module_from_spec(SPEC)
if SPEC.loader:
    try:
        SPEC.loader.exec_module(r)
    except FileNotFoundError:
        pass


# Pinned owner digest for deployment 'max-vprouter'. Must stay equal to
# `Domains::owner_digest` (crates/vprouter-launch/src/supervision.rs:425-429)
# and `vprouter_core::status_document::deployment_digest`.
DIGEST = '1cfa5181bd840efc0cf6f355542ad301e05270f6ef1688d940cd7b4c2f48c2f3'
OWNER = '/opt/vprouter/releases/candidate-1/vprouter-owner'
# Golden systemd template. One owner unit per deployment digest, instantiated
# as vprouter-v2-owner@<digest>.service.
GOLDEN_UNIT = (
    '# vprouter v2 deployment owner. UNRELEASED: native readiness and\n'
    '# watchdog acceptance is still OPEN. This deployment instantiates\n'
    '# vprouter-v2-owner@' + DIGEST + '.service.\n'
    '[Unit]\n'
    'Description=vprouter v2 deployment owner %i\n'
    'Wants=network-online.target\n'
    'After=network-online.target\n'
    f'StartLimitIntervalSec={r.OWNER_START_LIMIT_SECONDS}\n'
    'StartLimitBurst=3\n'
    '[Service]\n'
    'Type=notify\n'
    'NotifyAccess=main\n'
    'WatchdogSec=90\n'
    'ExecStart=' + OWNER + ' run --manager systemd --deployment %i\n'
    'ExecStopPost=-/usr/bin/timeout -k 1 2 /usr/bin/systemctl show --property=StatusText %n\n'
    'ExecStopPost=' + OWNER + ' finish --manager systemd --deployment %i\n'
    'User=root\n'
    'Group=root\n'
    'Slice=system.slice\n'
    'Restart=on-failure\n'
    'RestartSec=5\n'
    f'TimeoutStartSec={r.OWNER_START_TIMEOUT_SECONDS}\n'
    f'TimeoutStopSec={r.OWNER_STOP_TIMEOUT_SECONDS}\n'
    'KillMode=control-group\n'
    'CPUAccounting=yes\n'
    'MemoryAccounting=yes\n'
    'TasksAccounting=yes\n'
    'StandardOutput=append:/var/log/vprouter-v2-' + DIGEST + '/owner.log\n'
    'StandardError=append:/var/log/vprouter-v2-' + DIGEST + '/owner.log\n')
# Golden runit service directory /etc/sv/vprouter-v2-owner-<digest>/.
SV = '/etc/sv/vprouter-v2-owner-' + DIGEST
LOG = '/var/log/vprouter-v2-' + DIGEST
GOLDEN_RUNIT = {
    SV: ('directory', 0o755, None),
    SV + '/down': ('file', 0o644, ''),
    SV + '/run': ('file', 0o755, '#!/bin/sh\n'
                  f'# Wait for containment: sv -w {r.OWNER_START_TIMEOUT_SECONDS} start {SV}\n'
                  f'# Wait for shutdown: sv -w {r.RUNIT_STOP_WAIT_SECONDS} stop {SV}\n'
                  'exec 2>&1\nexec ' + OWNER +
                  ' run --manager runit --deployment ' + DIGEST + '\n'),
    SV + '/finish': ('file', 0o755, '#!/bin/sh\nexec timeout --foreground -k 1 ' +
                     str(r.RUNIT_FINISH_TIMEOUT_SECONDS) + ' ' + OWNER +
                     ' finish --manager runit --deployment ' + DIGEST + ' "$1" "$2"\n'),
    SV + '/check': ('file', 0o755, '#!/bin/sh\nexec ' + OWNER +
                    ' check --manager runit --deployment ' + DIGEST + '\n'),
    SV + '/log': ('directory', 0o755, None),
    SV + '/log/run': ('file', 0o755, '#!/bin/sh\nexec svlogd -tt ' + LOG + '\n'),
    LOG: ('directory', 0o700, None),
}


class Services(unittest.TestCase):
    """Exactly one owner service per deployment digest, per manager."""

    def generated(self, manager):
        self.assertTrue(hasattr(r, 'services'), 'missing service generator')
        files = r.services(manager, 'max-vprouter', 'candidate-1')
        # Pure: same inputs, same bytes, no clock and no host lookup.
        self.assertEqual(files, r.services(manager, 'max-vprouter', 'candidate-1'))
        self.assertTrue(all(f['uid'] == 0 and f['gid'] == 0 for f in files))
        self.assertTrue(all(f['owner'] == 'vprouter:max-vprouter' for f in files))
        # No generated path may name identity, credentials or state.
        self.assertTrue(all('state' not in f['path'] for f in files))
        for f in files:
            with self.subTest(path=f['path']):
                self.assertEqual(f['sha256'], None if f['kind'] == 'directory'
                                 else r.digest(f['content'].encode()))
        return {f['path']: f for f in files}

    def test_owner_digest_matches_the_pinned_rust_preimage(self):
        import hashlib
        self.assertTrue(hasattr(r, 'owner_digest'), 'missing owner digest')
        self.assertEqual(r.owner_digest('max-vprouter'), DIGEST)
        self.assertEqual(hashlib.sha256(
            b'vprouter-v2-deployment-owner-v1:max-vprouter').hexdigest(), DIGEST)
        self.assertNotEqual(r.owner_digest('other-vprouter'), DIGEST)
        for bad in ('x%u', 'x$HOME', '../x', 'x/y', 'MAX', 'é', 'x\x00', '', 'x' * 49):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                r.owner_digest(bad)

    def test_systemd_generates_exactly_the_golden_owner_template(self):
        files = self.generated('systemd')
        self.assertEqual(sorted(files), ['/etc/systemd/system/vprouter-v2-owner@.service',
                                         LOG])
        unit = files['/etc/systemd/system/vprouter-v2-owner@.service']
        self.assertEqual((unit['kind'], unit['mode']), ('file', 0o644))
        self.assertEqual(unit['content'], GOLDEN_UNIT)
        # The stdio target directory is a manifest entry, created by the
        # installer, because `LogsDirectory=` may be backed by a mount
        # namespace and `Domains::verify_owner` compares namespace identity
        # against PID 1. Same path and mode as the runit log directory.
        self.assertEqual((files[LOG]['kind'], files[LOG]['mode']), ('directory', 0o700))

    def test_systemd_owner_unit_cannot_activate_itself_or_contradict_setup_credentials(self):
        text = self.generated('systemd')['/etc/systemd/system/vprouter-v2-owner@.service']['content']
        # Supervision contract: notify readiness, a 90 s host watchdog, the
        # control-group kill mode `verify_owner_service` requires, and the
        # owner's own run/finish verbs for this instance.
        for present in ('Type=notify', 'NotifyAccess=main', 'WatchdogSec=90',
                        'Restart=on-failure', 'RestartSec=5', f'TimeoutStopSec={r.OWNER_STOP_TIMEOUT_SECONDS}',
                        'KillMode=control-group', 'After=network-online.target',
                        'ExecStart=' + OWNER + ' run --manager systemd --deployment %i',
                        'ExecStopPost=' + OWNER + ' finish --manager systemd --deployment %i'):
            with self.subTest(present=present):
                self.assertIn(present, text)
        # No [Install] section, so `systemctl enable` has nothing to link and
        # nothing starts without an explicit operator `systemctl start`.
        for absent in ('[Install]', 'WantedBy=', 'RequiredBy=', 'Alias='):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)
        # `role_credentials` for `HostRole::Setup` (process.rs) demands
        # NoNewPrivs 0, Seccomp 0, one thread and the full host capability
        # set, so every privilege-dropping or seccomp-implying directive is
        # forbidden here.
        for absent in ('NoNewPrivileges=', 'CapabilityBoundingSet=', 'AmbientCapabilities=',
                       'RestrictSUIDSGID=', 'LockPersonality=', 'SystemCallFilter=',
                       'SystemCallArchitectures=', 'RestrictAddressFamilies=',
                       'RestrictNamespaces=', 'MemoryDenyWriteExecute=', 'ProtectHostname=',
                       'RestrictRealtime=', 'PrivateDevices=', 'ProtectKernelTunables=',
                       'DynamicUser='):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)
        # A private mount namespace or a 0077 umask would break the published
        # 0644 status.json, /var/lib/vprouter-v2/<d>/ and operator-chosen
        # absolute state directories.
        for absent in ('ProtectSystem=', 'ProtectHome=', 'PrivateTmp=', 'UMask='):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)
        # ProtectControlGroups= would break WP-A's cgroupfs removal probe;
        # KillSignal=SIGKILL and Delegate= belong to the transient role scopes
        # only (P55 §3.3); and stopping is reported by ExecStopPost, never by
        # an ExecStop= command.
        for absent in ('ProtectControlGroups=', 'KillSignal=', 'Delegate=',
                       'ExecStop=', '/usr/bin/false'):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)
        # `Slice=system.slice` is required, not forbidden: systemd derives a
        # template instance's default slice from the template prefix, so
        # without this line the owner lands in
        # `/system.slice/system-vprouter\\x2dv2\\x2downer.slice/<unit>` and
        # `Domains::verify_owner` refuses it as UnsupportedPlatform (measured
        # on Debian 13 / systemd 257, live R2).
        self.assertIn('\nSlice=system.slice\n', text)
        # Stdio must be a file, not the journal: `inventory::verify`
        # (crates/vprouter-launch/src/inventory.rs:610-622) refuses any
        # descriptor <= 2 whose mode is S_IFSOCK, and `systemd::manager`
        # (supervision/systemd.rs:247-249) runs that check before its first
        # D-Bus call. Measured on live R2: the default `StandardError=journal`
        # gave `/proc/self/fd/2=socket` and the owner exited 1 at
        # `detect: DescriptorPolicy` before it published anything.
        self.assertIn('\nStandardOutput=append:' + LOG + '/owner.log\n', text)
        self.assertIn('\nStandardError=append:' + LOG + '/owner.log\n', text)
        for absent in ('journal', 'StandardInput=', 'LogsDirectory=', 'syslog', 'kmsg'):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)

    def test_runit_generates_exactly_the_golden_owner_service_directory(self):
        files = self.generated('runit')
        self.assertEqual(set(files), set(GOLDEN_RUNIT))
        for path, (kind, mode, content) in GOLDEN_RUNIT.items():
            with self.subTest(path=path):
                f = files[path]
                self.assertEqual(f['kind'], kind)
                self.assertEqual(f['mode'], mode)
                if content is not None:
                    self.assertEqual(f['content'], content)
        # `down` keeps runsv from starting the owner the moment the service
        # directory is linked into /var/service.
        self.assertEqual(files[SV + '/down']['content'], '')
        # ./finish receives exactly two arguments; `parse_finish_args`
        # (supervision/runit.rs) refuses any other arity.
        self.assertTrue(files[SV + '/finish']['content'].endswith(' "$1" "$2"\n'))
        self.assertNotIn('$3', files[SV + '/finish']['content'])
        # Every script is a root-owned 0755 /bin/sh exec, never a shell loop.
        for leaf in ('/run', '/finish', '/check', '/log/run'):
            with self.subTest(leaf=leaf):
                script = files[SV + leaf]
                self.assertEqual(script['mode'], 0o755)
                self.assertTrue(script['content'].startswith('#!/bin/sh\n'))
                self.assertEqual(script['content'].count('exec '),
                                 2 if leaf == '/run' else 1)
                self.assertNotIn('/usr/bin/false', script['content'])

    def test_each_deployment_digest_gets_its_own_names(self):
        for manager in ('systemd', 'runit'):
            mine = r.services(manager, 'max-vprouter', 'candidate-1')
            other = r.services(manager, 'other-vprouter', 'candidate-1')
            with self.subTest(manager=manager):
                # systemd shares one template path; runit has a per-digest
                # directory. Either way the generated bytes differ, so two
                # deployments can never collide on one owner.
                self.assertNotEqual([f['content'] for f in mine],
                                    [f['content'] for f in other])
                self.assertTrue(all(DIGEST not in f['path'] + (f['content'] or '')
                                    for f in other))


    def test_owner_start_timeout_stays_a_bounded_named_constant(self):
        # P55 §3.4: the owner sends `READY=1` only once it is supervised AND
        # contained, never at exit READY, so startup is a bounded transaction.
        # `TimeoutStartSec=infinity` would let an owner that never becomes
        # contained hang the boot job instead of failing closed, so the value
        # is a named constant and both directives stay finite.
        for name in ('OWNER_START_TIMEOUT_SECONDS', 'OWNER_STOP_TIMEOUT_SECONDS'):
            with self.subTest(constant=name):
                self.assertTrue(hasattr(r, name), 'timeout must be a named constant')
                value = getattr(r, name)
                self.assertIs(type(value), int)
                self.assertGreaterEqual(value, 1)
                self.assertLessEqual(value, 900)
        text = self.generated('systemd')['/etc/systemd/system/vprouter-v2-owner@.service']['content']
        self.assertIn('TimeoutStartSec=' + str(r.OWNER_START_TIMEOUT_SECONDS) + '\n', text)
        self.assertIn('TimeoutStopSec=' + str(r.OWNER_STOP_TIMEOUT_SECONDS) + '\n', text)
        # Each directive appears exactly once, so no later line overrides it,
        # and the template never spells an unbounded or disabled timeout.
        self.assertEqual(text.count('TimeoutStartSec='), 1)
        self.assertEqual(text.count('TimeoutStopSec='), 1)
        for absent in ('TimeoutStartSec=infinity', 'TimeoutStopSec=infinity',
                       'TimeoutStartSec=0\n', 'TimeoutStopSec=0\n', 'TimeoutSec='):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, text)
        # A value a host would read as unbounded, disabled or non-integral
        # cannot reach the generated unit at all.
        for bad in (0, -1, 901, 'infinity', '30', 30.0, True, None):
            with self.subTest(bad=bad):
                saved = r.OWNER_START_TIMEOUT_SECONDS
                r.OWNER_START_TIMEOUT_SECONDS = bad
                try:
                    with self.assertRaises((ValueError, TypeError)):
                        r.services('systemd', 'max-vprouter', 'candidate-1')
                finally:
                    r.OWNER_START_TIMEOUT_SECONDS = saved
        # The control: the real constant still generates the golden bytes.
        self.assertEqual(self.generated('systemd')[
            '/etc/systemd/system/vprouter-v2-owner@.service']['content'], GOLDEN_UNIT)

    def test_manager_budgets_track_the_runtime(self):
        src = Path(__file__).resolve().parents[2] / 'crates/vprouter-launch/src'

        def number(file, pattern):
            match = re.search(pattern, (src / file).read_text())
            self.assertIsNotNone(match, (file, pattern))
            return int(match[1].replace('_', ''))

        def seconds(file, name):
            return number(file, rf'const {name}: (?:std::time::)?Duration = '
                                rf'(?:std::time::)?Duration::from_secs\(([\d_]+)\);')

        def total(file, name, inputs):
            """Evaluate the named Rust budget's integer-second expression."""
            match = re.search(rf'const {name}: (?:Duration|u64) = ([^;]+);', (src / file).read_text())
            self.assertIsNotNone(match, (file, name))
            expr = match[1].replace('Duration::from_secs(', '(').replace('.as_secs()', '')
            expr = ' '.join(expr.replace(' as u64', '').split())

            def value(node):
                if isinstance(node, ast.Constant) and type(node.value) is int:
                    return node.value
                if isinstance(node, ast.Name):
                    return inputs[node.id]
                if isinstance(node, ast.BinOp):
                    op = {ast.Add: operator.add, ast.Mult: operator.mul}[type(node.op)]
                    return op(value(node.left), value(node.right))
                if isinstance(node, ast.Tuple) and len(node.elts) == 1:  # Rust trailing comma
                    return value(node.elts[0])
                self.fail(f'unsupported budget expression in {file}: {name}: {expr}')

            return value(ast.parse(expr, mode='eval').body)

        manager = 'runtime/manager.rs'
        runit = 'supervision/runit.rs'
        ladder = 'attachment/operational/running/stop.rs'
        docker = 'kernel/docker_lifecycle.rs'
        feed = seconds('runtime/watchdog.rs', 'FEED_INTERVAL')
        watchdog = seconds('runtime/watchdog.rs', 'WATCHDOG')
        heartbeat = seconds('runtime/watchdog.rs', 'HEARTBEAT')
        self.assertEqual((feed, watchdog), (r.OWNER_FEED_SECONDS, r.OWNER_WATCHDOG_SECONDS))
        self.assertEqual((feed, heartbeat, watchdog),
                         tuple(seconds(runit, n) for n in ('FEED_INTERVAL', 'HEARTBEAT', 'WATCHDOG')))
        self.assertLess(feed, heartbeat)
        self.assertLess(heartbeat, watchdog)

        readiness = seconds(manager, 'READINESS_BOUND')
        self.assertEqual(r.READINESS_SECONDS, readiness)
        drain = seconds('supervision/cgroup.rs', 'DRAIN')
        admission = seconds('runtime/admission.rs', 'BOUND')
        dbus = number('supervision/systemd.rs', r'let end = .*? \+ Duration::from_secs\((\d+)\);')
        self.assertEqual(r.OWNER_START_TIMEOUT_SECONDS, 3 * dbus + drain + admission + readiness + feed)
        stage = seconds(docker, 'STAGE')
        stages = number(docker, r'const STAGES: u32 = (\d+);')
        quarantine = seconds('runtime/quarantine.rs', 'BOUND')
        # Read the operation counts from the production WORST_CASE expression
        # and cross-check its declared verb against the actual Docker transport.
        counts = re.search(r'const WORST_CASE: Duration =\s*Duration::from_millis\('
                           r'\(INSPECT.as_millis\(\) \* (\d+) \+ VERB.as_millis\(\) \* (\d+)\) as u64\)',
                           (src / 'runtime/container.rs').read_text())
        self.assertIsNotNone(counts)
        slack = number('runtime/container.rs', r'const SLACK: Duration = Duration::from_millis\((\d+)\);')
        verb = number('runtime/container.rs', r'const VERB: Duration = Duration::from_secs\((\d+)\)')
        self.assertEqual(verb, stage * stages)
        worst = (int(counts[1]) * (1000 * seconds('kernel/docker_inspect.rs', 'BUDGET') + slack)
                 + int(counts[2]) * (1000 * verb + slack))
        self.assertEqual(worst, number('runtime/container.rs',
                                       r'assert_eq!\(WORST_CASE, Duration::from_millis\(([\d_]+)\)'))
        self.assertLess(quarantine + worst / 1000, readiness)

        product = 'guard_lifecycle/product.rs'
        grace = number(product, r'const STOP_GRACE: u8 = (\d+);')
        container = total(ladder, 'CONTAINER_STOP',
                          {'STOP_GRACE': grace, 'STOP_SLACK': seconds(product, 'STOP_SLACK')})
        fallback = stages * (stage + grace) + seconds(manager, 'STOP_SLACK')
        parts = {name: seconds(ladder, name) for name in
                 ('WITHDRAW_BOUND', 'OFFLINE_BOUND', 'MONITOR_GRACE', 'DAEMON_GRACE', 'LAUNCHER_GRACE', 'REAP_BOUND')}
        guard = total(ladder, 'STOP_VERB_BUDGET', parts) + container
        # Read the names used by the two owner stop call sites. W5-F changes
        # the acknowledgement to a terminal wait. A new aggregate expression
        # or sequence must trigger a packaging recheck at integration.
        guard_file = 'runtime/guard.rs'
        wait_arg = re.search(r'guard_wait: guard::([A-Z_]+),', (src / manager).read_text())
        self.assertIsNotNone(wait_arg)
        ack = seconds(guard_file, wait_arg[1])
        finish_arg = re.search(r'fn finish_terminal\(&mut self\) -> StepStatus \{[^}]*?'
                               r'Instant::now\(\) \+ ([A-Z_]+);', (src / guard_file).read_text(), re.S)
        self.assertIsNotNone(finish_arg)
        terminal = seconds(guard_file, finish_arg[1])
        self.assertEqual(r.OWNER_STOP_TIMEOUT_SECONDS,
                         readiness + ack + guard + r.REVIEWED_STOP_RESERVE_SECONDS + terminal + fallback + feed)
        restart = seconds(runit, 'RESTART_DELAY')
        self.assertEqual(r.RUNIT_FINISH_TIMEOUT_SECONDS, 2 * drain + quarantine + restart + feed)
        self.assertEqual(r.RUNIT_STOP_WAIT_SECONDS, r.OWNER_STOP_TIMEOUT_SECONDS + r.RUNIT_FINISH_TIMEOUT_SECONDS + 2)
        self.assertGreater(r.OWNER_START_LIMIT_SECONDS,
                           3 * (r.OWNER_START_TIMEOUT_SECONDS + 2 * r.OWNER_STOP_TIMEOUT_SECONDS + dbus + 1 + restart))

    def test_no_generated_file_revives_the_retired_python_product_path(self):
        # The v1 product was a Python orchestrator started by
        # host/vprouter@.service (see host/README.md). Nothing a v2 release
        # generates may name that unit template, the orchestrator, its
        # interpreter or its /etc/vprouter/<name>.json configuration.
        self.assertTrue(hasattr(r, 'require_product_path'), 'missing product-path guard')
        for marker in ('orchestrate.py', 'python3', '/etc/vprouter/',
                       'vprouter@', 'docker-compose'):
            with self.subTest(marker=marker):
                self.assertIn(marker, r.RETIRED_PRODUCT_MARKERS)
        for manager in ('systemd', 'runit'):
            for f in r.services(manager, 'max-vprouter', 'candidate-1'):
                for marker in r.RETIRED_PRODUCT_MARKERS:
                    with self.subTest(manager=manager, path=f['path'], marker=marker):
                        self.assertNotIn(marker, f['path'])
                        self.assertNotIn(marker, f['content'] or '')
        # The generated release directory and descriptor pass the same guard.
        for manager in ('systemd', 'runit'):
            manifest = r.ownership_manifest(manager, 'max-vprouter', 'candidate-1', 'state-v1')
            self.assertEqual(r.require_product_path(manifest['files']), manifest['files'])
        # The guard refuses a revived path or command wherever it appears.
        for bad in ({'path': '/etc/systemd/system/vprouter@.service', 'content': ''},
                    {'path': '/etc/sv/x/run',
                     'content': '#!/bin/sh\nexec /usr/bin/python3 orchestrate.py serve\n'},
                    {'path': '/etc/vprouter/max-vprouter.json', 'content': ''},
                    {'path': '/etc/sv/x/run',
                     'content': 'exec x serve --config /etc/vprouter/max-vprouter.json\n'},
                    {'path': '/etc/sv/x/run', 'content': 'exec docker-compose up\n'}):
            with self.subTest(bad=bad['path']), self.assertRaises(ValueError):
                r.require_product_path([bad])
        # A directory entry carries no content and must still pass unchanged.
        entries = [{'path': SV, 'content': None}]
        self.assertEqual(r.require_product_path(entries), entries)


# Removing path validation, owner/content comparison, or readiness refusal must fail these.
class Plans(unittest.TestCase):
    def manifest(self, version='candidate-1'):
        self.assertTrue(hasattr(r, 'ownership_manifest'), 'missing ownership manifest')
        return r.ownership_manifest('systemd', 'max-vprouter', version, 'state-v1')

    def test_uninstall_exact_owned_only_and_idempotent_empty_install(self):
        m = self.manifest()
        observed = {f['path']: f for f in m['files']}
        observed['/var/lib/vprouter/identity'] = {'foreign': True}
        plan = r.plan('uninstall', m, None, observed)
        self.assertEqual(set(plan['remove']), {f['path'] for f in m['files']})
        self.assertFalse(plan['release_ready'])
        self.assertEqual(plan, r.plan('uninstall', m, None, observed))
        install = r.plan('install', None, m, {})
        self.assertEqual(install['write'], m['files'])
        self.assertEqual(r.plan('install', None, m, {f['path']: f for f in m['files']})['write'], [])

    def test_foreign_mutated_and_injected_inputs_refuse(self):
        import copy
        m = self.manifest()
        for field, bad in [('uid', 10), ('mode', 0o777), ('sha256', '0' * 64), ('owner', 'foreign')]:
            with self.subTest(field=field):
                observed = {f['path']: copy.deepcopy(f) for f in m['files']}
                observed[m['files'][0]['path']][field] = bad
                with self.assertRaises(ValueError):
                    r.plan('uninstall', m, None, observed)
        for bad in ('x\nExecStart=evil', 'x%u', 'x$HOME', '../x', 'x/y', 'x"', 'é', 'x\x00', '', 'x'*49):
            for manager in ('systemd', 'runit'):
                with self.subTest(bad=bad, manager=manager), self.assertRaises(ValueError):
                    r.services(manager, bad, 'candidate-1')
        mutated = copy.deepcopy(m)
        mutated['files'][0]['path'] = '/var/lib/vprouter/identity'
        with self.assertRaises(ValueError):
            r.plan('uninstall', mutated, None, {})

    def test_update_and_rollback_exchange_real_directory_preserving_state(self):
        old, new = self.manifest(), self.manifest('candidate-2')
        observed = {f['path']: f for f in old['files']}
        for operation, source, dest in [('update', old, new), ('rollback', old, new)]:
            p = r.plan(operation, source, dest, observed)
            self.assertEqual(p['exchange']['kind'], 'renameat2_RENAME_EXCHANGE_real_directories')
            self.assertEqual(p['steps'][0], 'independent_quarantine_and_client_guards')
            self.assertLess(p['steps'].index('capture_ready_this_boot'), p['steps'].index('protected_workloads'))
            self.assertTrue(p['exchange']['retain_previous'])
        new['state_format'] = 'incompatible'
        with self.assertRaises(ValueError):
            r.plan('rollback', old, new, observed)
        with self.assertRaises(ValueError):
            r.plan('activate', old, new, observed)


class Artifacts(unittest.TestCase):
    def bundle(self):
        self.assertTrue(hasattr(r, 'build_bundle'), 'missing artifact builder')
        import struct
        binaries = {}
        for target, machine in zip(r.TARGETS, (62, 183)):
            # Minimal static ELF64 with one LOAD header, never executed.
            data = bytearray(120)
            data[:7] = b'\x7fELF\x02\x01\x01'
            struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, machine, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
            for name in r.BINARIES:
                binaries[target + '--' + name] = bytes(data)
        repo = Path(__file__).resolve().parents[2]
        lock = (repo / 'Cargo.lock').read_bytes()
        inventories = {arch: (repo / ('docs/rust-v2/programs-' + arch + '.json')).read_bytes()
                       for arch in ('amd64', 'arm64')}
        return r.build_bundle(binaries, lock, inventories, 'c0c730d2a216d68ac493a785de732a055f660d3e',
                              '1.97.0', 'offline-fixture-builder-v1')

    def test_deterministic_inventory_sbom_provenance_and_no_unsigned_release(self):
        files = self.bundle()
        self.assertEqual(files, self.bundle())
        anchor = r.digest(files['SHA256SUMS'])
        report = r.verify_bundle(files, anchor)
        self.assertFalse(report['release_ready'])
        self.assertEqual(report['signature'], 'UNSIGNED')
        sbom = r.parse_json(files['sbom.cdx.json'])
        self.assertEqual(sbom['bomFormat'], 'CycloneDX')
        self.assertTrue(any(c['name'] == 'tailscaled' for c in sbom['components']))
        self.assertTrue(any(c['name'] == 'serde' for c in sbom['components']))
        prov = r.parse_json(files['provenance.json'])
        self.assertEqual(len(prov['subject']), len(r.TARGETS) * len(r.BINARIES))
        with self.assertRaises(ValueError):
            r.verify_bundle(files, anchor, require_release=True)

    def test_every_bundle_byte_and_membership_mutation_refuses(self):
        files = self.bundle()
        anchor = r.digest(files['SHA256SUMS'])
        for name in files:
            with self.subTest(name=name):
                mutated = dict(files)
                mutated[name] += b' '
                with self.assertRaises(ValueError):
                    r.verify_bundle(mutated, anchor)
                del mutated[name]
                with self.assertRaises(ValueError):
                    r.verify_bundle(mutated, anchor)
        for bad in ('../evil', '/evil', 'a//b', 'a/./b', 'a\\b', 'é', 'x\x00', 'x\n', 'extra'):
            with self.subTest(name=bad), self.assertRaises(ValueError):
                r.verify_bundle(dict(files, **{bad: b'x'}), anchor)
        with self.assertRaises(ValueError):
            r.parse_json(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            r.parse_json(b'{"x":NaN}')

    def test_static_elf_and_exact_target_set_required(self):
        files = self.bundle()
        # Rebuild from verified materials with forged headers / absent target.
        args = r.bundle_inputs(files)
        name = next(iter(args['binaries']))
        for offset, replacement in ((18, b'\x03\x00'), (64, b'\x03\x00\x00\x00'), (54, b'\x00\x00')):
            mutated = dict(args)
            mutated['binaries'] = dict(args['binaries'])
            data = bytearray(mutated['binaries'][name])
            data[offset:offset+len(replacement)] = replacement
            mutated['binaries'][name] = bytes(data)
            with self.assertRaises(ValueError):
                r.build_bundle(**mutated)
        del args['binaries'][name]
        with self.assertRaises(ValueError):
            r.build_bundle(**args)


class FixturePublication(unittest.TestCase):
    bundle = Artifacts.bundle
    def fixture(self, root):
        import os
        os.chmod(root, 0o700)
        (root / 'offline-release.fixture').write_bytes(b'offline-release-fixture-v1\n')
        (root / '.release.lock').write_bytes(b'offline-release-lock-v1\n')
        for name in ('offline-release.fixture', '.release.lock'):
            os.chmod(root / name, 0o600)

    def test_publish_reopen_identical_and_refuse_all_metadata_attacks(self):
        import os
        import tempfile
        files = self.bundle()
        anchor = r.digest(files['SHA256SUMS'])
        self.assertTrue(hasattr(r, 'FixtureStore'), 'missing fixture publication')
        for attack in ('symlink', 'hardlink', 'mode', 'timestamp', 'extra', 'missing', 'rename-over'):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                with r.FixtureStore(root) as store:
                    store.publish(files, anchor)
                    self.assertEqual(store.read(anchor)['release_ready'], False)
                    store.publish(files, anchor)
                    leaf = root / 'bundle' / 'manifest.json'
                    if attack == 'symlink':
                        leaf.unlink()
                        leaf.symlink_to(root / 'offline-release.fixture')
                    elif attack == 'hardlink':
                        leaf.unlink()
                        os.link(root / 'offline-release.fixture', leaf)
                    elif attack == 'mode':
                        os.chmod(leaf, 0o666)
                    elif attack == 'timestamp':
                        os.utime(leaf, ns=(0, 1))
                    elif attack == 'extra':
                        (root / 'bundle' / 'extra').write_bytes(b'foreign')
                    elif attack == 'missing':
                        leaf.unlink()
                    else:
                        leaf.rename(root / 'retained')
                        leaf.write_bytes(b'foreign')
                        os.chmod(leaf, 0o444)
                        os.utime(leaf, ns=(0, 0))
                    with self.assertRaises((ValueError, OSError)):
                        store.read(anchor)

    def test_fault_at_every_publish_boundary_retains_evidence_and_recovers(self):
        import tempfile
        self.assertTrue(hasattr(r, 'FixtureStore'), 'missing fixture publication')
        files = self.bundle()
        anchor = r.digest(files['SHA256SUMS'])
        checkpoints = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.fixture(root)
            with r.FixtureStore(root) as store:
                store.publish(files, anchor, checkpoint=checkpoints.append)
        self.assertIn('before_rename', checkpoints)
        self.assertIn('after_directory_fsync', checkpoints)
        for boundary in range(len(checkpoints)):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.fixture(root)
                cursor = [0]
                def fault(_):
                    i = cursor[0]
                    cursor[0] += 1
                    if i == boundary:
                        raise OSError('injected interruption')
                with r.FixtureStore(root) as store:
                    with self.assertRaises(OSError):
                        store.publish(files, anchor, checkpoint=fault)
                    store.recover(files, anchor)
                    store.publish(files, anchor)
                    before = {p.name: p.read_bytes() for p in (root / 'bundle').iterdir()}
                    store.publish(files, anchor)
                    self.assertEqual(before, {p.name: p.read_bytes() for p in (root / 'bundle').iterdir()})
                    self.assertEqual(store.read(anchor)['status'], 'OFFLINE_INTEGRITY_ONLY')

    def test_root_lock_pending_symlink_and_rename_attacks_never_adopt_or_delete(self):
        import os
        import tempfile
        self.assertTrue(hasattr(r, 'FixtureStore'), 'missing fixture publication')
        files = self.bundle()
        anchor = r.digest(files['SHA256SUMS'])
        for attack in ('no-marker', 'symlink-root', 'lock-replace', 'root-replace',
                       'pending-foreign', 'pending-symlink', 'pending-hardlink', 'destination-race'):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                root = parent / 'root'
                root.mkdir(mode=0o700)
                self.fixture(root)
                if attack == 'no-marker':
                    (root / 'offline-release.fixture').unlink()
                    with self.assertRaises((ValueError, OSError)):
                        r.FixtureStore(root)
                    continue
                if attack == 'symlink-root':
                    alias = parent / 'alias'
                    alias.symlink_to(root)
                    with self.assertRaises((ValueError, OSError)):
                        r.FixtureStore(alias)
                    continue
                with r.FixtureStore(root) as store:
                    if attack == 'lock-replace':
                        lock = root / '.release.lock'
                        lock.rename(root / 'old-lock')
                        lock.write_bytes(b'offline-release-lock-v1\n')
                        os.chmod(lock, 0o600)
                    elif attack == 'root-replace':
                        root.rename(parent / 'retained')
                        root.mkdir(mode=0o700)
                        self.fixture(root)
                    elif attack.startswith('pending-'):
                        pending = root / '.pending'
                        pending.mkdir(mode=0o700)
                        leaf = pending / 'manifest.json'
                        if attack == 'pending-foreign':
                            leaf.write_bytes(b'foreign-not-an-owned-prefix')
                            os.chmod(leaf, 0o600)
                        elif attack == 'pending-symlink':
                            leaf.symlink_to(root / 'offline-release.fixture')
                        else:
                            os.link(root / 'offline-release.fixture', leaf)
                        with self.assertRaises((ValueError, OSError)):
                            store.recover(files, anchor)
                        self.assertTrue(leaf.exists())
                    else:
                        def race(label):
                            if label == 'before_rename':
                                (root / 'bundle').mkdir(mode=0o700)
                        with self.assertRaises((ValueError, OSError)):
                            store.publish(files, anchor, checkpoint=race)
                        self.assertTrue((root / '.pending').exists())
                        continue
                    with self.assertRaises((ValueError, OSError)):
                        store.publish(files, anchor)


class ClassClosure(unittest.TestCase):
    def test_ownership_must_cover_real_release_directory_and_binary_bindings(self):
        m = r.ownership_manifest('systemd', 'max-vprouter', 'candidate-1', 'state-v1')
        # Dropping the real release directory inventory must be detected.
        self.assertTrue(any(f['path'].startswith('/opt/vprouter/releases/candidate-1/')
                            for f in m['files']), 'release ownership inventory missing')

    def test_inventory_role_path_swap_is_not_a_valid_pinned_program_input(self):
        import json
        files = Artifacts.bundle(self)
        args = r.bundle_inputs(files)
        inv = json.loads(args['inventories']['amd64'])
        inv['programs'][0]['path'] = '/usr/local/bin/tailscaled'
        args['inventories']['amd64'] = json.dumps(inv).encode()
        with self.assertRaises(ValueError):
            r.build_bundle(**args)

    def test_source_materials_cannot_smuggle_undeclared_host_path_or_timestamp(self):
        args = r.bundle_inputs(Artifacts.bundle(self))
        # Cargo source inventory has no authority to add build-host fields.
        args['lock'] += b'\n[metadata]\nhost_path = "/home/sensitive"\n'
        with self.assertRaises(ValueError):
            r.build_bundle(**args)


class StrictBoundaries(unittest.TestCase):
    def test_unknown_host_preflight_and_unproved_runit_contract_remain_blocked(self):
        self.assertTrue(hasattr(r, 'preflight'), 'missing pure host preflight')
        host = {'os': 'linux', 'distro': 'debian13', 'libc': 'glibc', 'manager': 'systemd',
                'arch': 'x86_64', 'kernel': [6, 1], 'cgroup': 2, 'nft': True, 'wireguard': True, 'tun': True}
        self.assertEqual(r.preflight(host)['status'], 'UNVERIFIED_NATIVE_GATES')
        for field, bad in [('os', 'darwin'), ('distro', 'voidmusl'), ('libc', 'musl'),
                           ('manager', 'openrc'), ('arch', 'riscv64'), ('kernel', [6, 0]),
                           ('cgroup', 1), ('nft', False), ('wireguard', False), ('tun', False)]:
            changed = dict(host, **{field: bad})
            with self.subTest(field=field), self.assertRaises(ValueError):
                r.preflight(changed)
        host.update(distro='void', manager='runit')
        p = r.preflight(host)
        self.assertIn('runit_native_cgroup_watchdog_readiness', p['blocked_on'])
        self.assertFalse(p['release_ready'])

    def test_pure_build_recipe_pins_offline_cross_toolchain_and_four_jobs(self):
        self.assertTrue(hasattr(r, 'build_recipe'), 'missing build recipe')
        recipe = r.build_recipe()
        self.assertEqual(len(recipe), 2)
        for invocation in recipe:
            argv = invocation['argv']
            self.assertIn('--offline', argv)
            self.assertIn('--locked', argv)
            self.assertIn('--release', argv)
            self.assertEqual(argv[argv.index('-j') + 1], '4')
            self.assertEqual(invocation['env']['SOURCE_DATE_EPOCH'], '0')
            self.assertEqual(invocation['env']['CARGO_BUILD_JOBS'], '4')
            self.assertEqual(invocation['execute'], False)

    def test_binary_install_inventory_requires_complete_fixed_name_set(self):
        hashes = {name: 'a' * 64 for name in r.BINARIES}
        m = r.ownership_manifest('runit', 'max-vprouter', 'candidate-1', 'state-v1', hashes)
        binary_paths = {f['path'] for f in m['files'] if f.get('content') is None}
        self.assertEqual(binary_paths, {'/opt/vprouter/releases/candidate-1/' + n for n in r.BINARIES})
        observed = {f['path']: f for f in m['files']}
        self.assertFalse(r.plan('uninstall', m, None, observed)['release_ready'])
        for bad in ('../state', '/identity', 'x%u', 'x$HOME'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                r.ownership_manifest('runit', 'max-vprouter', 'candidate-1', 'state-v1', {bad:'a'*64})
        for path in ('/x/../identity', '//identity', '/a/./b', '/é', '/x\n'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                r.plan('uninstall', m, None, dict(observed, **{path: {}}))

    def test_store_rejects_ancestor_permissions_drift_and_closed_store_is_terminal(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            root = parent / 'fixture'
            root.mkdir(mode=0o700)
            FixturePublication.fixture(self, root)
            files = Artifacts.bundle(self)
            anchor = r.digest(files['SHA256SUMS'])
            with r.FixtureStore(root) as store:
                os.chmod(parent, 0o777)
                try:
                    with self.assertRaises(ValueError):
                        store.publish(files, anchor)
                finally:
                    os.chmod(parent, 0o700)
            with self.assertRaises(ValueError):
                store.publish(files, anchor)


class PreservationAndBounds(unittest.TestCase):
    def test_update_never_schedules_deletion_of_retained_rollback_release(self):
        old = r.ownership_manifest('systemd', 'max-vprouter', 'candidate-1', 'state-v1')
        new = r.ownership_manifest('systemd', 'max-vprouter', 'candidate-2', 'state-v1')
        p = r.plan('update', old, new, {f['path']:f for f in old['files']})
        self.assertFalse(any(path.startswith('/opt/vprouter/releases/candidate-1') for path in p['remove']),
                         'update deletes the retained rollback release')

    def test_modified_directory_time_fifo_sparse_size_and_lock_content_refuse(self):
        import os
        import tempfile
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        for attack in ('directory-time', 'fifo', 'sparse', 'lock-bytes'):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                FixturePublication.fixture(self, root)
                with r.FixtureStore(root) as store:
                    store.publish(files, anchor)
                    leaf = root / 'bundle' / 'manifest.json'
                    if attack == 'directory-time':
                        os.utime(root / 'bundle', ns=(0, 1))
                    elif attack == 'lock-bytes':
                        (root / '.release.lock').write_bytes(b'foreign')
                    else:
                        leaf.unlink()
                        if attack == 'fifo':
                            os.mkfifo(leaf, 0o444)
                        else:
                            with leaf.open('wb') as f:
                                f.truncate(r.MAX_FILE + 1)
                            os.chmod(leaf, 0o444)
                            os.utime(leaf, ns=(0, 0))
                        os.utime(root / 'bundle', ns=(0, 0))
                    with self.assertRaises((ValueError, OSError)):
                        store.read(anchor)

    def test_partial_and_zero_write_and_recovery_interruption_are_bounded(self):
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        original = os.write
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            FixturePublication.fixture(self, root)
            with r.FixtureStore(root) as store:
                # Real filesystem short writes; not a success-returning fake.
                with patch.object(r.os, 'write', side_effect=lambda fd, data: original(fd, data[:31])):
                    store.publish(files, anchor)
                self.assertEqual(store.read(anchor)['status'], 'OFFLINE_INTEGRITY_ONLY')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            FixturePublication.fixture(self, root)
            with r.FixtureStore(root) as store:
                with patch.object(r.os, 'write', return_value=0):
                    with self.assertRaises(ValueError):
                        store.publish(files, anchor)
                self.assertTrue((root / '.pending').exists())
                store.recover(files, anchor)
                store.publish(files, anchor)


class RecoveryAndCustody(unittest.TestCase):
    def test_recovery_before_and_after_each_unlink_replays_safely(self):
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        unlink = os.unlink
        for after in (False, True):
            for boundary in range(len(files)):
                with self.subTest(after=after, boundary=boundary), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    FixturePublication.fixture(self, root)
                    with r.FixtureStore(root) as store:
                        def stop(label):
                            if label == 'before_rename':
                                raise OSError('stop with complete pending')
                        with self.assertRaises(OSError):
                            store.publish(files, anchor, checkpoint=stop)
                        cursor = [0]
                        def fail_unlink(*args, **kwargs):
                            i = cursor[0]
                            cursor[0] += 1
                            if i == boundary and not after:
                                raise OSError('before unlink')
                            value = unlink(*args, **kwargs)
                            if i == boundary and after:
                                raise OSError('after unlink')
                            return value
                        with patch.object(r.os, 'unlink', side_effect=fail_unlink):
                            with self.assertRaises(OSError):
                                store.recover(files, anchor)
                        store.recover(files, anchor)
                        store.recover(files, anchor)
                        store.publish(files, anchor)
                        self.assertFalse(store.read(anchor)['release_ready'])

    def test_lock_contention_and_missing_lock_never_reset_existing_inode(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            FixturePublication.fixture(self, root)
            inode = (root / '.release.lock').stat().st_ino
            with r.FixtureStore(root):
                with self.assertRaises(BlockingIOError):
                    r.FixtureStore(root)
            with r.FixtureStore(root):
                self.assertEqual(inode, (root / '.release.lock').stat().st_ino)
            (root / '.release.lock').unlink()
            with self.assertRaises(FileNotFoundError):
                r.FixtureStore(root)
            self.assertFalse((root / '.release.lock').exists())

    def test_bad_types_are_refused_before_any_payload_data_open(self):
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        original = os.open
        for attack in ('symlink', 'hardlink', 'fifo', 'mode'):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                FixturePublication.fixture(self, root)
                with r.FixtureStore(root) as store:
                    store.publish(files, anchor)
                    leaf = root / 'bundle' / 'manifest.json'
                    leaf.unlink()
                    if attack == 'symlink':
                        leaf.symlink_to(root / 'offline-release.fixture')
                    elif attack == 'hardlink':
                        os.link(root / 'offline-release.fixture', leaf)
                    elif attack == 'fifo':
                        os.mkfifo(leaf, 0o444)
                    else:
                        leaf.write_bytes(b'foreign')
                        os.chmod(leaf, 0o666)
                    os.utime(root / 'bundle', ns=(0, 0))
                    opened = []
                    def tracking(path, *args, **kwargs):
                        opened.append(path)
                        return original(path, *args, **kwargs)
                    with patch.object(r.os, 'open', side_effect=tracking):
                        with self.assertRaises((ValueError, OSError)):
                            store.read(anchor)
                    self.assertNotIn('manifest.json', opened)


class BundleScope(unittest.TestCase):
    def test_sbom_binds_supplied_binaries_separately_from_pinned_inputs(self):
        files = Artifacts.bundle(self)
        bom = r.parse_json(files['sbom.cdx.json'])
        actual = {c['name']:c for c in bom['components'] if c['bom-ref'].startswith('artifact:')}
        expected = {name for name in files if '--' in name}
        self.assertEqual(set(actual), expected)
        for name in expected:
            self.assertEqual(actual[name]['hashes'][0]['content'], r.digest(files[name]))

    def test_extra_unknown_member_is_refused_before_its_data_is_opened(self):
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        original = os.open
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            FixturePublication.fixture(self, root)
            with r.FixtureStore(root) as store:
                store.publish(files, anchor)
                extra = root / 'bundle' / 'unexpected'
                extra.write_bytes(b'foreign')
                os.chmod(extra, 0o444)
                os.utime(extra, ns=(0, 0))
                os.utime(root / 'bundle', ns=(0, 0))
                opened = []
                def tracking(path, *args, **kwargs):
                    opened.append(path)
                    return original(path, *args, **kwargs)
                with patch.object(r.os, 'open', side_effect=tracking):
                    with self.assertRaises(ValueError):
                        store.read(anchor)
                self.assertNotIn('unexpected', opened)


class ExactTypes(unittest.TestCase):
    def test_numeric_aliases_cannot_forge_owned_manifest_or_observations(self):
        import copy
        manifest = r.ownership_manifest('systemd', 'max-vprouter', 'candidate-1', 'state-v1')
        for field, value in (('schema', True), ('release_ready', 0)):
            mutated = copy.deepcopy(manifest)
            mutated[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                r.plan('uninstall', mutated, None, {f['path']:f for f in manifest['files']})
        for field, value in (('uid', False), ('gid', 0.0), ('mode', 420.0)):
            observed = {f['path']:copy.deepcopy(f) for f in manifest['files']}
            observed[manifest['files'][0]['path']][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                r.plan('uninstall', manifest, None, observed)

    def test_boolean_inventory_version_is_not_version_one(self):
        import json
        args = r.bundle_inputs(Artifacts.bundle(self))
        inv = json.loads(args['inventories']['amd64'])
        inv['schema'] = True
        args['inventories']['amd64'] = json.dumps(inv).encode()
        with self.assertRaises(ValueError):
            r.build_bundle(**args)

class ReviewLifecycle(unittest.TestCase):
    # Missing restoration, stale-boot reuse, restart-before-verify and foreign
    # removal must fail. Expectations below come from IMPLEMENTATION.md:49-54.
    def test_all_lifecycle_plans_keep_required_order_and_offline_failure_policy(self):
        import copy
        import contextlib
        from unittest.mock import patch
        prefix = ['independent_quarantine_and_client_guards',
                  'verify_native_authenticated_ownership', 'capture_ready_this_boot',
                  'drain_adapters', 'stop_all_identity_users',
                  'verify_all_identity_users_stopped', 'stopped_state_compatible_backup']
        restart = ['verify_same_identity_then_name', 'controlled_restart',
                   'verify_guard_and_client_coverage', 'protected_workloads', 'commit']
        transitions = {
            'install': ['stage_complete_release'] + restart,
            'update': ['stage_complete_release', 'atomic_exchange'] + restart,
            'rollback': ['select_retained_compatible_stopped_state_backup',
                         'verify_backup_release_state_identity_binding',
                         'stage_complete_release', 'atomic_exchange',
                         'restore_compatible_stopped_state', 'verify_restored_stopped_state'] + restart,
            'uninstall': ['remove_exact_owned_leaves_and_empty_dirs', 'retain_all_guards', 'offline'],
            'reboot-recovery': ['reconcile_persistent_ownership_this_boot',
                                'verify_current_release_and_state_pair'] + restart}
        for manager in ('systemd', 'runit'):
            old = r.ownership_manifest(manager, 'max-vprouter', 'candidate-1', 'state-v1')
            new = r.ownership_manifest(manager, 'max-vprouter', 'candidate-2', 'state-v1')
            for operation, tail in transitions.items():
                current = None if operation == 'install' else (new if operation == 'rollback' else old)
                desired = None if operation == 'uninstall' else (new if operation == 'update' else old)
                observed = {f['path']: copy.deepcopy(f) for f in current['files']} if current else {}
                observed['/var/lib/vprouter/foreign-state'] = {'foreign': True}
                before = copy.deepcopy(observed)
                with self.subTest(manager=manager, operation=operation):
                    # There is no lifecycle executor: planning must stay pure.
                    with contextlib.ExitStack() as no_io:
                        for syscall in ('open', 'stat', 'fstat', 'read', 'scandir', 'mkdir',
                                        'write', 'fsync', 'fchmod', 'utime', 'rename', 'unlink',
                                        'rmdir', 'close'):
                            no_io.enter_context(patch.object(r.os, syscall,
                                side_effect=AssertionError('plan performed IO: ' + syscall)))
                        no_io.enter_context(patch.object(r.fcntl, 'flock',
                            side_effect=AssertionError('plan acquired a native lock')))
                        try:
                            p = r.plan(operation, current, desired, observed)
                        except ValueError as exc:
                            self.fail('valid lifecycle transition refused: ' + str(exc))
                        self.assertEqual(p, r.plan(operation, current, desired, observed))
                    self.assertEqual(p['steps'], prefix + tail)
                    self.assertEqual(p['on_failure'], ['independent_quarantine_and_client_guards',
                        'restore_compatible_release_and_stopped_state_or_leave_offline'])
                    self.assertEqual(p['status'], 'DRAFT_BLOCKED')
                    self.assertIs(p['release_ready'], False)
                    self.assertIs(p['native_authority'], False)
                    self.assertEqual(before, observed)
                    self.assertNotIn('/var/lib/vprouter/foreign-state', p['remove'])
                    self.assertTrue(set(p['remove']) <= ({f['path'] for f in current['files']} if current else set()))
                    if operation == 'rollback':
                        self.assertIn('retained_compatible_stopped_state_backup', p['required'])
                        self.assertIn('verified_stopped_state_restoration', p['required'])
                        self.assertEqual(p['exchange']['from_release'], 'candidate-2')
                        self.assertEqual(p['exchange']['to_release'], 'candidate-1')
                        self.assertFalse(any('/releases/candidate-2' in x for x in p['remove']))
                    if operation == 'reboot-recovery':
                        self.assertEqual(p['write'], [])
                        self.assertEqual(p['remove'], [])
                        self.assertIsNone(p['exchange'])


class ReviewDurability(unittest.TestCase):
    # A successful replay must repair namespace durability even when the last
    # failure removed .pending or installed bundle. Real fsync is kept below.
    def test_recover_retries_final_parent_sync_after_rmdir_or_fsync_failure(self):
        import errno
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        for boundary in ('after_rmdir', 'final_fsync'):
            for reopen in (False, True):
                with self.subTest(boundary=boundary, reopen=reopen), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    FixturePublication.fixture(self, root)
                    store = r.FixtureStore(root)
                    try:
                        def stop(label):
                            if label == 'before_rename':
                                raise OSError(errno.EIO, 'pending')
                        with self.assertRaises(OSError):
                            store.publish(files, anchor, checkpoint=stop)
                        real_sync, real_rmdir = os.fsync, os.rmdir
                        def fail_sync(fd):
                            if fd == store.root:
                                raise OSError(errno.EIO, 'final parent fsync')
                            return real_sync(fd)
                        def fail_rmdir(*a, **kw):
                            real_rmdir(*a, **kw)
                            raise OSError(errno.EIO, 'interrupted after rmdir')
                        with patch.object(r.os, 'fsync', side_effect=fail_sync if boundary == 'final_fsync' else real_sync), \
                             patch.object(r.os, 'rmdir', side_effect=fail_rmdir if boundary == 'after_rmdir' else real_rmdir):
                            with self.assertRaises(OSError):
                                store.recover(files, anchor)
                        self.assertFalse((root / '.pending').exists())
                        if reopen:
                            store.close()
                            store = r.FixtureStore(root)
                        synced = []
                        def track(fd):
                            synced.append(os.fstat(fd).st_ino)
                            return real_sync(fd)
                        with patch.object(r.os, 'fsync', side_effect=track):
                            store.recover(files, anchor)
                        self.assertIn(root.stat().st_ino, synced, 'empty recovery skipped parent fsync')
                    finally:
                        store.close()

    def test_publish_replay_syncs_parent_after_failed_post_rename_fsync(self):
        import errno
        import os
        import tempfile
        from unittest.mock import patch
        files = Artifacts.bundle(self)
        anchor = r.digest(files['SHA256SUMS'])
        real_sync = os.fsync
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            FixturePublication.fixture(self, root)
            with r.FixtureStore(root) as store:
                def fail(fd):
                    if fd == store.root:
                        raise OSError(errno.EIO, 'parent fsync')
                    return real_sync(fd)
                with patch.object(r.os, 'fsync', side_effect=fail):
                    with self.assertRaises(OSError):
                        store.publish(files, anchor)
                synced = []
                def track(fd):
                    synced.append(os.fstat(fd).st_ino)
                    real_sync(fd)
                with patch.object(r.os, 'fsync', side_effect=track):
                    store.publish(files, anchor)
                self.assertIn(root.stat().st_ino, synced, 'existing publication skipped parent fsync')


class DurableSyscalls:
    """Test-only interposer: real calls, one injected error, real fsync receipts.

    Parent obligations survive the failing call and recovery. A receipt is an
    actual successful fsync of that directory inode after its last mutation.
    No production test hook is used to select syscall boundaries.
    """
    def __init__(self, boundary=None, failure=None):
        self.boundary, self.failure = boundary, failure
        self.calls, self.dirty, self.hit = [], set(), False
        self.opened = set()

    def __enter__(self):
        import contextlib
        from unittest.mock import patch
        self.stack = contextlib.ExitStack()
        for name in ('open', 'mkdir', 'write', 'fsync', 'fchmod', 'utime',
                     'rename', 'unlink', 'rmdir', 'close'):
            original = getattr(r.os, name)
            self.stack.enter_context(patch.object(r.os, name, self.wrap(name, original)))
        self.stack.enter_context(patch.object(r.fcntl, 'flock', self.wrap('flock', r.fcntl.flock)))
        return self

    def __exit__(self, *_):
        self.stack.close()

    def wrap(self, name, original):
        def call(*args, **kw):
            import errno
            import os
            # Read-only descriptor opens aren't namespace publications. Keep
            # every close to exercise cleanup after files and directory opens.
            relevant = name != 'open' or bool(args[1] & os.O_CREAT) or args[0] == '.release.lock'
            selected = False
            if relevant:
                index = len(self.calls)
                self.calls.append(name)
                selected = index == self.boundary and not self.hit
                if selected:
                    self.hit = True
                    if self.failure in (errno.EIO, errno.ENOSPC, errno.EINTR):
                        raise OSError(self.failure, 'injected before ' + name)
                    if self.failure == 'zero' and name == 'write':
                        return 0
                    if self.failure == 'short' and name == 'write':
                        args = (args[0], args[1][:max(1, len(args[1]) // 2)])
            result = original(*args, **kw)
            if name == 'open':
                self.opened.add(result)
            elif name == 'close':
                self.opened.discard(args[0])
            if name in ('mkdir', 'unlink', 'rmdir') or (name == 'open' and args[1] & os.O_CREAT):
                self.dirty.add(os.fstat(kw['dir_fd']).st_ino)
            elif name == 'rename':
                self.dirty.update(os.fstat(kw[k]).st_ino for k in ('src_dir_fd', 'dst_dir_fd'))
            elif name == 'fsync':
                self.dirty.discard(os.fstat(args[0]).st_ino)
            if selected and self.failure == 'after':
                raise OSError(errno.EIO, 'interrupted after ' + name)
            return result
        return call

    def process_exit(self):
        # Test-only process teardown model for interrupted constructor/close:
        # close leaked FDs just as kernel exit would; preserve every file byte.
        import os
        for fd in list(self.opened):
            try:
                os.close(fd)
            except OSError:
                pass
        self.opened.clear()


class ReviewSyscallSweep(unittest.TestCase):
    def test_every_durable_syscall_boundary_recovers_syncs_parents_and_replays(self):
        import errno
        import tempfile
        args = r.bundle_inputs(Artifacts.bundle(self))
        # Tiny public dependency inventory makes exhaustive fault replay cheap;
        # the real-size inventory is independently covered by Artifacts tests.
        args['lock'] = b'version = 4\n[[package]]\nname = "fixture"\nversion = "1"\n'
        files = r.build_bundle(**args)
        anchor = r.digest(files['SHA256SUMS'])
        coverage, cases = {}, 0

        def pending(store):
            def stop(label):
                if label == 'before_rename':
                    raise OSError('retain complete pending')
            with self.assertRaises(OSError):
                store.publish(files, anchor, checkpoint=stop)

        def snapshot(root):
            return {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                    for p in (root / 'bundle').iterdir()}

        for operation in ('publish', 'recover', 'publish-replay', 'recover-empty', 'recover-bundle'):
            def prepare(root):
                FixturePublication.fixture(self, root)
                if operation != 'publish':
                    with r.FixtureStore(root) as store:
                        if operation == 'recover':
                            pending(store)
                        elif operation != 'recover-empty':
                            store.publish(files, anchor)

            def perform(root, holder):
                store = r.FixtureStore(root)
                holder.append(store)
                if operation.startswith('publish'):
                    store.publish(files, anchor)
                else:
                    store.recover(files, anchor)
                store.close()

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                prepare(root)
                with DurableSyscalls() as trace:
                    perform(root, [])
                boundaries = trace.calls
            coverage[operation] = len(boundaries)
            for index, syscall in enumerate(boundaries):
                failures = [errno.EIO, errno.ENOSPC, errno.EINTR, 'after']
                if syscall == 'write':
                    failures += ['zero', 'short']
                for failure in failures:
                    for reopen in (False, True):
                        cases += 1
                        with self.subTest(operation=operation, index=index, syscall=syscall,
                                          failure=failure, reopen=reopen), tempfile.TemporaryDirectory() as tmp:
                            root = Path(tmp)
                            prepare(root)
                            holders = []
                            with DurableSyscalls(index, failure) as trace:
                                try:
                                    perform(root, holders)
                                except (OSError, ValueError):
                                    self.assertNotEqual(failure, 'short')
                                else:
                                    self.assertEqual(failure, 'short', 'injected fault was swallowed')
                                self.assertTrue(trace.hit)
                                # Visible target is wholly absent/old or new,
                                # never a partial bundle, under every error.
                                if (root / 'bundle').exists():
                                    self.assertEqual({p.name: p.read_bytes() for p in (root / 'bundle').iterdir()}, files)
                                store = holders[0] if holders else None
                                if (reopen or store is None or store.lock is None or
                                        store.lock not in trace.opened or store.root not in trace.opened):
                                    if store is not None:
                                        try:
                                            store.close()
                                        except OSError:
                                            pass
                                    trace.process_exit()
                                    store = r.FixtureStore(root)
                                try:
                                    store.recover(files, anchor)
                                    self.assertFalse(trace.dirty, 'recovery left an unsynced mutated parent')
                                    store.publish(files, anchor)
                                    self.assertFalse(trace.dirty, 'publication left an unsynced mutated parent')
                                    first = snapshot(root)
                                    store.recover(files, anchor)
                                    store.publish(files, anchor)
                                    self.assertEqual(first, snapshot(root))
                                finally:
                                    store.close()
                                    trace.process_exit()
        print('Durable syscall boundaries:', coverage, 'fault/replay cases:', cases)


class ReviewELF(unittest.TestCase):
    @staticmethod
    def fixture(machine, sections=False):
        import struct
        data = bytearray(120 if not sections else 256)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, machine, 1, 0, 64,
                         128 if sections else 0, 0, 64, 56, 1, 64 if sections else 0,
                         2 if sections else 0, 1 if sections else 0)
        struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
        if sections:
            # NULL section then a one-byte string table; tables never overlap.
            struct.pack_into('<IIQQQQIIQQ', data, 192, 0, 3, 0, 0, 120, 1, 0, 0, 1, 0)
        return bytes(data)

    @staticmethod
    def three_sections(machine, kind, size, entsize):
        # NULL, section-name STRTAB, one test section whose type/size/entsize vary.
        import struct
        data = bytearray(384)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, machine, 1, 0, 64, 192, 0, 64, 56, 1, 64, 3, 1)
        struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
        data[128:135] = b'\0.note\0'
        struct.pack_into('<IIQQQQIIQQ', data, 256, 0, 3, 0, 0, 128, 7, 0, 0, 1, 0)
        struct.pack_into('<IIQQQQIIQQ', data, 320, 1, kind, 0, 0, 144, size, 0, 0, 1, entsize)
        return bytes(data)

    def test_relocation_section_headers_require_the_fixed_entry_size(self):
        # Review round 2 (M2): zero / wrong entsize on SHT_REL(A) was admitted.
        for machine in (62, 183):
            r.static_elf(self.three_sections(machine, 1, 16, 0), machine)  # control: PROGBITS
            r.static_elf(self.three_sections(machine, 4, 24, 24), machine)  # valid RELA
            r.static_elf(self.three_sections(machine, 9, 16, 16), machine)  # valid REL
            for kind, good in ((4, 24), (9, 16)):
                for entsize in (0, 1, 8, good - 1, good + 1, 2 * good):
                    with self.subTest(machine=machine, kind=kind, entsize=entsize), \
                            self.assertRaises(ValueError):
                        r.static_elf(self.three_sections(machine, kind, 2 * good, entsize), machine)
                with self.subTest(machine=machine, kind=kind, size='not-a-multiple'), \
                        self.assertRaises(ValueError):
                    r.static_elf(self.three_sections(machine, kind, good + 1, good), machine)

    def test_relocation_section_link_and_info_are_bounded(self):
        # Controller-fix review M1/M2: sh_link must be 0 or a symbol table, sh_info
        # must index a section even when SHF_INFO_LINK is clear (0 stays valid).
        import struct
        for machine in (62, 183):
            for kind, good in ((4, 24), (9, 16)):
                base = bytearray(self.three_sections(machine, kind, good, good))
                r.static_elf(bytes(base), machine)  # control: link 0, info 0
                for link in (1, 2, 3, 0xffffffff):  # NULL-adjacent STRTAB, itself, out of range
                    data = bytearray(base)
                    struct.pack_into('<I', data, 320 + 40, link)
                    with self.subTest(machine=machine, kind=kind, link=link), \
                            self.assertRaises(ValueError):
                        r.static_elf(bytes(data), machine)
                for info in (3, 4, 0xffffffff):
                    for flags in (0, 0x40):
                        data = bytearray(base)
                        struct.pack_into('<I', data, 320 + 44, info)
                        struct.pack_into('<Q', data, 320 + 8, flags)
                        with self.subTest(machine=machine, kind=kind, info=info, flags=flags), \
                                self.assertRaises(ValueError):
                            r.static_elf(bytes(data), machine)
                data = bytearray(base)
                struct.pack_into('<I', data, 320 + 44, 1)  # info -> existing section
                r.static_elf(bytes(data), machine)

    def test_generated_header_mutations_and_truncations_for_both_targets(self):
        import struct
        fields = [
            ('type', 16, 'H', [0, 1, 3, 0xffff]),
            ('machine', 18, 'H', [0, 3, 0xffff]),
            ('version', 20, 'I', [0, 2, 0xffffffff]),
            ('entry', 24, 'Q', [120, 0xffffffffffffffff]),
            ('phoff', 32, 'Q', [0, 1, 63, 65, 120, 0xffffffffffffffff]),
            ('shoff', 40, 'Q', [1, 64, 120, 0xffffffffffffffff]),
            ('flags', 48, 'I', [1, 0xffffffff]),
            ('ehsize', 52, 'H', [0, 1, 63, 65, 0xffff]),
            ('phentsize', 54, 'H', [0, 1, 55, 57, 0xffff]),
            ('phnum', 56, 'H', [0, 2, 257, 0xffff]),
            ('shentsize', 58, 'H', [1, 63, 65, 0xffff]),
            ('shnum', 60, 'H', [1, 2, 0xffff]),
            ('shstrndx', 62, 'H', [1, 2, 0xffff]),
            ('p_type', 64, 'I', [0, 2, 3]),
            ('p_flags', 68, 'I', [0, 8, 0xffffffff]),
            ('p_offset', 72, 'Q', [1, 120, 0xffffffffffffffff]),
            ('p_vaddr', 80, 'Q', [1, 0xffffffffffffffff]),
            ('p_paddr', 88, 'Q', [0xffffffffffffffff]),
            ('p_filesz', 96, 'Q', [121, 0xffffffffffffffff]),
            ('p_memsz', 104, 'Q', [0, 119]),
            ('p_align', 112, 'Q', [3, 0xffffffffffffffff])]
        for machine in (62, 183):
            valid = self.fixture(machine)
            r.static_elf(valid, machine)
            r.static_elf(self.fixture(machine, sections=True), machine)
            for byte in range(16):
                allowed = {valid[byte]} if byte != 7 else {0, 3}
                for value in range(256):
                    data = bytearray(valid)
                    data[byte] = value
                    with self.subTest(machine=machine, ident=byte, value=value):
                        if value in allowed:
                            r.static_elf(bytes(data), machine)
                        else:
                            with self.assertRaises(ValueError):
                                r.static_elf(bytes(data), machine)
            for name, offset, fmt, values in fields:
                for value in values:
                    data = bytearray(valid)
                    struct.pack_into('<' + fmt, data, offset, value)
                    with self.subTest(machine=machine, field=name, value=value), self.assertRaises(ValueError):
                        r.static_elf(bytes(data), machine)
            sectioned = self.fixture(machine, sections=True)
            for length in range(len(sectioned)):
                with self.subTest(machine=machine, length=length), self.assertRaises(ValueError):
                    r.static_elf(sectioned[:length], machine)
            for length in range(len(valid)):
                with self.subTest(machine=machine, minimal_length=length), self.assertRaises(ValueError):
                    r.static_elf(valid[:length], machine)
            # Permitted declarations are not rejected simply for being different.
            for offset, fmt, value in [(7, 'B', 3), (24, 'Q', 1), (88, 'Q', 123),
                                       (68, 'I', 1), (68, 'I', 7),
                                       (104, 'Q', 121), (104, 'Q', 0xffffffffffffffff),
                                       (112, 'Q', 0), (112, 'Q', 1)]:
                data = bytearray(valid)
                struct.pack_into('<' + fmt, data, offset, value)
                r.static_elf(bytes(data), machine)

    def test_section_headers_and_program_overlap_ranges(self):
        import struct
        for machine in (62, 183):
            valid = self.fixture(machine, sections=True)
            for offset, fmt, values in [
                (40, 'Q', [64, 119, 129, 0xffffffffffffffff]),
                (58, 'H', [0, 63, 65]), (60, 'H', [1, 3, 0xffff]),
                (62, 'H', [2, 0xffff]), (128, 'I', [1]),
                (192, 'I', [1, 0xffffffff]), (196, 'I', [0, 0xffffffff]),
                (200, 'Q', [0xffffffffffffffff]),
                (208, 'Q', [0xffffffffffffffff]),
                (216, 'Q', [256, 0xffffffffffffffff]),
                (224, 'Q', [257, 0xffffffffffffffff]),
                (232, 'I', [2, 0xffffffff]), (236, 'I', [0xffffffff]),
                (240, 'Q', [3, 0xffffffffffffffff]), (248, 'Q', [2, 0xffffffffffffffff])]:
                for value in values:
                    data = bytearray(valid)
                    struct.pack_into('<' + fmt, data, offset, value)
                    with self.subTest(machine=machine, offset=offset, value=value), self.assertRaises(ValueError):
                        r.static_elf(bytes(data), machine)
            # Two disjoint valid LOADs; a table covered by a LOAD is legal ELF.
            data = bytearray(240)
            data[:120] = self.fixture(machine)
            struct.pack_into('<H', data, 56, 2)
            struct.pack_into('<IIQQQQQQ', data, 120, 1, 4, 200, 200, 0, 40, 40, 1)
            r.static_elf(bytes(data), machine)
            for offset, value in ((128, 119), (136, 119), (152, 41), (136, 0xffffffffffffffff)):
                bad = bytearray(data)
                struct.pack_into('<Q', bad, offset, value)
                with self.subTest(machine=machine, overlap=offset), self.assertRaises(ValueError):
                    r.static_elf(bytes(bad), machine)
            for kind in (2, 3):
                bad = bytearray(data)
                struct.pack_into('<I', bad, 120, kind)
                with self.assertRaises(ValueError):
                    r.static_elf(bytes(bad), machine)

    def test_tls_sizes_phdr_binding_and_section_fixed_entry_sizes(self):
        import struct
        for machine in (62, 183):
            # TLS can overlap its containing LOAD; it must fit total TLS memory.
            tls = bytearray(240)
            tls[:120] = self.fixture(machine)
            struct.pack_into('<H', tls, 56, 2)
            struct.pack_into('<IIQQQQQQ', tls, 120, 7, 4, 200, 200, 0, 40, 40, 1)
            r.static_elf(bytes(tls), machine)
            bad = bytearray(tls)
            struct.pack_into('<Q', bad, 160, 39)
            with self.subTest(machine=machine, field='tls_size'), self.assertRaises(ValueError):
                r.static_elf(bytes(bad), machine)
            # PHDR itself describes the complete program table and precedes LOAD.
            phdr = bytearray(176)
            phdr[:64] = self.fixture(machine)[:64]
            struct.pack_into('<H', phdr, 56, 2)
            struct.pack_into('<IIQQQQQQ', phdr, 64, 6, 4, 64, 64, 0, 112, 112, 8)
            struct.pack_into('<IIQQQQQQ', phdr, 120, 1, 5, 0, 0, 0, 176, 176, 4096)
            r.static_elf(bytes(phdr), machine)
            for offset, value in ((72, 65), (80, 65), (96, 111), (104, 111)):
                bad = bytearray(phdr)
                struct.pack_into('<Q', bad, offset, value)
                with self.subTest(machine=machine, phdr=offset), self.assertRaises(ValueError):
                    r.static_elf(bytes(bad), machine)
            # An allocated, fixed-width init array is valid only with 8-byte entries.
            section = bytearray(self.fixture(machine, sections=True))
            struct.pack_into('<H', section, 62, 0)  # no section-name string table
            struct.pack_into('<IIQQQQIIQQ', section, 192, 0, 14, 0, 0, 120, 8, 0, 0, 8, 8)
            r.static_elf(bytes(section), machine)
            for entsize in (0, 1, 4, 16):
                bad = bytearray(section)
                struct.pack_into('<Q', bad, 248, entsize)
                with self.subTest(machine=machine, array_entsize=entsize), self.assertRaises(ValueError):
                    r.static_elf(bytes(bad), machine)

    def test_malformed_size_fields_refuse_newly_anchored_packaging(self):
        import struct
        args = r.bundle_inputs(Artifacts.bundle(self))
        for target in r.TARGETS:
            name = target + '--vprouter'
            for offset, fmt, value in ((52, 'H', 0), (104, 'Q', 0)):
                bad = dict(args, binaries=dict(args['binaries']))
                data = bytearray(bad['binaries'][name])
                struct.pack_into('<' + fmt, data, offset, value)
                bad['binaries'][name] = bytes(data)
                with self.subTest(target=target, offset=offset), self.assertRaises(ValueError):
                    r.build_bundle(**bad)

    def test_generated_reserved_flag_bits_and_valid_os_processor_bits(self):
        import struct
        # ELF64 gABI SHF_MASKOS=0x0ff00000, SHF_MASKPROC=0xf0000000;
        # standard flags occupy bits0..11 except reserved bit3.
        for machine in (62, 183):
            valid = self.fixture(machine, sections=True)
            for bit in range(64):
                data = bytearray(valid)
                struct.pack_into('<Q', data, 200, 1 << bit)
                with self.subTest(machine=machine, section_flag_bit=bit):
                    if bit in (3, *range(12, 20), *range(32, 64)):
                        with self.assertRaises(ValueError):
                            r.static_elf(bytes(data), machine)
                    else:
                        try:
                            r.static_elf(bytes(data), machine)
                        except ValueError as exc:
                            self.fail('permitted section flag refused: ' + str(exc))
            for offset, fmt in ((48, 'I'), (68, 'I')):
                for bit in range(32):
                    if offset == 68 and bit < 3:
                        continue
                    data = bytearray(self.fixture(machine))
                    struct.pack_into('<' + fmt, data, offset, (5 if offset == 68 else 0) | (1 << bit))
                    with self.subTest(machine=machine, offset=offset, flag_bit=bit), self.assertRaises(ValueError):
                        r.static_elf(bytes(data), machine)


class RoleImages(unittest.TestCase):
    """A confined role is execve'd with no loader reachable, so its image must
    be statically linked: empty environment, zero capabilities, uid 65534 and
    an AF_UNIX-only seccomp filter leave no way to run ld.so. `process::elf`
    (crates/vprouter-launch/src/process.rs) refuses PT_INTERP/PT_DYNAMIC at
    launch; this check moves that refusal to release preparation."""

    @staticmethod
    def with_segment(machine, kind):
        """The static fixture plus one extra program header of type `kind`."""
        import struct
        data = bytearray(176)
        data[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHIQQQIHHHHHH', data, 16, 2, machine, 1, 0, 64, 0, 0,
                         64, 56, 2, 0, 0, 0)
        struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 176, 176, 4096)
        struct.pack_into('<IIQQQQQQ', data, 120, kind, 4, 0, 0, 0, 0, 0, 8)
        return bytes(data)

    def test_role_image_admits_a_static_et_exec(self):
        self.assertTrue(hasattr(r, 'role_image'), 'missing role image check')
        for machine in (62, 183):
            for sections in (False, True):
                data = ReviewELF.fixture(machine, sections=sections)
                with self.subTest(machine=machine, sections=sections):
                    self.assertEqual(r.role_image(data, machine), len(data))
            # A second non-loadable segment (PT_NOTE) is still static.
            with self.subTest(machine=machine, segment='PT_NOTE'):
                self.assertEqual(r.role_image(self.with_segment(machine, 4), machine), 176)

    def test_role_image_refuses_a_dynamically_linked_binary(self):
        for machine in (62, 183):
            for kind, why in ((3, 'PT_INTERP'), (2, 'PT_DYNAMIC')):
                with self.subTest(machine=machine, segment=why), self.assertRaises(ValueError):
                    r.role_image(self.with_segment(machine, kind), machine)
            # Wrong machine, truncation and a non-ELF payload are refused too.
            for bad in (self.with_segment(183 if machine == 62 else 62, 4),
                        ReviewELF.fixture(machine)[:119], b'#!/bin/sh\n' + bytes(200)):
                with self.subTest(machine=machine, bad=len(bad)), self.assertRaises(ValueError):
                    r.role_image(bad, machine)

    def test_role_image_does_not_depend_on_the_generic_shape_profile(self):
        # role_image re-reads ET_EXEC, PT_INTERP/PT_DYNAMIC and PT_LOAD itself,
        # so relaxing or replacing static_elf cannot silently admit a dynamic
        # role image into a release bundle.
        import struct
        saved = r.static_elf
        r.static_elf = lambda data, machine: None
        try:
            for kind, why in ((3, 'PT_INTERP'), (2, 'PT_DYNAMIC')):
                with self.subTest(segment=why), self.assertRaises(ValueError):
                    r.role_image(self.with_segment(62, kind), 62)
            # ET_DYN is refused even though `process::elf` would admit one: a
            # role image is never handed to an interpreter.
            shared = bytearray(self.with_segment(62, 4))
            struct.pack_into('<H', shared, 16, 3)
            with self.subTest(kind='ET_DYN'), self.assertRaises(ValueError):
                r.role_image(bytes(shared), 62)
            # No PT_LOAD at all is not an image.
            empty = bytearray(self.with_segment(62, 4))
            struct.pack_into('<I', empty, 64, 4)
            with self.subTest(kind='no-load'), self.assertRaises(ValueError):
                r.role_image(bytes(empty), 62)
            # The control still passes with the shape profile stubbed out.
            self.assertEqual(r.role_image(ReviewELF.fixture(62), 62), 120)
        finally:
            r.static_elf = saved

    def test_every_confined_role_binary_is_checked(self):
        # ROLE_BINARIES is what build_bundle feeds through role_image, so a
        # role added to the reviewed program bundle must be added here too.
        self.assertEqual(set(r.ROLE_BINARIES),
                         {'vprouter-gateway-init', 'vprouter-worker-observe',
                          'vprouter-worker-monitor', 'vprouter-worker-enroll'})
        self.assertEqual(set(r.ROLE_BINARIES) - set(r.BINARIES), set())
        # The CLI, the owner and the admit helper run as the host operator or
        # the deployment owner, not as confined role images.
        for host_side in ('vprouter', 'vprouter-owner', 'vprouter-launch-admit'):
            with self.subTest(host_side=host_side):
                self.assertNotIn(host_side, r.ROLE_BINARIES)


class LabDeployment(unittest.TestCase):
    """`deploy_bundle` is the live-lab path: provenance, never a release."""
    COMMIT = 'c8b9123' + '0' * 33
    LAB_TARGET = 'x86_64-unknown-linux-gnu'
    LAB_DEVIATIONS = (
        {'id': 'toolchain', 'expected': 'rustc 1.97.0', 'actual': 'rustc 1.99.0',
         'consequence': 'not the pinned recipe'},
        {'id': 'target', 'expected': 'x86_64-unknown-linux-musl',
         'actual': 'x86_64-unknown-linux-gnu', 'consequence': 'glibc static link'},
        {'id': 'target_set', 'expected': 'both pinned targets', 'actual': 'amd64 only',
         'consequence': 'no aarch64 artefact'},
        {'id': 'libc', 'expected': 'musl', 'actual': 'glibc', 'consequence': 'see target'},
    )

    @classmethod
    def binaries(cls):
        return {name: ReviewELF.fixture(62) for name in r.BINARIES}

    def build(self, **over):
        kwargs = {'binaries': self.binaries(), 'machine': 62, 'target': self.LAB_TARGET,
                  'commit': self.COMMIT, 'toolchain': '1.99.0', 'builder': 'wpt-lab',
                  'deviations': list(self.LAB_DEVIATIONS)}
        kwargs.update(over)
        return r.deploy_bundle(**kwargs)

    def test_a_deployment_never_claims_to_be_a_release(self):
        doc = self.build()
        self.assertEqual(doc['status'], 'LAB_DEPLOYMENT_ONLY')
        self.assertIs(doc['release_ready'], False)
        self.assertIs(doc['reviewed'], False)
        self.assertEqual(doc['signature'], 'UNSIGNED')
        self.assertEqual(doc['pinned_toolchain'], r.PINNED_TOOLCHAIN)
        # No release vocabulary leaks in: an SBOM or in-toto statement would
        # make a lab artefact look reviewable.
        for release_only in ('sbom', 'statement', 'provenance', 'predicate'):
            self.assertNotIn(release_only, doc)
        self.assertEqual({a['name'] for a in doc['artifacts']}, set(r.BINARIES))
        self.assertEqual(doc['sha256sums'].count('\n'), len(r.BINARIES))

    def test_every_divergence_from_the_pinned_recipe_must_be_declared(self):
        # The whole point: a mismatched toolchain or target cannot be built
        # without the record that says so travelling with the artefacts.
        for drop in ('toolchain', 'target', 'target_set', 'libc'):
            kept = [d for d in self.LAB_DEVIATIONS if d['id'] != drop]
            with self.subTest(dropped=drop):
                with self.assertRaises(ValueError) as caught:
                    self.build(deviations=kept)
                self.assertIn(drop, str(caught.exception))
        # A pinned-recipe build still has to declare the partial target set.
        self.assertEqual(r.required_deviations('1.97.0', r.TARGETS[0]), {'target_set'})
        self.assertEqual(r.required_deviations('1.97.0', r.TARGETS[1]), {'target_set'})
        with self.assertRaises(ValueError):
            self.build(toolchain='1.97.0', target=r.TARGETS[0], deviations=[])
        # And the other direction: a governed deviation the build does not have
        # is a contradiction, not extra honesty, so a document cannot be edited
        # to claim the pinned recipe while still carrying its deviation record.
        pinned = [d for d in self.LAB_DEVIATIONS if d['id'] == 'target_set']
        self.assertEqual(self.build(toolchain='1.97.0', target=r.TARGETS[0],
                                    deviations=pinned)['toolchain'], '1.97.0')
        for extra in ('toolchain', 'target', 'libc'):
            spurious = pinned + [d for d in self.LAB_DEVIATIONS if d['id'] == extra]
            with self.subTest(spurious=extra):
                with self.assertRaises(ValueError) as caught:
                    self.build(toolchain='1.97.0', target=r.TARGETS[0], deviations=spurious)
                self.assertIn(extra, str(caught.exception))
        # An ungoverned id stays free: a build may record anything else it knows.
        noted = list(self.LAB_DEVIATIONS) + [
            {'id': 'reviewed_programs', 'expected': 'reviewed musl programs',
             'actual': 'locally built', 'consequence': 'image is lab-only'}]
        self.assertIn('reviewed_programs',
                      [d['id'] for d in self.build(deviations=noted)['deviations']])

    def test_a_deviation_record_is_strictly_shaped(self):
        good = ('toolchain', 'a', 'b', 'c')
        self.assertEqual(r.deviation(*good)['id'], 'toolchain')
        for bad in ('', 'ab', 'A' * 4, 'has space', 'has-dash', '9lead', 'x' * 49):
            with self.subTest(identifier=bad), self.assertRaises(ValueError):
                r.deviation(bad, 'a', 'b', 'c')
        for field in range(1, 4):
            for bad in ('', 'x' * 241, 'two\nlines', None, 7):
                argv = list(good)
                argv[field] = bad
                with self.subTest(field=field, value=repr(bad)), self.assertRaises(ValueError):
                    r.deviation(*argv)
        with self.assertRaises(ValueError):  # a duplicate id hides one of the two
            self.build(deviations=list(self.LAB_DEVIATIONS) + [dict(self.LAB_DEVIATIONS[0])])

    def test_a_deployment_binary_goes_through_the_release_shape_checks(self):
        # Same `static_elf` profile, same `role_image` profile: a dynamically
        # linked role binary is refused on the lab path too.
        import struct
        dyn = bytearray(ReviewELF.fixture(62))
        struct.pack_into('<H', dyn, 16, 3)  # ET_DYN
        for name in r.ROLE_BINARIES:
            binaries = self.binaries()
            binaries[name] = bytes(dyn)
            with self.subTest(role=name), self.assertRaises(ValueError):
                self.build(binaries=binaries)
        for name in r.BINARIES:
            binaries = self.binaries()
            binaries[name] = b'not an elf'
            with self.subTest(binary=name), self.assertRaises(ValueError):
                self.build(binaries=binaries)
        # A deployment is one architecture, so the whole set must be present.
        short = self.binaries()
        short.pop('vprouter-owner')
        with self.assertRaises(ValueError):
            self.build(binaries=short)
        extra = self.binaries()
        extra['vprouter-smuggled'] = ReviewELF.fixture(62)
        with self.assertRaises(ValueError):
            self.build(binaries=extra)

    def test_a_deployment_document_is_re_derived_from_its_bytes(self):
        doc = self.build()
        self.assertEqual(r.verify_deploy_bundle(doc, self.binaries()),
                         {'status': 'LAB_DEPLOYMENT_ONLY', 'release_ready': False,
                          'reviewed': False,
                          'deviations': ['libc', 'target', 'target_set', 'toolchain']})
        # Editing the document to look better than the build does not survive.
        for key, value in (('release_ready', True), ('reviewed', True),
                           ('toolchain', '1.97.0'), ('status', 'RELEASE')):
            edited = dict(doc, **{key: value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.verify_deploy_bundle(edited, self.binaries())
        # And neither does swapping a binary under a kept document.
        swapped = self.binaries()
        swapped['vprouter'] = ReviewELF.fixture(62, sections=True)
        with self.assertRaises(ValueError):
            r.verify_deploy_bundle(doc, swapped)
        with self.assertRaises(ValueError):
            r.verify_deploy_bundle({'status': 'RELEASE'}, self.binaries())

    def test_no_secret_shaped_text_can_enter_a_deployment_document(self):
        # A deployment document is collected into a lab report, so it must
        # carry nothing but names, digests and sizes.
        doc = self.build()
        flat = r.canonical(doc).decode()
        for secret in ('BEGIN', 'PRIVATE', 'auth_key', 'AuthKey', 'tskey-',
                       'mullvad', 'PresharedKey', 'password'):
            self.assertNotIn(secret.lower(), flat.lower())
        for value in ('builder', 'target', 'toolchain'):
            self.assertIsInstance(doc[value], str)
        # Free text is bounded and single-line everywhere it is allowed.
        for record in doc['deviations']:
            self.assertEqual(sorted(record), ['actual', 'consequence', 'expected', 'id'])
            for text in record.values():
                self.assertNotIn('\n', text)
                self.assertLessEqual(len(text), 240)


class RetiredV1Quarantine(unittest.TestCase):
    """WP-O request 4, release/host side: name the defect, refuse the path."""
    UNIT = ('[Unit]\nDescription=vprouter v1 %i\n[Service]\nExecStart=/bin/true\n'
            '[Install]\nWantedBy=multi-user.target\n')

    def test_the_retired_unit_is_reported_with_its_defect_not_without_it(self):
        record = r.quarantine_v1_unit(self.UNIT.encode())
        self.assertEqual(record['path'], 'host/vprouter@.service')
        self.assertIs(record['enable_section'], True)
        self.assertEqual(record['wanted_by'], ['WantedBy=multi-user.target'])
        self.assertIs(record['on_v2_product_path'], False)
        self.assertEqual(record['quarantine'],
                         'migration-baseline-and-leak-lab-input-only')
        self.assertEqual(record['enable_directory'], r.V1_ENABLE_DIRECTORY)
        self.assertTrue(all(step.startswith(('systemctl ', 'rm -f '))
                            for step in record['remediation']))
        self.assertEqual(record['sha256'], r.digest(self.UNIT.encode()))

    def test_the_pinned_bytes_are_stated_as_a_comparison_not_assumed(self):
        # The file's bytes are pinned by the baseline inventory and the leak
        # lab, so a mismatch must show as a false flag, never as a refusal
        # that would make the record unavailable to a report.
        self.assertIs(r.quarantine_v1_unit(self.UNIT.encode())['bytes_pinned'], False)
        self.assertEqual(len(r.V1_RETIRED_UNIT_SHA256), 64)
        self.assertRegex(r.V1_RETIRED_UNIT_SHA256, '^[0-9a-f]{64}$')
        repo_unit = Path(__file__).resolve().parents[2] / 'host' / 'vprouter@.service'
        if repo_unit.is_file():
            live = r.quarantine_v1_unit(repo_unit.read_bytes())
            self.assertIs(live['bytes_pinned'], True)
            self.assertIs(live['enable_section'], True)

    def test_an_enable_symlink_for_the_retired_unit_is_recognised(self):
        for name in ('vprouter@.service', 'vprouter@max.service', 'vprouter@a-b_c.service'):
            with self.subTest(name=name):
                self.assertIs(r.v1_enable_link(name), True)
        for name in ('vprouter-v2-owner@' + DIGEST + '.service', 'vprouter.service',
                     'tailscaled.service', 'vprouter@max.socket', 'vprouter@.service.d',
                     'sub/vprouter@max.service', '', None, 7):
            with self.subTest(name=name):
                self.assertIs(r.v1_enable_link(name), False)

    def test_the_retired_unit_can_never_be_a_generated_v2_file(self):
        # The guard that keeps it off the v2 product path is the same one every
        # generated file goes through, so it cannot drift apart from it.
        with self.assertRaises(ValueError):
            r.require_product_path([{'path': r.V1_RETIRED_UNIT, 'content': self.UNIT,
                                     'mode': 0o644, 'kind': 'file'}])
        with self.assertRaises(ValueError):  # not UTF-8
            r.quarantine_v1_unit(b'\xff\xfe[Install]')
        with self.assertRaises(ValueError):  # not bytes
            r.quarantine_v1_unit(self.UNIT)
        # A generated v2 unit carries no [Install] section of its own.
        files = r.services('systemd', 'max-vprouter', 'candidate-1')
        for entry in files:
            self.assertNotIn('[Install]', entry.get('content') or '')
            self.assertNotIn('vprouter@', (entry.get('content') or '').replace(
                'vprouter@.service', ''))


if __name__ == '__main__':
    unittest.main()
