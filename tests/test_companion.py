import base64
import importlib.util
import json
import os
import ssl
import sys
from pathlib import Path
import tempfile
import socket
import threading
import unittest
from unittest.mock import patch
from unittest import mock

spec = importlib.util.spec_from_file_location('proxman', Path(__file__).parents[1] / 'companion' / 'proxman.py')
proxman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxman)
KEY = base64.b64encode(bytes(range(32))).decode()
WG = f'''[Interface]
PrivateKey = {KEY}
Address = 10.2.0.2/32
DNS = 10.2.0.1
[Peer]
PublicKey = {KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25
'''

class WireGuardTests(unittest.TestCase):
    def test_parser_and_config_use_userspace_and_tunneled_dns(self):
        parsed = proxman.parse_wireguard(WG)
        config = proxman.singbox_config(parsed, 18080)
        self.assertFalse(config['endpoints'][0]['system'])
        self.assertEqual(config['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(config['route']['final'], 'vpn')
        self.assertEqual(config['dns']['servers'][0]['detour'], 'vpn')
        self.assertEqual(config['dns']['servers'][0]['server'], '10.2.0.1')
        self.assertFalse(config.get('outbounds'))
        self.assertEqual(config['endpoints'][0]['peers'][0]['allowed_ips'], ['0.0.0.0/0', '::/0'])

    def test_rejects_shell_hooks_malformed_keys_and_split_routes(self):
        for text in [WG + '\n[Peer]\nPublicKey = nope', WG.replace(KEY, 'not-a-key'), WG.replace('Address =', 'PostUp = rm -rf /\nAddress ='), WG.replace('0.0.0.0/0, ::/0', '10.0.0.0/8'), WG.replace('DNS = 10.2.0.1\n', ''), WG.replace('192.0.2.1', 'server.example.com')]:
            with self.subTest(text=text[:30]), self.assertRaises(ValueError):
                proxman.parse_wireguard(text)

class StoreTests(unittest.TestCase):
    def test_device_wide_desktop_vpn_gateways_cannot_be_added(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            with self.assertRaises(ValueError):
                store.add({'name': 'Desktop VPN', 'provider': 'windscribe', 'port': 1080})

    def test_upgrade_disables_legacy_desktop_gateways_and_prevents_reenabling(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            data = json.loads(store.path.read_text(encoding='utf-8'))
            data['accounts'] = [{'id': 'legacy', 'name': 'Old desktop gateway', 'provider': 'windscribe', 'port': 1080, 'region': '', 'enabled': True}]
            proxman.private_write(store.path, json.dumps(data))
            migrated = proxman.Store(Path(folder))
            self.assertFalse(migrated.public_accounts()[0]['enabled'])
            with self.assertRaises(ValueError): migrated.update('legacy', {'enabled': True})
            migrated.remove('legacy')
            self.assertFalse(migrated.public_accounts())

    def test_multiple_store_instances_do_not_lose_cli_or_api_updates(self):
        with tempfile.TemporaryDirectory() as folder:
            first = proxman.Store(Path(folder))
            second = proxman.Store(Path(folder))
            a = first.add({'name': 'first', 'provider': 'tor', 'port': 19050})
            second.add({'name': 'second', 'provider': 'tor', 'port': 11080})
            self.assertEqual(len(first.public_accounts()), 2)
            second.remove(a['id'])
            self.assertEqual([x['name'] for x in first.public_accounts()], ['second'])

    def test_private_storage_and_public_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            account = store.add({'name': 'Proton NL', 'provider': 'proton', 'wireguard': WG})
            self.assertEqual(account['port'], 18080)
            self.assertNotIn('wireguard', json.dumps(store.public_accounts()))
            self.assertNotIn(KEY, json.dumps(store.public_accounts()))
            self.assertNotIn(KEY, json.dumps(account))
            self.assertTrue(store.token)
            self.assertEqual(proxman.Store(Path(folder)).token, store.token)
            if os.name != 'nt':
                self.assertEqual(store.path.stat().st_mode & 0o777, 0o600)
            store.add({'name': 'second', 'provider': 'proton', 'wireguard': WG})
            self.assertEqual(len(store.public_accounts()), 2)
            self.assertEqual(len({x['port'] for x in store.public_accounts()}), 2)

    def test_managed_tor_wireguard_and_remote_proxy_accounts(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            tor = store.add({'name': 'Automatic Tor', 'provider': 'tor', 'managed': True, 'country': 'nl'})
            self.assertEqual(tor['port'], proxman.TOR_FIRST_PORT)
            self.assertTrue(tor['managed'])
            self.assertEqual(tor['country'], 'nl')
            wg = store.add({'name': 'Other free tier', 'provider': 'wireguard', 'wireguard': WG})
            self.assertEqual(wg['port'], proxman.WIREGUARD_FIRST_PORT)
            proxy = store.add({'name': 'Remote proxy', 'provider': 'proxy', 'host': 'proxy.example.com', 'port': 8080, 'scheme': 'socks5'})
            self.assertEqual(proxy['host'], 'proxy.example.com')
            self.assertEqual(proxy['scheme'], 'socks5')
            # Public metadata must never carry WireGuard key material.
            self.assertNotIn(KEY, json.dumps(store.public_accounts()))
            for value in [
                {'name': 'bad', 'provider': 'proxy', 'host': 'not a host', 'port': 8080},
                {'name': 'bad', 'provider': 'proxy', 'host': 'proxy.example.com', 'port': 0},
                {'name': 'bad', 'provider': 'proxy', 'host': 'proxy.example.com', 'port': 8080, 'scheme': 'ftp'},
                {'name': 'bad', 'provider': 'tor', 'country': 'netherlands'},
                {'name': 'bad', 'provider': 'wireguard', 'host': 'example.com', 'wireguard': WG},
            ]:
                with self.subTest(value=value), self.assertRaises(ValueError):
                    store.add(value)

    def test_remote_proxy_uniqueness_uses_host_and_port(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            first = store.add({'name': 'proxy one', 'provider': 'proxy', 'host': 'One.Example.com', 'port': 8080, 'scheme': 'socks5'})
            self.assertEqual(first['host'], 'one.example.com')
            second = store.add({'name': 'proxy two', 'provider': 'proxy', 'host': 'two.example.com', 'port': 8080, 'scheme': 'http'})
            self.assertEqual(second['port'], 8080)
            with self.assertRaisesRegex(ValueError, 'host and port'):
                store.add({'name': 'duplicate', 'provider': 'proxy', 'host': 'one.example.com', 'port': 8080, 'scheme': 'http'})
            tor = store.add({'name': 'loopback', 'provider': 'tor', 'port': 19050})
            with self.assertRaisesRegex(ValueError, 'local port'):
                store.add({'name': 'duplicate loopback', 'provider': 'tor', 'port': tor['port']})
            # A remote endpoint may use the same number as a local listener.
            store.add({'name': 'remote on local port', 'provider': 'proxy', 'host': 'three.example.com', 'port': tor['port'], 'scheme': 'socks5'})
            # A proxy on a loopback host shares the local port space: claiming the
            # tunnel's port would point the route at the tunnel's own listener.
            with self.assertRaisesRegex(ValueError, 'local port'):
                store.add({'name': 'loopback proxy on tor port', 'provider': 'proxy', 'host': 'localhost', 'port': tor['port'], 'scheme': 'socks5'})
            # The reverse order is rejected too: a tunnel may not take a port that a
            # loopback proxy already holds.
            local_proxy = store.add({'name': 'local socks', 'provider': 'proxy', 'host': '127.0.0.1', 'port': 9050, 'scheme': 'socks5'})
            self.assertEqual(local_proxy['port'], 9050)
            with self.assertRaisesRegex(ValueError, 'local port'):
                store.add({'name': 'tor on proxy port', 'provider': 'tor', 'port': local_proxy['port']})

    def test_diagnosis_reports_why_nothing_can_route(self):
        self.assertEqual(proxman.Runtime.diagnose([])['code'], 'no-accounts')
        disabled = [{'enabled': False, 'healthy': True}]
        self.assertEqual(proxman.Runtime.diagnose(disabled)['code'], 'all-disabled')
        idle = [{'enabled': True, 'healthy': False}]
        self.assertEqual(proxman.Runtime.diagnose(idle)['code'], 'none-healthy')
        ready = [{'enabled': True, 'healthy': True, 'country': 'ca'}, {'enabled': True, 'healthy': False, 'country': 'ca'}]
        self.assertEqual(proxman.Runtime.diagnose(ready), {'level': 'ok', 'code': 'ok', 'message': '1 of 2 enabled tunnels are usable.'})

    def test_rejects_remote_or_paid_or_unknown_gateways_and_duplicate_ports(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            store.add({'name': 'Tor', 'provider': 'tor', 'port': 1080})
            for value in [
                {'name': 'bad', 'provider': 'random', 'port': 1000},
                {'name': 'bad', 'provider': 'windscribe', 'host': 'proxy.example.com', 'port': 1000},
                {'name': 'bad', 'provider': 'tor', 'port': 1080},
                {'name': '', 'provider': 'tor', 'port': 1000},
                {'name': 'bad', 'provider': 'tor', 'port': True},
            ]:
                with self.subTest(value=value), self.assertRaises(ValueError): store.add(value)

    def test_disable_and_remove_are_persisted(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            account = store.add({'name': 'Tor', 'provider': 'tor', 'port': 9050})
            store.update(account['id'], {'enabled': False})
            self.assertFalse(proxman.Store(Path(folder)).public_accounts()[0]['enabled'])
            store.remove(account['id'])
            self.assertEqual(store.public_accounts(), [])

class RuntimeTests(unittest.TestCase):
    def test_failed_start_cleans_private_runtime_config_even_on_normal_close(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            store.add({'name': 'test', 'provider': 'proton', 'wireguard': WG})
            runtime = proxman.Runtime(store, core='fake-core')
            with patch.object(proxman.subprocess, 'run') as run:
                run.return_value.returncode = 1
                runtime.check_once()
            runtime.close()
            self.assertFalse(list(store.root.glob('runtime-*.json')))

    def test_slow_engine_validation_does_not_block_status_api_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            # Not the default port: a live helper may be running a real tunnel on it, and this test
            # is about the status API staying responsive, not about binding a shared port.
            probe = socket.socket()
            probe.bind(('127.0.0.1', 0))
            free_port = probe.getsockname()[1]
            probe.close()
            store.add({'name': 'test', 'provider': 'proton', 'wireguard': WG, 'port': free_port})
            runtime = proxman.Runtime(store, core='fake-core')
            entered, release, responded = threading.Event(), threading.Event(), threading.Event()
            real_run = proxman.subprocess.run
            checked = []
            def validate(cmd, *args, **kwargs):
                # `proxman.subprocess` is the subprocess module itself: a blanket fake also
                # swallowed unrelated calls from other threads — Windows private_write runs
                # `icacls` through subprocess.run, got a Result with no `stdout`, and died on a
                # background AttributeError while `entered` had already been tripped by the icacls
                # call. Fake only the core's `check`; delegate everything else to the real run.
                if list(cmd)[:2] != [runtime.core, 'check']:
                    return real_run(cmd, *args, **kwargs)
                checked.append(list(cmd))
                entered.set(); release.wait(3)
                class Result: returncode = 1
                return Result()
            def snapshot(): runtime.snapshot(); responded.set()
            with patch.object(proxman.subprocess, 'run', side_effect=validate):
                checker = threading.Thread(target=runtime.check_once)
                checker.start()
                self.assertTrue(entered.wait(2))
                # Delegation is proven even where icacls never runs: an unrelated command issued
                # while the core check is faked must still reach the real subprocess.run.
                delegated = proxman.subprocess.run([sys.executable, '-c', ''], capture_output=True, timeout=10)
                self.assertEqual(delegated.returncode, 0, 'an unrelated call did not reach the real subprocess.run')
                reader = threading.Thread(target=snapshot); reader.start()
                responsive = responded.wait(.2)
                release.set(); checker.join(3); reader.join(3)
                runtime.close()
                self.assertTrue(responsive, 'Status was blocked by sing-box validation.')
            self.assertTrue(checked, 'the sing-box `check` never ran — the fake intercepted only unrelated calls')
            self.assertEqual(checked[0][:2], [runtime.core, 'check'])

    def test_shutdown_prevents_queued_accounts_starting(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            for i in range(5): store.add({'name': f'account {i}', 'provider': 'proton', 'wireguard': WG})
            entered, release = threading.Event(), threading.Event()
            created, checked = [], []
            class Process:
                def __init__(self): self.stopped = False
                def poll(self): return 0 if self.stopped else None
                def terminate(self): self.stopped = True
                def kill(self): self.stopped = True
                def wait(self, timeout): return 0
            def launch(*args, **kwargs):
                process = Process(); created.append(process); return process
            def probe(port):
                checked.append(port)
                if len(checked) == 4: entered.set()
                release.wait(5)
                return {'healthy': False, 'checkedAt': proxman.milliseconds()}
            runtime = proxman.Runtime(store, core='fake-core', probe=probe)
            # This test is about shutdown ordering, not about which loopback ports happen to be
            # free on the machine running it: a live helper holding 18081/18082 used to leave
            # only three of the five fixture accounts probeable, so the guard waited forever.
            with patch.object(proxman.subprocess, 'run') as run, patch.object(proxman.subprocess, 'Popen', side_effect=launch), \
                    patch.object(proxman.Runtime, '_assert_port_free', return_value=None), \
                    patch.object(proxman, 'acl_verdict', return_value=True):
                # This test fakes the process layer, so the ACL read is out of scope here: the
                # product refuses an unprovable ACL (`private_write`, covered by
                # tests/test_private_acl.py), and leaving the fake to answer it would make this a
                # shutdown test that fails on Windows for an ACL reason.
                run.return_value.returncode = 0
                runtime.start()
                self.assertTrue(entered.wait(5))
                closer = threading.Thread(target=runtime.close)
                closer.start()
                self.assertTrue(runtime.stop_event.wait(2))
                release.set()
                closer.join(8)
                self.assertFalse(closer.is_alive())
                self.assertEqual(len(created), 4)
                self.assertTrue(all(process.stopped for process in created))

class TrustStoreTests(unittest.TestCase):
    def test_ca_context_always_verifies_and_loads_certificates(self):
        # A python.org build on macOS has no default CA bundle; every tunnel would
        # otherwise be reported unhealthy against real certificate chains.
        context = proxman.ca_context()
        self.assertGreater(len(context.get_ca_certs()), 0)
        self.assertTrue(context.check_hostname)

    def test_the_no_bundle_fallback_still_verifies(self):
        # Ledger row 22: the fallback branch is the one that runs on a stock python.org
        # interpreter, and it is the branch that could quietly become an unverified context.
        # On this host a bundle exists, so the branch is never taken - simulate its world:
        # no SSL_CERT_FILE, no certifi, and none of the well-known bundle paths.
        real_is_file = Path.is_file

        def only_system_paths(path):
            if str(path).endswith(('cert.pem', 'ca-certificates.crt', 'ca-bundle.crt')):
                return False
            return real_is_file(path)

        with mock.patch.object(Path, 'is_file', only_system_paths), \
                mock.patch.dict(os.environ, {'SSL_CERT_FILE': ''}, clear=False), \
                mock.patch.dict(sys.modules, {'certifi': None}):
            context = proxman.ca_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED,
                         'the no-bundle fallback must never disable certificate verification')
        self.assertTrue(context.check_hostname)

    def test_an_explicit_bundle_wins(self):
        from network_fixtures import tls_files
        bundle, _ = tls_files()
        with patch.dict(os.environ, {'SSL_CERT_FILE': str(bundle)}):
            self.assertEqual(len(proxman.ca_context().get_ca_certs()), 1)

    def test_a_machine_with_no_bundle_still_verifies(self):
        # The fallback is the branch a stock python.org build reaches, and it is unreachable
        # while certifi is installed, so asserting CERT_REQUIRED only on the certifi path left
        # the fallback unproven: a `CERT_NONE` there would have passed every other test.
        real = ssl.create_default_context
        def no_bundle(cafile=None, **kwargs):
            if cafile is not None:
                raise OSError('no bundle on this machine')
            return real()
        with patch.object(proxman.ssl, 'create_default_context', side_effect=no_bundle):
            with patch.dict(os.environ, {'SSL_CERT_FILE': ''}):
                context = proxman.ca_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_a_broken_bundle_falls_back_instead_of_disabling_verification(self):
        with patch.dict(os.environ, {'SSL_CERT_FILE': '/nonexistent/bundle.pem'}):
            self.assertEqual(proxman.ca_context().verify_mode, ssl.CERT_REQUIRED)


class AgentMailboxTests(unittest.TestCase):
    def test_saved_credentials_cannot_be_requested_by_an_agent(self):
        # Revealing a saved Proton password is a human action in the options page.
        self.assertNotIn('proton-credentials', proxman.BrowserBroker.COMMANDS)
        broker = proxman.BrowserBroker()
        broker.profiles['a' * 32] = {'profileId': 'a' * 32, 'lastSeen': proxman.milliseconds(), 'state': {}}
        with self.assertRaises(ValueError):
            broker.submit({'profileId': 'a' * 32, 'command': {'type': 'proton-credentials', 'id': 'b' * 32}})

    def test_the_agent_mailbox_still_offers_the_operational_commands(self):
        for command in ('state', 'refresh', 'add-tor', 'test-account', 'new-circuit', 'rotate'):
            self.assertIn(command, proxman.BrowserBroker.COMMANDS)


class ExitCountryTests(unittest.TestCase):
    def test_a_resolved_country_is_normalized_and_cached(self):
        calls = []
        lookup = proxman.CountryLookup(resolver=lambda ip: (calls.append(ip), 'nl')[1])
        self.assertEqual(lookup.country('203.0.113.7'), 'nl')
        self.assertEqual(lookup.country('203.0.113.7'), 'nl')
        self.assertEqual(calls, ['203.0.113.7'], 'the exit IP must be resolved once')

    def test_a_failed_lookup_yields_no_country_and_never_raises(self):
        def broken(ip):
            raise OSError('network down')
        self.assertEqual(proxman.CountryLookup(resolver=broken).country('203.0.113.7'), '')

    def test_nonsense_input_is_rejected_without_a_lookup(self):
        calls = []
        lookup = proxman.CountryLookup(resolver=lambda ip: (calls.append(ip), 'nl')[1])
        for value in ('', 'not-an-ip', '../etc/passwd', '999.1.1.1'):
            self.assertEqual(lookup.country(value), '')
        self.assertEqual(calls, [])

    def test_an_unexpected_code_is_discarded(self):
        self.assertEqual(proxman.CountryLookup(resolver=lambda ip: 'NETHERLANDS').country('203.0.113.7'), '')
        self.assertEqual(proxman.CountryLookup(resolver=lambda ip: '../x').country('203.0.113.7'), '')


    def test_a_failed_lookup_is_not_retried_every_cycle(self):
        calls = []
        def broken(ip):
            calls.append(ip)
            raise OSError('down')
        lookup = proxman.CountryLookup(resolver=broken, failure_ttl=300)
        self.assertEqual(lookup.country('203.0.113.7'), '')
        self.assertEqual(lookup.country('203.0.113.7'), '')
        self.assertEqual(len(calls), 1, 'a failed lookup must be cached briefly')

    def test_a_cached_country_expires(self):
        calls = []
        lookup = proxman.CountryLookup(resolver=lambda ip: (calls.append(ip), 'nl')[1], ttl=0)
        lookup.country('203.0.113.7')
        lookup.country('203.0.113.7')
        self.assertEqual(len(calls), 2, 'ttl=0 must re-resolve')

    def test_the_lookup_can_be_disabled(self):
        with patch.dict(os.environ, {'PROXMAN_GEO': 'off'}):
            self.assertEqual(proxman.CountryLookup(resolver=lambda ip: 'nl').country('203.0.113.7'), '')

    def test_an_unimplemented_proxy_scheme_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            with self.assertRaises(ValueError):
                store.add({'name': 'x', 'provider': 'proxy', 'host': 'proxy.example.com', 'port': 8080, 'scheme': 'https'})


class TorArgumentTests(unittest.TestCase):
    def _args(self, account):
        # Any file works: the launch is mocked. sys.executable exists on every
        # platform, where a hardcoded /usr/bin/true made these tests POSIX-only.
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            runtime = proxman.Runtime(store, tor_binary=sys.executable)
            captured = {}
            class Process:
                def poll(self): return None
                def terminate(self): pass
                def kill(self): pass
                def wait(self, timeout=None): return 0
            def launch(args, **kwargs):
                captured['args'] = args
                return Process()
            with patch.object(runtime, '_assert_port_free'), patch.object(proxman.subprocess, 'Popen', side_effect=launch):
                runtime._start_tor(account)
            runtime.close()
            return captured['args']

    def test_a_pinned_country_forces_that_exit_and_strict_nodes(self):
        args = self._args({'id': 'a' * 32, 'port': 19050, 'managed': True, 'country': 'nl', 'exclude': 'us'})
        self.assertIn('--ExitNodes', args)
        self.assertIn('{nl}', args)
        self.assertIn('--StrictNodes', args)
        self.assertNotIn('--ExcludeExitNodes', args, 'a pinned country wins over the exclusion list')

    def test_excluding_a_jurisdiction_is_passed_through(self):
        args = self._args({'id': 'b' * 32, 'port': 19051, 'managed': True, 'country': '', 'exclude': 'us,ca'})
        self.assertIn('--ExcludeExitNodes', args)
        self.assertIn('{us,ca}', args)


    def test_a_managed_route_keeps_one_circuit_for_the_session(self):
        args = self._args({'id': 'd' * 32, 'port': 19053, 'managed': True, 'country': '', 'exclude': 'us'})
        socks = args[args.index('--SocksPort') + 1]
        self.assertEqual(socks, '127.0.0.1:19053', 'no per-destination isolation flags')
        self.assertIn('--MaxCircuitDirtiness', args)
        self.assertEqual(args[args.index('--MaxCircuitDirtiness') + 1], '86400')
        self.assertEqual(args[args.index('--NewCircuitPeriod') + 1], '86400')

    def test_circuit_lifetime_is_not_a_store_option(self):
        # The long-lived circuit is the only behaviour, so a hand-edited store that still
        # carries the removed `sticky: false` key must not bring back ten-minute rotation.
        args = self._args({'id': 'e' * 32, 'port': 19054, 'managed': True, 'country': '', 'exclude': 'us', 'sticky': False})
        self.assertIn('--MaxCircuitDirtiness', args)
        self.assertEqual(args[args.index('--MaxCircuitDirtiness') + 1], '86400')

    def test_the_control_port_is_loopback_and_cookie_authenticated(self):
        args = self._args({'id': 'c' * 32, 'port': 19052, 'managed': True, 'country': '', 'exclude': 'us'})
        control = args[args.index('--ControlPort') + 1]
        self.assertTrue(control.startswith('127.0.0.1:'))
        self.assertIn('--CookieAuthentication', args)

    def test_a_missing_tor_names_the_install_step_for_the_platform(self):
        for platform, expected in [('win32', 'Tor Browser'), ('darwin', 'brew install tor'), ('linux', "distribution's tor package")]:
            hint = proxman.tor_install_hint(platform)
            self.assertIn(expected, hint, f'{platform} must be told the step that applies there')
            if platform != 'darwin':
                self.assertNotIn(
                    'brew', hint,
                    'a macOS package manager must never be the instruction on another platform',
                )

    def test_a_missing_tor_fails_with_an_actionable_error(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            runtime = proxman.Runtime(store, tor_binary='')
            account = {'id': 'f' * 32, 'port': 19055, 'managed': True, 'country': '', 'exclude': 'us'}
            with patch.object(runtime, 'find_tor', return_value=None):
                with self.assertRaises(ValueError) as raised:
                    runtime._start_tor(account)
            self.assertIn('PROXMAN_TOR', str(raised.exception))
            binary = Path(folder) / 'tor with spaces.exe'
            binary.write_text('')
            with patch.object(runtime, 'TOR_CANDIDATES', ()):
                with patch.object(proxman.shutil, 'which', return_value=None):
                    for label, value in [('unquoted path with spaces', str(binary)),
                                         ('quoted path with spaces', f'"{binary}"')]:
                        with self.subTest(label), patch.dict(os.environ, {'PROXMAN_TOR': value}):
                            self.assertEqual(runtime.find_tor(), str(binary))
            runtime.close()


class ManagedTorLifecycleTests(unittest.TestCase):
    def test_managed_tor_starts_stops_and_restarts_without_a_tor_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            runtime = proxman.Runtime(store, tor_binary='/fake/tor')
            processes = []
            class Process:
                def __init__(self, args):
                    self.args, self.running, self.terminated = args, True, False
                def poll(self): return None if self.running else 1
                def terminate(self): self.terminated = True; self.running = False
                def kill(self): self.terminated = True; self.running = False
                def wait(self, timeout=None): return 0
            def launch(args, **kwargs):
                process = Process(args); processes.append(process); return process
            account = store.add({'name': 'Lifecycle', 'provider': 'tor', 'managed': True, 'port': 19050,
                                 'country': '', 'exclude': 'us'})
            with patch.object(runtime, '_assert_port_free'), patch.object(runtime, 'find_tor', return_value='/fake/tor'), patch.object(proxman.subprocess, 'Popen', side_effect=launch):
                runtime._start_account(account)
                self.assertEqual(len(processes), 1)
                self.assertIn('--ClientOnly', processes[0].args)
                self.assertTrue(processes[0].args[processes[0].args.index('--ControlPort') + 1].startswith('127.0.0.1:'))
                self.assertIn(account['id'], runtime.control_ports)
                runtime._stop_account(account['id'])
                self.assertTrue(processes[0].terminated)
                self.assertEqual(runtime.processes, {})
                self.assertNotIn(account['id'], runtime.control_ports)
                runtime._start_account(account)
                self.assertEqual(len(processes), 2)
                processes[1].running = False
                runtime._start_account(account)
                self.assertEqual(len(processes), 3, 'a dead managed process must be restarted')
            runtime.close()

    def test_forgetting_an_account_removes_the_files_its_route_owned(self):
        # Deleting the record left tor-<id>/ (control cookie, cached consensus) and
        # runtime-<id>.json in the state directory forever. Observed on a Windows
        # host: accounts=0 while one tor-* directory remained.
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            runtime = proxman.Runtime(store, tor_binary='/fake/tor')
            account = store.add({'provider': 'tor', 'managed': True, 'name': 'QA route'})
            tor_dir = store.root / f"tor-{account['id']}"
            tor_dir.mkdir(parents=True, exist_ok=True)
            (tor_dir / 'control_auth_cookie').write_text('cookie')
            runtime_file = store.root / f"runtime-{account['id']}.json"
            runtime_file.write_text('{}')
            class Process:
                def poll(self): return None
                def terminate(self): pass
                def kill(self): pass
                def wait(self, timeout=None): return 0
            runtime.processes[account['id']] = Process()
            runtime.health[account['id']] = {'healthy': True}
            store.remove(account['id'])
            self.assertTrue(tor_dir.exists(), 'removing the record alone must not be asserted as cleanup')
            runtime.forget_account(account['id'])
            self.assertFalse(tor_dir.exists(), 'the Tor data directory of a deleted route must be gone')
            self.assertFalse(runtime_file.exists(), 'the runtime file of a deleted route must be gone')
            self.assertNotIn(account['id'], runtime.processes)
            self.assertNotIn(account['id'], runtime.health)
            with patch.object(runtime, '_assert_port_free'):
                with patch.object(runtime, 'find_tor', return_value=sys.executable):
                    with patch.object(proxman.subprocess, 'Popen', return_value=Process()):
                        runtime._start_account(account)
            self.assertFalse(tor_dir.exists(), 'a stale health snapshot must not restart a deleted route')
            self.assertNotIn(account['id'], runtime.processes)
            cli_account = store.add({'name': 'CLI route', 'provider': 'tor', 'managed': True, 'port': 19051})
            cli_dir = store.root / f"tor-{cli_account['id']}"
            cli_dir.mkdir()
            runtime.processes[cli_account['id']] = Process()
            store.remove(cli_account['id'])
            runtime._stop_account(cli_account['id'])
            self.assertFalse(cli_dir.exists(), 'a stop after an external remove must finish cleanup')
            self.assertNotIn(cli_account['id'], runtime.processes)
            runtime.close()

    def test_forget_account_cleans_up_without_relying_on_the_stop_path(self):
        # The combined test above passes even when forget_account() stops discarding, because
        # _stop_account() discards too — the audit proved that by removing only the former and
        # watching both suites stay green. Patch the stop path out and require forget_account()
        # itself to remove what the route owned.
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            runtime = proxman.Runtime(store, tor_binary='/fake/tor')
            account = store.add({'provider': 'tor', 'managed': True, 'name': 'isolated cleanup'})
            tor_dir = store.root / f"tor-{account['id']}"
            tor_dir.mkdir(parents=True)
            (tor_dir / 'control_auth_cookie').write_text('cookie')
            runtime_file = store.root / f"runtime-{account['id']}.json"
            runtime_file.write_text('{}')
            store.remove(account['id'])
            with patch.object(runtime, '_stop_account') as stop:
                runtime.forget_account(account['id'])
            self.assertTrue(stop.called, 'forget_account must still stop a running route')
            self.assertFalse(tor_dir.exists(), 'forget_account must discard the Tor data directory itself')
            self.assertFalse(runtime_file.exists(), 'forget_account must discard the runtime file itself')
            runtime.close()

if __name__ == '__main__': unittest.main()
