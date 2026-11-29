"""Guards for the VPN Gate provider.

VPN Gate is the second account-free provider that routes real traffic: the public API lists
volunteer OpenVPN relays as base64 profiles, and the helper provisions one without any human
step. These tests pin the parser, the config builder, the store contract and the routing
order so a refactor cannot quietly turn the provider into a stub — or promote it above the
operator-controlled providers despite its volunteer exits.
"""

import base64
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location('proxman', ROOT / 'companion' / 'proxman.py')
proxman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxman)

# Synthetic profile: the shape VPN Gate serves (tcp on 443, AES-128-CBC, inline TLS material).
# The certificates are placeholder PEM bodies, not key material for any real relay.
PROFILE = """# OpenVPN 2.0 Sample Configuration
dev tun
proto tcp
remote 219.100.37.92 443
cipher AES-128-CBC
data-ciphers AES-128-CBC
auth SHA1
resolv-retry infinite
nobind
persist-key
persist-tun
verb 3
<ca>
-----BEGIN CERTIFICATE-----
PLACEHOLDER-CA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
PLACEHOLDER-CLIENT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
PLACEHOLDER-KEY
-----END PRIVATE KEY-----
</key>
"""


def csv_row(host='public-vpn-1', ip='219.100.37.92', country='Japan', score='2859364',
            proto='tcp', cipher='AES-128-CBC', extra=''):
    profile = PROFILE.replace('proto tcp', f'proto {proto}').replace('cipher AES-128-CBC', f'cipher {cipher}')
    profile = profile.replace('remote 219.100.37.92 443', f'remote {ip} 443')
    encoded = base64.b64encode((profile + extra).encode()).decode()
    return (f'{host},{ip},{score},23,205197109,{country},'
            f'{"JP" if country == "Japan" else "CA"},55,2430256133,7275901,356779729905483,2weeks,'
            f'Operator.{country} Academic Use Only.,,{encoded}')


CSV = '\r\n'.join([
    '*vpn_servers',
    '#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64',
    csv_row(host='jp-fast', ip='219.100.37.92', score='900'),
    csv_row(host='jp-slow', ip='219.100.37.198', score='100'),
    csv_row(host='ca-one', ip='198.27.80.10', country='Canada', score='500'),
    'empty-profile,1.2.3.4,1,1,1,Japan,JP,1,1,1,1,x,y,,',
    '',
])


class VPNGateCsvTests(unittest.TestCase):
    def test_rows_carry_the_decoded_profile_and_country(self):
        servers = proxman.parse_vpngate_csv(CSV)
        self.assertEqual([s['host'] for s in servers], ['jp-fast', 'jp-slow', 'ca-one'])
        self.assertEqual(servers[0]['code'], 'JP')
        self.assertEqual(servers[0]['country'], 'Japan')
        self.assertEqual(servers[2]['code'], 'CA')
        self.assertIn('remote 219.100.37.92 443', servers[0]['config'])
        # A row with an empty profile is skipped rather than producing a broken account.
        self.assertNotIn('empty-profile', [s['host'] for s in servers])

    def test_garbage_profile_is_skipped_not_fatal(self):
        rows = '*vpn_servers\n#header\nbad,1.2.3.4,1,1,1,Japan,JP,1,1,1,1,x,y,,!!!notbase64!!!\n'
        self.assertEqual(proxman.parse_vpngate_csv(rows), [])

    def test_an_unparsable_score_does_not_abort_the_list(self):
        # A malformed Score used to raise out of the parser and abandon every relay.
        rows = CSV.replace(',900,23,', ',n/a,23,')
        servers = proxman.parse_vpngate_csv(rows)
        self.assertEqual([s['host'] for s in servers], ['jp-fast', 'jp-slow', 'ca-one'])
        self.assertEqual(servers[0]['score'], 0)

    def test_a_comma_inside_a_quoted_field_does_not_shift_the_columns(self):
        # `and, more` in the operator message used to shift every later field when the row was
        # split on commas, so the country code and the base64 profile were read from the wrong
        # column. A real CSV reader keeps the columns aligned.
        rows = CSV.replace('Operator.Japan Academic Use Only.', '"Operator, Japan, Academic"')
        servers = proxman.parse_vpngate_csv(rows)
        self.assertEqual([s['host'] for s in servers], ['jp-fast', 'jp-slow', 'ca-one'])
        self.assertEqual([s['code'] for s in servers], ['JP', 'JP', 'CA'])
        self.assertIn('remote 219.100.37.92 443', servers[0]['config'])


class VPNGateProfileTests(unittest.TestCase):
    def test_profile_fields_are_extracted(self):
        profile = proxman.parse_vpngate_ovpn(PROFILE)
        self.assertEqual(profile['server'], '219.100.37.92')
        self.assertEqual(profile['port'], 443)
        self.assertEqual(profile['network'], 'tcp')
        self.assertEqual(profile['cipher'], 'AES-128-CBC')
        self.assertEqual(profile['auth'], 'SHA1')
        self.assertIn('PLACEHOLDER-CA', profile['ca'])
        self.assertIn('PLACEHOLDER-CLIENT', profile['cert'])
        self.assertIn('PLACEHOLDER-KEY', profile['key'])

    def test_unsupported_static_key_is_refused(self):
        with self.assertRaises(ValueError):
            proxman.parse_vpngate_ovpn(PROFILE + '<tls-auth>\nsecret\n</tls-auth>\n')

    def test_program_hooks_are_refused(self):
        for hook in ('up /tmp/evil.sh', 'up\t/tmp/evil.sh', 'down /tmp/x', 'plugin /tmp/x.so', 'script-security 2'):
            with self.assertRaises(ValueError, msg=hook):
                proxman.parse_vpngate_ovpn(PROFILE.replace('verb 3', hook))

    def test_a_bare_directive_does_not_crash_the_parser(self):
        # `cipher` with no value used to raise IndexError, which is not a ValueError and so
        # escaped the caller's relay loop entirely.
        profile = proxman.parse_vpngate_ovpn(PROFILE.replace('cipher AES-128-CBC', 'cipher'))
        self.assertIn(profile['cipher'], proxman.VPNGATE_CIPHERS)

    def test_private_and_loopback_endpoints_are_refused(self):
        # The relay list is third-party input; a private endpoint would make the helper dial
        # this machine or the LAN instead of the internet.
        for endpoint in ('127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '::1'):
            with self.assertRaises(ValueError, msg=endpoint):
                proxman.parse_vpngate_ovpn(PROFILE.replace('remote 219.100.37.92 443', f'remote {endpoint} 443'))

    def test_missing_tls_material_is_refused(self):
        stripped = PROFILE.split('<ca>')[0]
        with self.assertRaises(ValueError):
            proxman.parse_vpngate_ovpn(stripped)

    def test_hostname_endpoint_is_refused(self):
        with self.assertRaises(ValueError):
            proxman.parse_vpngate_ovpn(PROFILE.replace('remote 219.100.37.92 443', 'remote vpn.example.com 443'))

    def test_unknown_cipher_is_not_passed_through(self):
        profile = proxman.parse_vpngate_ovpn(PROFILE.replace('cipher AES-128-CBC', 'cipher BF-CBC')
                                             .replace('data-ciphers AES-128-CBC', 'data-ciphers BF-CBC'))
        # Falls back to the validated default instead of handing the core a cipher it cannot speak.
        self.assertIn(profile['cipher'], proxman.VPNGATE_CIPHERS)


class VPNGateConfigTests(unittest.TestCase):
    def test_config_is_a_userspace_openvpn_endpoint_with_local_socks(self):
        profile = proxman.parse_vpngate_ovpn(PROFILE)
        config = proxman.vpngate_singbox_config(profile, 18085, Path('/a/ca.crt'), Path('/b/c.pem'), Path('/c/k.pem'))
        endpoint = config['endpoints'][0]
        self.assertEqual(endpoint['type'], 'openvpn-client')
        self.assertEqual(endpoint['tag'], 'vpngate')
        self.assertEqual(endpoint['server'], '219.100.37.92')
        self.assertEqual(endpoint['server_port'], 443)
        self.assertEqual(endpoint['network'], 'tcp')
        self.assertEqual(endpoint['data_ciphers'], ['AES-128-CBC'])
        self.assertNotIn('system', endpoint)
        self.assertEqual(config['route']['final'], 'vpngate')
        self.assertEqual(config['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(config['inbounds'][0]['listen_port'], 18085)

    def test_the_bundled_core_accepts_the_generated_profile(self):
        configured_core = os.environ.get('PROXMAN_SING_BOX')
        core = Path(configured_core) if configured_core else ROOT / 'bin' / ('sing-box.exe' if os.name == 'nt' else 'sing-box')
        if configured_core:
            self.assertTrue(core.is_file(), 'The configured sing-box executable must exist')
        if not core.is_file():
            self.skipTest('bundled sing-box is not present')
        profile = proxman.parse_vpngate_ovpn(PROFILE)
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            for name in ('ca.crt', 'client.crt', 'client.key'):
                proxman.private_write(root / name, 'x')
            path = root / 'config.json'
            proxman.private_write(path, json.dumps(proxman.vpngate_singbox_config(
                profile, 18085, root / 'ca.crt', root / 'client.crt', root / 'client.key')))
            import subprocess
            try:
                result = subprocess.run([str(core), 'check', '-c', str(path)], capture_output=True, text=True, timeout=15)
            except OSError as error:
                if configured_core:
                    raise
                # A core built for another platform cannot execute here. That is a real condition the
                # installer must handle, so assert the diagnosis rather than skipping the case: the
                # config must still be valid JSON with a sing-box-shaped inbounds/outbounds pair, and
                # the failure must be the executability of the binary, not the profile it was given.
                # Each OSError names a real cause: an exec format error (8) or a non-native Win32
                # image (193). Anything else is a genuine launch failure and must not pass here.
                # Python maps a foreign Win32 image to winerror 193 with errno 0, and an exec-format
                # error to errno 8; both mean "this binary is not for this machine".
                self.assertTrue(getattr(error, 'errno', None) == 8 or getattr(error, 'winerror', None) == 193,
                                f'the core failed for an unexpected reason: {error}')
                self.assertTrue(Path(core).exists(), 'the binary is present, just not runnable here')
                loaded = json.loads(path.read_text(encoding='utf-8'))
                self.assertTrue(loaded.get('inbounds'), 'the profile still has its local inbound')
                self.assertEqual(loaded.get('route', {}).get('final'), 'vpngate',
                                 'the profile still routes to the VPN Gate endpoint')
                endpoints = loaded.get('endpoints') or []
                self.assertTrue(any(entry.get('tag') == 'vpngate' and 'openvpn' in str(entry.get('type'))
                                    for entry in endpoints),
                                'the profile still describes the VPN Gate OpenVPN endpoint')
                return
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class VPNGateTlsTests(unittest.TestCase):
    def test_a_real_certificate_pair_is_accepted(self):
        from network_fixtures import tls_files
        cert, key = tls_files()
        proxman.validate_tls_material(cert, cert, key)

    def test_placeholder_material_is_refused(self):
        # `sing-box check` accepted the config with placeholder PEM bodies, so the tunnel only
        # failed when it started.
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            for name in ('ca.crt', 'client.crt', 'client.key'):
                proxman.private_write(root / name, 'x\n')
            with self.assertRaises(ValueError):
                proxman.validate_tls_material(root / 'ca.crt', root / 'client.crt', root / 'client.key')


class VPNGateProvisionTests(unittest.TestCase):
    """The relay loop must survive a relay that starts but never carries traffic."""

    def setUp(self):
        self.store = proxman.Store(Path(tempfile.mkdtemp()))
        self.account = self.store.add({'provider': 'vpngate', 'country': 'jp', 'name': 'VPN Gate'})

    def _run(self, verdicts, probe_fn=None, state=None):
        launched, servers = [], []
        if state is not None:
            # A live handle on the launch list, so a caller's probe_fn can key off which relay is
            # actually running instead of how many times it has been asked.
            state['servers'] = servers

        class Process:
            def __init__(self): self.stopped = False
            def poll(self): return 0 if self.stopped else None
            def terminate(self): self.stopped = True
            def kill(self): self.stopped = True
            def wait(self, timeout): return 0

        def popen(args, **kwargs):
            process = Process()
            launched.append(process)
            # Record which relay this launch was configured for, from the config the helper wrote.
            config = json.loads(Path(args[-1]).read_text(encoding='utf-8'))
            servers.append(config['endpoints'][0]['server'])
            return process

        verdict = iter(verdicts)

        def probe(port):
            if probe_fn is not None:
                return {'healthy': probe_fn(), 'checkedAt': proxman.milliseconds()}
            return {'healthy': next(verdict, False), 'checkedAt': proxman.milliseconds()}

        runtime = proxman.Runtime(self.store, core='fake-core', probe=probe)
        runtime._riseup_get = lambda url, limit=None: CSV
        with patch.object(proxman.subprocess, 'run') as run, \
                patch.object(proxman.subprocess, 'Popen', side_effect=popen), \
                patch.object(proxman.Runtime, '_assert_port_free', return_value=None), \
                patch.object(proxman.Runtime, '_gateway_ready', return_value=True), \
                patch.object(proxman, 'validate_tls_material'), \
                patch.object(proxman, 'acl_verdict', return_value=True), \
                patch.object(proxman.time, 'sleep'), \
                patch.object(proxman, 'VPNGATE_RELAY_PROOF_SECONDS', 0.02):
            run.return_value.returncode = 0
            try:
                runtime._start_vpngate(self.account)
                error = None
            except ValueError as caught:
                error = caught
        return launched, servers, error

    def test_a_relay_that_never_passes_traffic_is_replaced_by_the_next_one(self):
        # Relay 1 stays dead; health arrives only once relay 2 is the one running.
        state = {}
        launched, servers, error = self._run([], probe_fn=lambda: len(state['servers']) > 1, state=state)
        self.assertIsNone(error)
        # Highest score first, then the next relay when the first one carries nothing.
        self.assertEqual(servers, ['219.100.37.92', '219.100.37.198'])
        self.assertTrue(launched[0].stopped, 'the failed relay must be stopped, not left holding the port')
        self.assertFalse(launched[1].stopped)

    def test_a_probe_that_fails_while_handshaking_is_retried_not_rejected(self):
        # The SOCKS listener is up before the OpenVPN handshake finishes, so one early failed
        # probe must not discard a working relay.
        calls = {'n': 0}

        def probe_until_ready():
            calls['n'] += 1
            return calls['n'] > 2

        launched, servers, error = self._run([], probe_fn=probe_until_ready)
        self.assertIsNone(error)
        self.assertEqual(len(launched), 1, 'the same relay should be retried before moving on')
        self.assertFalse(launched[0].stopped)
        self.assertEqual(servers, ['219.100.37.92'])

    def test_every_relay_failing_is_reported_as_an_error_not_a_silent_account(self):
        launched, servers, error = self._run([False, False])
        self.assertIsNotNone(error)
        self.assertIn('did not pass traffic', str(error))
        self.assertTrue(all(process.stopped for process in launched))
        self.assertEqual(len(servers), 2, 'both usable relays were tried before giving up')


class VPNGateStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.store = proxman.Store(self.root)

    def test_provider_is_known_and_managed(self):
        self.assertIn('vpngate', proxman.PROVIDERS)
        self.assertIn('vpngate', proxman.Runtime.PROCESS_PROVIDERS)
        account = self.store.add({'provider': 'vpngate', 'country': 'jp', 'name': 'VPN Gate Japan'})
        self.assertTrue(account['managed'])
        self.assertEqual(account['country'], 'jp')
        self.assertGreaterEqual(account['port'], 1024)

    def test_blocked_or_unknown_countries_are_refused(self):
        for country in ('us', 'gb', 'fr', 'zz'):
            with self.assertRaises(ValueError):
                self.store.add({'provider': 'vpngate', 'country': country, 'name': f'VPN Gate {country}'})

    def test_default_country_is_japan(self):
        account = self.store.add({'provider': 'vpngate', 'name': 'VPN Gate'})
        self.assertEqual(account['country'], 'jp')

    def test_removing_the_route_discards_its_artifacts(self):
        account = self.store.add({'provider': 'vpngate', 'country': 'jp', 'name': 'VPN Gate'})
        directory = self.root / f"vpngate-{account['id']}"
        directory.mkdir()
        (directory / 'client.key').write_text('x')
        proxman.discard_account_artifacts(self.root, account['id'])
        self.assertFalse(directory.exists())


if __name__ == '__main__':
    unittest.main()
