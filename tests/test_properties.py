"""Property-based tests for the helper's parsers and store.

Each property holds for every generated input, and the generators produce the
shapes real providers emit: keys are real 32-byte base64 WireGuard keys, ports
fall in the ranges the helper accepts (tunnel ports 1024-65535, WireGuard peer
ports 1-65535), addresses are literal IPv4/CIDR, and account pools mix every
provider the product accepts and every country it can measure. Hypothesis
prints a replayable blob for any failure, so a counterexample can be re-run
exactly.

`tearDownModule` fails when a property generated fewer cases than it declares,
because a property that silently stops running is a false negative: the earlier
suite reported thirteen green properties while the interpreter had no
hypothesis at all.
"""
import base64
import collections
import functools
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import os
import sys
import unittest
from unittest.mock import patch

try:  # dev dependency; the runtime helper itself is stdlib-only
    from hypothesis import HealthCheck, example, given, settings, strategies as st
    HYPOTHESIS = True
except ModuleNotFoundError:  # pragma: no cover - exercised on a bare interpreter
    HYPOTHESIS = False
    class HealthCheck:  # placeholder so the decorators below still compile
        too_slow = None
    def given(*args, **kwargs):
        return lambda fn: fn
    def example(*args, **kwargs):
        return lambda fn: fn
    def settings(*args, **kwargs):
        return lambda fn: fn
    class _Stub:
        def __getattr__(self, name): return self
        def __call__(self, *args, **kwargs): return self
    st = _Stub()

spec = importlib.util.spec_from_file_location('proxman', Path(__file__).parents[1] / 'companion' / 'proxman.py')
proxman = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxman)

# `differing_executors` is suppressed because tests/test_property_guards.py re-invokes each
# property from the guard's executor with a planted defect, on purpose. The properties are
# pure functions of their arguments, so executor identity has no bearing on them.
SUPPRESS = [HealthCheck.too_slow] + ([HealthCheck.differing_executors] if hasattr(HealthCheck, 'differing_executors') else [])
FAST = settings(max_examples=200, deadline=None, suppress_health_check=SUPPRESS)
STORE = settings(max_examples=25, deadline=None, suppress_health_check=SUPPRESS)

# --- generators shaped like real provider data ---------------------------------
octet = st.integers(min_value=0, max_value=255)
ipv4 = st.builds(lambda a, b, c, d: f'{a}.{b}.{c}.{d}', octet, octet, octet, octet)


def _public(raw):
    return ipaddress.ip_address(raw).is_global


# A relay endpoint must be a public address; a private one is not a real provider.
public_ipv4 = ipv4.filter(_public)
wg_key = st.binary(min_size=32, max_size=32).map(lambda raw: base64.b64encode(raw).decode())
local_port = st.integers(min_value=1024, max_value=65535)      # helper-bound SOCKS listener
peer_port = st.integers(min_value=1, max_value=65535)          # WireGuard/OpenVPN peer port
label = st.text(alphabet='abcdefghijklmnopqrstuvwxyz0123456789-', min_size=1, max_size=40).filter(lambda v: v.strip('-') != '')
provider = st.sampled_from(sorted(proxman.PROVIDERS))
# Every code the product can name, plus the mistakes users actually type.
iso_code = st.sampled_from(sorted(proxman.COUNTRIES) + ['uk', 'zz', 'eu', 'xx'])
tld = st.sampled_from(['com', 'net', 'org', 'de', 'nl', 'example'])
hostname = st.tuples(label, tld).map(lambda pair: f'{pair[0]}.{pair[1]}')
# Interface addresses real providers hand out: a private /32 or a /24-era prefix.
private_cidr = st.tuples(
    st.sampled_from(['10.0.0.0/8', '10.2.0.0/16', '172.16.0.0/12', '192.168.0.0/16']),
    st.integers(min_value=16, max_value=32),
).map(lambda pair: f'{next(ipaddress.ip_network(pair[0]).hosts())}/{pair[1]}')

# Measured-case accounting. A property must actually run the examples it claims.
EXAMPLES = collections.Counter()
MINIMUMS = {}


def counted(name, minimum):
    """Record one generated case per invocation and require `minimum` of them."""
    MINIMUMS[name] = minimum

    def decorate(fn):
        @functools.wraps(fn)
        def inner(*args, **kwargs):
            EXAMPLES[name] += 1
            return fn(*args, **kwargs)
        return inner
    return decorate


def tearDownModule():
    if not HYPOTHESIS:
        return
    short = {name: (EXAMPLES[name], minimum) for name, minimum in MINIMUMS.items() if EXAMPLES[name] < minimum}
    if short:
        raise AssertionError(f'properties generated fewer cases than they declare: {short}')


def wireguard(private_key='', public_key='', endpoint='192.0.2.1', port=51820, address='10.2.0.2/32',
              dns='10.2.0.1', allowed='0.0.0.0/0', mtu=None, keepalive=None, preshared=None,
              extra_interface='', extra_peer=''):
    key = base64.b64encode(bytes(range(32))).decode()
    lines = ['[Interface]', f'PrivateKey = {private_key or key}', f'Address = {address}']
    if dns:
        lines.append(f'DNS = {dns}')
    if mtu is not None:
        lines.append(f'MTU = {mtu}')
    if extra_interface:
        lines.append(extra_interface)
    lines += ['[Peer]', f'PublicKey = {public_key or key}']
    if preshared:
        lines.append(f'PresharedKey = {preshared}')
    lines += [f'AllowedIPs = {allowed}', f'Endpoint = {endpoint}:{port}']
    if keepalive is not None:
        lines.append(f'PersistentKeepalive = {keepalive}')
    if extra_peer:
        lines.append(extra_peer)
    return '\n'.join(lines) + '\n'


_ALLOW_SKIP = os.environ.get('PROXMAN_ALLOW_SKIP_PROPERTIES') == '1'


def _maybe_skip(cls):
    """Skip the whole class only when the gap has been accepted explicitly."""
    if not HYPOTHESIS and _ALLOW_SKIP:
        return unittest.skip('hypothesis is installed nowhere; the gap was accepted with '
                             'PROXMAN_ALLOW_SKIP_PROPERTIES=1')(cls)
    return cls


def _require_hypothesis():
    # Measured 2026-11-21: a bare interpreter skipped all thirteen properties and still reported a
    # green suite. A skipped property suite is a false negative, so the default is to fail loudly.
    # PROXMAN_ALLOW_SKIP_PROPERTIES=1 is the deliberate, documented opt-out.
    if not HYPOTHESIS and os.environ.get('PROXMAN_ALLOW_SKIP_PROPERTIES') != '1':
        raise RuntimeError('hypothesis is not installed for this interpreter, so the property tests '
                           'cannot run. Use `npm run test:py` (bootstraps .venv-dev), or set '
                           'PROXMAN_ALLOW_SKIP_PROPERTIES=1 to accept the gap deliberately.')


@_maybe_skip
class KeyAndPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _require_hypothesis()

    @given(wg_key)
    @FAST
    @counted('key-accepts-32-bytes', 200)
    def test_any_32_byte_base64_key_is_accepted(self, key):
        self.assertEqual(proxman.wg_key(key), key)

    @given(st.binary(min_size=0, max_size=64).filter(lambda raw: len(raw) != 32))
    @FAST
    @counted('key-rejects-other-lengths', 200)
    def test_keys_of_any_other_length_are_rejected(self, raw):
        with self.assertRaises(ValueError):
            proxman.wg_key(base64.b64encode(raw).decode())

    @given(st.text(min_size=0, max_size=12))
    @FAST
    @counted('key-rejects-malformed-text', 200)
    def test_any_text_that_is_not_a_32_byte_key_is_refused(self, value):
        # The earlier version called wg_key and only caught ValueError, so a value that was
        # accepted (or raised something else) passed silently.
        with self.assertRaises(ValueError):
            proxman.wg_key(value)

    @given(local_port)
    @FAST
    @counted('port-accepts-whole-range', 200)
    def test_port_number_accepts_the_whole_valid_range(self, value):
        self.assertEqual(proxman.port_number(value), value)

    @given(st.one_of(st.integers(max_value=1023), st.integers(min_value=65536), st.booleans(), st.text(max_size=5)))
    @FAST
    @counted('port-rejects-everything-else', 200)
    def test_port_number_rejects_everything_else(self, value):
        with self.assertRaises(ValueError):
            proxman.port_number(value)


@_maybe_skip
class WireGuardParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _require_hypothesis()

    @given(wg_key, public_ipv4, peer_port, private_cidr, st.integers(min_value=0, max_value=65535), st.integers(min_value=1280, max_value=9000))
    @FAST
    @counted('wg-round-trip', 200)
    def test_a_real_shaped_config_round_trips(self, key, endpoint, port, address, keepalive, mtu):
        parsed = proxman.parse_wireguard(wireguard(
            private_key=key, public_key=key, endpoint=endpoint, port=port,
            address=address, mtu=mtu, keepalive=keepalive))
        self.assertEqual(parsed['private_key'], key)
        self.assertEqual(parsed['endpoint'], endpoint)
        self.assertEqual(parsed['port'], port)
        self.assertEqual(parsed['mtu'], mtu)
        self.assertEqual(parsed['keepalive'], keepalive)
        self.assertEqual(parsed['address'], [str(ipaddress.ip_interface(address))])
        self.assertEqual(parsed['allowed_ips'], ['0.0.0.0/0'])

    @given(wg_key, wg_key)
    @FAST
    @counted('wg-preshared-key', 200)
    def test_a_preshared_key_reaches_the_core_only_as_a_key(self, key, shared):
        parsed = proxman.parse_wireguard(wireguard(private_key=key, public_key=key, preshared=shared))
        self.assertEqual(parsed.get('pre_shared_key'), shared)
        self.assertEqual(proxman.singbox_config(parsed, 19050)['endpoints'][0]['peers'][0]['pre_shared_key'], shared)

    # Directives a provider file can legitimately carry, plus the ones that would
    # execute a program or reroute traffic behind the helper's back.
    rejected_directive = st.sampled_from([
        'PostUp', 'PreUp', 'PostDown', 'PreDown', 'Table', 'SaveConfig', 'FwMark',
        'ListenPort', 'Route', 'Jc', 'Jmin', 'I1', 'postup', 'SaveConfig = true',
    ])

    @given(rejected_directive, st.sampled_from(['/bin/sh -c true', '1', 'off', '']))
    @FAST
    @counted('wg-rejects-unknown-directives', 56)
    def test_hook_and_unknown_directives_are_never_accepted(self, directive, value):
        text = wireguard().replace('[Peer]\n', f'[Peer]\n{directive} = {value}\n')
        with self.assertRaises(ValueError):
            proxman.parse_wireguard(text)

    @given(st.integers(min_value=1, max_value=32).filter(lambda prefix: prefix != 0))
    @FAST
    @counted('wg-rejects-split-tunnels', 32)
    def test_split_or_partial_tunnels_are_rejected(self, prefix):
        network = f'10.0.0.0/{prefix}'
        with self.assertRaises(ValueError):
            proxman.parse_wireguard(wireguard(allowed=network))

    @given(hostname)
    @FAST
    @counted('wg-rejects-hostnames', 200)
    def test_hostname_endpoints_are_rejected_rather_than_resolved(self, endpoint):
        with self.assertRaises(ValueError):
            proxman.parse_wireguard(wireguard(endpoint=endpoint))

    @given(wg_key, public_ipv4, peer_port, local_port)
    @FAST
    @counted('wg-singbox-shape', 200)
    def test_the_generated_singbox_config_never_exposes_a_direct_route(self, key, endpoint, peer, port):
        config = proxman.singbox_config(proxman.parse_wireguard(wireguard(private_key=key, public_key=key, endpoint=endpoint, port=peer)), port)
        self.assertEqual(config['route']['final'], 'vpn')
        self.assertEqual(config['inbounds'][0]['listen'], '127.0.0.1')
        self.assertEqual(config['inbounds'][0]['listen_port'], port)
        self.assertFalse(config['endpoints'][0]['system'])
        self.assertEqual(config['dns']['servers'][0]['detour'], 'vpn')
        self.assertNotIn('outbounds', config)
        self.assertNotIn('direct', json.dumps(config))

    @example('darwin', 'proton', 1408)
    @example('darwin', 'wireguard', 1408)
    @example('win32', 'proton', 1408)
    @example('linux', 'proton', 1408)
    @given(st.sampled_from(['darwin', 'win32', 'linux']), st.sampled_from(['proton', 'wireguard']),
           st.integers(min_value=1280, max_value=9000))
    @FAST
    @counted('wg-proton-mtu-by-platform', 200)
    def test_only_the_macos_proton_runtime_caps_the_profile_mtu(self, platform, provider, mtu):
        profile = proxman.parse_wireguard(wireguard(mtu=mtu))
        with patch.object(proxman.sys, 'platform', platform):
            config = proxman.singbox_config(profile, 19050, provider=provider)
        expected = min(mtu, 1280) if (platform, provider) == ('darwin', 'proton') else mtu
        self.assertEqual(config['endpoints'][0]['mtu'], expected)
        self.assertEqual(profile['mtu'], mtu)
        self.assertEqual(config['route']['final'], 'vpn')
        self.assertFalse(config['endpoints'][0]['system'])


@_maybe_skip
class VPNGateProfileTests(unittest.TestCase):
    """The second account-free provider: its profiles are third-party input."""

    @classmethod
    def setUpClass(cls):
        _require_hypothesis()

    @staticmethod
    def profile(endpoint, port, proto='udp', cipher='AES-128-CBC', auth='SHA1', extra=''):
        return (
            'client\n'
            'dev tun\n'
            f'proto {proto}\n'
            f'remote {endpoint} {port}\n'
            f'cipher {cipher}\n'
            f'auth {auth}\n'
            f'{extra}'
            '<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n'
            '<cert>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</cert>\n'
            '<key>\n-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n</key>\n'
        )

    @given(public_ipv4, peer_port, st.sampled_from(['udp', 'tcp', 'udp4', 'tcp-client']))
    @STORE
    @counted('vpngate-round-trip', 25)
    def test_a_generated_relay_profile_round_trips(self, endpoint, port, proto):
        parsed = proxman.parse_vpngate_ovpn(self.profile(endpoint, port, proto=proto))
        self.assertEqual(parsed['server'], endpoint)
        self.assertEqual(parsed['port'], port)
        self.assertEqual(parsed['network'], 'tcp' if proto.startswith('tcp') else 'udp')
        self.assertTrue(parsed['ca'] and parsed['cert'] and parsed['key'])

    @given(st.sampled_from(['up', 'down', 'plugin', 'script-security']), st.sampled_from(['/tmp/x', '1', 'openvpn-plugin.so']))
    @STORE
    @counted('vpngate-rejects-program-hooks', 12)
    def test_a_profile_that_asks_to_run_a_program_is_refused(self, directive, argument):
        with self.assertRaises(ValueError):
            proxman.parse_vpngate_ovpn(self.profile('219.100.37.238', 1194, extra=f'{directive} {argument}\n'))

    @given(ipv4.filter(lambda raw: not _public(raw)), peer_port)
    @STORE
    @counted('vpngate-rejects-private-endpoints', 25)
    def test_a_relay_endpoint_must_be_public(self, endpoint, port):
        with self.assertRaises(ValueError):
            proxman.parse_vpngate_ovpn(self.profile(endpoint, port))


def _payload(wanted, name, index, wireguard_text):
    if wanted == 'proxy':
        # A remote proxy is keyed by (host, port): a unique host keeps the generated
        # pool legal without depending on the loopback namespace.
        return {'name': name, 'provider': 'proxy', 'host': f'proxy{index}.example.net', 'port': 8080, 'scheme': 'socks5'}
    if wanted in {'proton', 'wireguard'}:
        return {'name': name, 'provider': wanted, 'wireguard': wireguard_text}
    if wanted == 'riseup':
        return {'name': name, 'provider': 'riseup', 'country': 'ca'}
    if wanted == 'vpngate':
        return {'name': name, 'provider': 'vpngate', 'country': 'jp'}
    return {'name': name, 'provider': wanted, 'managed': True}


@_maybe_skip
class ProviderAccountTests(unittest.TestCase):
    """Every provider the helper accepts, not one hard-coded `tor` account."""

    @classmethod
    def setUpClass(cls):
        _require_hypothesis()
        cls.wg = wireguard()

    @given(st.lists(provider, min_size=1, max_size=6), st.lists(label, min_size=6, max_size=6))
    @STORE
    @counted('store-every-provider', 25)
    def test_every_provider_is_stored_under_its_own_name_on_its_own_port(self, wanted, names):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            stored = [store.add(_payload(item, names[index], index, self.wg)) for index, item in enumerate(wanted)]
            self.assertEqual([account['provider'] for account in stored], wanted)
            tunnel_ports = [a['port'] for a in store.public_accounts() if a['provider'] != 'proxy']
            self.assertEqual(len(tunnel_ports), len(set(tunnel_ports)))
            endpoints = [(a.get('host'), a['port']) for a in store.public_accounts() if a['provider'] == 'proxy']
            self.assertEqual(len(endpoints), len(set(endpoints)))
            public = json.dumps([{key: value for key, value in account.items() if key != 'name'} for account in store.public_accounts()])
            fields = set().union(*(account.keys() for account in store.public_accounts()))
            self.assertFalse({'wireguard', 'private_key', 'pre_shared_key', 'preshared', 'password'} & fields)
            self.assertNotRegex(public, r'[A-Za-z0-9+/]{43}=')
            raw = json.loads(store.path.read_text(encoding='utf-8'))
            for account in raw['accounts']:
                if account['provider'] in {'proton', 'wireguard'}:
                    self.assertEqual(account['wireguard']['endpoint'], '192.0.2.1')
                else:
                    self.assertNotIn('wireguard', account)
            self.assertEqual(len(raw['accounts']), len(wanted))

    @example('existing', 'existing-account', 3)
    @example('create', 'new-account', 2)
    @given(st.sampled_from(['existing', 'create']), label, st.integers(min_value=2, max_value=6))
    @STORE
    @counted('proton-authorization-and-import', 25)
    def test_proton_setup_persists_only_intended_credentials_and_retries_one_import(self, mode, name, attempts):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            email = f'{name}@example.test'
            setup = store.create_setup({'email': email, 'name': name, 'mode': mode})
            self.assertNotIn('password', setup)
            self.assertEqual(setup['email'], email)
            restored = proxman.Store(Path(folder))
            credentials = restored.setup_credentials(setup['id'])
            if mode == 'existing':
                self.assertEqual(credentials['password'], '')
            else:
                self.assertGreaterEqual(len(credentials['password']), 24)
            payload = {'provider': 'proton', 'name': name, 'wireguard': self.wg, 'setupId': setup['id']}
            imports = [restored.add(payload)['id'] for _ in range(attempts)]
            self.assertEqual(len(set(imports)), 1)
            self.assertEqual([row['id'] for row in restored.public_accounts()], imports[:1])
            public_setup, = restored.list_setups()
            self.assertEqual(public_setup['accountId'], imports[0])
            self.assertNotIn('password', public_setup)

    @given(st.sampled_from([('riseup', 'ca'), ('riseup', 'ca'), ('vpngate', 'jp'), ('vpngate', 'ca'), ('vpngate', 'ro')]))
    @STORE
    @counted('store-managed-provider-country', 5)
    def test_a_managed_provider_records_the_country_it_was_asked_for(self, pair):
        wanted, country = pair
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            account = store.add({'name': 'pinned exit', 'provider': wanted, 'country': country})
            self.assertEqual(account['country'], country)
            self.assertIn(account['country'], proxman.RISEUP_LOCATIONS if wanted == 'riseup' else proxman.VPNGATE_COUNTRIES)
            self.assertTrue(account['managed'])

    @given(st.sampled_from(sorted({'riseup', 'vpngate'})), st.sampled_from(['us', 'fr', 'gb', 'uk', 'zz']))
    @STORE
    @counted('store-rejects-blocked-provider-country', 10)
    def test_a_provider_that_cannot_exit_there_refuses_the_country(self, wanted, country):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            with self.assertRaises(ValueError):
                store.add({'name': 'blocked exit', 'provider': wanted, 'country': country})

    @given(st.lists(st.tuples(label, st.booleans()), min_size=1, max_size=6))
    @STORE
    @counted('store-accounts-name-contract', 25)
    def test_account_names_are_either_stored_verbatim_or_rejected(self, wanted):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            for name, managed in wanted:
                stripped = name.strip()
                if not stripped or len(stripped) > 120:
                    with self.assertRaises(ValueError):
                        store.add({'name': name, 'provider': 'tor', 'managed': managed})
                else:
                    self.assertEqual(store.add({'name': name, 'provider': 'tor', 'managed': managed})['name'], stripped)

    @given(st.lists(st.sampled_from(sorted(proxman.COUNTRIES) + ['uk', 'zz', 'eu', 'US', '']), min_size=0, max_size=3))
    @STORE
    @counted('store-exclusion-policy', 25)
    def test_the_exit_exclusion_policy_is_normalized_or_rejected(self, codes):
        supplied = ','.join(codes)
        wanted = [code.strip().lower() for code in codes if code.strip()]
        invalid = any(code in proxman.COUNTRY_ALIASES or code not in proxman.COUNTRIES for code in wanted)
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            if invalid:
                with self.assertRaises(ValueError):
                    store.add({'name': 'tor', 'provider': 'tor', 'managed': True, 'exclude': supplied})
            else:
                account = store.add({'name': 'tor', 'provider': 'tor', 'managed': True, 'exclude': supplied})
                self.assertEqual(account['exclude'], ','.join(wanted))


@_maybe_skip
class CountryPolicyTests(unittest.TestCase):
    """D9: the exit territory is a policy, so its parser is an invariant."""

    @classmethod
    def setUpClass(cls):
        _require_hypothesis()

    # Hypothesis does not promise to draw every element of a 250-value `sampled_from` list in 200
    # cases, and the four non-codes are 1.6% of it: without these, a run could miss every invalid
    # code and let the "accepts the shape" defect pass (observed as a flaky planted-defect guard).
    @example('zz', False)
    @example('uk', False)
    @example('eu', False)
    @example('xx', True)
    @given(iso_code, st.booleans())
    @FAST
    @counted('country-normalizes-or-refuses', 200)
    def test_a_code_is_accepted_exactly_when_it_is_an_iso_country(self, code, upper):
        supplied = code.upper() if upper else code
        if code in proxman.COUNTRIES and code not in proxman.COUNTRY_ALIASES:
            self.assertEqual(proxman.iso_country(supplied), code)
        else:
            with self.assertRaises(ValueError):
                proxman.iso_country(supplied)

    @given(st.text(alphabet='abcdefghijklmnopqrstuvwxyz', min_size=2, max_size=2))
    @FAST
    @counted('country-two-letter-space', 200)
    def test_arbitrary_two_letter_strings_never_slip_through(self, code):
        # 676 possible two-letter strings; a policy that accepted the shape rather
        # than the code would let `zz` pin an exit that does not exist.
        if code in proxman.COUNTRIES and code not in proxman.COUNTRY_ALIASES:
            self.assertEqual(proxman.iso_country(code), code)
        else:
            with self.assertRaises(ValueError):
                proxman.iso_country(code)

    def test_the_uk_alias_names_the_real_code(self):
        with self.assertRaises(ValueError) as caught:
            proxman.iso_country('uk')
        self.assertIn('gb', str(caught.exception))

    @given(st.sampled_from(sorted(proxman.BLOCKED_COUNTRIES)), st.sampled_from(['riseup', 'vpngate']))
    @FAST
    @counted('country-blocked-set', 16)
    def test_every_blocked_country_is_refused_as_a_managed_exit(self, country, wanted):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            with self.assertRaises(ValueError):
                store.add({'name': 'blocked', 'provider': wanted, 'country': country})


@_maybe_skip
class SetupRegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _require_hypothesis()

    @given(st.text(alphabet='abcdefghijklmnop', min_size=32, max_size=32),
           st.text(alphabet="abAB019 é'_-!%", max_size=16))
    @example(original_id='a' * 32, path_fragment='é')
    @STORE
    @counted('upgrade-replaces-only-the-selected-origin', 25)
    def test_upgrade_keeps_one_origin_and_the_same_store(self, original_id, path_fragment):
        from test_quick_setup import setup

        new_id = ('b' if original_id[0] == 'a' else 'a') + original_id[1:]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state = root / f'Proxman {path_fragment} data'
            manifest_dir = root / 'Chrome hosts'
            setup.install_native(original_id, manifest_dir, state)
            accounts = state / 'accounts.json'
            accounts.write_bytes(b'{"version":1,"accounts":[]}')

            manifest = setup.install_native(new_id, manifest_dir, state)
            registration = json.loads(manifest.read_text(encoding='utf-8'))
            launcher = Path(registration['path']).read_text(encoding='utf-8')
            self.assertEqual(registration['allowed_origins'], [f'chrome-extension://{new_id}/'])
            self.assertEqual(setup.launcher_argv(launcher, sys.platform == 'win32')[-2:], [str(state), new_id])
            self.assertEqual(accounts.read_bytes(), b'{"version":1,"accounts":[]}')


if __name__ == '__main__':
    unittest.main()
