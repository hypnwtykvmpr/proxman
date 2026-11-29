"""Oracle backend retirement guards.

The historical OCI provisioner is outside alpha scope because Oracle signup requires payment
information. These tests prove the backend cannot sign up, generate keys, provision or keep
instances alive, while legacy private records and manual WireGuard imports survive intact.
"""

import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('proxman', ROOT / 'companion' / 'proxman.py')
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

ORACLE_META = {
    'instanceId': 'ocid1.instance.oc1..legacy00000001',
    'vcnId': 'ocid1.vcn.oc1..legacy00000001',
    'publicIp': '203.0.113.9',
    'homeRegion': 'eu-amsterdam-1',
}


def seed_legacy_oracle_account(root):
    """Write the shape an old helper could have left, then return its id."""
    store = proxman.Store(root)
    data = json.loads(store.path.read_text(encoding='utf-8'))
    data['accounts'].append({
        'id': 'legacy-oracle',
        'name': 'Legacy Oracle exit',
        'provider': 'wireguard',
        'port': 18080,
        'region': 'nl',
        'enabled': True,
        'wireguard': proxman.parse_wireguard(WG),
        'oracle': dict(ORACLE_META),
    })
    proxman.private_write(store.path, json.dumps(data))
    return 'legacy-oracle'


class OracleLegacyStoreTests(unittest.TestCase):
    def test_legacy_records_are_disabled_in_place_and_private_data_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            account_id = seed_legacy_oracle_account(root)
            key_dir = root / 'oracle-keys'
            key_dir.mkdir()
            private_key = key_dir / 'api-key.pem'
            config = key_dir / 'oci-config'
            private_key.write_text('legacy private key bytes\n', encoding='utf-8')
            config.write_text('legacy config bytes\n', encoding='utf-8')
            key_before = private_key.read_bytes()
            config_before = config.read_bytes()

            migrated = proxman.Store(root)
            accounts = migrated.public_accounts()
            self.assertEqual(len(accounts), 1, 'the legacy record must not be deleted')
            account = accounts[0]
            self.assertEqual(account['id'], account_id)
            self.assertFalse(account['enabled'])
            self.assertIs(account['oracle'], True, 'public output exposes only a boolean legacy marker')
            raw = json.loads(migrated.path.read_text(encoding='utf-8'))
            self.assertIn('wireguard', raw['accounts'][0], 'the stored manual WireGuard profile must survive')
            self.assertEqual(raw['accounts'][0]['oracle'], ORACLE_META, 'full legacy metadata stays private in the store')
            public_text = json.dumps(accounts)
            for private in ('ocid1.instance.oc1..legacy00000001', 'ocid1.vcn.oc1..legacy00000001', '203.0.113.9'):
                self.assertNotIn(private, public_text)
            self.assertEqual(private_key.read_bytes(), key_before)
            self.assertEqual(config.read_bytes(), config_before)

            with self.assertRaises(ValueError) as raised:
                migrated.update(account_id, {'enabled': True})
            self.assertIn('payment information', str(raised.exception))
            self.assertFalse(proxman.Store(root).public_accounts()[0]['enabled'])

    def test_new_oracle_metadata_is_rejected_but_plain_manual_wireguard_still_imports(self):
        with tempfile.TemporaryDirectory() as folder:
            store = proxman.Store(Path(folder))
            marked = [
                {'name': 'Retired Oracle', 'provider': 'wireguard', 'wireguard': WG, 'oracle': ORACLE_META},
                {'name': 'Null legacy marker', 'provider': 'wireguard', 'wireguard': WG, 'oracle': None},
                {'name': 'Tor marked by import', 'provider': 'tor', 'port': 19050, 'oracle': None},
                {'name': 'Proxy marked by import', 'provider': 'proxy', 'host': 'proxy.example.com', 'port': 8080, 'oracle': None},
            ]
            for value in marked:
                with self.subTest(provider=value['provider'], marker=value['oracle']):
                    with self.assertRaises(ValueError) as raised:
                        store.add(value)
                    self.assertIn('payment information', str(raised.exception))
            self.assertEqual(store.public_accounts(), [], 'a marked import must fail before any provider branch drops the marker')
            manual = store.add({'name': 'Manual self-hosted WireGuard', 'provider': 'wireguard', 'wireguard': WG})
            self.assertTrue(manual['enabled'])
            self.assertNotIn('oracle', manual)
            self.assertEqual(len(store.public_accounts()), 1)


class OracleRuntimeRetirementTests(unittest.TestCase):
    def test_runtime_marks_legacy_oracle_unroutable_without_network_or_keepalive_side_effects(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            account_id = seed_legacy_oracle_account(root)
            store = proxman.Store(root)
            runtime = proxman.Runtime(store, core='definitely-not-a-core')
            try:
                self.assertFalse(hasattr(proxman, 'oracle_cloud'), 'the retired backend must not be imported')
                self.assertFalse(hasattr(runtime, 'keepalive_once'), 'no keep-alive entry point may remain')
                with patch.object(proxman.urllib.request, 'urlopen') as urlopen:
                    runtime.check_once()
                    direct = runtime.check_account(account_id)
                self.assertFalse(urlopen.called, 'a retired Oracle route must not contact Oracle or its instance')
                snapshot_account = runtime.snapshot()['accounts'][0]
                self.assertFalse(snapshot_account['enabled'])
                for result in (snapshot_account, direct):
                    self.assertFalse(result['healthy'])
                    self.assertIn('payment information', result['error'])
                legacy = dict(store.all()[0])
                legacy['enabled'] = True
                with patch.object(proxman.subprocess, 'Popen') as popen:
                    status = runtime._measure_transport(legacy)
                self.assertFalse(status['healthy'])
                self.assertIn('payment information', status['error'])
                self.assertFalse(popen.called)
            finally:
                runtime.close()

    def test_oracle_cli_commands_are_absent_before_any_key_or_provisioning_side_effect(self):
        with tempfile.TemporaryDirectory() as folder:
            script = ROOT / 'companion' / 'proxman.py'
            help_run = subprocess.run([sys.executable, str(script), '--help'],
                                      capture_output=True, text=True, timeout=60)
            self.assertEqual(help_run.returncode, 0, help_run.stderr)
            self.assertNotIn('oracle-', help_run.stdout)
            self.assertNotIn('oci', help_run.stdout.lower())
            for command in ('oracle-plan', 'oracle-keygen', 'oracle-provision', 'oracle-keepalive'):
                run = subprocess.run([sys.executable, str(script), '--state-dir', folder, command],
                                     capture_output=True, text=True, timeout=60)
                self.assertNotEqual(run.returncode, 0, f'{command} must not be a live command')
            self.assertFalse((Path(folder) / 'oracle-keys').exists(), 'retired CLI commands must not create keys')


class OracleModuleDispositionTests(unittest.TestCase):
    def test_companion_oci_is_gone_or_exports_no_provider_functions(self):
        # The file may temporarily remain as an empty placeholder only so the coordinator can sync
        # the public allowlist. Its final disposition is deletion; either state passes this guard.
        path = ROOT / 'companion' / 'oci.py'
        if path.exists():
            spec = importlib.util.spec_from_file_location('retired_oci', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            public = sorted(name for name in vars(module) if not name.startswith('__'))
            self.assertEqual(public, [], 'the retired Oracle module must not expose provider functions')


if __name__ == '__main__':
    unittest.main()
