"""Legacy owner-profile preservation after Oracle signup retirement.

Oracle's owner-profile flow existed to prefill a signup that required payment verification. The
flow is removed, but a private owner.json left by an older helper is user data: Proxman must not
delete or rewrite it as part of retirement.
"""

import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
'''


class LegacyOwnerProfileTests(unittest.TestCase):
    def test_owner_json_is_preserved_byte_for_byte_while_manual_wireguard_still_works(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            legacy = {
                'firstName': 'Ada',
                'lastName': 'Example',
                'email': 'owner@example.test',
                'phone': '+1 555 0100',
                'billingCountry': 'us',
                'region': 'nl',
            }
            owner_path = root / 'owner.json'
            owner_path.write_text(json.dumps(legacy, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            before = owner_path.read_bytes()

            self.assertFalse(hasattr(proxman, 'OwnerProfile'), 'the Oracle signup profile object must be gone')
            store = proxman.Store(root)
            manual = store.add({'name': 'Manual WireGuard', 'provider': 'wireguard', 'wireguard': WG})
            self.assertTrue(manual['enabled'])
            self.assertEqual(owner_path.read_bytes(), before, 'retirement must preserve the legacy private record')
            self.assertEqual(json.loads(owner_path.read_text(encoding='utf-8'))['billingCountry'], 'us')

    def test_owner_profile_and_oracle_signup_cli_are_not_live_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            owner_path = Path(folder) / 'owner.json'
            owner_path.write_text('{"email":"owner@example.test"}\n', encoding='utf-8')
            before = owner_path.read_bytes()
            script = ROOT / 'companion' / 'proxman.py'
            help_run = subprocess.run([sys.executable, str(script), '--help'],
                                      capture_output=True, text=True, timeout=60)
            self.assertEqual(help_run.returncode, 0, help_run.stderr)
            self.assertNotIn('owner-profile', help_run.stdout)
            self.assertNotIn('oracle-plan', help_run.stdout)
            for command in ('owner-profile', 'oracle-plan'):
                run = subprocess.run([sys.executable, str(script), '--state-dir', folder, command],
                                     capture_output=True, text=True, timeout=60)
                self.assertNotEqual(run.returncode, 0, f'{command} must not remain usable')
            self.assertEqual(owner_path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
