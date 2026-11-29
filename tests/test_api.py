import json
import os
from pathlib import Path
import re
import socket
import socketserver
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
from test_companion import proxman, WG, KEY


def owner_only(path, **kwargs):
    """Test convenience over the product's tri-state verdict (True / False / None)."""
    return proxman.acl_verdict(path, **kwargs) is True

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = proxman.Store(Path(self.temp.name))
        self.runtime = proxman.Runtime(
            self.store,
            probe=lambda port: {'healthy': True, 'checkedAt': proxman.milliseconds(), 'exitIp': '203.0.113.1'},
            country_lookup=proxman.CountryLookup(resolver=lambda _ip: 'ca'),
        )
        self.server = proxman.make_server(self.store, self.runtime, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()
        self.temp.cleanup()

    def request(self, path='/v1/status', data=None, token=True, origin=None, method=None, host=None):
        headers = {'Content-Type': 'application/json'}
        if token: headers['Authorization'] = 'Bearer ' + self.store.token
        if origin: headers['Origin'] = origin
        if host: headers['Host'] = host
        request = urllib.request.Request(f'http://127.0.0.1:{self.server.server_port}' + path, data=json.dumps(data).encode() if data is not None else None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=3) as response: return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error: return error.code, json.load(error)

    def test_an_unauthenticated_post_does_not_leave_its_body_for_the_next_request(self):
        # A short 401 reply must consume the body it refuses. Leftover bytes either
        # reset the connection (Windows reports WinError 10053) or get parsed as the
        # next request line on a kept-alive connection.
        body = json.dumps({'name': 'x' * 4000}).encode()
        request = (
            b'POST /v1/accounts HTTP/1.1\r\n'
            b'Host: 127.0.0.1:' + str(self.server.server_port).encode() + b'\r\n'
            b'Content-Type: application/json\r\n'
            b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body +
            b'GET /v1/status HTTP/1.1\r\n'
            b'Host: 127.0.0.1:' + str(self.server.server_port).encode() + b'\r\n\r\n'
        )
        with socket.create_connection(('127.0.0.1', self.server.server_port), timeout=5) as client:
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            answer = b''
            while True:
                chunk = client.recv(65536)
                if not chunk:
                    break
                answer += chunk
        self.assertEqual(answer.count(b'HTTP/1.1 401'), 2, answer[:400])
        self.assertNotIn(b'HTTP/1.1 400', answer, 'the refused body must not be parsed as a request')

    def test_requires_token_rejects_web_origins_and_rebinding(self):
        self.assertEqual(self.request(token=False)[0], 401)
        self.assertEqual(self.request(origin='https://attacker.example')[0], 403)
        self.assertEqual(self.request(host='attacker.example')[0], 403)
        self.assertEqual(self.request(origin='chrome-extension://' + 'a' * 32)[0], 200)

    def test_loopback_server_binds_without_resolving_a_hostname(self):
        with patch.object(socket, 'getfqdn', side_effect=AssertionError('Loopback startup queried DNS')):
            with proxman.make_server(self.store, self.runtime, 0) as server:
                self.assertEqual(server.server_name, '127.0.0.1')
                self.assertEqual(server.server_address, ('127.0.0.1', server.server_port))

    def test_create_health_disable_and_delete_without_exposing_secrets(self):
        status, account = self.request('/v1/accounts', {'name': 'Free NL', 'provider': 'proton', 'wireguard': WG})
        self.assertEqual(status, 201)
        response = self.request()[1]
        self.assertNotIn(KEY, json.dumps(response))
        self.assertNotIn('wireguard', json.dumps(response))
        self.assertFalse(response['accounts'][0]['healthy'])
        self.assertEqual(self.request('/v1/accounts/' + account['id'], {'enabled': False}, method='PATCH')[0], 200)
        self.assertFalse(self.request()[1]['accounts'][0]['enabled'])
        self.assertEqual(self.request('/v1/accounts/' + account['id'], method='DELETE')[0], 200)
        self.assertEqual(self.request()[1]['accounts'], [])

    def test_deleting_a_route_through_the_api_removes_its_state_directory(self):
        status, account = self.request('/v1/providers/tor', {'name': 'QA route'})
        self.assertEqual(status, 201)
        tor_dir = self.store.root / f"tor-{account['id']}"
        tor_dir.mkdir(parents=True, exist_ok=True)
        (tor_dir / 'control_auth_cookie').write_text('cookie')
        runtime_file = self.store.root / f"runtime-{account['id']}.json"
        runtime_file.write_text('{}')
        self.assertEqual(self.request('/v1/accounts/' + account['id'], method='DELETE')[0], 200)
        self.assertEqual(self.request()[1]['accounts'], [])
        self.assertFalse(tor_dir.exists(), 'the deleted route must not leave its Tor data directory behind')
        self.assertFalse(runtime_file.exists(), 'the deleted route must not leave its runtime file behind')

    def test_health_requires_probe_result_and_refresh_requests_are_async(self):
        self.store.add({'name': 'Tor', 'provider': 'tor', 'port': 9050})
        self.assertFalse(self.runtime.snapshot()['accounts'][0]['healthy'])
        self.runtime.check_once()
        self.assertTrue(self.runtime.snapshot()['accounts'][0]['healthy'])
        self.assertEqual(self.request('/v1/refresh', {})[0], 202)

    def test_invalid_api_input_is_bounded_and_credential_free(self):
        self.assertEqual(self.request('/v1/accounts', {'name': 'test', 'provider': 'paid-provider'})[0], 400)
        self.assertEqual(self.request('/v1/accounts', {'name': 'x' * 70000})[0], 413)
        self.assertEqual(self.request('/does-not-exist')[0], 404)

    def test_transport_routes_require_bearer_authentication(self):
        self.assertEqual(self.request('/v1/accounts/unknown/test', {}, token=False, method='POST')[0], 401)
        self.assertEqual(self.request('/v1/accounts/unknown/newcircuit', {}, token=False, method='POST')[0], 401)

    def test_account_test_endpoint_returns_a_probe_and_rejects_unknown_ids(self):
        status, account = self.request('/v1/accounts', {'name': 'Tor', 'provider': 'tor', 'port': 9050})
        self.assertEqual(status, 201)
        status, result = self.request(f"/v1/accounts/{account['id']}/test", {}, method='POST')
        self.assertEqual(status, 200)
        self.assertTrue(result['healthy'])
        self.assertEqual(result['exitIp'], '203.0.113.1')
        self.assertEqual(self.request('/v1/accounts/unknown/test', {}, method='POST')[0], 400)
        self.request(f"/v1/accounts/{account['id']}", {'enabled': False}, method='PATCH')
        status, result = self.request(f"/v1/accounts/{account['id']}/test", {}, method='POST')
        self.assertEqual(status, 200)
        self.assertFalse(result['healthy'])
        self.assertEqual(result['error'], 'Disabled.')

    def test_newcircuit_endpoint_uses_the_control_port_and_rate_limits(self):
        account = self.store.add({'name': 'Managed Tor', 'provider': 'tor', 'managed': True, 'port': 19050})
        data = self.store.root / f"tor-{account['id']}"
        data.mkdir()
        (data / 'control_auth_cookie').write_bytes(b'cookie-secret')
        commands = []
        parent = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                buffer = b''
                while True:
                    while b'\r\n' not in buffer:
                        chunk = self.request.recv(1)
                        if not chunk: return
                        buffer += chunk
                    line, _, buffer = buffer.partition(b'\r\n')
                    commands.append(line)
                    self.request.sendall(b'250 OK\r\n')
                    if line.startswith(b'QUIT'): return
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        control = Server(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=control.serve_forever, daemon=True); thread.start()
        try:
            parent.runtime.control_ports[account['id']] = control.server_address[1]
            status, result = self.request(f"/v1/accounts/{account['id']}/newcircuit", {}, method='POST')
            self.assertEqual(status, 200)
            self.assertEqual(result['accountId'], account['id'])
            self.assertTrue(commands[0].startswith(b'AUTHENTICATE ' + b'cookie-secret'.hex().encode()))
            self.assertIn(b'SIGNAL NEWNYM', commands)
            self.assertEqual(self.request(f"/v1/accounts/{account['id']}/newcircuit", {}, method='POST')[0], 400)
            self.assertEqual(self.request('/v1/accounts/unknown/newcircuit', {}, method='POST')[0], 400)
        finally:
            control.shutdown(); control.server_close()

class AgentCommandSurfaceTests(unittest.TestCase):
    """What the agent mailbox may and may not deliver (D20/D21).

    The pause point is published by the authorized Proton tab, so the mailbox must not be able to
    set or clear one. Account creation keeps the human authorization button (Proton ToS + AGENTS.md
    "never manufacture consent"); an existing-account sign-in may be started by an agent because it
    creates nothing and stops at the owner's password.
    """

    def setUp(self):
        self.broker = proxman.BrowserBroker()
        self.profile = 'a' * 32
        with self.broker.lock:
            self.broker.profiles[self.profile] = {'profileId': self.profile, 'lastSeen': proxman.milliseconds(), 'state': {}}

    def submit(self, command):
        return self.broker.submit({'profileId': self.profile, 'command': command})

    def test_the_agent_command_allowlist_excludes_a_forged_pause_point(self):
        source = (Path(__file__).resolve().parents[1] / 'companion' / 'proxman.py').read_text(encoding='utf-8')
        match = re.search(r'COMMANDS = \{([^}]*)\}', source)
        self.assertIsNotNone(match, 'the agent command allowlist must exist')
        self.assertIn('proton-prepare', match.group(1), 'agents may prepare the form')
        self.assertNotIn('proton-pause', match.group(1), 'only the authorized tab publishes a pause point')
        with self.assertRaises(ValueError):
            self.submit({'type': 'proton-pause', 'point': 'card'})

    def test_existing_sign_in_can_be_started_and_create_mode_still_cannot(self):
        job = self.submit({'type': 'proton-start', 'mode': 'existing', 'email': 'owner@example.test'})
        self.assertEqual(job['status'], 'queued')
        for command in ({'type': 'proton-start', 'mode': 'create', 'email': 'owner@example.test'},
                        {'type': 'proton-start', 'email': 'owner@example.test'}):
            with self.assertRaises(ValueError):
                self.submit(command)


class OracleRetirementApiTests(unittest.TestCase):
    """Stale Oracle API callers must find no live signup, key, provisioning or keep-alive path."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = proxman.Store(self.root)
        self.runtime = proxman.Runtime(self.store, probe=lambda port: {'healthy': True, 'checkedAt': proxman.milliseconds()})
        self.server = proxman.make_server(self.store, self.runtime, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()
        self.temp.cleanup()

    def request(self, path, data=None, method=None):
        request = urllib.request.Request(f'http://127.0.0.1:{self.server.server_port}' + path,
                                         data=json.dumps(data).encode() if data is not None else None,
                                         headers={'Content-Type': 'application/json',
                                                  'Authorization': 'Bearer ' + self.store.token},
                                         method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def seed_legacy_account(self):
        data = json.loads(self.store.path.read_text(encoding='utf-8'))
        data['accounts'].append({
            'id': 'legacy-oracle', 'name': 'Legacy Oracle exit', 'provider': 'wireguard',
            'port': 18080, 'region': 'nl', 'enabled': True,
            'wireguard': proxman.parse_wireguard(WG),
            'oracle': {'instanceId': 'ocid1.instance.oc1..legacy00000001',
                       'vcnId': 'ocid1.vcn.oc1..legacy00000001',
                       'publicIp': '203.0.113.9', 'homeRegion': 'eu-amsterdam-1'},
        })
        proxman.private_write(self.store.path, json.dumps(data))

    def test_oracle_signup_key_console_and_provision_routes_are_gone_without_touching_legacy_files(self):
        key_dir = self.root / 'oracle-keys'
        key_dir.mkdir()
        private_key = key_dir / 'api-key.pem'
        config = key_dir / 'oci-config'
        private_key.write_text('legacy private key bytes\n', encoding='utf-8')
        config.write_text('legacy config bytes\n', encoding='utf-8')
        key_before, config_before = private_key.read_bytes(), config.read_bytes()

        calls = [
            ('/v1/oracle/plan', None, 'GET'),
            ('/v1/oci/public-key', None, 'GET'),
            ('/v1/oci/console', {'tenancy': 'ocid1.tenancy.oc1..' + 'a' * 60,
                                 'user': 'ocid1.user.oc1..' + 'b' * 60}, 'POST'),
            ('/v1/oracle/provision', {'region': 'nl'}, 'POST'),
            ('/v1/oracle/provision', None, 'GET'),
            ('/v1/owner/profile', {'email': 'owner@example.test'}, 'POST'),
        ]
        for path, body, method in calls:
            with self.subTest(path=path, method=method):
                status, result = self.request(path, body, method=method)
                self.assertEqual(status, 404, result)
        self.assertEqual(private_key.read_bytes(), key_before)
        self.assertEqual(config.read_bytes(), config_before)
        self.assertEqual(sorted(p.name for p in key_dir.iterdir()), ['api-key.pem', 'oci-config'],
                         'retirement must not create replacement credentials or delete legacy ones')

    def test_legacy_oracle_accounts_are_disabled_and_cannot_be_enabled_through_the_api(self):
        self.seed_legacy_account()
        status, snapshot = self.request('/v1/status')
        self.assertEqual(status, 200)
        account = snapshot['accounts'][0]
        self.assertEqual(account['id'], 'legacy-oracle')
        self.assertFalse(account['enabled'])
        self.assertFalse(account['healthy'])
        self.assertIn('payment information', account['error'])
        self.assertIs(account['oracle'], True, 'public status exposes only a boolean legacy marker')
        public_text = json.dumps(snapshot)
        for private in ('ocid1.instance.oc1..legacy00000001', 'ocid1.vcn.oc1..legacy00000001', '203.0.113.9'):
            self.assertNotIn(private, public_text, 'cloud identifiers must stay private in the store')

        status, _ = self.request('/v1/accounts/legacy-oracle', {'enabled': True}, method='PATCH')
        self.assertEqual(status, 400)
        status, snapshot = self.request('/v1/status')
        self.assertFalse(snapshot['accounts'][0]['enabled'])
        raw = json.loads(self.store.path.read_text(encoding='utf-8'))
        self.assertEqual(len(raw['accounts']), 1, 'the legacy record must be preserved')
        self.assertIn('wireguard', raw['accounts'][0], 'the imported WireGuard profile must be preserved')

    def test_manual_wireguard_import_through_the_api_still_works(self):
        status, account = self.request('/v1/accounts', {'name': 'Manual WireGuard', 'provider': 'wireguard', 'wireguard': WG})
        self.assertEqual(status, 201)
        self.assertTrue(account['enabled'])
        self.assertNotIn('oracle', account)


if __name__ == '__main__': unittest.main()
