"""Optional real userspace WireGuard integration, no provider credentials."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from test_companion import proxman
from network_fixtures import FixtureServer, DnsServer, client_context, probe_json_gateway

CORE = os.environ.get('PROXMAN_SING_BOX')

def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(type=kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def keys():
    result = subprocess.run([CORE, 'generate', 'wg-keypair'], check=True, text=True, capture_output=True, timeout=30)
    return dict(line.split(': ', 1) for line in result.stdout.strip().splitlines())

@unittest.skipUnless(CORE, 'Set PROXMAN_SING_BOX to an official WireGuard-enabled executable.')
class CoreTests(unittest.TestCase):
    def test_real_wireguard_gateway_carries_https_and_stops_with_helper(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            server_keys, client_keys = keys(), keys()
            udp_port, socks_port = free_port(socket.SOCK_DGRAM), free_port()
            target = FixtureServer()
            dns = DnsServer()
            config = {
                'log': {'disabled': True},
                'endpoints': [{'type': 'wireguard', 'tag': 'wg-server', 'system': False, 'listen_port': udp_port, 'address': ['10.2.0.1/32'], 'private_key': server_keys['PrivateKey'], 'peers': [{'public_key': client_keys['PublicKey'], 'allowed_ips': ['10.2.0.2/32']}]}],
                'outbounds': [{'type': 'direct', 'tag': 'server-direct'}], 'route': {'final': 'server-direct', 'rules': [
                    {'network': 'udp', 'port': 53, 'action': 'route', 'outbound': 'server-direct', 'override_address': '127.0.0.1', 'override_port': dns.port},
                    {'action': 'route', 'outbound': 'server-direct', 'override_address': '127.0.0.1', 'override_port': target.port}
                ]}
            }
            server_config = root / 'server.json'
            server_config.write_text(json.dumps(config))
            subprocess.run([CORE, 'check', '-c', str(server_config)], check=True, capture_output=True, timeout=15)
            server = subprocess.Popen([CORE, 'run', '-c', str(server_config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            store = proxman.Store(root / 'state')
            wg = f"[Interface]\nPrivateKey={client_keys['PrivateKey']}\nAddress=10.2.0.2/32\nDNS=10.2.0.1\n[Peer]\nPublicKey={server_keys['PublicKey']}\nEndpoint=127.0.0.1:{udp_port}\nAllowedIPs=0.0.0.0/0\n"
            account = store.add({'name': 'Loopback WireGuard fixture', 'provider': 'proton', 'port': socks_port, 'wireguard': wg})
            runtime = proxman.Runtime(store, CORE)
            try:
                runtime._start_account(store.all()[0])
                client = runtime.processes[account['id']]
                # Starting a process does not mean its SOCKS listener can accept connections yet.
                deadline = time.monotonic() + 10
                while not runtime._gateway_ready(socks_port, timeout=0.25):
                    self.assertIsNone(client.poll(), 'The fixture client exited before opening its SOCKS listener.')
                    self.assertIsNone(server.poll(), 'The WireGuard fixture server exited during setup.')
                    self.assertLess(time.monotonic(), deadline, 'The fixture SOCKS listener did not become ready.')
                    time.sleep(0.05)

                result = None
                for _ in range(4):
                    result = probe_json_gateway(socks_port, host='10.2.0.1', target_port=target.port, context=client_context())
                    if result['healthy']: break
                    time.sleep(0.1)
                self.assertTrue(result['healthy'], result)
                resolved = probe_json_gateway(socks_port, host='health.test', target_port=target.port, context=client_context())
                self.assertTrue(resolved['healthy'], resolved)
                self.assertIn('health.test', dns.requests, 'DNS must traverse WireGuard to the fixture resolver.')
                self.assertTrue(target.requests)
                self.assertIsNone(client.poll())
            finally:
                runtime.close()
                server.terminate()
                server.wait(timeout=5)
                target.close()
                dns.close()
            self.assertFalse(runtime.processes)
            self.assertFalse(list(store.root.glob('runtime-*.json')))

if __name__ == '__main__': unittest.main()
