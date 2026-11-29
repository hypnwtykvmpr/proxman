"""Authenticated helper and real SOCKS/TLS fixtures for isolated browser QA."""
import json
import os
from pathlib import Path
import tempfile
import threading
import sys
from test_companion import proxman
from network_fixtures import FixtureServer, SocksServer, client_context, probe_json_gateway

def no_live_provider(*args, **kwargs):
    raise ValueError('Managed provider network is disabled in the browser fixture.')


if __name__ == '__main__':
    controlled = '--controlled' in sys.argv
    with tempfile.TemporaryDirectory(prefix='proxman-browser-') as folder:
        os.environ['PROXMAN_DECISION_KEY_FILE'] = str(Path(folder) / 'absent-decision-key')
        print('Browser fixture: starting loopback HTTP servers.', file=sys.stderr, flush=True)
        targets = [FixtureServer(tls=False, label='first'), FixtureServer(tls=False, label='second')]
        print('Browser fixture: preparing TLS.', file=sys.stderr, flush=True)
        health = FixtureServer()
        gateways = [SocksServer(destination=lambda host, port, target=target: ('127.0.0.1', health.port if host == 'health.test' else target.port)) for target in targets]
        print('Browser fixture: preparing account storage and helper.', file=sys.stderr, flush=True)
        store = proxman.Store(Path(folder))
        for index, gateway in enumerate(gateways):
            store.add({'name': f'Free gateway fixture {index + 1}', 'provider': 'tor', 'port': gateway.port, 'region': 'Fixture only'})
        runtime = proxman.Runtime(store, core='/invalid-proxman-fixture-core', interval=.5, probe=lambda port: probe_json_gateway(port, host='health.test', target_port=health.port, context=client_context()), country_lookup=proxman.CountryLookup(resolver=lambda ip: 'nl'),
                                  proxy_probe=lambda account: proxman.probe_error())
        runtime._start_riseup = runtime._start_vpngate = runtime._start_tor = no_live_provider
        server = proxman.make_server(store, runtime, 0 if controlled else 18765)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        runtime.start()
        print('Browser fixture: ready.', file=sys.stderr, flush=True)
        print(json.dumps({'token': store.token, 'port': server.server_port, 'accounts': store.public_accounts(), 'directPort': targets[0].port}), flush=True)
        try:
            if controlled:
                for line in sys.stdin:
                    command = json.loads(line)
                    if command['action'] == 'stop': break
                    if command['action'] == 'fail': gateways[command['index']].fail = command['value']
                    if command['action'] == 'status-code': targets[command['index']].status = command['value']
                    runtime.wake.set()
                    print(json.dumps({'snapshot': runtime.snapshot(), 'requests': [target.requests for target in targets]}), flush=True)
            else:
                thread.join()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown(); server.server_close(); runtime.close()
            for service in gateways + targets + [health]: service.close()
