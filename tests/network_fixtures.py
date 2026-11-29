"""Loopback-only fixtures with a short-lived certificate for each test process."""
from functools import lru_cache
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import json
import os
import shutil
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
from test_companion import proxman

@lru_cache(maxsize=1)
def generated_tls():
    openssl = shutil.which('openssl')
    if not openssl and os.name == 'nt' and os.environ.get('ProgramFiles'):
        candidate = Path(os.environ['ProgramFiles']) / 'Git' / 'usr' / 'bin' / 'openssl.exe'
        if candidate.is_file():
            openssl = str(candidate)
    if not openssl:
        raise RuntimeError('OpenSSL is required to create the loopback TLS test fixture.')
    folder = tempfile.TemporaryDirectory(prefix='proxman-test-tls-')
    cert = Path(folder.name) / 'test.crt'
    key = Path(folder.name) / 'test.key'
    config = Path(folder.name) / 'openssl.cnf'
    config.write_text(
        '[req]\nprompt = no\ndistinguished_name = subject\nx509_extensions = fixture\n'
        '[subject]\nCN = Proxman Test Fixture\n'
        '[fixture]\nsubjectAltName = DNS:localhost,DNS:health.test,IP:127.0.0.1,IP:10.2.0.1\n'
        'basicConstraints = critical,CA:TRUE\n'
        'keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n',
        encoding='ascii',
    )
    subprocess.run([
        openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-config', str(config), '-days', '2', '-keyout', str(key), '-out', str(cert),
    ], check=True, capture_output=True, timeout=30)
    return folder, cert, key


def tls_files():
    _, cert, key = generated_tls()
    return cert, key

def exact(stream, size):
    output = b''
    while len(output) < size:
        chunk = stream.recv(size - len(output))
        if not chunk: raise OSError('Connection closed')
        output += chunk
    return output

class FixtureServer:
    def __init__(self, *, tls=True, label='fixture', status=200, body=None, content_type='application/json'):
        self.requests = []
        self.payload = {'ip': '203.0.113.7', 'gateway': label}
        self.status = status
        self.body = body
        self.content_type = content_type
        parent = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                parent.requests.append(self.path)
                if parent.body is None:
                    body = json.dumps(parent.payload).encode()
                elif isinstance(parent.body, bytes):
                    body = parent.body
                else:
                    body = str(parent.body).encode()
                self.send_response(parent.status)
                self.send_header('Content-Type', parent.content_type)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = proxman.LoopbackHTTPServer(('127.0.0.1', 0), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls_files())
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

class SocksServer:
    def __init__(self, *, destination=None):
        self.requests = []
        self.destination = destination
        self.fail = False
        parent = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(5)
                    version, count = exact(self.request, 2)
                    methods = exact(self.request, count)
                    if version != 5 or 0 not in methods: return
                    self.request.sendall(b'\x05\x00')
                    version, command, reserved, kind = exact(self.request, 4)
                    if kind == 3: host = exact(self.request, exact(self.request, 1)[0]).decode('ascii')
                    elif kind == 1: host = socket.inet_ntoa(exact(self.request, 4))
                    else: return
                    port = struct.unpack('!H', exact(self.request, 2))[0]
                    parent.requests.append((host, port))
                    if parent.fail:
                        self.request.sendall(b'\x05\x05\x00\x01' + b'\x00' * 6)
                        return
                    if callable(parent.destination):
                        target = parent.destination(host, port)
                    elif parent.destination:
                        target = parent.destination
                    elif host in {'localhost', '127.0.0.1', 'health.test'}:
                        target = ('127.0.0.1', port)
                    else: return
                    with socket.create_connection(target, timeout=5) as upstream:
                        self.request.sendall(b'\x05\x00\x00\x01' + b'\x00' * 6)
                        while True:
                            readable, _, _ = select.select([self.request, upstream], [], [], 5)
                            if not readable: return
                            for stream in readable:
                                data = stream.recv(65536)
                                if not data: return
                                (upstream if stream is self.request else self.request).sendall(data)
                except (OSError, ValueError): pass
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        self.server = Server(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

class DnsServer:
    """Return a fixed tunnel address, recording each actual UDP DNS question."""
    def __init__(self):
        self.requests = []
        parent = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, stream = self.request
                try:
                    offset, labels = 12, []
                    while packet[offset]:
                        length = packet[offset]; offset += 1
                        labels.append(packet[offset:offset+length].decode('ascii')); offset += length
                    offset += 1
                    kind, dns_class = struct.unpack('!HH', packet[offset:offset+4])
                    parent.requests.append('.'.join(labels))
                    question = packet[12:offset+4]
                    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton('10.2.0.1') if kind == 1 else b''
                    header = packet[:2] + struct.pack('!HHHHH', 0x8180, 1, int(bool(answer)), 0, 0)
                    stream.sendto(header + question + answer, self.client_address)
                except (IndexError, UnicodeError, struct.error): pass
        class Server(socketserver.ThreadingUDPServer): daemon_threads = True
        self.server = Server(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()

    def close(self):
        self.server.shutdown(); self.server.server_close()

def client_context():
    cert, _ = tls_files()
    return ssl.create_default_context(cafile=str(cert))


def probe_json_gateway(port, *, host='api.ipify.org', target_port=443, path='/?format=json', context=None):
    """Test double: HTTPS JSON `{ip: ...}` probe through a loopback SOCKS5 gateway.

    The product's own probe is `proxman.probe_exit` (Cloudflare trace). This double exists so
    the fixture servers can stand in for a gateway without shipping a second probe in the
    product, and it exercises the same `socks_connect`/CA helpers the product uses.
    """
    import http.client
    import ipaddress
    import json
    import time

    started = time.monotonic()
    try:
        with proxman.socks_connect(port, host, target_port) as raw:
            with (context or proxman.ca_context()).wrap_socket(raw, server_hostname=host) as stream:
                stream.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: Proxman-test\r\n\r\n'.encode('ascii'))
                response = http.client.HTTPResponse(stream)
                response.begin()
                if response.status != 200:
                    raise OSError('probe returned a non-200 response')
                body = response.read(4097)
                if len(body) > 4096:
                    raise OSError('probe response too large')
                payload = json.loads(body)
                if not isinstance(payload, dict) or not isinstance(payload.get('ip'), str):
                    raise ValueError('expected a string exit IP')
                exit_ip = str(ipaddress.ip_address(payload['ip']))
        return {'healthy': True, 'checkedAt': proxman.milliseconds(), 'exitIp': exit_ip,
                'latencyMs': round((time.monotonic() - started) * 1000), 'error': ''}
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        return {'healthy': False, 'checkedAt': proxman.milliseconds(), 'error': 'probe failed'}
