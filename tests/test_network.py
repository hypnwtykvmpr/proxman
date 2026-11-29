import unittest
from unittest.mock import patch
from test_companion import proxman
from network_fixtures import FixtureServer, SocksServer, client_context, probe_json_gateway

class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.target = FixtureServer()
        self.gateway = SocksServer()

    def tearDown(self):
        self.gateway.close()
        self.target.close()

    def test_https_probe_uses_remote_dns_socks_tunnel_and_certificate_verification(self):
        result = probe_json_gateway(self.gateway.port, host='localhost', target_port=self.target.port, context=client_context())
        self.assertTrue(result['healthy'])
        self.assertEqual(result['exitIp'], '203.0.113.7')
        self.assertEqual(self.gateway.requests, [('localhost', self.target.port)])
        self.assertEqual(self.target.requests, ['/?format=json'])

    def test_tunnel_failure_never_retries_directly(self):
        self.gateway.fail = True
        result = probe_json_gateway(self.gateway.port, host='localhost', target_port=self.target.port, context=client_context())
        self.assertFalse(result['healthy'])
        self.assertEqual(self.target.requests, [])

    def test_untrusted_certificate_is_unhealthy(self):
        result = probe_json_gateway(self.gateway.port, host='localhost', target_port=self.target.port)
        self.assertFalse(result['healthy'])
        self.assertEqual(self.target.requests, [])

    def test_malformed_probe_payload_is_unhealthy_without_raising(self):
        for value in [[], 'bad', None, {'ip': []}, {'ip': 'not-an-ip'}, {}, {'ip': True}]:
            with self.subTest(value=value):
                self.target.payload = value
                result = probe_json_gateway(self.gateway.port, host='localhost', target_port=self.target.port, context=client_context())
                self.assertFalse(result['healthy'])

class TraceProbeTests(unittest.TestCase):
    def setUp(self):
        self.target = FixtureServer(body='ip=203.0.113.9\nloc=NL\n', content_type='text/plain')
        self.gateway = SocksServer(destination=lambda host, port: ('127.0.0.1', self.target.port))

    def tearDown(self):
        self.gateway.close()
        self.target.close()

    def probe(self):
        with patch.object(proxman, 'TRACE_HOST', 'localhost'):
            return proxman.probe_exit(self.gateway.port, context=client_context())

    def test_probe_exit_parses_cloudflare_trace_and_normalizes_country(self):
        result = self.probe()
        self.assertTrue(result['healthy'])
        self.assertEqual(result['exitIp'], '203.0.113.9')
        self.assertEqual(result['country'], 'nl')
        self.assertEqual(self.gateway.requests, [('localhost', 443)])
        self.assertEqual(self.target.requests, ['/cdn-cgi/trace'])

    def test_cloudflare_trace_t1_is_not_a_country(self):
        self.target.body = 'ip=203.0.113.9\nloc=T1\n'
        result = self.probe()
        self.assertTrue(result['healthy'])
        self.assertNotIn('country', result)

    def test_bad_trace_is_unhealthy_without_leaking(self):
        self.target.status = 500
        result = self.probe()
        self.assertFalse(result['healthy'])
        self.assertEqual(self.target.requests, ['/cdn-cgi/trace'])

if __name__ == '__main__': unittest.main()
