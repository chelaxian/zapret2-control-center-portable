import io
import json
import unittest
from unittest.mock import patch

import probe


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class NegativeDnsTests(unittest.TestCase):
    def check_answers(self, records, authority):
        payload = json.dumps({'Status': 0, 'Answer': records,
                              'Authority': authority}).encode()
        class Opener:
            def open(self, *args, **kwargs):
                return Response(payload)
        probe._dns_negative_cache.clear()
        with patch.object(probe.urllib.request, 'build_opener', return_value=Opener()):
            return probe._public_dns_negative('example.test')

    def test_cname_chain_with_soa_is_nodata(self):
        self.assertTrue(self.check_answers([{'type': 5}, {'type': 5}], [{'type': 6}]))

    def test_address_or_missing_soa_is_not_negative(self):
        self.assertFalse(self.check_answers([{'type': 5}, {'type': 1}], [{'type': 6}]))
        self.assertFalse(self.check_answers([{'type': 5}], []))

    def test_nonpublic_a_is_not_a_public_endpoint(self):
        self.assertTrue(self.check_answers([{'type': 1, 'data': '127.0.0.1'}], []))
        self.assertTrue(self.check_answers([{'type': 5}, {'type': 1, 'data': '0.0.0.0'}], []))
        self.assertFalse(self.check_answers([{'type': 1, 'data': '8.8.8.8'}], []))
        self.assertFalse(self.check_answers([{'type': 1, 'data': 'invalid'}], []))
        self.assertFalse(self.check_answers([{'type': 1, 'data': '127.0.0.1'}, {'type': 1, 'data': '8.8.8.8'}], []))

    def test_proxy_tls_eof_checks_public_dns(self):
        raw = {'state': 'tls_eof', 'ip': '206.253.89.90'}
        with patch.object(probe, '_probe_raw', return_value=raw), \
             patch.object(probe, '_public_dns_negative', return_value=True):
            self.assertEqual(probe.probe('discordapp.io', allow_subdomain_fallback=False)['state'], 'dns_no_public_a')

    def test_disagreeing_resolvers_are_inconclusive(self):
        class Opener:
            def __init__(self):
                self.count = 0
            def open(self, *args, **kwargs):
                self.count += 1
                address = '127.0.0.1' if self.count == 1 else '8.8.8.8'
                return Response(json.dumps({'Status': 0, 'Answer': [{'type': 1, 'data': address}]}).encode())
        probe._dns_negative_cache.clear()
        with patch.object(probe.urllib.request, 'build_opener', return_value=Opener()):
            self.assertFalse(probe._public_dns_negative('example.test'))

    def test_dns_stub_for_nonexistent_name_is_not_a_block(self):
        raw = {'state': 'dns_blocked', 'ip': '0.0.0.0'}
        with patch.object(probe, '_probe_raw', return_value=raw), \
             patch.object(probe, '_public_dns_negative', return_value=True):
            result = probe.probe('nonexistent.example', allow_subdomain_fallback=False)
        self.assertEqual(result['state'], 'dns_no_public_a')
        self.assertEqual(probe.classify(result, 'nonexistent.example')['category'], 'nonblock')


if __name__ == '__main__':
    unittest.main()
