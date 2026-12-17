import unittest
from unittest.mock import patch, MagicMock
import probe
import engine


class HostPolicyTests(unittest.TestCase):
    def test_legacy_policy_is_narrow(self):
        for host in ('youtubego.com.br', 'youtubego.co.id', 'tweetdeck.com', 'pbs-ak.twimg.com'):
            self.assertTrue(probe.legacy_endpoint(host))
        for host in ('youtube.com', 'pbs.twimg.com', 'pro.x.com', 'notyoutubego.com'):
            self.assertFalse(probe.legacy_endpoint(host))

    def test_discordapp_io_is_legacy(self):
        self.assertTrue(probe.legacy_endpoint('discordapp.io'))

    def test_unrelated_fallback_is_not_used(self):
        with patch.object(probe, '_probe_raw', return_value=probe._empty('dns_fail')) as raw:
            result = probe.probe('p.twitter.com')
        self.assertEqual(result['state'], 'dns_fail')
        self.assertEqual(raw.call_count, 1)

    def test_tracker_uses_http_announce(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.getpeername.return_value = ('192.0.2.1', 80)
        connection.recv.return_value = b'HTTP/1.1 400 Bad Request\r\n'
        with patch.object(probe.socket, 'create_connection', return_value=connection) as connect:
            result = engine.probe_exact_host('bt.t-ru.org', {})
        connect.assert_called_once_with(('bt.t-ru.org', 80), probe.TIMEOUT)
        self.assertIn(b'GET /ann HTTP/1.1', connection.sendall.call_args.args[0])
        self.assertEqual(result['category'], 'warn')
        self.assertIn('не проверена', result['detail'])

    def test_failed_tracker_is_unknown_not_proven_blocked(self):
        with patch.object(probe.socket, 'create_connection', side_effect=TimeoutError('timeout')):
            self.assertEqual(probe.probe_tracker('bt.t-ru.org')['category'], 'nonblock')

    def test_telegram_mx_uses_smtp(self):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.recv.return_value = b'220 mail.example ESMTP\r\n'
        with patch.object(probe, '_resolve_ipv4', return_value='192.0.2.1'), \
             patch.object(probe.socket, 'create_connection', return_value=conn) as connect:
            result = probe.probe('mx101.telegram.org')
        connect.assert_called_once_with(('192.0.2.1', 25), probe.TIMEOUT)
        self.assertEqual(result['state'], 'ok')
        self.assertEqual(result['code'], 220)
        self.assertEqual(result['category'], 'ok')
        self.assertEqual(result['protocol'], 'smtp')

    def test_telegram_mx_timeout_is_inconclusive(self):
        with patch.object(probe, '_resolve_ipv4', return_value='192.0.2.1'), \
             patch.object(probe.socket, 'create_connection', side_effect=TimeoutError('timeout')):
            result = probe.probe('mx101.telegram.org')
        self.assertEqual(result['state'], 'smtp_unverified')
        self.assertEqual(result['category'], 'nonblock')


if __name__ == '__main__':
    unittest.main()
