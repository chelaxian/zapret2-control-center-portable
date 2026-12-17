import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns_manager


class ProxyPinTests(unittest.TestCase):
    def test_pins_render_only_for_auto_routing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / 'pins.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'pins': {'discord.gg': '206.253.90.226', 'bad host': '1.2.3.4', 'x.com': 'not-ip'}}, f)
            with patch.object(dns_manager, 'PINS_FILE', path):
                state = dns_manager.load_state()
                state['auto_ip_enabled'] = True
                config = dns_manager.generate_config(state)
                self.assertIn('address /discord.gg/206.253.90.226', config)
                self.assertNotIn('bad host', config)
                self.assertNotIn('not-ip', config)
                state['auto_ip_enabled'] = False
                self.assertNotIn('address /discord.gg', dns_manager.generate_config(state))

    def test_no_pin_created_if_nothing_responds(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'pins.json'
            with patch.object(dns_manager, 'PINS_FILE', str(path)), \
                 patch.object(dns_manager, '_proxy_responds', return_value=False):
                self.assertEqual(dns_manager.repair_proxy_pins({'tweetdeck.com': '206.253.89.84'}), {})
                self.assertFalse(path.exists())

    def test_new_working_pin_is_persisted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / 'pins.json')
            with patch.object(dns_manager, 'PINS_FILE', path), \
                 patch.object(dns_manager, '_PROXY_POOL', [('206.253.90.', range(225, 227))]), \
                 patch.object(dns_manager, '_proxy_responds', side_effect=lambda ip, host: ip.endswith('.226')):
                self.assertEqual(dns_manager.repair_proxy_pins({'discord.gg': '206.253.90.225'}),
                                 {'discord.gg': '206.253.90.226'})
                self.assertEqual(dns_manager.pinned_hosts()['discord.gg'], '206.253.90.226')

    def test_http_response_required_after_tls(self):
        raw = MagicMock()
        raw.__enter__.return_value = raw
        tls = MagicMock()
        tls.__enter__.return_value = tls
        context = MagicMock()
        context.wrap_socket.return_value = tls
        with patch('socket.create_connection', return_value=raw), patch('ssl.create_default_context', return_value=context):
            tls.recv.side_effect = TimeoutError('no HTTP response')
            self.assertFalse(dns_manager._proxy_responds('192.0.2.1', 'example.com'))
            tls.recv.side_effect = None
            tls.recv.return_value = b'HTTP/1.1 301 Moved Permanently\r\n'
            self.assertTrue(dns_manager._proxy_responds('192.0.2.1', 'example.com'))
            tls.recv.side_effect = [b'HTTP/1.', b'1 301 Moved Permanently\r\n']
            self.assertTrue(dns_manager._proxy_responds('192.0.2.1', 'example.com'))

    def test_bad_existing_pin_is_replaced_only_by_confirmed_response(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / 'pins.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'pins': {'example.com': '206.253.89.84'}}, f)
            with patch.object(dns_manager, 'PINS_FILE', path), \
                 patch.object(dns_manager, '_PROXY_POOL', [('206.253.89.', range(84, 86))]), \
                 patch.object(dns_manager, '_proxy_responds', side_effect=lambda ip, host: ip.endswith('.85')) as check:
                changed = dns_manager.repair_proxy_pins({'example.com': '206.253.89.84'})
                self.assertEqual(changed, {'example.com': '206.253.89.85'})
                self.assertEqual(dns_manager.pinned_hosts()['example.com'], '206.253.89.85')
                self.assertGreaterEqual(sum(call.args[0].endswith('.85') for call in check.call_args_list), 2)

    def test_existing_working_pin_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / 'pins.json')
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'pins': {'example.com': '206.253.89.84'}}, f)
            with patch.object(dns_manager, 'PINS_FILE', path), \
                 patch.object(dns_manager, '_proxy_responds', return_value=True):
                self.assertEqual(dns_manager.repair_proxy_pins({'example.com': '206.253.89.84'}), {})
                self.assertEqual(dns_manager.pinned_hosts()['example.com'], '206.253.89.84')


if __name__ == '__main__':
    unittest.main()
