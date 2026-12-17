import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import engine
import dns_manager


class AutomaticCandidateTests(unittest.TestCase):
    def test_automatic_scan_limits_selection_to_dpi_like_failures(self):
        self.assertTrue(engine._automatic_strategy_candidate({'category': 'blocked', 'state': 'tls_timeout'}))
        for state in ('tcp_timeout', 'tcp_rst', 'dns_fail', 'dns_blocked'):
            with self.subTest(state=state):
                self.assertFalse(engine._automatic_strategy_candidate({'category': 'blocked', 'state': state}))
        self.assertFalse(engine._automatic_strategy_candidate({'category': 'ok', 'state': 'ok'}))
        self.assertFalse(engine._automatic_strategy_candidate({'category': 'nonblock', 'state': 'http_error'}))

    def test_proxy_repair_is_confirmed_on_running_profile(self):
        state = {'auto_ip_enabled': True, 'default_resolver': 'smart',
                 'resolvers': [{'id': 'smart', 'enabled': True, 'smart': True}]}
        failed = {'example.com': {'state': 'http_timeout', 'category': 'blocked', 'ip': '206.253.90.228'}}
        ok = {'state': 'ok', 'category': 'ok', 'code': 301, 'ip': '206.253.89.90'}
        with mock.patch.object(dns_manager, 'load_state', return_value=state), \
             mock.patch.object(dns_manager, 'runtime_status', return_value={'running': True}), \
             mock.patch.object(dns_manager, 'pinned_hosts', return_value={}), \
             mock.patch.object(dns_manager, 'repair_proxy_pins', return_value={'example.com': '206.253.89.90'}) as repair, \
             mock.patch.object(dns_manager, 'apply_if_running', return_value=(True, 'ok', {})), \
             mock.patch.object(engine, 'winws_processes', return_value=[123]), \
             mock.patch.object(engine, '_probe_twice', return_value=ok):
            task = {'cancel': False, 'log': []}
            self.assertEqual(engine._repair_control_d_before_scan(task, {}, failed, {123}), {'example.com': ok})
            repair.assert_called_once_with({'example.com': '206.253.90.228'})

    def test_unconfirmed_proxy_repair_restores_previous_pin(self):
        state = {'auto_ip_enabled': True, 'default_resolver': 'smart',
                 'resolvers': [{'id': 'smart', 'enabled': True, 'smart': True}]}
        failed = {'example.com': {'state': 'tls_timeout', 'category': 'blocked', 'ip': '206.253.90.228'}}
        pins = {'pins': {'example.com': '206.253.89.90', 'other.example': '206.253.89.91'}}
        with mock.patch.object(dns_manager, 'load_state', return_value=state), \
             mock.patch.object(dns_manager, 'runtime_status', return_value={'running': True}), \
             mock.patch.object(dns_manager, 'pinned_hosts', return_value={'example.com': '206.253.90.228'}), \
             mock.patch.object(dns_manager, 'repair_proxy_pins', return_value={'example.com': '206.253.89.90'}), \
             mock.patch.object(dns_manager, 'apply_if_running', return_value=(True, 'ok', {})) as apply, \
             mock.patch.object(dns_manager, '_read_json', return_value=pins), \
             mock.patch.object(dns_manager, '_write_json') as write, \
             mock.patch.object(engine, 'winws_processes', return_value=[123]), \
             mock.patch.object(engine, '_probe_twice', return_value={'state': 'tls_timeout', 'category': 'blocked'}):
            self.assertEqual(engine._repair_control_d_before_scan({'cancel': False, 'log': []}, {}, failed, {123}), {})
            self.assertEqual(pins['pins'], {'example.com': '206.253.90.228', 'other.example': '206.253.89.91'})
            self.assertEqual(apply.call_count, 2)
            write.assert_called_once()


if __name__ == '__main__':
    unittest.main()
