import os
import tempfile
import unittest
from unittest.mock import patch
import failed_hosts
import engine


class FailedHostsTests(unittest.TestCase):
    def test_bulk_queue_skips_paused_without_creating_host(self):
        store = {'hosts': {}, 'services': {}, 'checks': {}}
        with patch.object(failed_hosts, 'read', return_value={'example.com': {'paused': True}}), \
             patch.object(engine, 'tasks_paused', return_value=False), \
             patch.object(engine, 'load_store', return_value=store), \
             patch.object(engine, '_tasks', []), \
             patch.object(engine, 'enqueue') as enqueue:
            result = engine.enqueue_logged_hosts(['example.com'])
        self.assertEqual(result['paused'], 1)
        self.assertEqual(result['queued'], 0)
        self.assertEqual(store['hosts'], {})
        enqueue.assert_not_called()

    def test_repeated_failures_persist_until_cleared(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(failed_hosts, 'PATH', os.path.join(directory, 'state.json')):
            self.assertFalse(failed_hosts.record_exhausted('example.com')['paused'])
            self.assertTrue(failed_hosts.record_exhausted('example.com')['paused'])
            self.assertTrue(failed_hosts.paused('example.com'))
            failed_hosts.clear('example.com')
            self.assertFalse(failed_hosts.paused('example.com'))

    def test_exhaustion_does_not_count_spawn_errors(self):
        entry = {'id': 'sample', 'title': 'sample', 'args': []}
        task = {'cancel': False, 'strategy_times': [], 'log': []}
        store = {'hosts': {'example.com': {'service': 'example'}}, 'checks': {}}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(failed_hosts, 'PATH', os.path.join(directory, 'state.json')), \
             patch.object(engine, 'DATA_DIR', directory), \
             patch.object(engine, 'SCAN_LIST', os.path.join(directory, 'scan.txt')), \
             patch.object(engine.strat, 'TLS_STRATEGIES', [entry]), \
             patch.object(engine, 'stop_zapret'), \
             patch.object(engine, 'blockcheck_fallback_enabled', return_value=False), \
             patch.object(engine, '_spawn', return_value=(False, 'error')):
            engine._try_strategies(task, 'example.com', store)
            self.assertEqual(failed_hosts.read(), {})

    def test_paused_scan_does_not_stop_engine(self):
        task = {'hosts': ['example.com'], 'host_queue': ['example.com'], 'log': []}
        with patch.object(failed_hosts, 'read', return_value={'example.com': {'paused': True}}), \
             patch.object(engine, 'stop_zapret') as stop:
            engine._run_scan(task, {'hosts': {}})
        stop.assert_not_called()
        self.assertEqual(task['result'], {})

    def test_ambiguous_failure_and_empty_catalog_do_not_count(self):
        store = {'hosts': {'example.com': {'service': 'example'}}, 'checks': {}}
        entry = {'id': 'sample', 'title': 'sample', 'args': []}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(failed_hosts, 'PATH', os.path.join(directory, 'state.json')), \
             patch.object(engine, 'DATA_DIR', directory), \
             patch.object(engine, 'SCAN_LIST', os.path.join(directory, 'scan.txt')), \
             patch.object(engine.strat, 'TLS_STRATEGIES', [entry]), \
             patch.object(engine, 'stop_zapret'), \
             patch.object(engine, 'blockcheck_fallback_enabled', return_value=False), \
             patch.object(engine, '_spawn', return_value=(True, 'ready')), \
             patch.object(engine, '_probe_twice', return_value={'state': 'dns_fail', 'category': 'nonblock'}):
            engine._try_strategies({'cancel': False, 'strategy_times': [], 'log': []}, 'example.com', store)
            engine.strat.TLS_STRATEGIES = []
            engine._try_strategies({'cancel': False, 'strategy_times': [], 'log': []}, 'example.com', store)
            self.assertEqual(failed_hosts.read(), {})

    def test_two_full_failed_scans_pause_future_scan(self):
        entry = {'id': 'sample', 'title': 'sample', 'args': []}
        store = {'hosts': {'example.com': {'service': 'example'}}, 'checks': {}}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(failed_hosts, 'PATH', os.path.join(directory, 'state.json')), \
             patch.object(engine, 'DATA_DIR', directory), \
             patch.object(engine, 'SCAN_LIST', os.path.join(directory, 'scan.txt')), \
             patch.object(engine.strat, 'TLS_STRATEGIES', [entry]), \
             patch.object(engine, 'stop_zapret') as stop, \
             patch.object(engine, 'blockcheck_fallback_enabled', return_value=False), \
             patch.object(engine, '_spawn', return_value=(True, 'ready')), \
             patch.object(engine, '_probe_twice', return_value={'state': 'tls_timeout', 'category': 'blocked'}):
            for _ in range(2):
                engine._try_strategies({'cancel': False, 'strategy_times': [], 'log': []}, 'example.com', store)
            self.assertTrue(failed_hosts.paused('example.com'))
            stop.reset_mock()
            engine._run_scan({'hosts': ['example.com'], 'host_queue': ['example.com'], 'log': []}, store)
            stop.assert_not_called()
            failed_hosts.clear('example.com')
            self.assertFalse(failed_hosts.paused('example.com'))
