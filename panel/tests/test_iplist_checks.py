import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import engine
import iplist_checks
import iplist_matching
import strategies
import probe


class IpListTests(unittest.TestCase):
    def test_nested_suffixes_and_label_boundaries(self):
        result = iplist_matching.group_domains(['example.com', 'sub.example.com'],
                                               ['a.sub.example.com', 'badexample.com'])
        self.assertEqual(result['example.com'], ['a.sub.example.com'])
        self.assertEqual(result['sub.example.com'], ['a.sub.example.com'])

    def test_sample_is_limited_and_distributed(self):
        names = [f'{x:03}.example.com' for x in range(100)]
        sample = iplist_matching.choose_quick_sample('example.com', names, 5)
        self.assertEqual(len(sample), 5)
        self.assertGreater(int(sample[-1][:3]) - int(sample[0][:3]), 60)

    def test_conflicts_include_subdomain_boundaries(self):
        rules = [('example.com', 'a'), ('sub.example.com', 'b'), ('badexample.com', 'c')]
        self.assertEqual(len(iplist_matching.overlapping_rules(rules)), 1)

    def test_exact_child_strategy_precedes_parent(self):
        ids = [x['id'] for x in strategies.TLS_STRATEGIES]
        store = {'services': {'demo': {'list': 'list-demo.txt', 'strategy': strategies.DEFAULT_TLS_STRATEGY}},
                 'hosts': {'example.com': {'service': 'demo', 'strategy': ids[0]},
                           'a.example.com': {'service': 'demo', 'strategy': ids[1], 'iplist_parent': 'example.com'}}, 'checks': {}}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(engine, 'FILES_DIR', directory), patch.object(engine, 'BYPASS_LIST', os.path.join(directory, 'bypass.txt')):
                engine.write_hostlists(store)
                with open(engine.custom_exact_list_path(ids[1]), encoding='utf-8') as source:
                    self.assertEqual(source.read().strip(), '^a.example.com')
                args = engine.build_args(store)
                child = next(i for i, arg in enumerate(args) if arg.endswith('list-custom-exact-' + ids[1] + '.txt'))
                parent = next(i for i, arg in enumerate(args) if arg.endswith('list-custom-' + ids[0] + '.txt'))
                self.assertLess(child, parent)

    def test_cancel_and_changed_process_do_not_persist(self):
        class Fake:
            calls = 0
            @classmethod
            def winws_processes(cls):
                cls.calls += 1
                return [1] if cls.calls == 1 else [2]
            @staticmethod
            def probe_exact_host(host, store):
                return {'state': 'ok', 'category': 'ok', 'code': 200}
            @staticmethod
            def _tlog(task, message):
                pass
        with tempfile.TemporaryDirectory() as directory, patch.object(iplist_checks, 'PATH', os.path.join(directory, 'checks.json')):
            result = iplist_checks.run({'cancel': False}, {}, Fake, ['a.test'])
            self.assertTrue(result['interrupted'])
            self.assertEqual(iplist_checks.read_checks(), {})
            Fake.calls = 0
            result = iplist_checks.run({'cancel': True}, {}, Fake, ['a.test'])
            self.assertEqual(result['checked'], 0)
            self.assertEqual(iplist_checks.read_checks(), {})

    def test_child_can_override_parent_with_service_strategy(self):
        other = next(x['id'] for x in strategies.TLS_STRATEGIES
                     if x['id'] != strategies.DEFAULT_TLS_STRATEGY)
        store = {'services': {'demo': {'strategy': strategies.DEFAULT_TLS_STRATEGY}},
                 'hosts': {'example.com': {'service': 'demo', 'strategy': other},
                           'child.example.com': {'service': 'demo', 'strategy': strategies.DEFAULT_TLS_STRATEGY,
                                                 'iplist_parent': 'example.com'}}}
        self.assertIn('child.example.com', engine.custom_lists(store)[strategies.DEFAULT_TLS_STRATEGY])

    def test_automatic_health_uses_quick_only(self):
        store = {'services': {}, 'hosts': {}, 'checks': {}}
        task = {'stage': '', 'cancel': False, 'host_queue': [], 'log': []}
        def quick_run(task, store, engine, hosts):
            return {'mode': 'on', 'checked': len(hosts), 'total': len(hosts), 'blocked': []}
        with patch.object(engine, 'winws_processes', return_value=[7]), \
             patch.object(engine, 'check_all', return_value={'mode': 'on', 'results': {}}), \
             patch.object(engine, 'auto_scan_enabled', return_value=True), \
             patch.object(engine, 'load_store', return_value=store), \
             patch.object(iplist_checks, 'targets', return_value=['a.example.com']) as targets, \
             patch.object(iplist_checks, 'run', side_effect=quick_run), \
             patch.object(iplist_checks, 'groups', return_value={}):
            engine._run_health(task, store)
        targets.assert_called_once_with(store, full=False)

    def test_exact_probe_does_not_substitute_another_name(self):
        with patch.object(probe, '_probe_raw', return_value={'state': 'dns_fail'}) as raw, \
             patch.dict(probe.SUBDOMAIN_FALLBACK, {'example.com': ['www.example.com']}):
            result = probe.probe('example.com', allow_subdomain_fallback=False)
        self.assertEqual(result['state'], 'dns_fail')
        self.assertEqual(raw.call_count, 1)

if __name__ == '__main__':
    unittest.main()
