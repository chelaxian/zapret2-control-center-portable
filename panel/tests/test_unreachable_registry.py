import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import probe


class UnreachableRegistryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.registry = Path(self.directory.name) / 'unreachable-hosts.json'
        patcher = mock.patch.object(probe, 'UNREACHABLE_FILE', str(self.registry))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.directory.cleanup)

    def test_registry_roundtrip(self):
        probe.register_unreachable('example.com', 'тестовая причина')
        self.assertEqual(probe.load_unreachable()['example.com']['reason'], 'тестовая причина')
        probe.unregister_unreachable('example.com')
        self.assertEqual(probe.load_unreachable(), {})

    def test_registered_blocked_host_is_counted_separately(self):
        probe.register_unreachable('dead.example', 'глобально мёртвый домен')
        result = probe.classify({'state': 'tls_timeout', 'ip': '203.0.113.1', 'category': 'blocked'}, 'dead.example')
        self.assertEqual(result['category'], 'nonblock')
        self.assertEqual(result['detail'], 'глобально мёртвый домен')

    def test_live_host_result_is_not_overridden(self):
        probe.register_unreachable('flappy.example', 'причина')
        result = probe.classify({'state': 'ok', 'code': 200, 'ip': '203.0.113.1'}, 'flappy.example')
        self.assertEqual(result['category'], 'ok')


if __name__ == '__main__':
    unittest.main()
