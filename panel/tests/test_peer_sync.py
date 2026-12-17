import base64
import json
import time
import unittest
from unittest.mock import patch

import engine
import peer_sync


class PeerSyncTests(unittest.TestCase):
    def test_removing_local_override_restores_master_and_invalidates_measurement(self):
        service = {'list': 'list-demo.txt', 'strategy': None}
        old = {'services': {'demo': service},
               'hosts': {'test.example': {'service': 'demo', 'strategy': 'bypass'}},
               'checks': {'test.example': {'on': {'state': 'ok', 'code': 200}}}}
        config = {'services': {'demo': service},
                  'hosts': {'test.example': {'service': 'demo', 'strategy': None}}, 'strategies': []}
        with (patch.object(peer_sync, 'settings', return_value={}),
              patch.object(peer_sync, 'save_settings'),
              patch.object(engine, 'tasks_paused', return_value=False),
              patch.object(engine, '_tasks', []),
              patch.object(engine, 'load_store', return_value=old),
              patch.object(engine, 'winws_processes', return_value=[]),
              patch.object(engine, '_write_json'),
              patch.object(engine, 'write_hostlists'),
              patch.object(engine, 'export_args_file'),
              patch.object(engine, 'save_store') as saved,
              patch.object(peer_sync.strategy_import, 'read', return_value=[]),
              patch.object(peer_sync.strategies, 'activate_imported')):
            peer_sync.apply(config, 'http://192.0.2.9:8765', authoritative=True)
        target = saved.call_args.args[0]
        self.assertIsNone(target['hosts']['test.example']['strategy'])
        self.assertNotIn('test.example', target['checks'])

    def test_invalid_local_override_does_not_write_configuration(self):
        service = {'list': 'list-demo.txt', 'strategy': None}
        meta = {'service': 'demo', 'strategy': None}
        old = {'services': {'demo': service}, 'hosts': {'test.example': meta}, 'checks': {}}
        config = {'services': {'demo': service}, 'hosts': {'test.example': meta}, 'strategies': []}
        with (patch.object(peer_sync, 'settings', return_value={'local_strategy_overrides': {'test.example': []}}),
              patch.object(engine, 'tasks_paused', return_value=False),
              patch.object(engine, '_tasks', []),
              patch.object(engine, 'load_store', return_value=old),
              patch.object(engine, '_write_json') as write_json,
              patch.object(peer_sync.strategy_import, 'read', return_value=[])):
            with self.assertRaises(ValueError):
                peer_sync.apply(config, 'http://192.0.2.9:8765', authoritative=True)
        write_json.assert_not_called()

    def test_local_strategy_survives_authoritative_pull(self):
        url = 'http://192.0.2.9:8765'
        service = {'list': 'list-demo.txt', 'strategy': None}
        old_meta = {'service': 'demo', 'strategy': 'bypass'}
        old = {'services': {'demo': service}, 'hosts': {'test.example': old_meta},
               'checks': {'test.example': {'on': {'state': 'ok', 'code': 200}}}}
        config = {'services': {'demo': service},
                  'hosts': {'test.example': {'service': 'demo', 'strategy': None}}, 'strategies': []}
        state = {'local_strategy_overrides': {'test.example': 'bypass'}}
        with (patch.object(peer_sync, 'settings', return_value=state),
              patch.object(peer_sync, 'save_settings'),
              patch.object(engine, 'tasks_paused', return_value=False),
              patch.object(engine, '_tasks', []),
              patch.object(engine, 'load_store', return_value=old),
              patch.object(engine, 'winws_processes', return_value=[]),
              patch.object(engine, '_write_json'),
              patch.object(engine, 'write_hostlists'),
              patch.object(engine, 'export_args_file'),
              patch.object(engine, 'save_store') as save_store,
              patch.object(peer_sync.strategy_import, 'read', return_value=[]),
              patch.object(peer_sync.strategies, 'activate_imported')):
            result = peer_sync.apply(config, url, authoritative=True)
        self.assertFalse(result['changed'])
        save_store.assert_not_called()
        self.assertEqual(config['hosts']['test.example']['strategy'], None)

    def test_exchange_authenticates_and_encrypts_snapshot(self):
        key = bytes(range(32))
        challenge = f'{int(time.time())}:' + 'a' * 32
        store = {'hosts': {'sample.example': {}}}
        snapshot = {'hosts': {'sample.example': {}}}
        with (patch.object(peer_sync, 'settings', return_value={'key': key.hex()}),
              patch.object(engine, 'load_store', return_value=store),
              patch.object(engine, 'tasks_snapshot', return_value=[]),
              patch.object(engine, 'winws_processes', return_value=[]),
              patch.object(peer_sync, 'snapshot', return_value=snapshot)):
            with self.assertRaises(ValueError):
                peer_sync.exchange(challenge, '0' * 64)
            reply = peer_sync.exchange(challenge, peer_sync._proof(key, challenge))
        packet = base64.b64decode(reply['packet'])
        self.assertNotIn(b'sample.example', packet)
        decoded = json.loads(peer_sync._aes(key).decrypt(packet[:12], packet[12:], challenge.encode()))
        self.assertEqual(decoded['config'], snapshot)

    def test_master_removes_previously_synced_host_and_keeps_local_host(self):
        url = 'http://192.0.2.10:8765'
        service = {'list': 'list-demo.txt', 'strategy': None}
        meta = {'service': 'demo', 'strategy': None}
        old = {'services': {'demo': service}, 'hosts': {'old.example': meta, 'local.example': meta},
               'checks': {'old.example': {'on': {}}, 'local.example': {'on': {}}}}
        config = {'services': {'demo': service}, 'hosts': {'new.example': meta}, 'strategies': []}
        with (patch.object(peer_sync, 'settings', return_value={'managed': {url: {'hosts': ['old.example']}}}),
              patch.object(peer_sync, 'save_settings') as save_settings,
              patch.object(engine, 'tasks_paused', return_value=False),
              patch.object(engine, '_tasks', []),
              patch.object(engine, 'load_store', return_value=old),
              patch.object(engine, 'winws_processes', return_value=[]),
              patch.object(engine, '_write_json'),
              patch.object(engine, 'write_hostlists'),
              patch.object(engine, 'export_args_file'),
              patch.object(engine, 'save_store') as save_store,
              patch.object(peer_sync.strategy_import, 'read', return_value=[]),
              patch.object(peer_sync.strategies, 'activate_imported')):
            result = peer_sync.apply(config, url, authoritative=True)
        self.assertEqual(set(save_store.call_args.args[0]['hosts']), {'new.example', 'local.example'})
        self.assertEqual(set(save_store.call_args.args[0]['checks']), {'local.example'})
        self.assertEqual(save_settings.call_args.args[0]['managed'][url]['hosts'], ['new.example'])
        self.assertTrue(result['changed'])
    def test_unreachable_registry_is_synced(self):
        url = 'http://192.0.2.10:8765'
        service = {'list': 'list-demo.txt', 'strategy': None}
        meta = {'service': 'demo', 'strategy': None}
        old = {'services': {'demo': service}, 'hosts': {'dead.example': meta},
               'checks': {'dead.example': {'off': {'state': 'tcp_timeout', 'ip': '1.2.3.4', 'category': 'blocked'}}}}
        config = {'services': {'demo': service}, 'hosts': {'dead.example': meta}, 'strategies': [],
                  'unreachable': {'dead.example': {'reason': 'dead endpoint', 'ts': 1.0}}}
        with (patch.object(peer_sync, 'settings', return_value={}),
              patch.object(peer_sync, 'save_settings'),
              patch.object(engine, 'tasks_paused', return_value=False),
              patch.object(engine, '_tasks', []),
              patch.object(engine, 'load_store', return_value=old),
              patch.object(engine, 'winws_processes', return_value=[]),
              patch.object(engine, '_write_json'),
              patch.object(engine, 'write_hostlists'),
              patch.object(engine, 'export_args_file'),
              patch.object(engine, 'save_store') as save_store,
              patch.object(peer_sync.strategy_import, 'read', return_value=[]),
              patch.object(peer_sync.strategies, 'activate_imported'),
              ):
            registry = {}
            def load_registry():
                return dict(registry)
            def save_registry(data):
                registry.clear()
                registry.update(data)
            with (patch.object(peer_sync.probe, 'load_unreachable', side_effect=load_registry),
                  patch.object(peer_sync.probe, 'save_unreachable', side_effect=save_registry)):
                result = peer_sync.apply(config, url, authoritative=True)
        self.assertEqual(registry['dead.example']['reason'], 'dead endpoint')
        category = save_store.call_args.args[0]['checks']['dead.example']['off']['category']
        self.assertEqual(category, 'nonblock')
        self.assertTrue(result['changed'])


