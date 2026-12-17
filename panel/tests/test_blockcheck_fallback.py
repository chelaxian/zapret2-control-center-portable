import os
import sys
import unittest
import io
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import blockcheck_fallback as fallback
import engine
import strategy_import


class BlockcheckCandidateTests(unittest.TestCase):
    def test_runner_uses_explicit_batch_options_and_stops_on_success(self):
        class FakeProcess:
            pid = 12345
            stdout = io.StringIO('- curl_test_https_tls13 ipv4 example.com : winws2 --lua-desync=multisplit:pos=1\n!!!!! AVAILABLE !!!!!\n')
            def poll(self): return None
            def wait(self, timeout=None): return 0
        with patch.object(fallback.os.path, 'isfile', return_value=True), \
             patch.object(fallback.subprocess, 'Popen', return_value=FakeProcess()) as popen, \
             patch.object(fallback.subprocess, 'run') as terminate:
            result = fallback.run('example.com', lambda: False, lambda line: None)
        self.assertTrue(result['id'].startswith('import_'))
        self.assertEqual(popen.call_args.kwargs['env']['DOMAINS'], 'example.com')
        self.assertEqual(popen.call_args.kwargs['env']['BATCH'], '1')
        self.assertEqual(terminate.call_args.args[0][:3], ['taskkill', '/PID', '12345'])

    def test_allowlisted_tls_candidate(self):
        line = '- curl_test_https_tls13 ipv4 example.com : winws2 --wf-l3=ipv4 --wf-tcp-out=443 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld'
        entry = fallback.candidate(line, 'example.com')
        self.assertEqual(entry['args'], ['--payload=tls_client_hello', '--lua-desync=multisplit:pos=1,midsld'])

    def test_reject_wrong_host_or_untrusted_arguments(self):
        prefix = '- curl_test_https_tls13 ipv4 example.com : winws2 '
        self.assertIsNone(fallback.candidate(prefix + '--lua-desync=multisplit:pos=1', 'other.com'))
        self.assertIsNone(fallback.candidate(prefix + '--lua-init=@evil.lua --lua-desync=multisplit:pos=1', 'example.com'))
        self.assertIsNone(fallback.candidate(prefix + '--lua-desync=multisplit:pos=1;malicious', 'example.com'))
        self.assertIsNone(fallback.candidate('- curl_test_http ipv4 example.com : winws2 --lua-desync=multisplit:pos=1', 'example.com'))

    def test_candidate_is_not_saved_if_confirmation_fails(self):
        task = {'cancel': False, 'log': []}
        store = {'hosts': {}, 'checks': {}}
        entry = fallback.candidate('- curl_test_https_tls13 ipv4 example.com : winws2 --lua-desync=multisplit:pos=1', 'example.com')
        good = {'state': 'ok', 'code': 200, 'ms': 2}
        bad = {'state': 'tls_timeout', 'code': None}
        with patch.object(fallback, 'run', return_value=entry), patch.object(engine, 'stop_zapret'), \
             patch.object(engine, '_spawn', return_value=(True, 'запущен')), \
             patch.object(engine, 'probe_host', side_effect=[good, bad]), \
             patch.object(engine, 'save_hosts') as save:
            result = engine._try_blockcheck_fallback(task, 'example.com', store)
        self.assertIsNone(result['strategy'])
        save.assert_not_called()
        self.assertEqual(store['hosts'], {})

    def test_cancel_does_not_start_candidate(self):
        task = {'cancel': True, 'log': []}
        with patch.object(fallback, 'run', return_value=None), patch.object(engine, 'stop_zapret'), \
             patch.object(engine, '_spawn') as spawn:
            result = engine._try_blockcheck_fallback(task, 'example.com', {'hosts': {}, 'checks': {}})
        self.assertEqual(result['reason'], 'отменено')
        spawn.assert_not_called()

    def test_confirmed_candidate_is_persisted_only_after_two_successes(self):
        task = {'cancel': False, 'log': []}
        store = {'hosts': {}, 'checks': {}}
        entry = fallback.candidate('- curl_test_https_tls13 ipv4 example.com : winws2 --lua-desync=multisplit:pos=7', 'example.com')
        good = {'state': 'ok', 'code': 200, 'ms': 2}
        with patch.object(fallback, 'run', return_value=entry), patch.object(engine, 'stop_zapret'), \
             patch.object(engine, '_spawn', return_value=(True, 'запущен')), \
             patch.object(engine, 'probe_host', side_effect=[good, good]) as probe, \
             patch.object(engine, 'save_hosts') as save, patch.object(engine, '_write_json') as write, \
             patch.object(strategy_import, 'read', return_value=[]), \
             patch.object(engine.strat, 'TLS_STRATEGIES', []), \
             patch.object(engine.strat, 'activate_imported'):
            result = engine._try_blockcheck_fallback(task, 'example.com', store)
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(result['strategy'], entry['id'])
        self.assertEqual(store['hosts']['example.com']['strategy'], entry['id'])
        write.assert_called_once()
        save.assert_called_once()


if __name__ == '__main__':
    unittest.main()
