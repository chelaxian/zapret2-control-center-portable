import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import request_log
import dns_manager
import engine


class RequestLogTests(unittest.TestCase):
    def test_smtp_greeting_is_logged_with_its_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = request_log.RequestLog(directory)
            journal.configure({**request_log.DEFAULTS, 'enabled': True})
            journal.record('mx101.telegram.org', 'telegram',
                           {'state': 'ok', 'category': 'ok', 'code': 220, 'protocol': 'smtp'}, 'exact')
            row = request_log.RequestLog(directory).fetch(action='allow')['records'][0]
            self.assertEqual((row['protocol'], row['code']), ('smtp', 220))

    def test_resolve_preserves_new_blocks_and_clear_is_limited_to_day(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = request_log.RequestLog(directory)
            journal.configure({**request_log.DEFAULTS, 'enabled': True})
            now = time.time()
            failure = {'state': 'tls_rst', 'category': 'blocked'}
            for ts in (now - 86400, now - 2, now):
                with mock.patch.object(request_log.time, 'time', return_value=ts):
                    journal.record('repeat.example', 'demo', failure, 'exact')
            journal.resolve({'repeat.example'}, now - 1)
            self.assertEqual(journal.fetch(action='block')['total'], 1)
            self.assertEqual(journal.fetch(action='unblocked', start=now - 60, end=now + 60)['total'], 1)
            self.assertEqual(journal.clear(now - 60, now + 60, now - 1), 1)
            restored = request_log.RequestLog(directory)
            self.assertEqual(restored.fetch()['total'], 2)
            self.assertEqual(restored.fetch(action='unblocked')['total'], 1)
    def test_bulk_filter_spans_pages_and_excludes_newer_records(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = request_log.RequestLog(directory)
            journal.configure({**request_log.DEFAULTS, 'enabled': True})
            failure = {'state': 'tls_rst', 'category': 'blocked'}
            journal.record('one.example', 'demo', failure, 'exact')
            journal.record('two.example', 'demo', failure, 'exact')
            journal.record('one.example', 'demo', failure, 'strategy')
            snapshot = journal.fetch(action='block', service='demo', limit=1)
            journal.record('later.example', 'demo', failure, 'exact')
            journal.record('ignored.example', 'other', failure, 'exact')
            rows = journal.fetch(action='block', service='demo', limit=None, through=snapshot['through'])['records']
            self.assertEqual(list(dict.fromkeys(row['host'] for row in rows)), ['one.example', 'two.example'])

    def test_retention_and_filters_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = request_log.RequestLog(directory)
            settings = {'enabled': False, 'days': 1, 'count': 100, 'size_mb': 1}
            journal.configure(settings)
            good = {'state': 'ok', 'category': 'ok', 'code': 200, 'ms': 10}
            journal.record('off.example', None, good, 'exact')
            self.assertFalse(journal.path.exists())
            journal.configure({**settings, 'enabled': True})
            with mock.patch.object(request_log.time, 'time', return_value=time.time() - 86401):
                journal.record('expired.example', 'test', good, 'exact')
            for _ in range(105):
                journal.record('good.example', 'test', good, 'exact')
            journal.record('bad.example', 'custom', {'state': 'tls_rst', 'category': 'blocked'}, 'exact')
            journal.record('error.example', 'custom', {'state': 'ok', 'code': 503, 'category': 'warn'}, 'exact')
            restarted = request_log.RequestLog(directory)
            blocked = restarted.fetch('example', 'block', 'custom')
            self.assertEqual([row['host'] for row in blocked['records']], ['bad.example'])
            self.assertEqual(restarted.fetch(action='other')['records'][0]['host'], 'error.example')
            self.assertLessEqual(blocked['count'], 100)
            self.assertEqual(restarted.fetch('expired')['total'], 0)
            self.assertEqual(journal.path.stat().st_size, blocked['bytes'])

    def test_size_limit_and_input_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = request_log.RequestLog(directory)
            with self.assertRaises(ValueError):
                journal.configure({**request_log.DEFAULTS, 'count': True})
            journal.configure({**request_log.DEFAULTS, 'enabled': True, 'size_mb': 1})
            for _ in range(4100):
                journal.record('a' * 63 + '.' + 'b' * 63 + '.example', 'service',
                               {'state': 'tls_rst', 'category': 'blocked', 'ip': '192.0.2.1'}, 'strategy', 's' * 60)
            self.assertLessEqual(journal.path.stat().st_size, 1048576)
            self.assertLess(journal.fetch()['count'], 4100)


class BulkLogQueueTests(unittest.TestCase):
    def test_new_hosts_are_file_backed_existing_hosts_keep_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = {'service': 'custom', 'strategy': 'existing'}
            store = {'services': {}, 'hosts': {'existing.example': existing.copy(),
                                              'disabled.example': {'enabled': False}}}
            running = {'status': 'running', 'host_queue': ['pending.example'],
                       'current_host': 'active.example'}
            with mock.patch.object(engine, 'FILES_DIR', directory), \
                 mock.patch.object(engine, '_tasks', [running]), \
                 mock.patch.object(engine, 'load_store', return_value=store), \
                 mock.patch.object(engine, 'save_store') as save, \
                 mock.patch.object(engine, 'tasks_paused', return_value=False), \
                 mock.patch.object(engine, 'enqueue', return_value={'id': 42}) as enqueue:
                result = engine.enqueue_logged_hosts(['new.example', 'existing.example', 'disabled.example',
                                                      'pending.example', 'active.example'])
            self.assertEqual(result, {'matched': 5, 'added': 1, 'queued': 2,
                                      'already_queued': 2, 'disabled': 1, 'task': 42})
            self.assertEqual(enqueue.call_args.args[2], ['new.example', 'existing.example'])
            self.assertEqual(store['hosts']['existing.example'], existing)
            self.assertEqual(store['services']['logs']['display_name'], '[ LOGS ]')
            self.assertEqual(Path(directory, 'list-logs.txt').read_text().split(), ['new.example'])
            save.assert_called_once_with(store)


class SmartDnsPreflightTests(unittest.TestCase):
    def test_keeps_only_new_ip_with_tcp_connection(self):
        state = {'auto_ip_enabled': True, 'default_resolver': 'smart',
                 'resolvers': [{'id': 'smart', 'enabled': True, 'smart': True}]}
        failure = {'category': 'blocked', 'state': 'tcp_timeout', 'ip': '192.0.2.10'}
        reachable = {'category': 'blocked', 'state': 'tls_timeout', 'ip': '192.0.2.20'}
        task = {'log': [], 'cancel': False}
        with mock.patch.object(dns_manager, 'load_state', return_value=state), \
             mock.patch.object(dns_manager, 'save_state'), \
             mock.patch.object(dns_manager, 'runtime_status', return_value={'running': True}), \
             mock.patch.object(dns_manager, 'apply_if_running', return_value=(True, 'ok', {'running': True})) as apply, \
             mock.patch.object(engine.probe_mod, 'probe', side_effect=lambda host, **_: (
                 reachable if host == 'works.example' else failure)), \
             mock.patch.object(engine.REQUEST_LOG, 'record'):
            result = engine.smartdns_preflight(task, {'hosts': {}},
                                               {'works.example': failure, 'fails.example': failure})
        self.assertEqual(result, {'works.example': reachable})
        self.assertEqual(set(state['auto_ip_domains']), {'works.example'})
        self.assertEqual(apply.call_count, 2)
