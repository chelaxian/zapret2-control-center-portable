import json
import http.client
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import access_gateway as ag
import peer_sync


class FakeGateway:
    listen_port = 8765
    manage_listener = True

    def __init__(self):
        self.synced = 0

    def running(self):
        return False

    def sync(self):
        self.synced += 1
        return None


class AccessApiTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = ag.AccessStore(Path(self.directory.name) / 'access.json', default_enabled=False, default_password='')
        self.gateway = FakeGateway()

    def tearDown(self):
        self.directory.cleanup()

    def test_cannot_enable_without_password(self):
        status, payload = ag.access_api(self.store, self.gateway, 'POST', {'enabled': True, 'username': 'admin'})
        self.assertEqual(status, 400)
        self.assertFalse(self.store.read()['enabled'])

    def test_enable_saves_login_and_keeps_launch_token(self):
        token = self.store.read()['launch_token']
        status, payload = ag.access_api(self.store, self.gateway, 'POST', {'enabled': True, 'username': 'me', 'password': 'long-enough-1'})
        self.assertEqual(status, 200)
        saved = self.store.read()
        self.assertEqual((saved['username'], saved['password'], saved['enabled']), ('me', 'long-enough-1', True))
        self.assertEqual(saved['launch_token'], token)
        self.assertEqual(self.gateway.synced, 1)

    def test_rejects_bad_input(self):
        for body in ({'username': 'a:b'}, {'username': ''}, {'username': 'ok', 'password': 'short'}):
            self.assertEqual(ag.access_api(self.store, self.gateway, 'POST', body)[0], 400)

    def test_get_does_not_leak_secrets(self):
        status, payload = ag.access_api(self.store, self.gateway, 'GET', {})
        self.assertEqual(status, 200)
        self.assertNotIn('password', json.dumps(payload).replace('password_set', ''))
        self.assertNotIn('launch_token', payload)

    def test_paired_login_is_one_time_and_keeps_direct_access_protected(self):
        key = 'a' * 64
        self.store.update(password='test-password', enabled=True)
        self.store.path.with_name('panel-sync.json').write_text(json.dumps({'key': key}), encoding='utf-8')
        gateway = ag.Gateway(self.store, 0, 1)
        with ThreadingHTTPServer(('127.0.0.1', 0), gateway._handler()) as server:
            gateway.listen_port = server.server_port
            host = f'127.0.0.1:{server.server_port}'
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                connection = http.client.HTTPConnection(host, timeout=4)
                connection.request('GET', '/')
                response = connection.getresponse()
                self.assertEqual(response.status, 401)
                response.read()
                connection.request('GET', '/__peer-ticket', headers={'X-Zapret-Challenge': f'{int(time.time())}:' + 'a' * 32,
                                                                    'X-Zapret-Proof': '0' * 64})
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                with patch.object(peer_sync, 'settings', return_value={'key': key}):
                    link = peer_sync.open_url('http://' + host)
                path = link.removeprefix('http://' + host)
                connection.request('GET', path)
                response = connection.getresponse()
                self.assertEqual(response.status, 303)
                self.assertEqual(response.getheader('Location'), '/')
                self.assertIn('HttpOnly', response.getheader('Set-Cookie'))
                response.read()
                connection.request('GET', path)
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                connection.close()
            finally:
                server.shutdown()
                thread.join()


if __name__ == '__main__':
    unittest.main()
