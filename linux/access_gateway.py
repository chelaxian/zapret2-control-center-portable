#!/usr/bin/env python3
"""Authenticated LAN gateway in front of the loopback-only zapret2 panel.

Shared by the Windows and Linux panels. Credentials live in a JSON file next to the panel data:
  {"username", "password", "launch_token", "enabled"}
The launch token lets a desktop shortcut open the panel through /__launch without a password prompt;
it is independent of the password, so changing the login does not break the shortcut.
"""
import base64
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

FIREWALL_RULE = 'zapret2-panel-network-access'


def _peer_ticket_proof(key, host, challenge):
    return hmac.digest(key, f'zapret2-peer-ticket-v1:{host}:{challenge}'.encode(), 'sha256').hex()


def _peer_session(secret, expires, nonce):
    signature = hmac.digest(secret.encode(), f'zapret2-peer-session-v1:{expires}:{nonce}'.encode(), 'sha256')
    return f'{expires}.{nonce}.{signature.hex()}'


class AccessStore:
    def __init__(self, path, default_enabled=False, default_password=None):
        self.path = Path(path)
        self.default_enabled = default_enabled
        self.default_password = default_password
        self.lock = threading.Lock()

    def _write(self, data):
        temporary = self.path.with_suffix('.tmp')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
            json.dump(data, output)
        os.replace(temporary, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def read(self):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            changed = False
            if self.path.exists():
                data = json.loads(self.path.read_text(encoding='utf-8'))
            else:
                data = {'username': 'admin', 'password': self.default_password if self.default_password is not None else secrets.token_urlsafe(32)}
                changed = True
            if 'enabled' not in data:
                data['enabled'] = self.default_enabled
                changed = True
            if not data.get('launch_token'):
                data['launch_token'] = secrets.token_urlsafe(32)
                changed = True
            if changed:
                self._write(data)
            return data

    def update(self, **fields):
        with self.lock:
            pass
        data = self.read()
        data.update(fields)
        with self.lock:
            self._write(data)
        return data


def lan_addresses():
    found = []
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = item[4][0]
            if not address.startswith(('127.', '169.254.')) and address not in found:
                found.append(address)
    except OSError:
        pass
    return found


def set_firewall(enabled, port):
    """Windows only: open or close the panel port for private/domain networks."""
    if sys.platform != 'win32':
        return None
    try:
        subprocess.run(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={FIREWALL_RULE}'],
                       capture_output=True, timeout=20, creationflags=0x08000000)
        if enabled:
            result = subprocess.run(['netsh', 'advfirewall', 'firewall', 'add', 'rule', f'name={FIREWALL_RULE}',
                                     'dir=in', 'action=allow', 'protocol=TCP', f'localport={port}', 'profile=private,domain'],
                                    capture_output=True, timeout=20, creationflags=0x08000000)
            return result.returncode == 0
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def access_api(store, gateway, method, body):
    """Shared implementation of GET/POST /__access. Returns (status, payload)."""
    data = store.read()
    port = gateway.listen_port if gateway else None
    if method == 'GET':
        return 200, {'ok': True, 'enabled': bool(data.get('enabled')), 'username': data['username'],
                     'password_set': bool(data.get('password')), 'port': port,
                     'running': bool(gateway and (gateway.running() or not gateway.manage_listener)),
                     'addresses': [f'http://{address}:{port}/' for address in lan_addresses()] if port else []}
    username = str(body.get('username', data['username'])).strip()
    password = str(body.get('password') or '')
    if not username or len(username) > 64 or ':' in username or any(ord(c) < 32 for c in username):
        return 400, {'ok': False, 'message': 'Логин: 1–64 символа, без двоеточия'}
    if password and not 8 <= len(password) <= 128:
        return 400, {'ok': False, 'message': 'Пароль: от 8 до 128 символов'}
    enabled = bool(body['enabled']) if 'enabled' in body else bool(data.get('enabled'))
    if enabled and not (password or data.get('password')):
        return 400, {'ok': False, 'message': 'Чтобы включить доступ по сети, задайте пароль'}
    fields = {'username': username, 'enabled': enabled}
    if password:
        fields['password'] = password
    store.update(**fields)
    note = ''
    if gateway and gateway.manage_listener:
        problem = gateway.sync()
        if problem:
            note = ' ' + problem
    return 200, {'ok': True, 'enabled': enabled,
                 'message': ('Доступ по сети включён.' if enabled else 'Доступ по сети выключен.') + ' Логин и пароль сохранены.' + note}


class Gateway:
    def __init__(self, store, listen_port, backend_port, manage_listener=True):
        self.store = store
        self.listen_port = listen_port
        self.backend_port = backend_port
        self.manage_listener = manage_listener
        self.server = None
        self.thread = None
        self.mutex = threading.Lock()

    def running(self):
        return self.server is not None

    def _handler(self):
        gateway = self
        tickets = {}
        challenges = {}
        ticket_lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            server_version = 'zapret2panel'

            def log_message(self, fmt, *args):
                pass

            def reply(self, status, payload):
                raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def proxy(self):
                host = (self.headers.get('Host') or '').lower()
                if not host or host.rpartition(':')[2] != str(gateway.listen_port):
                    self.send_error(403)
                    return
                data = gateway.store.read()
                if not data.get('enabled') and self.client_address[0] not in ('127.0.0.1', '::1'):
                    self.reply(503, {'ok': False, 'message': 'Доступ по сети выключен в настройках панели'})
                    return
                parts = urlsplit(self.path)
                session_secret = data['launch_token'] + ':' + data['password']
                if self.command == 'GET' and parts.path == '/__peer-open':
                    ticket = (parse_qs(parts.query).get('t') or [''])[0]
                    with ticket_lock:
                        deadline = tickets.pop(ticket, 0)
                    if deadline <= time.monotonic():
                        self.reply(403, {'error': 'Ссылка истекла. Откройте панель ещё раз.'})
                        return
                    session = _peer_session(session_secret, int(time.time()) + 28800, secrets.token_hex(16))
                    self.send_response(303)
                    self.send_header('Location', '/')
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('Referrer-Policy', 'no-referrer')
                    self.send_header('Set-Cookie', f'z2peer={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if self.command == 'GET' and parts.path == '/__launch':
                    supplied = (parse_qs(parts.query).get('t') or [''])[0]
                    if hmac.compare_digest(supplied.encode(), data['launch_token'].encode()):
                        self.send_response(302)
                        self.send_header('Set-Cookie', 'z2s=' + data['launch_token'] + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000')
                        self.send_header('Location', '/')
                        self.send_header('Cache-Control', 'no-store')
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                    else:
                        self.send_error(403)
                    return
                auth = self.headers.get('Authorization', '')
                try:
                    supplied = base64.b64decode(auth[6:], validate=True) if auth.startswith('Basic ') else b''
                except ValueError:
                    supplied = b''
                expected = (data['username'] + ':' + data['password']).encode('utf-8')
                cookie = ''
                peer_cookie = ''
                for part in (self.headers.get('Cookie') or '').split(';'):
                    name, _, value = part.strip().partition('=')
                    if name == 'z2s':
                        cookie = value
                    elif name == 'z2peer':
                        peer_cookie = value
                session_ok = False
                if re.fullmatch(r'[0-9]{10}\.[a-f0-9]{32}\.[a-f0-9]{64}', peer_cookie):
                    expires, nonce, _ = peer_cookie.split('.')
                    session_ok = int(expires) > time.time() and hmac.compare_digest(
                        peer_cookie, _peer_session(session_secret, expires, nonce))
                cookie_ok = session_ok or hmac.compare_digest(cookie.encode(), data['launch_token'].encode())
                basic_ok = bool(data.get('password')) and hmac.compare_digest(supplied, expected)
                if self.command == 'GET' and parts.path == '/__peer-ticket':
                    challenge = self.headers.get('X-Zapret-Challenge', '')
                    proof = self.headers.get('X-Zapret-Proof', '')
                    paired = False
                    if re.fullmatch(r'[0-9]{10}:[a-f0-9]{32}', challenge) and re.fullmatch(r'[a-f0-9]{64}', proof):
                        if abs(time.time() - int(challenge.split(':')[0])) <= 45:
                            try:
                                state = json.loads(gateway.store.path.with_name('panel-sync.json').read_text('utf-8'))
                                key = bytes.fromhex(state.get('key', ''))
                                paired = len(key) == 32 and hmac.compare_digest(proof, _peer_ticket_proof(key, host, challenge))
                            except (OSError, ValueError, TypeError):
                                pass
                    now = time.monotonic()
                    with ticket_lock:
                        for entries in (tickets, challenges):
                            for item in [item for item, expiry in entries.items() if expiry <= now]:
                                del entries[item]
                        if not basic_ok and (not paired or challenge in challenges):
                            self.reply(403, {'error': 'Вход не подтверждён'})
                            return
                        if len(tickets) >= 128:
                            self.reply(429, {'error': 'Слишком много запросов'})
                            return
                        if paired:
                            challenges[challenge] = now + 95
                        ticket = (hmac.digest(key, f'zapret2-peer-redeem-v1:{host}:{challenge}'.encode(), 'sha256').hex()
                                  if paired else secrets.token_urlsafe(32))
                        tickets[ticket] = now + 30
                    self.reply(200, {'paired': True} if paired else {'ticket': ticket})
                    return
                exchange = (self.command == 'GET' and parts.path == '/api/peers/exchange'
                            and bool(self.headers.get('X-Zapret-Challenge'))
                            and bool(self.headers.get('X-Zapret-Proof')))
                if not exchange and not (cookie_ok or basic_ok):
                    self.send_response(401)
                    self.send_header('WWW-Authenticate', 'Basic realm="zapret2", charset="UTF-8"')
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if self.command == 'POST':
                    origin = self.headers.get('Origin', '')
                    if origin != 'http://' + host or self.headers.get('Content-Type', '').split(';', 1)[0].strip().lower() != 'application/json':
                        self.send_error(403)
                        return
                try:
                    length = int(self.headers.get('Content-Length') or 0)
                    if length < 0 or length > 2_000_000:
                        self.send_error(413)
                        return
                    body = self.rfile.read(length) if length else None
                    if parts.path == '/__access':
                        try:
                            request = json.loads(body) if body else {}
                        except ValueError:
                            self.reply(400, {'ok': False, 'message': 'Некорректный запрос'})
                            return
                        status, payload = access_api(gateway.store, gateway, self.command, request)
                        self.reply(status, payload)
                        return
                    path = self.path
                    if not path.startswith('/') or path.startswith('//') or parts.netloc:
                        self.send_error(400)
                        return
                    headers = {'Host': f'127.0.0.1:{gateway.backend_port}'}
                    if exchange:
                        for key in ('X-Zapret-Challenge', 'X-Zapret-Proof'):
                            headers[key] = self.headers[key]
                    if self.command == 'POST':
                        headers.update({'Origin': f'http://127.0.0.1:{gateway.backend_port}', 'Content-Type': 'application/json'})
                    connection = http.client.HTTPConnection('127.0.0.1', gateway.backend_port, timeout=90)
                    connection.request(self.command, path, body, headers)
                    result = connection.getresponse()
                    payload = result.read()
                    self.send_response(result.status)
                    for key in ('Content-Type', 'Cache-Control', 'Content-Disposition'):
                        value = result.getheader(key)
                        if value:
                            self.send_header(key, value)
                    self.send_header('X-Content-Type-Options', 'nosniff')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    connection.close()
                except (OSError, ValueError, http.client.HTTPException):
                    self.reply(502, {'ok': False, 'message': 'Панель недоступна'})

            do_GET = proxy
            do_POST = proxy

        return Handler

    def start(self):
        with self.mutex:
            if self.server:
                return None
            try:
                self.server = ThreadingHTTPServer(('0.0.0.0', self.listen_port), self._handler())
            except OSError as exc:
                self.server = None
                return f'Не удалось занять порт {self.listen_port}: {exc}'
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            return None

    def stop(self):
        with self.mutex:
            server, self.server = self.server, None
        if server:
            server.shutdown()
            server.server_close()

    def sync(self):
        """Windows panel: bring the listener and firewall rule in line with the saved setting."""
        enabled = bool(self.store.read().get('enabled'))
        problem = None
        if enabled:
            problem = self.start()
            if not problem and set_firewall(True, self.listen_port) is False:
                problem = 'Не удалось открыть порт в брандмауэре Windows — запустите панель от администратора.'
        else:
            self.stop()
            set_firewall(False, self.listen_port)
        return problem

    def serve_forever(self):
        """Linux gateway service: always listening, refusals handled per request."""
        server = ThreadingHTTPServer(('0.0.0.0', self.listen_port), self._handler())
        server.serve_forever()

