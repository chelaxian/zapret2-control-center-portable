"""Encrypted read-only exchange between locally paired panels."""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import tempfile
import time
from urllib.parse import urlsplit

import engine
import request_log
import strategies
import strategy_import
import probe

PATH = os.path.join(engine.DATA_DIR, 'panel-sync.json')
MAX_BODY = 4_000_000
SERVICE_ID = re.compile(r'[a-z0-9][a-z0-9_.-]{0,79}')
LIST_NAME = re.compile(r'list-(?!custom-|bypass\.txt)[a-z0-9][a-z0-9_.-]{0,100}\.txt')


def settings():
    return engine._read_json(PATH, {})


def save_settings(state):
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.panel-sync-', dir=os.path.dirname(PATH))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(state, handle, ensure_ascii=False)
        os.replace(temporary, PATH)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def key_bytes(key):
    if not isinstance(key, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', key):
        raise ValueError('Ключ связи должен содержать 64 шестнадцатеричных символа')
    return bytes.fromhex(key)


def _key(state):
    return key_bytes(state.get('key'))


def _aes(key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(hmac.digest(key, b'zapret2-panel-peer-encryption-v1', 'sha256'))


def _proof(key, challenge):
    return hmac.new(key, ('zapret2-peer-v1:' + challenge).encode(), 'sha256').hexdigest()


def open_url(url, credentials=None):
    target = urlsplit(url)
    challenge = f'{int(time.time())}:{secrets.token_hex(16)}'
    cls = http.client.HTTPSConnection if target.scheme == 'https' else http.client.HTTPConnection
    conn = cls(target.hostname, target.port, timeout=6)
    state = settings()
    paired = bool(state.get('key'))
    try:
        if paired:
            key = _key(state)
            host = target.netloc.lower()
            proof = hmac.digest(key, f'zapret2-peer-ticket-v1:{host}:{challenge}'.encode(), 'sha256').hex()
            conn.request('GET', '/__peer-ticket', headers={'Host': host, 'X-Zapret-Challenge': challenge,
                                                          'X-Zapret-Proof': proof})
            response = conn.getresponse()
            payload = response.read(4096)
            if response.status == 200 and json.loads(payload).get('paired'):
                ticket = hmac.digest(key, f'zapret2-peer-redeem-v1:{host}:{challenge}'.encode(), 'sha256').hex()
                return url + '/__peer-open?t=' + ticket
    finally:
        conn.close()
    if not credentials or target.scheme != 'https':
        raise ValueError('Свяжите панели общим ключом или сохраните логин и пароль для HTTPS')
    conn = cls(target.hostname, target.port, timeout=6)
    try:
        token = base64.b64encode((credentials['username'] + ':' + credentials['password']).encode()).decode()
        conn.request('GET', '/__peer-ticket', headers={'Authorization': 'Basic ' + token})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('Проверьте сохранённый логин и пароль панели')
        ticket = json.loads(response.read(4096)).get('ticket', '')
        if not re.fullmatch(r'[a-zA-Z0-9_-]{43}', ticket):
            raise ValueError('Панель не вернула ссылку входа')
        return url + '/__peer-open?t=' + ticket
    finally:
        conn.close()



def _valid_unreachable(hosts):
    if not isinstance(hosts, dict):
        raise ValueError('bad unreachable registry')
    clean = {}
    for host, entry in hosts.items():
        if not isinstance(entry, dict) or not isinstance(entry.get('reason'), str):
            raise ValueError('bad unreachable entry')
        host = host.lower().rstrip('.')
        if not request_log.HOST.fullmatch(host):
            raise ValueError('bad unreachable entry')
        clean[host] = {'reason': entry['reason'], 'ts': float(entry.get('ts', time.time()))}
    return clean


def _reclassify_checks(store, hosts):
    checks = store.get('checks', {})
    for host in hosts:
        data = checks.get(host)
        if not isinstance(data, dict):
            continue
        for key in ('off', 'on'):
            probe_result = data.get(key)
            if isinstance(probe_result, dict) and probe_result.get('state'):
                data[key] = probe.classify(dict(probe_result), host)

def snapshot():
    store = engine.load_store()
    services = {sid: {key: svc[key] for key in ('list', 'strategy', 'quic', 'display_name') if key in svc}
                for sid, svc in store['services'].items()
                if SERVICE_ID.fullmatch(sid) and LIST_NAME.fullmatch(svc.get('list', ''))}
    hosts = {host: {key: meta[key] for key in ('service', 'strategy', 'enabled', 'wildcard_scope', 'iplist_parent')
                    if key in meta} for host, meta in store['hosts'].items()
             if request_log.HOST.fullmatch(host) and meta.get('service') in services}
    return {'services': services, 'hosts': hosts,
            'strategies': strategy_import.valid_saved(strategy_import.read()),
            'unreachable': probe.load_unreachable()}


def exchange(challenge, proof):
    if not re.fullmatch(r'[0-9]{10}:[a-f0-9]{32}', challenge):
        raise ValueError('Некорректный запрос')
    if abs(time.time() - int(challenge.split(':')[0])) > 60:
        raise ValueError('Запрос устарел')
    key = _key(settings())
    if not hmac.compare_digest(_proof(key, challenge), proof):
        raise ValueError('Панели не связаны общим ключом')
    store = engine.load_store()
    tasks = engine.tasks_snapshot()
    payload = {'name': socket.gethostname(), 'running': bool(engine.winws_processes()),
               'active': sum(t['status'] in ('queued', 'running') for t in tasks),
               'hosts': len(store['hosts']), 'config': snapshot()}
    raw = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode()
    if len(raw) > MAX_BODY // 2:
        raise ValueError('Конфигурация слишком большая')
    nonce = secrets.token_bytes(12)
    cipher = _aes(key).encrypt(nonce, raw, challenge.encode())
    return {'packet': base64.b64encode(nonce + cipher).decode()}


def fetch(url):
    from cryptography.exceptions import InvalidTag
    target = urlsplit(url)
    try:
        ip = ipaddress.ip_address(target.hostname or '')
        port = target.port or (443 if target.scheme == 'https' else 80)
    except ValueError as exc:
        raise ValueError('Для связи укажите локальный IP панели') from exc
    if (not (ip.is_private or ip in ipaddress.ip_network('100.64.0.0/10'))
            or ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast):
        raise ValueError('Для связи нужен адрес в локальной сети или Tailscale')
    if target.scheme not in ('http', 'https') or target.username or target.path not in ('', '/') or target.query or target.fragment:
        raise ValueError('Некорректный адрес панели')
    key = _key(settings())
    challenge = f'{int(time.time())}:{secrets.token_hex(16)}'
    cls = http.client.HTTPSConnection if target.scheme == 'https' else http.client.HTTPConnection
    conn = cls(str(ip), port, timeout=5)
    try:
        conn.request('GET', '/api/peers/exchange',
                     headers={'X-Zapret-Challenge': challenge, 'X-Zapret-Proof': _proof(key, challenge)})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f'Панель вернула HTTP {response.status}')
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError('Ответ панели слишком большой')
        packet = base64.b64decode(json.loads(raw)['packet'], validate=True)
        return json.loads(_aes(key).decrypt(packet[:12], packet[12:], challenge.encode()))
    except (InvalidTag, KeyError, TypeError, http.client.HTTPException) as exc:
        raise ValueError('Не удалось подтвердить ответ панели') from exc
    finally:
        conn.close()


def apply(config, master_url, authoritative=False):
    from host_exclusions import auto_excluded
    imported = strategy_import.valid_saved(config['strategies'])
    if len(imported) != len(config['strategies']):
        raise ValueError('Источник содержит несовместимые стратегии')
    with engine._lock, engine._tasks_lock, strategy_import.LOCK:
        if engine.tasks_paused() or any(t['status'] in ('queued', 'running') for t in engine._tasks):
            raise engine.TaskQueuePaused('Синхронизация ждёт завершения очереди')
        old = engine.load_store()
        previous = strategy_import.valid_saved(strategy_import.read(strict=True))
        entries = list({item['id']: item for item in previous + imported}.values())
        allowed = {item['id'] for item in strategies.TLS_STRATEGIES + entries} | {strategies.BYPASS, None}
        services = config['services']
        hosts = config['hosts']
        if 'unreachable' in config:
            incoming_unreachable = _valid_unreachable(config['unreachable'])
        elif authoritative:
            # Older or partial peer packets must not erase the local registry.
            incoming_unreachable = probe.load_unreachable()
        else:
            incoming_unreachable = {}
        if not isinstance(services, dict) or not isinstance(hosts, dict) or not services:
            raise ValueError('Пустая или некорректная конфигурация')
        hosts = {host: meta for host, meta in hosts.items() if not isinstance(host, str) or not auto_excluded(host)}
        list_names = set()
        for sid, svc in services.items():
            if (not isinstance(svc, dict) or not SERVICE_ID.fullmatch(sid) or not LIST_NAME.fullmatch(svc.get('list', ''))
                    or svc.get('strategy') not in allowed or set(svc) - {'list', 'strategy', 'quic', 'display_name'}):
                raise ValueError('В источнике есть несовместимый сервис')
            if svc['list'] in list_names:
                raise ValueError('В источнике есть повторяющиеся списки')
            list_names.add(svc['list'])
        for host, meta in hosts.items():
            if not isinstance(meta, dict):
                raise ValueError('В источнике есть несовместимый хост')
            parent = meta.get('iplist_parent')
            if (not request_log.HOST.fullmatch(host) or meta.get('service') not in services
                    or meta.get('strategy') not in allowed or set(meta) - {'service', 'strategy', 'enabled', 'wildcard_scope', 'iplist_parent'}
                    or (parent is not None and (not request_log.HOST.fullmatch(parent) or not host.endswith('.' + parent)))):
                raise ValueError('В источнике есть несовместимый хост')
        state = settings()
        managed = state.get('managed', {}).get(master_url, {}) if authoritative else {}
        # Device-specific, explicitly configured strategies survive a master pull.
        # Host membership, enabled state and all other fields remain authoritative.
        overrides = state.get('local_strategy_overrides', {})
        if not isinstance(overrides, dict):
            raise ValueError('Некорректные локальные исключения стратегий')
        hosts = {host: dict(meta) for host, meta in hosts.items()}
        for host, strategy in overrides.items():
            if (not isinstance(host, str) or not request_log.HOST.fullmatch(host)
                    or (strategy is not None and not isinstance(strategy, str))
                    or strategy not in allowed):
                raise ValueError('Некорректная локальная стратегия')
            if host in hosts:
                hosts[host]['strategy'] = strategy
        target = {**old, 'services': {**old['services'], **services}, 'hosts': {**old['hosts'], **hosts},
                  'checks': old['checks'].copy()}
        if len({svc.get('list') for svc in target['services'].values()}) != len(target['services']):
            raise ValueError('Один из списков источника уже используется другим локальным сервисом')
        for host in set(managed.get('hosts', [])) - set(hosts):
            target['hosts'].pop(host, None)
            target['checks'].pop(host, None)
        for host, meta in hosts.items():
            if old['hosts'].get(host) != meta:
                target['checks'].pop(host, None)
        old_unreachable = probe.load_unreachable()
        new_unreachable = incoming_unreachable if authoritative else {**old_unreachable, **incoming_unreachable}
        unreachable_changed = new_unreachable != old_unreachable
        if unreachable_changed:
            reclassify_hosts = set(old_unreachable) | set(new_unreachable)
            probe.save_unreachable(new_unreachable)
            _reclassify_checks(target, reclassify_hosts)
        changed = target != old or previous != entries or unreachable_changed
        if changed:
            engine._write_json(os.path.join(engine.DATA_DIR, 'before-peer-sync.json'),
                               {'store': old, 'strategies': previous})
            running = bool(engine.winws_processes())
            try:
                engine._write_json(strategy_import.PATH, entries)
                strategies.activate_imported(entries)
                engine.write_hostlists(target)
                engine.export_args_file(target)
                if running:
                    if os.name == 'nt':
                        ok, message = engine.stop_zapret(unload_driver=False)
                        if not ok:
                            raise RuntimeError(message)
                    ok, message = engine.start_zapret(target)
                    if not ok:
                        raise RuntimeError(message)
                engine.save_store(target)
            except Exception:
                if unreachable_changed:
                    probe.save_unreachable(old_unreachable)
                engine._write_json(strategy_import.PATH, previous)
                strategies.activate_imported(previous)
                engine.write_hostlists(old)
                engine.export_args_file(old)
                engine.save_store(old)
                if running and os.name == 'nt':
                    engine.stop_zapret(unload_driver=False)
                    engine.start_zapret(old)
                raise
        if authoritative:
            state.setdefault('managed', {})[master_url] = {'hosts': sorted(hosts)}
        state['last'] = {'timestamp': time.time(), 'url': master_url, 'hosts': len(hosts), 'changed': changed}
        save_settings(state)
        return state['last']


