"""Manual DNS catalog refresh; never updates existing active routes silently."""
import hashlib
import json
import os
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request

import dns_catalog
import dns_manager

_lock = threading.Lock()
_portals = {'main': 'iplist.opencck.org', 'beta': 'beta.iplist.opencck.org',
            'russia': 'russia.iplist.opencck.org'}
_IPLIST_PROXY = os.environ.get('ZAPRET_IPLIST_PROXY', '').strip()

def _pending_path():
    return os.path.join(dns_catalog._DATA, 'dns_iplist_pending.json')

def pending():
    try:
        with open(_pending_path(), encoding='utf-8') as source:
            result = json.load(source)
        if not isinstance(result, list):
            raise ValueError('Некорректный список ожидающих изменений')
        return result
    except FileNotFoundError:
        return []

def _atomic_json(path, value):
    temporary = path + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as target:
        json.dump(value, target, ensure_ascii=False)
    os.replace(temporary, path)

def _overlaps(left, right):
    return left == right or left.endswith('.' + right) or right.endswith('.' + left)

def fetch_portal(portal):
    query = urllib.parse.urlencode({'format': 'custom', 'data': 'domains', 'wildcard': '1',
                                    'template': '{group}|{site}|{data}'})
    url = 'https://' + _portals[portal] + '/?' + query
    request = urllib.request.Request(url, headers={'User-Agent': 'zapret2-panel/1'})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            raw = response.read(4000001)
    except (OSError, urllib.error.URLError, urllib.error.HTTPError):
        if not _IPLIST_PROXY:
            raise
        result = subprocess.run(
            ['curl', '-fsS', '--max-time', '45', '--socks5-hostname', _IPLIST_PROXY,
             '-A', 'zapret2-panel/1', url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode != 0:
            raise RuntimeError('iplist недоступен напрямую и через резервный SOCKS: ' +
                               result.stderr.decode('utf-8', 'replace').strip()) from None
        raw = result.stdout
    if len(raw) > 4000000:
        raise ValueError('слишком большой ответ ' + portal)
    groups = {}
    for line in raw.decode('utf-8').splitlines():
        parts = line.strip().split('|')
        if len(parts) != 3:
            raise ValueError('некорректный ответ ' + portal)
        group, site, domain = parts
        domain = domain.lower().removeprefix('*.')
        if not group or len(group) > 120 or not site or len(site) > 253 or not dns_catalog._DOMAIN.fullmatch(domain):
            continue
        groups.setdefault((group, site), set()).add(domain)
    if not groups:
        raise ValueError('пустой ответ ' + portal)
    return [{'id': 'iplist_' + portal + '_' + hashlib.sha256((group + '\0' + site).encode()).hexdigest()[:16],
             'name': site, 'category': group, 'description': 'Список доменов iplist',
             'domains': sorted(domains), 'portal': portal}
            for (group, site), domains in groups.items()]

def refresh():
    with _lock:
        fetched = [entry for portal in _portals for entry in fetch_portal(portal)]
        state = dns_manager.load_state()
        old = {e['id']: e for e in dns_catalog.GEO_SERVICES if e.get('portal') in _portals}
        pending, added, updated = [], 0, 0
        for entry in fetched:
            previous = old.get(entry['id'])
            if previous:
                new_domains = set(entry['domains']) - set(previous['domains'])
                if new_domains and state.get('routes', {}).get(entry['id'], {}).get('enabled'):
                    pending.append({'id': entry['id'], 'name': entry['name'], 'domains': sorted(new_domains)})
                    continue
                entry['domains'] = sorted(set(entry['domains']) | set(previous['domains']))
                updated += bool(new_domains)
            else:
                added += 1
            old[entry['id']] = entry
        os.makedirs(dns_catalog._DATA, exist_ok=True)
        path = os.path.join(dns_catalog._DATA, 'dns_iplist_snapshot.json')
        _atomic_json(path, list(old.values()))
        _atomic_json(_pending_path(), pending)
        dns_catalog.load_dns_snapshot()
        return {'added': added, 'updated': updated, 'pending': len(pending)}

def apply_pending(ids):
    """Apply explicitly selected additions, rejecting conflicting active routes."""
    with _lock:
        queued = pending()
        by_id = {entry['id']: entry for entry in queued}
        if not ids or len(ids) != len(set(ids)) or any(sid not in by_id for sid in ids):
            raise ValueError('Неизвестный или пустой выбор изменений')
        state = dns_manager.load_state()
        routes = state.get('routes', {})
        merged = {entry['id']: dict(entry) for entry in dns_catalog.GEO_SERVICES
                  if entry.get('portal') in _portals}
        for sid in ids:
            entry = merged.get(sid)
            if not entry:
                raise ValueError('Сервис больше не существует: ' + sid)
            domains = by_id[sid].get('domains', [])
            if not domains or any(not isinstance(d, str) or not dns_catalog._DOMAIN.fullmatch(d) for d in domains):
                raise ValueError('Некорректный домен в ожидающих изменениях')
            entry['domains'] = sorted(set(entry['domains']) | set(domains))
        full = [merged.get(entry['id'], entry) for entry in dns_catalog.GEO_SERVICES]
        # Both pre-existing and selected additions participate in the check.
        for sid in ids:
            route = routes.get(sid, {})
            if not route.get('enabled'):
                continue
            resolver = route.get('resolver')
            for domain in by_id[sid]['domains']:
                if state.get('auto_ip_enabled') and resolver != state.get('default_resolver'):
                    if any(_overlaps(domain, other) for other in state.get('auto_ip_domains', {})):
                        raise ValueError(f'Конфликт {domain} с автоматической DNS-маршрутизацией')
                for other in full:
                    other_route = routes.get(other['id'], {})
                    if other['id'] != sid and other_route.get('enabled') and other_route.get('resolver') != resolver:
                        if any(_overlaps(domain, item) for item in other['domains']):
                            raise ValueError(f"Конфликт {domain}: сервис {other['name']} использует другой резолвер")
        snapshot = os.path.join(dns_catalog._DATA, 'dns_iplist_snapshot.json')
        original_entries = dns_catalog.GEO_SERVICES
        original_lookup = dns_catalog.BY_ID
        with open(snapshot, 'rb') as source:
            original_snapshot = source.read()
        try:
            _atomic_json(snapshot, list(merged.values()))
            dns_catalog.load_dns_snapshot()
            ok, message, _ = dns_manager.apply_if_running()
            if not ok:
                raise RuntimeError(message)
        except Exception:
            with open(snapshot + '.tmp', 'wb') as target:
                target.write(original_snapshot)
            os.replace(snapshot + '.tmp', snapshot)
            dns_catalog.GEO_SERVICES, dns_catalog.BY_ID = original_entries, original_lookup
            dns_manager.apply_if_running()
            raise
        _atomic_json(_pending_path(), [item for item in queued if item['id'] not in ids])
        return {'applied': len(ids), 'pending': len(queued) - len(ids)}
