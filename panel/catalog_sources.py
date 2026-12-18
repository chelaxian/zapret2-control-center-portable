"""Manual iplist lookups; never fetch during page load."""
import re
import os
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
import catalog
from host_exclusions import auto_excluded

PREVIEWS = {}
_SNAPSHOT_LOCK = threading.Lock()
_IPLIST_PROXY = os.environ.get('ZAPRET_IPLIST_PROXY', '').strip()
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')


def _http_get(url, timeout, limit):
    request = urllib.request.Request(url, headers={'User-Agent': 'zapret2-panel/1'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(limit + 1)
    except (OSError, urllib.error.URLError, urllib.error.HTTPError):
        if not _IPLIST_PROXY:
            raise
        result = subprocess.run(
            ['curl', '-fsS', '--max-time', str(timeout), '--socks5-hostname', _IPLIST_PROXY,
             '-A', 'zapret2-panel/1', url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if result.returncode != 0:
            raise RuntimeError('iplist недоступен напрямую и через резервный SOCKS: ' +
                               result.stderr.decode('utf-8', 'replace').strip()) from None
        raw = result.stdout
    if len(raw) > limit:
        raise ValueError('Слишком большой ответ iplist')
    return raw

def fetch(ids):
    requested = {sid: catalog.BY_ID[sid].get('iplist_site') for sid in ids}
    unsupported = [sid for sid, site in requested.items() if not site]
    requested = {sid: site for sid, site in requested.items() if site}
    if not requested:
        return {}, unsupported
    params = {'format': 'custom', 'data': 'domains', 'wildcard': '1',
              'template': '{group}|{site}|{data}'}
    if len(set(requested.values())) == 1:
        params['site'] = next(iter(requested.values()))
    data = _http_get('https://iplist.opencck.org/?' + urllib.parse.urlencode(params), 45, 4_000_000)
    by_site = {}
    for line in data.decode('utf-8').splitlines():
        parts = line.strip().split('|')
        if len(parts) == 3:
            _, site, domain = parts
            domain = domain.lower().removeprefix('*.')
            if DOMAIN.fullmatch(domain) and not auto_excluded(domain):
                by_site.setdefault(site, set()).add(domain)
    found = {}
    for sid, site in requested.items():
        if not by_site.get(site):
            unsupported.append(sid)
        else:
            found[sid] = sorted(by_site[site])
    if found:
        _refresh_concrete(set(requested[sid] for sid in found))
    return found, unsupported


def _refresh_concrete(sites):
    """Update concrete names only after a successful manual source refresh."""
    import iplist_matching
    params = {'format': 'custom', 'data': 'domains', 'template': '{group}|{site}|{data}'}
    if len(sites) == 1:
        params['site'] = next(iter(sites))
    raw = _http_get('https://iplist.opencck.org/?' + urllib.parse.urlencode(params), 60, 8_000_000)
    by_site = {}
    for line in raw.decode('utf-8').splitlines():
        parts = line.strip().split('|')
        if len(parts) == 3 and parts[1] in sites and iplist_matching.DOMAIN.fullmatch(parts[2].lower()):
            by_site.setdefault(parts[1], set()).add('|'.join(parts))
    if set(by_site) != sites:
        raise ValueError('iplist вернул неполные точечные списки; предыдущие данные сохранены')
    path = os.path.join(os.path.dirname(__file__), 'data', 'iplist-domains.txt')
    with _SNAPSHOT_LOCK:
        with open(path, encoding='utf-8') as source:
            retained = [line.rstrip('\n') for line in source if len(line.split('|')) == 3 and line.split('|')[1] not in sites]
        temp = path + '.tmp'
        with open(temp, 'w', encoding='utf-8', newline='\n') as target:
            for line in retained:
                target.write(line + '\n')
            for site in sorted(by_site):
                for line in sorted(by_site[site]):
                    target.write(line + '\n')
        os.replace(temp, path)
        iplist_matching.source_domains.cache_clear()
        iplist_matching.source_groups.cache_clear()
