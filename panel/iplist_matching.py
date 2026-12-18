"""Map concrete names to every matching suffix on DNS label boundaries."""
import re
import json
from pathlib import Path
from functools import lru_cache
from host_exclusions import auto_excluded

DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def group_domains(wildcards, concrete_domains):
    roots = {d.lower().strip().removeprefix('*.') for d in wildcards}
    roots = {d for d in roots if DOMAIN.fullmatch(d)}
    result = {root: [] for root in sorted(roots)}
    for host in sorted({d.lower().strip().rstrip('.') for d in concrete_domains}):
        if not DOMAIN.fullmatch(host) or auto_excluded(host):
            continue
        labels = host.split('.')
        for index in range(len(labels) - 1):
            candidate = '.'.join(labels[index:])
            if candidate in roots:
                result[candidate].append(host)
    return result


def choose_quick_sample(root, hosts, limit=5):
    """Pick a deterministic, representative subset without claiming full coverage."""
    hosts = sorted(set(hosts))
    preferred = [host for host in (root, 'www.' + root) if host in hosts]
    remainder = [host for host in hosts if host not in preferred]
    slots = max(0, limit - len(preferred))
    if slots >= len(remainder):
        chosen = remainder
    else:
        chosen = [remainder[((2 * index + 1) * len(remainder)) // (2 * slots)] for index in range(slots)] if slots else []
    return (preferred + chosen)[:max(0, limit)]


def overlapping_rules(rules):
    """Return overlapping suffix rules owned by different services."""
    valid = []
    for host, service in rules:
        host = host.strip().lower().removeprefix('*.')
        if DOMAIN.fullmatch(host):
            valid.append((host, service))
    result = []
    for i, (left, owner) in enumerate(valid):
        for right, other in valid[i + 1:]:
            if owner != other and (left == right or left.endswith('.' + right) or right.endswith('.' + left)):
                result.append({'domain': left, 'service': owner, 'other_domain': right, 'other_service': other})
    return result


@lru_cache(maxsize=1)
def source_domains():
    """Read the point-in-time source without initiating network requests."""
    directory = Path(__file__).parent / 'data'
    concrete = {}
    with (directory / 'iplist-domains.txt').open(encoding='utf-8') as source:
        for line in source:
            parts = line.strip().split('|')
            if len(parts) == 3:
                concrete.setdefault(parts[1], set()).add(parts[2])
    return concrete


@lru_cache(maxsize=1)
def source_groups():
    """Load a local iplist snapshot; network refresh is explicitly initiated elsewhere."""
    directory = Path(__file__).parent / 'data'
    records = json.loads((directory / 'iplist_catalog.json').read_text(encoding='utf-8'))
    sites = {}
    for row in records:
        sites.setdefault(row['site'], set()).update(row['domains'])
    concrete = source_domains()
    return {site: group_domains(roots, concrete.get(site, ())) for site, roots in sites.items()}


def installed_groups(store, catalog_entries):
    """Match installed rules only to the source portals mapped to their service."""
    source = source_groups()
    by_service = {}
    for entry in catalog_entries:
        site = entry.get('iplist_site')
        service = entry.get('target_service', entry['id'])
        if site in source and service in store.get('services', {}):
            for root, hosts in source[site].items():
                by_service.setdefault(service, {}).setdefault(root, set()).update(hosts)
    result = {}
    for root, metadata in store.get('hosts', {}).items():
        service = metadata.get('service')
        if metadata.get('enabled') is False:
            continue
        hosts = by_service.get(service, {}).get(root)
        if hosts is None:
            # Manually accepted new iplist roots may not yet occur in the original
            # wildcard snapshot. Match them against the latest concrete source.
            for entry in catalog_entries:
                site = entry.get('iplist_site')
                owner = entry.get('target_service', entry['id'])
                updates = store.get('catalog_updates', {}).get(entry['id'], [])
                if owner == service and root in updates and site in source_domains():
                    hosts = set(group_domains([root], source_domains()[site]).get(root, ()))
                    break
        if hosts is not None:
            result[root] = {'service': service, 'hosts': sorted(hosts)}
    return result


def conflicts_for_groups(groups, store):
    rules = [(host, meta.get('service')) for host, meta in store.get('hosts', {}).items()
             if meta.get('enabled') is not False]
    overlaps = overlapping_rules(rules)
    result = {root: [] for root in groups}
    for item in overlaps:
        left, right = item['domain'], item['other_domain']
        if left in result:
            result[left].append({'domain': right, 'service': item['other_service']})
        if right in result:
            result[right].append({'domain': left, 'service': item['service']})
    import catalog
    for entry in catalog.POPULAR_SERVICES:
        owner = entry.get('target_service', entry['id'])
        for root in entry.get('hosts', []):
            if root in groups and owner != groups[root]['service']:
                note = {'domain': root, 'service': owner, 'portal': entry.get('iplist_site'),
                        'installed': owner in store.get('services', {})}
                if note not in result[root]:
                    result[root].append(note)
    return result
