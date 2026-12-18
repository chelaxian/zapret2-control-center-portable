"""Bounded subdomain checks and separately persisted measurements."""
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import catalog
import iplist_matching

PATH = os.path.join(os.path.dirname(__file__), 'data', 'iplist-checks.json')
LOCK = threading.RLock()


def groups(store):
    return iplist_matching.installed_groups(store, catalog.POPULAR_SERVICES)


def read_checks():
    try:
        with open(PATH, encoding='utf-8') as source:
            return json.load(source)
    except (OSError, ValueError):
        return {}


def save_batch(slot, measurements):
    if not measurements:
        return
    with LOCK:
        all_checks = read_checks()
        for host, measurement in measurements.items():
            all_checks.setdefault(host, {})[slot] = {**measurement, 'ts': time.time()}
        temp = PATH + '.tmp'
        with open(temp, 'w', encoding='utf-8') as target:
            json.dump(all_checks, target, ensure_ascii=False)
        os.replace(temp, PATH)


def targets(store, roots=None, full=False):
    import failed_hosts
    failures = failed_hosts.read()
    selected = groups(store)
    if roots is not None:
        selected = {root: selected[root] for root in roots if root in selected}
    result = set()
    for root, data in selected.items():
        hosts = data['hosts'] if full else iplist_matching.choose_quick_sample(root, data['hosts'])
        result.update(hosts)
    return sorted(host for host in result if not failed_hosts.paused(host, failures))


def run(task, store, engine, hosts):
    """Check bounded batches; no strategy changes or process restarts."""
    import failed_hosts
    failures = failed_hosts.read()
    hosts = [host for host in hosts if not failed_hosts.paused(host, failures)]
    initial = set(engine.winws_processes())
    slot = 'on' if initial else 'off'
    task.update(stage='checking', check_phase='primary', check_done=0,
                check_total=len(hosts), check_started=time.monotonic())
    engine._tlog(task, f'Проверка поддоменов: {len(hosts)}; режим: {slot}.')
    done = 0
    blocked = []
    for start in range(0, len(hosts), 32):
        if task.get('cancel'):
            break
        chunk = hosts[start:start + 32]
        results = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            pending = {pool.submit(engine.probe_exact_host, host, store): host for host in chunk}
            for future in as_completed(pending):
                if task.get('cancel'):
                    for future_pending in pending:
                        future_pending.cancel()
                    break
                host = pending[future]
                try:
                    results[host] = future.result()
                except Exception as exc:
                    results[host] = {'state': 'error', 'category': 'nonblock', 'detail': str(exc)}
                done += 1
                task['check_done'] = done
        if set(engine.winws_processes()) != initial:
            engine._tlog(task, 'Процесс обхода изменился; текущая порция измерений отброшена.')
            task['result'] = {'mode': slot, 'checked': done - len(results), 'total': len(hosts), 'interrupted': True}
            return task['result']
        for host in list(results):
            if results[host].get('category') == 'blocked' and not task.get('cancel'):
                retry = engine.probe_exact_host(host, store)
                if retry.get('category') != 'blocked':
                    results[host] = retry
        if set(engine.winws_processes()) != initial:
            engine._tlog(task, 'Процесс обхода изменился при повторной проверке; порция отброшена.')
            task['result'] = {'mode': slot, 'checked': done - len(results), 'total': len(hosts), 'interrupted': True}
            return task['result']
        blocked.extend(host for host, result in results.items() if result.get('category') == 'blocked'
                       and result.get('state') not in ('dns_blocked', 'dns_fail'))
        save_batch(slot, results)
    task['result'] = {'mode': slot, 'checked': done, 'total': len(hosts), 'blocked': blocked}
    engine._tlog(task, f'Проверено {done} из {len(hosts)} поддоменов.')
    return task['result']
