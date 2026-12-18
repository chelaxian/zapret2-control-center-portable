"""Linux nfqws2 runtime adapter for the zapret2 panel.

This module is opt-in and is not loaded by the Windows panel or the preview.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tarfile
import time
import uuid

import engine
import linux_profiles
import probe
import strategies

ROOT = Path('/opt/zapret2')
HERE = Path(__file__).resolve().parent
ACTIVE_ARGS = ROOT / 'netns/nfqws2.args'
LISTS = Path('/var/lib/zapret-panel-lists')
REVISIONS = Path('/var/lib/zapret-panel-revisions')
BACKUPS = Path('/root/zapret2-panel-backups')
SERVICE = 'zapret2-nfqws-ns.service'
HELPER = HERE / 'linux_isolated_helper.py'
CANARIES = ('www.google.com', 'www.youtube.com', 'telegram.org', 'twitter.com',
            'instagram.com', 'facebook.com', 'discord.com', 'rutracker.org',
            'i.ytimg.com', 'www.googlevideo.com')
FALLBACK = HERE / 'data/linux-catchall.json'


def command(args, timeout=20):
    try:
        process = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, timeout=timeout)
        return process.returncode, process.stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def processes():
    rc, output = command(['systemctl', 'show', SERVICE, '--property=MainPID', '--value'])
    return [int(output)] if rc == 0 and output.isdigit() and int(output) else []


def status(store):
    pids = processes()
    return {'running': bool(pids), 'pids': pids, 'owned_by_panel': False,
            'driver': 'NFQUEUE' if pids else 'не активна',
            'autostart': command(['systemctl', 'is-enabled', SERVICE])[0] == 0,
            'profiles': [], 'started': None, 'source': 'systemd', 'stale': False}


def _atomic(path: Path, data: str, mode: int = 0o600):
    fd, name = tempfile.mkstemp(prefix='.panel-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def export(store):
    # Never rewrite lists referenced by the active systemd profile.
    REVISIONS.mkdir(parents=True, exist_ok=True, mode=0o755)
    REVISIONS.chmod(0o755)
    snapshot = Path(tempfile.mkdtemp(prefix='profile-', dir=REVISIONS))
    previous = engine.FILES_DIR, engine.LUA_DIR, engine.BYPASS_LIST
    try:
        args = linux_profiles.prepare(store, snapshot, 200)
    finally:
        engine.FILES_DIR, engine.LUA_DIR, engine.BYPASS_LIST = previous
    fallback = json.loads(FALLBACK.read_text(encoding='utf-8')) if FALLBACK.exists() else []
    if fallback:
        # Keep Linux's previously configured catch-all for destinations not in
        # the imported Windows service lists, after all specific TLS profiles.
        fallback = list(fallback)
        bypass = snapshot / 'list-bypass.txt'
        if bypass.exists():
            fallback.insert(2, '--hostlist-exclude=' + str(bypass))
        index = next((i for i, arg in enumerate(args) if arg.startswith('--filter-udp=')), None)
        if index is None:
            args.extend(['--new'] + fallback)
        else:
            args[index:index] = fallback + ['--new']
    ok, output = linux_profiles.validate(args)
    if not ok:
        raise RuntimeError('nfqws2 не принял профиль: ' + output[-600:])
    _atomic(HERE / 'data/nfqws2-panel.args', '\n'.join(args) + '\n')
    return args


def _check_canaries():
    from concurrent.futures import ThreadPoolExecutor
    def check(host):
        ok = probe.probe_ok(probe.probe(host, allow_subdomain_fallback=False))
        if not ok:
            ok = probe.probe_ok(probe.probe(host, allow_subdomain_fallback=False))
        return host, ok
    def socks(host):
        ok = False
        for attempt in range(2):
            result = subprocess.run(['curl', '--socks5-hostname', '127.0.0.1:1082', '--max-time', '12',
                                     '--silent', '--show-error', '--output', '/dev/null',
                                     '--write-out', '%{http_code}', 'https://' + host],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
            ok = result.returncode == 0 and result.stdout.strip().isdigit() and result.stdout.strip() != '000'
            if ok:
                break
        return 'socks:' + host, ok
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = dict(pool.map(check, CANARIES))
        result.update(pool.map(socks, ('www.youtube.com', 'twitter.com', 'instagram.com')))
        return result


def _wait_queue(timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            pids = processes()
            for line in Path('/proc/net/netfilter/nfnetlink_queue').read_text().splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[0] == '200' and int(fields[1]) in pids:
                    return True
        except (OSError, ValueError):
            pass
        time.sleep(.2)
    return False


def start(store):
    """Apply validated profile and roll back if a previously working canary fails."""
    with open('/run/zapret-maintenance.lock', 'a+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False, 'Другое задание изменяет zapret: повторите позже'
        was_running = bool(processes())
        before = _check_canaries() if was_running else {}
        old = ACTIVE_ARGS.read_text(encoding='utf-8')
        BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
        backup = BACKUPS / ('nfqws2-before-panel-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8] + '.args')
        shutil.copy2(ACTIVE_ARGS, backup)
        try:
            export(store)
            candidate = (HERE / 'data/nfqws2-panel.args').read_text(encoding='utf-8')
            _atomic(ACTIVE_ARGS, candidate)
            rc, output = command(['systemctl', 'restart', SERVICE], 30)
            if rc or not _wait_queue():
                raise RuntimeError('Не удалось запустить nfqws2: ' + output)
            after = _check_canaries()
            regression = [host for host, ok in before.items() if ok and not after.get(host)]
            if regression:
                raise RuntimeError('Перестали отвечать контрольные хосты: ' + ', '.join(regression))
            return True, 'Профиль Linux применён; контрольные хосты проверены'
        except Exception as exc:
            _atomic(ACTIVE_ARGS, old)
            action = 'restart' if was_running else 'stop'
            rollback_rc, rollback_msg = command(['systemctl', action, SERVICE], 30)
            suffix = '' if rollback_rc == 0 else '; откат службы не удался: ' + rollback_msg
            return False, f'Профиль откатан: {exc}{suffix}'


def stop(unload_driver=True):
    rc, output = command(['systemctl', 'stop', SERVICE], 30)
    return rc == 0 and not processes(), output or ('остановлен' if rc == 0 else 'ошибка остановки')


def autostart_enabled():
    return command(['systemctl', 'is-enabled', SERVICE])[0] == 0


def autostart_set(enable):
    rc, output = command(['systemctl', 'enable' if enable else 'disable', SERVICE], 30)
    return rc == 0, output or ('автозапуск включён' if enable else 'автозапуск выключен')


def backup(store):
    try:
        BACKUPS.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = BACKUPS / ('panel-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8] + '.tar.gz')
        with tarfile.open(path, 'w:gz') as archive:
            for name in ('hosts.json', 'dns.json', 'panel-settings.json', 'imported-strategies.json',
                         'iplist_catalog.json', 'iplist-checks.json', 'dns_iplist_snapshot.json', 'linux-catchall.json'):
                src = HERE / 'data' / name
                if src.is_file():
                    archive.add(src, arcname='data/' + name, recursive=False)
            archive.add(ACTIVE_ARGS, arcname='nfqws2.args', recursive=False)
            for line in ACTIVE_ARGS.read_text(encoding='utf-8').splitlines():
                key, sep, value = line.strip().partition('=')
                if not sep or key not in ('--hostlist', '--hostlist-exclude', '--ipset'):
                    continue
                candidate = Path(value)
                try:
                    resolved = candidate.resolve(strict=True)
                    allowed = (resolved.is_relative_to(ROOT / 'lists') or
                               resolved.is_relative_to(REVISIONS) or resolved.is_relative_to(LISTS))
                    if allowed and resolved.is_file():
                        archive.add(resolved, arcname='referenced-lists/' + str(resolved).lstrip('/'), recursive=False)
                except OSError:
                    raise ValueError('Не найден список: ' + value)
        path.chmod(0o600)
        with tarfile.open(path, 'r:gz') as archive:
            if not archive.getmember('data/hosts.json').isfile():
                raise ValueError('Нет данных хостов в архиве')
        return True, 'Резервная копия: ' + str(path)
    except (OSError, tarfile.TarError, ValueError, KeyError) as exc:
        return False, 'Не удалось создать резервную копию: ' + str(exc)


def test_candidate(host, args):
    args = [arg for arg in args if not arg.startswith('--wf-tcp-empty=')]
    result = subprocess.run(['python3', str(HELPER)], input=json.dumps({'host': host, 'args': args}),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=40)
    if result.returncode:
        raise RuntimeError(result.stderr.strip()[-500:] or 'Ошибка изолированной проверки')
    measurement = json.loads(result.stdout)
    # Older Linux isolation helpers report transport state in "category".
    if not measurement.get('state'):
        category = measurement.get('category', 'unknown')
        measurement['state'] = category
        if category in {'clienthello_rst', 'syn_silence', 'dns_blocked'}:
            measurement['category'] = 'blocked'
    return measurement


def blockcheck_candidate(task, host):
    import linux_blockcheck
    import strategy_import
    engine._tlog(task, f'{host}: резервный blockcheck2 в изолированной сети')
    entry = linux_blockcheck.run(host, lambda: task.get('cancel', False),
                                 lambda line: engine._tlog(task, line), force=True)
    if not entry or task.get('cancel'):
        return None
    result = test_candidate(host, entry['args'])
    engine.log_probe(host, engine.load_store(), result, 'blockcheck', entry['id'])
    if result.get('category') != 'ok':
        engine._tlog(task, 'blockcheck2: кандидат не подтвердился в рабочем профиле')
        raise RuntimeError('кандидат blockcheck2 не подтвердился; полный подбор не завершён')
    with strategy_import.LOCK:
        existing = strategy_import.read(strict=True)
        valid = strategy_import.valid_saved(existing)
        if len(valid) != len(existing):
            raise ValueError('Сохранённый каталог стратегий содержит некорректные записи')
        equivalent = next((item for item in strategies.TLS_STRATEGIES if item.get('args') == entry['args']), None)
        if equivalent:
            return equivalent['id']
        if not any(item['id'] == entry['id'] for item in existing):
            existing.append(entry)
            engine._write_json(strategy_import.PATH, existing)
        strategies.activate_imported(strategy_import.valid_saved(existing))
    engine._tlog(task, 'blockcheck2: кандидат подтверждён двумя запросами')
    return entry['id']


def scan(task, store):
    """Test host candidates on queue 201 without stopping the production service."""
    import failed_hosts
    results = {}
    proposed = {}
    task['stage'] = 'scanning'
    try:
        while not task.get('cancel'):
            with engine._tasks_lock:
                if not task['host_queue']:
                    break
                host = task['host_queue'].pop(0)
                task['current_host'] = host
            if failed_hosts.paused(host):
                engine._tlog(task, f'{host}: подбор приостановлен до ручного снятия отметки')
                continue
            engine._tlog(task, f'{host}: проверка стратегий в отдельной NFQUEUE')
            measurement = engine.probe_exact_host(host, store)
            if measurement.get('state') in engine.SMARTDNS_PRECHECK:
                measurement = engine.smartdns_before_scan(task, host, store, measurement)
                if engine.probe_mod.probe_ok(measurement):
                    results[host] = {'strategy': None, 'reason': 'Доступен через SmartDNS на рабочем профиле'}
                    task['current_host'] = None
                    continue
                if measurement.get('state') in engine.SMARTDNS_PRECHECK | {'dns_fail', 'tcp_fail'}:
                    results[host] = {'strategy': None, 'reason': 'Недоступен на этапе DNS или TCP'}
                    task['current_host'] = None
                    continue
            selected = None
            test_error = False
            tested = 0
            for index, entry in enumerate(strategies.TLS_STRATEGIES):
                if task.get('cancel'):
                    break
                task['strategy_index'] = index + 1
                start_time = time.monotonic()
                try:
                    result = test_candidate(host, entry['args'])
                except Exception as exc:
                    test_error = True
                    engine._tlog(task, f'Ошибка изолированного теста: {exc}')
                    break
                task['strategy_times'].append(time.monotonic() - start_time)
                tested += 1
                if result.get('category') not in {'ok', 'blocked'}:
                    test_error = True
                engine.log_probe(host, store, result, 'strategy', entry['id'])
                if result.get('category') == 'ok':
                    selected = entry['id']
                    engine._tlog(task, f"  ✅ {entry['title']}: два успешных ответа")
                    proposed[host] = selected
                    break
                engine._tlog(task, f"  ✗ {entry['title']}: {result.get('detail', 'нет ответа')}")
            if selected is None and not task.get('cancel') and engine.blockcheck_fallback_enabled():
                try:
                    selected = blockcheck_candidate(task, host)
                    if selected:
                        proposed[host] = selected
                    elif tested and not test_error and not task.get('cancel'):
                        failed_hosts.record_exhausted(host)
                except Exception as exc:
                    engine._tlog(task, f'Ошибка резервного blockcheck2: {exc}')
            if selected is None and tested and not test_error and not task.get('cancel') and not engine.blockcheck_fallback_enabled():
                failed_hosts.record_exhausted(host)
            results[host] = {'strategy': selected, 'reason': 'найдена' if selected else 'не найдена'}
            task['current_host'] = None
        task['result'] = results
        if proposed and not task.get('cancel'):
            fresh = engine.load_store()
            proposed = {host: sid for host, sid in proposed.items()
                        if host in fresh['hosts'] and host in store['hosts']
                        and fresh['hosts'][host] == store['hosts'][host]}
            for host, sid in proposed.items():
                fresh['hosts'][host]['strategy'] = sid
            ok, message = start(fresh) if proposed else (False, 'Настройки хостов изменились во время подбора')
            if ok:
                engine.save_hosts(fresh, list(proposed))
                for host in proposed:
                    failed_hosts.clear(host)
            engine._tlog(task, ('Применено: ' if ok else 'Не применено: ') + message)
    finally:
        task['current_host'] = None


def install():
    store = engine._read_json(engine.HOSTS_JSON, None)
    if not store:
        raise RuntimeError('Настройки хостов отсутствуют')
    if not FALLBACK.exists():
        groups, group = [], []
        for raw in ACTIVE_ARGS.read_text(encoding='utf-8').splitlines() + ['--new']:
            line = raw.strip()
            if line == '--new':
                groups.append(group)
                group = []
            elif line:
                group.append(line)
        fallback = next((profile for profile in groups if '--filter-tcp=443' in profile
                         and not any(arg.startswith(('--hostlist=', '--ipset=')) for arg in profile)), [])
        _atomic(FALLBACK, json.dumps(fallback, ensure_ascii=False, indent=2))
    linux_profiles.prepare(store, LISTS, 200)
    engine._run = command
    engine.winws_processes = processes
    engine.zapret_status = status
    engine.start_zapret = start
    engine.stop_zapret = stop
    engine.autostart_enabled = autostart_enabled
    engine.autostart_set = autostart_set
    engine.backup_to_desktop = backup
    engine.export_args_file = export
    engine.render_args = lambda store: export(store)
    engine._run_scan = scan
