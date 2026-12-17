"""Non-invasive Linux preview adapter; privileged mutations intentionally unavailable."""
import os
import subprocess
from pathlib import Path

import engine
import linux_profiles
import dns_manager

HERE = Path(__file__).resolve().parent
SERVICE = 'zapret2-nfqws-ns.service'
LISTS = Path('/var/lib/zapret-panel-preview-lists')


def command(args, timeout=10):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=timeout)
    return result.returncode, result.stdout.strip()


def processes():
    rc, value = command(['systemctl', 'show', SERVICE, '--property=MainPID', '--value'])
    return [int(value)] if rc == 0 and value.isdigit() and int(value) else []


def status(store):
    pids = processes()
    return {'running': bool(pids), 'pids': pids, 'owned_by_panel': False,
            'driver': 'NFQUEUE' if pids else 'не активна',
            'autostart': command(['systemctl', 'is-enabled', SERVICE])[0] == 0,
            'profiles': [], 'started': None, 'source': 'systemd', 'stale': False}


def unavailable(*args, **kwargs):
    return False, 'Предварительный просмотр Linux: управление двигателем ещё не подключено'


def export(store):
    args = linux_profiles.prepare(store, LISTS, 201)
    ok, detail = linux_profiles.validate(args)
    if not ok:
        raise RuntimeError('Неверный Linux-профиль: ' + detail[-500:])
    (HERE / 'data/nfqws2-preview.args').write_text('\n'.join(args) + '\n', encoding='utf-8')


def dns_status(include_logs=False):
    return {'runtime': 'linux-preview', 'distro': 'Linux', 'installed': False,
            'running': False, 'version': None, 'pid': None, 'wsl_ip': None,
            'endpoint': None, 'control_endpoint': None, 'unit': None,
            'config_path': dns_manager.CONFIG_FILE, 'system_dns_managed': False,
            'logs': [], 'error': 'Предварительный просмотр; рабочий DNS не изменён'}


def install():
    # Establish lists before load_store's list discovery, so custom services survive.
    store = engine._read_json(engine.HOSTS_JSON, None)
    if not store:
        raise RuntimeError('Исходные настройки не найдены')
    linux_profiles.prepare(store, LISTS, 201)
    engine._run = command
    engine.winws_processes = processes
    engine.zapret_status = status
    engine.start_zapret = unavailable
    engine.stop_zapret = unavailable
    engine.autostart_set = unavailable
    engine.export_args_file = export
    engine.auto_scan_enabled = lambda: False
    def no_scan(task, store):
        engine._tlog(task, 'Подбор отключён в предварительном просмотре Linux.')
    engine._run_scan = no_scan
    engine._run_baseline = no_scan
    # Do not start a daemon as a side effect of importing the Windows server.
    dns_manager.runtime_status = dns_status
    dns_manager.ensure_desired_runtime = lambda: (True, 'Предпросмотр', dns_status())
    dns_manager.lifecycle = lambda action: (False, 'DNS в предварительном просмотре недоступен', dns_status())
    dns_manager.apply_if_running = lambda: (False, 'DNS в предварительном просмотре недоступен', dns_status())
