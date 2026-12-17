"""SmartDNS runtime for the isolated Linux zapret network namespace."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

import dns_manager
import linux_dns_config

HERE = Path(__file__).resolve().parent
UNIT = 'zapret-panel-smartdns.service'
BINARY = HERE / 'smartdns-official/smartdns'
CONFIG = HERE / 'data/smartdns-linux.conf'
DNSMASQ = Path('/etc/dnsmasq-zapret.conf')
ORIGINAL_UPSTREAM = 'server=10.250.250.1#5453'
PANEL_UPSTREAM = 'server=127.0.0.1#6053'
_lock = threading.RLock()


def command(args, timeout=20):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=timeout)
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def atomic(path, content, mode=0o600):
    fd, temp = tempfile.mkstemp(prefix='.zapret-dns-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def status(include_logs=False):
    rc, value = command(['systemctl', 'show', UNIT, '--property=MainPID', '--value'])
    pid = int(value) if rc == 0 and value.isdigit() and int(value) else None
    result = {'runtime': 'linux', 'distro': 'Linux · zapretns', 'installed': BINARY.is_file(),
              'running': bool(pid), 'version': 'smartdns Release48.4', 'pid': pid,
              'wsl_ip': '10.250.250.2', 'endpoint': '10.250.250.2:5454',
              'control_endpoint': '127.0.0.1:6053', 'unit': UNIT, 'config_path': str(CONFIG),
              'system_dns_managed': True, 'logs': []}
    if include_logs:
        rc, output = command(['journalctl', '-u', UNIT, '-n', '12', '--no-pager'], 10)
        if rc == 0:
            result['logs'] = output.splitlines()[-12:]
    return result


def _check(port, name='example.com'):
    rc, output = command(['dig', '+time=3', '+tries=1', '+short', '@127.0.0.1', '-p',
                          str(port), name, 'A'], 6)
    return rc == 0 and any(re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', line.strip())
                           for line in output.splitlines())


def _preflight(state):
    # Temporary listener uses an isolated port and cannot affect dnsmasq.
    import socket
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    content = linux_dns_config.generate(state, port)
    with tempfile.TemporaryDirectory(prefix='smartdns-preflight-') as temp:
        path = Path(temp) / 'config'
        path.write_text(content, encoding='utf-8')
        proc = subprocess.Popen(['/lib/ld-musl-x86_64.so.1', str(BINARY), '-f', '-x',
                                 '-p', '-', '-c', str(path)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            for _ in range(10):
                if proc.poll() is not None:
                    break
                if _check(port):
                    return True
                time.sleep(.2)
            return False
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def lifecycle(action):
    with _lock:
        if action not in ('start', 'restart', 'stop'):
            return False, 'Неизвестное действие', status()
        state = dns_manager.load_state()
        old_dnsmasq = DNSMASQ.read_text(encoding='utf-8')
        old_config = CONFIG.read_text(encoding='utf-8') if CONFIG.exists() else None
        was_running = bool(status().get('running'))
        try:
            if action == 'stop':
                atomic(DNSMASQ, old_dnsmasq.replace(PANEL_UPSTREAM, ORIGINAL_UPSTREAM), 0o644)
                rc, output = command(['systemctl', 'restart', 'dnsmasq-zapret.service'], 30)
                if rc or not _check(5454):
                    raise RuntimeError('Резервный DNS не отвечает: ' + output)
                rc, output = command(['systemctl', 'stop', UNIT], 30)
                if rc:
                    raise RuntimeError(output)
                state['desired_running'] = False
            else:
                if int(state.get('listen_port') or 6053) != 6053:
                    raise ValueError('Поддерживаемый порт локального DNS — 6053')
                if not _preflight(state):
                    raise RuntimeError('Пробный SmartDNS не ответил; рабочий DNS сохранён')
                atomic(CONFIG, linux_dns_config.generate(state))
                rc, output = command(['systemctl', 'restart', UNIT], 30)
                if rc or not _check(6053):
                    raise RuntimeError('SmartDNS не ответил: ' + output)
                if ORIGINAL_UPSTREAM not in old_dnsmasq and PANEL_UPSTREAM not in old_dnsmasq:
                    raise RuntimeError('Неожиданная конфигурация dnsmasq; переключение отменено')
                atomic(DNSMASQ, old_dnsmasq.replace(ORIGINAL_UPSTREAM, PANEL_UPSTREAM), 0o644)
                rc, output = command(['systemctl', 'restart', 'dnsmasq-zapret.service'], 30)
                if rc or not _check(5454):
                    raise RuntimeError('dnsmasq после переключения не отвечает: ' + output)
                state['desired_running'] = True
            dns_manager.save_state(state)
            return True, 'SmartDNS остановлен' if action == 'stop' else 'SmartDNS включён и проверен', status()
        except Exception as exc:
            atomic(DNSMASQ, old_dnsmasq, 0o644)
            if old_config is not None:
                atomic(CONFIG, old_config)
            if was_running and old_config is not None:
                command(['systemctl', 'restart', UNIT], 30)
            elif not was_running:
                command(['systemctl', 'stop', UNIT], 30)
            command(['systemctl', 'restart', 'dnsmasq-zapret.service'], 30)
            return False, f'Изменение DNS отменено: {exc}', status()


def ensure():
    state = dns_manager.load_state()
    if not state.get('desired_running'):
        return True, 'Автозапуск DNS выключен', status()
    if status().get('running') and _check(5454):
        return True, 'SmartDNS работает', status()
    return lifecycle('start')


def install():
    dns_manager.generate_config = linux_dns_config.generate
    dns_manager.runtime_status = status
    dns_manager.lifecycle = lifecycle
    dns_manager.apply_if_running = lambda: lifecycle('restart') if status().get('running') else (True, 'Конфигурация сохранена', status())
    dns_manager.ensure_desired_runtime = ensure
    def run_local(command_text, timeout=15):
        return subprocess.run(['bash', '-lc', command_text], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=timeout)
    dns_manager._run_wsl = run_local
