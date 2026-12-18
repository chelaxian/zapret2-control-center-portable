"""Safely use official blockcheck2 in a disposable network namespace."""
import fcntl
import hashlib
import os
import queue
import re
import shlex
import signal
import subprocess
import threading
import time

import linux_sandbox
import strategy_import

LINE = re.compile(r'^-\s+curl_test_https_tls(?:12|13)\s+ipv4\s+(\S+)\s*:\s*nfqws2\s+(.+)$')
HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}')


def candidate(line, host):
    match = LINE.fullmatch(line.strip())
    if not match or match.group(1).lower() != host.lower():
        return None
    try:
        tokens = shlex.split(match.group(2), posix=True)
    except ValueError:
        return None
    ignored = {'--filter-tcp=443', '--filter-l7=tls', '--payload=tls_client_hello'}
    if any(token not in ignored and not token.startswith('--lua-desync=') for token in tokens):
        return None
    args = strategy_import.validate([x for x in tokens if x.startswith('--lua-desync=')])
    if args is None:
        return None
    fingerprint = hashlib.sha256('\0'.join(args).encode()).hexdigest()
    return {'id': 'import_' + fingerprint[:20], 'title': ('blockcheck2 ' + host)[:100],
            'args': args, 'provider_key': 'imported', 'provider_group': 'Импортированные',
            'source': 'Локальный blockcheck2 Linux'}


def run(host, cancelled, log, force=False, deadline_seconds=1800):
    host = host.lower().rstrip('.')
    if not HOST.fullmatch(host):
        raise ValueError('Некорректное имя хоста')
    env = os.environ.copy()
    env.update({'BATCH': '1', 'TEST': 'standard', 'DOMAINS': host, 'IPVS': '4',
                'ENABLE_HTTP': '0', 'ENABLE_HTTPS_TLS12': '1' if force else '0', 'ENABLE_HTTPS_TLS13': '1',
                'ENABLE_HTTP3': '0', 'REPEATS': '1', 'SCANLEVEL': 'force' if force else 'standard',
                'SECURE_DNS': '0', 'SKIP_DNSCHECK': '1', 'SKIP_IPBLOCK': '1',
                'NFQWS2': '/opt/zapret2/binaries/my/nfqws2', 'MDIG': '/opt/zapret2/binaries/my/mdig',
                'FWTYPE': 'iptables'})
    with open('/run/zapret-maintenance.lock', 'a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with linux_sandbox.sandbox() as ns:
            process = subprocess.Popen(['ip', 'netns', 'exec', ns, '/bin/sh', '/opt/zapret2/blockcheck2.sh'],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                       errors='replace', env=env, start_new_session=True)
            lines = queue.Queue()
            def reader():
                for line in process.stdout:
                    lines.put(line.rstrip())
                lines.put(None)
            threading.Thread(target=reader, daemon=True).start()
            last = None
            saw_summary = False
            finished = False
            deadline = time.monotonic() + deadline_seconds
            try:
                while time.monotonic() < deadline and not cancelled():
                    try:
                        line = lines.get(timeout=.3)
                    except queue.Empty:
                        continue
                    if line is None:
                        finished = True
                        break
                    if line.startswith('* SUMMARY'):
                        saw_summary = True
                    if line.startswith('- curl_test_'):
                        last = candidate(line, host)
                    elif line == '!!!!! AVAILABLE !!!!!':
                        if last:
                            return last
                        last = None
                    elif line.startswith('UNAVAILABLE'):
                        last = None
                    if line.startswith(('- curl_test_', '!!!!! AVAILABLE', 'UNAVAILABLE', '* SUMMARY')):
                        log(line[:500])
                if cancelled():
                    return None
                if not finished or process.wait(timeout=5) != 0 or not saw_summary:
                    raise RuntimeError('blockcheck2 не завершил полный подбор')
                return None
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
