"""Interpret blockcheck2 results as untrusted data, never shell commands."""
import hashlib
import os
import queue
import re
import shlex
import subprocess
import threading
import time

import strategy_import

_TEST = re.compile(r'^-\s+curl_test_https_tls(?:12|13)\s+ipv4\s+(\S+)\s*:\s*winws2\s+(.+)$')


def candidate(line, host):
    """Return an allowlisted TLS profile from a blockcheck test line, or None.

    A test line is only a candidate: the caller must see its AVAILABLE marker
    and confirm it against the actual hostlist-based Windows runtime before use.
    """
    match = _TEST.fullmatch(line.strip())
    if not match or match.group(1).lower() != host.lower():
        return None
    try:
        tokens = shlex.split(match.group(2), posix=True)
    except ValueError:
        return None
    ignored = {'--wf-l3=ipv4', '--wf-tcp-out=443', '--wf-tcp-in=443',
               '--filter-tcp=443', '--filter-l7=tls', '--payload=tls_client_hello'}
    desync = [token for token in tokens if token.startswith('--lua-desync=')]
    if any(token not in ignored and not token.startswith('--lua-desync=') for token in tokens):
        return None
    args = strategy_import.validate(desync)
    if args is None:
        return None
    fingerprint = hashlib.sha256('\0'.join(args).encode()).hexdigest()
    return {'id': 'import_' + fingerprint[:20], 'title': ('blockcheck2 ' + host)[:100],
            'args': args, 'provider_key': 'imported', 'provider_group': 'Импортированные',
            'source': 'Локальный blockcheck2'}


def run(host, cancelled, log):
    """Run the local Cygwin blockcheck for one name, returning its first safe success."""
    if not re.fullmatch(r'(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?', host):
        raise ValueError('Некорректное имя хоста для blockcheck')
    cygwin_bin = r'C:\zapret2\cygwin\bin'
    bash = os.path.join(cygwin_bin, 'bash.exe')
    script = '/cygdrive/c/zapret2/zapret2-src/blockcheck2.sh'
    mdig = r'C:\zapret2\zapret2-src\binaries\windows-x86_64\mdig.exe'
    curl = r'C:\zapret2\cygwin\usr\local\bin\curl.exe'
    if not all(os.path.isfile(path) for path in (bash, os.path.join(cygwin_bin, 'uname.exe'),
                                                curl, mdig, r'C:\zapret2\zapret2-src\blockcheck2.sh')):
        raise FileNotFoundError('Не найден Cygwin с curl и основными утилитами, mdig или blockcheck2')
    env = os.environ.copy()
    env['PATH'] = os.pathsep.join((cygwin_bin, os.path.dirname(curl), env.get('PATH', '')))
    env.update({'BATCH': '1', 'TEST': 'standard', 'DOMAINS': host, 'IPVS': '4',
                'ENABLE_HTTP': '0', 'ENABLE_HTTPS_TLS12': '1', 'ENABLE_HTTPS_TLS13': '1',
                'ENABLE_HTTP3': '0', 'REPEATS': '1', 'SCANLEVEL': 'force',
                'SECURE_DNS': '0', 'SKIP_DNSCHECK': '1', 'SKIP_IPBLOCK': '1',
                # The certificate is not the subject of this transport test.
                'CURL': '/usr/local/bin/curl.exe', 'CURL_OPT': '--insecure',
                'MDIG': '/cygdrive/c/zapret2/zapret2-src/binaries/windows-x86_64/mdig.exe',
                'WINWS2': '/cygdrive/c/zapret2/zapret-winws/winws2.exe'})
    proc = subprocess.Popen([bash, script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors='replace', env=env, creationflags=0x08000000)
    lines = queue.Queue()
    def reader():
        try:
            for line in proc.stdout:
                lines.put(line.rstrip())
        finally:
            lines.put(None)
    threading.Thread(target=reader, daemon=True).start()
    last = None
    saw_summary = False
    deadline = time.monotonic() + 1800
    try:
        while True:
            if cancelled():
                return None
            if time.monotonic() >= deadline:
                raise TimeoutError('blockcheck2 не завершился вовремя')
            try:
                line = lines.get(timeout=0.3)
            except queue.Empty:
                continue
            if line is None:
                if proc.wait(timeout=5) != 0 or not saw_summary:
                    raise RuntimeError('blockcheck2 завершился без полного результата')
                return None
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
    finally:
        if proc.poll() is None:
            subprocess.run(['taskkill', '/PID', str(proc.pid), '/T', '/F'],
                           capture_output=True, creationflags=0x08000000, timeout=15)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
