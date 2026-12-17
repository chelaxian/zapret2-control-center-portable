"""Generate a SmartDNS 35 config without bootstrap loops in zapretns."""
from __future__ import annotations

import copy
import ipaddress
import subprocess
import threading
import time
import socket
from urllib.parse import urlsplit, urlunsplit
import dns_manager

_windows_generate = dns_manager.generate_config
_generate_lock = threading.RLock()
_bootstrap_cache = {}


def _ipv4(host):
    try:
        value = ipaddress.ip_address(host)
        if value.version != 4:
            raise ValueError('IPv6 is disabled in zapretns')
        return str(value), False
    except ValueError:
        cached = _bootstrap_cache.get(host)
        if cached and cached[1] > time.monotonic():
            return cached[0], True
        # Bypass the panel's dnsmasq/SmartDNS chain to avoid a boot-time loop.
        result = subprocess.run(['dig', '+time=3', '+tries=1', '+short', '@10.250.250.1',
                                 '-p', '5453', host, 'A'], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            try:
                address = ipaddress.ip_address(line.strip())
                if address.version == 4:
                    _bootstrap_cache[host] = (str(address), time.monotonic() + 300)
                    return str(address), True
            except ValueError:
                continue
        raise ValueError('Bootstrap DNS did not return IPv4 for resolver ' + host)


def server_line(resolver, default_id):
    protocol = resolver['protocol']
    endpoint = resolver['endpoint']
    flags = ['-group', 'dns_' + resolver['id']]
    if resolver['id'] != default_id:
        flags.append('-exclude-default-group')
    if protocol == 'doh':
        parsed = urlsplit(endpoint)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('Invalid DoH endpoint')
        ip, named = _ipv4(parsed.hostname)
        address = ip + ((':' + str(parsed.port)) if parsed.port else '')
        target = urlunsplit(('https', address, parsed.path, parsed.query, ''))
        if named:
            flags += ['-host-name', parsed.hostname, '-http-host', parsed.hostname,
                      '-tls-host-verify', parsed.hostname]
        return 'server-https ' + target + ' ' + ' '.join(flags)
    parsed = urlsplit('tcp://' + endpoint)
    if not parsed.hostname:
        raise ValueError('Invalid DNS endpoint')
    ip, named = _ipv4(parsed.hostname)
    port = parsed.port or (853 if protocol == 'dot' else 53)
    target = f'{ip}:{port}'
    if protocol == 'dot':
        if named:
            flags += ['-host-name', parsed.hostname, '-tls-host-verify', parsed.hostname]
        return 'server-tls ' + target + ' ' + ' '.join(flags)
    if protocol == 'tcp':
        return 'server-tcp ' + target + ' ' + ' '.join(flags)
    if protocol == 'udp':
        return 'server ' + target + ' ' + ' '.join(flags)
    raise ValueError('Unsupported DNS protocol')


def generate(state, port=None):
    state = copy.deepcopy(state)
    state['bind_ip'] = None
    if port is not None:
        state['listen_port'] = port
    port = int(state.get('listen_port') or 6053)
    with _generate_lock:
        previous = dns_manager._server_line
        try:
            dns_manager._server_line = server_line
            config = _windows_generate(state)
        finally:
            dns_manager._server_line = previous
    config = config.replace(f'bind 0.0.0.0:{port}', f'bind 127.0.0.1:{port}')
    config = config.replace(f'bind-tcp 0.0.0.0:{port}', f'bind-tcp 127.0.0.1:{port}')
    config = config.replace('server 1.1.1.1:53 -bootstrap-dns -exclude-default-group\n', '')
    return config
