"""Disposable network namespace for blockcheck, isolated from live NFQUEUE."""
from contextlib import contextmanager
import ipaddress
import os
from pathlib import Path
import subprocess
import time
import uuid


def run(args, timeout=15):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout)


@contextmanager
def sandbox():
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise RuntimeError('IP forwarding is disabled in zapretns')
    suffix = uuid.uuid4().hex[:6]
    namespace = 'zbc-' + suffix
    hostif, childif = 'zb' + suffix + 'a', 'zb' + suffix + 'b'
    # Unique /30 inside the benchmark allocation. Check for an existing route.
    existing = []
    for line in run(['ip', '-4', 'route', 'show']).stdout.splitlines():
        prefix = line.split()[0]
        if prefix == 'default':
            continue
        try:
            existing.append(ipaddress.ip_network(prefix, strict=False))
        except ValueError:
            continue
    network = None
    for offset in range(256):
        octet = (int(suffix[:2], 16) + offset) % 256
        candidate = ipaddress.ip_network(f'198.18.{octet}.0/30')
        if not any(candidate.overlaps(route) for route in existing):
            network = candidate
            break
    if network is None:
        raise RuntimeError('No unused sandbox subnet')
    parent, child = str(network[1]), str(network[2])
    dns_dir = Path('/etc/netns') / namespace
    cleanup = []
    dns = None
    try:
        if dns_dir.exists():
            raise RuntimeError('Namespace directory already exists')
        run(['ip', 'netns', 'add', namespace])
        cleanup.append(['ip', 'netns', 'delete', namespace])
        dns_dir.mkdir(parents=True, exist_ok=False)
        (dns_dir / 'resolv.conf').write_text('nameserver ' + parent + '\n', encoding='ascii')
        run(['ip', 'link', 'add', hostif, 'type', 'veth', 'peer', 'name', childif])
        cleanup.append(['ip', 'link', 'delete', hostif])
        run(['ip', 'link', 'set', childif, 'netns', namespace])
        run(['ip', 'addr', 'add', parent + '/30', 'dev', hostif])
        run(['ip', 'link', 'set', hostif, 'up'])
        run(['ip', 'netns', 'exec', namespace, 'ip', 'link', 'set', 'lo', 'up'])
        run(['ip', 'netns', 'exec', namespace, 'ip', 'addr', 'add', child + '/30', 'dev', childif])
        run(['ip', 'netns', 'exec', namespace, 'ip', 'link', 'set', childif, 'up'])
        run(['ip', 'netns', 'exec', namespace, 'ip', 'route', 'add', 'default', 'via', parent])
        specs = [
            ['-t', 'nat', 'POSTROUTING', '-s', child + '/32', '-o', 'veth-zn', '-m', 'comment', '--comment', namespace, '-j', 'MASQUERADE'],
            ['FORWARD', '-i', hostif, '-o', 'veth-zn', '-m', 'comment', '--comment', namespace, '-j', 'ACCEPT'],
            ['FORWARD', '-i', 'veth-zn', '-o', hostif, '-m', 'conntrack', '--ctstate', 'RELATED,ESTABLISHED',
             '-m', 'comment', '--comment', namespace, '-j', 'ACCEPT'],
        ]
        for spec in specs:
            pos = 2 if spec[:2] == ['-t', 'nat'] else 0
            run(['iptables'] + spec[:pos] + ['-I'] + spec[pos:])
            cleanup.append(['iptables'] + spec[:pos] + ['-D'] + spec[pos:])
        dns = subprocess.Popen(['dnsmasq', '--keep-in-foreground', '--listen-address=' + parent, '--port=53',
                                '--bind-interfaces', '--no-resolv', '--no-hosts', '--server=10.250.250.2#5454',
                                '--pid-file=/run/' + namespace + '.pid'], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        time.sleep(.3)
        if dns.poll() is not None:
            raise RuntimeError('Temporary sandbox DNS did not start')
        yield namespace
    finally:
        if dns is not None and dns.poll() is None:
            dns.terminate()
            try:
                dns.wait(timeout=3)
            except subprocess.TimeoutExpired:
                dns.kill()
                dns.wait()
        failures = []
        for args in reversed(cleanup):
            result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=15)
            if result.returncode:
                failures.append(' '.join(args) + ': ' + result.stderr.strip())
        try:
            (dns_dir / 'resolv.conf').unlink(missing_ok=True)
            dns_dir.rmdir()
        except FileNotFoundError:
            pass
        if failures:
            raise RuntimeError('Sandbox cleanup failed: ' + '; '.join(failures))
