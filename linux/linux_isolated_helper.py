#!/usr/bin/env python3
"""Execute a single candidate in the existing isolated Linux queue."""
import fcntl
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path('/opt/zapret2')
os.chdir(str(ROOT / 'panel'))
sys.path.insert(0, str(ROOT / 'panel'))
import auto_retune


def main():
    request = json.load(sys.stdin)
    host = request.get('host', '').lower().rstrip('.')
    args = request.get('args')
    if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}', host):
        raise ValueError('Invalid hostname')
    if not isinstance(args, list) or len(args) > 20 or any(
            not isinstance(x, str) or not x.startswith(('--payload=', '--lua-desync=', '--in-range=', '--out-range=')) or '\n' in x
            for x in args):
        raise ValueError('Invalid strategy arguments')
    paths = [ROOT / 'lists/list-autotune-isolated.txt', ROOT / 'netns/nfqws2-isolated.args']
    with open('/run/zapret-maintenance.lock', 'a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(p.exists() for p in paths):
            # The maintenance lock is ours, so leftovers come from an interrupted run (for example a panel restart).
            import subprocess
            if subprocess.run(['pgrep', '-f', 'nfqws2.*isolated'], capture_output=True).returncode == 0:
                raise RuntimeError('Existing isolated test files')
            for leftover in paths:
                leftover.unlink(missing_ok=True)
        print(json.dumps(auto_retune.isolated_test(host, args), ensure_ascii=False))


if __name__ == '__main__':
    main()
