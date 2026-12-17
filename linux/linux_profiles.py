"""Translate Windows panel profiles to Linux nfqws2 without touching live lists."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import engine

ROOT = Path('/opt/zapret2')
NFQWS = ROOT / 'binaries/my/nfqws2'


def linux_args(args: list[str], queue: int = 200) -> list[str]:
    result = []
    inserted = False
    for arg in args:
        if arg.startswith('--wf-tcp-out='):
            if not inserted:
                result.append(f'--qnum={queue}')
                inserted = True
        elif not arg.startswith(('--wf-tcp-in=', '--wf-udp-out=', '--wf-tcp-empty=')):
            result.append(arg)
    if not inserted:
        result.insert(0, f'--qnum={queue}')
    return result


def prepare(store: dict, destination: Path, queue: int = 200) -> list[str]:
    """Write panel-owned lists only, keeping unrelated Linux lists intact."""
    destination.mkdir(parents=True, exist_ok=True, mode=0o755)
    destination.chmod(0o755)
    engine.FILES_DIR = str(destination)
    engine.LUA_DIR = str(ROOT / 'lua')
    engine.BYPASS_LIST = str(destination / 'list-bypass.txt')
    for name in ('quic_initial_www_google_com.bin',):
        source = ROOT / 'lists' / name
        if source.exists():
            shutil.copy2(source, destination / name)
    # Prevent imported service metadata from escaping the panel-owned directory.
    for service in store.get('services', {}).values():
        name = service.get('list', '')
        if not name or Path(name).name != name or not name.startswith('list-') or not name.endswith('.txt'):
            raise ValueError('Invalid service list name: ' + repr(name))
    engine.write_hostlists(store)
    return linux_args(engine.build_args(store), queue)


def validate(args: list[str]) -> tuple[bool, str]:
    process = subprocess.run([str(NFQWS), '--dry-run', *args],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, timeout=30)
    return process.returncode == 0, process.stdout[-4000:]


def main() -> int:
    import tempfile
    store = json.loads((Path(__file__).parent / 'data/hosts.json').read_text(encoding='utf-8'))
    with tempfile.TemporaryDirectory(prefix='zapret-linux-') as path:
        args = prepare(store, Path(path), 201)
        ok, output = validate(args)
        print(json.dumps({'valid': ok, 'hosts': len(store['hosts']), 'services': len(store['services']),
                          'output': output}, ensure_ascii=False, indent=2))
        return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
