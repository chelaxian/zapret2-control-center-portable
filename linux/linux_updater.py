"""Verified official bol-van Linux engine release staging and rollback."""
from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import uuid

import linux_engine

ROOT = Path('/opt/zapret2')
MARKER = Path(__file__).resolve().parent / 'data/linux-engine-release.json'
API = 'https://api.github.com/repos/bol-van/zapret2/releases/latest'
VERSION = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?')


def fetch(url, limit):
    request = urllib.request.Request(url, headers={'User-Agent': 'zapret2-panel-linux',
                                                  'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Превышен допустимый размер ответа')
    return data


def asset_data(asset, limit):
    url = asset.get('browser_download_url', '')
    if not url.startswith('https://github.com/bol-van/zapret2/releases/download/'):
        raise ValueError('Неизвестный адрес релиза')
    digest = asset.get('digest', '')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        raise ValueError('GitHub не предоставил SHA-256')
    data = fetch(url, limit)
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError('SHA-256 архива не совпадает')
    return data


def installed_version():
    if MARKER.exists():
        data = json.loads(MARKER.read_text(encoding='utf-8'))
        if VERSION.fullmatch(data.get('version', '')):
            return data['version']
    result = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True,
                            text=True, timeout=10, check=True)
    sha = result.stdout.strip()
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise ValueError('Не удалось определить установленную ревизию')
    return 'git-' + sha


def _version(value):
    return tuple(map(int, value[1:].split('.')))


def check():
    installed = installed_version()
    release = json.loads(fetch(API, 2_000_000))
    tag = release.get('tag_name', '')
    if release.get('draft') or release.get('prerelease') or not VERSION.fullmatch(tag):
        raise ValueError('Некорректный официальный релиз')
    if installed.startswith('git-'):
        url = 'https://api.github.com/repos/bol-van/zapret2/compare/' + installed[4:] + '...' + tag + '?per_page=1'
        comparison = json.loads(fetch(url, 8_000_000))
        relation = comparison.get('status')
        if relation not in ('ahead', 'behind', 'identical'):
            raise ValueError('Истории релиза и установленного исходного кода разошлись')
        available = relation == 'ahead'
    else:
        available = _version(tag) > _version(installed)
    archive = next((a for a in release.get('assets', []) if a.get('name') == 'zapret2-' + tag + '.tar.gz'), None)
    if not archive:
        raise ValueError('Официальный архив Linux не найден')
    return {'installed': installed[:16] if installed.startswith('git-') else installed,
            'latest': tag, 'available': available,
            'url': 'https://github.com/bol-van/zapret2/releases/tag/' + tag,
            'archive': archive}


def prepare(release, stage):
    data = asset_data(release['archive'], 200_000_000)
    prefix = 'zapret2-' + release['latest'] + '/'
    binary = prefix + 'binaries/linux-x86_64/nfqws2'
    items = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for member in archive:
            relative = None
            if member.name == binary:
                relative = 'binaries/my/nfqws2'
            elif re.fullmatch(re.escape(prefix) + r'lua/[A-Za-z0-9_-]+\.lua', member.name):
                relative = member.name[len(prefix):]
            if relative is None:
                continue
            if not member.isfile() or member.size > 20_000_000 or relative in items:
                raise ValueError('Некорректное содержимое релиза')
            content = archive.extractfile(member).read()
            path = Path(stage) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o755 if relative.endswith('nfqws2') else 0o644)
            items[relative] = path
    required = {'binaries/my/nfqws2', 'lua/zapret-lib.lua', 'lua/zapret-antidpi.lua'}
    if not required.issubset(items):
        raise ValueError('В релизе отсутствует двоичный файл или Lua-модули')
    return items


def validate(items, stage):
    lines = (ROOT / 'netns/nfqws2.args').read_text(encoding='utf-8').splitlines()
    args = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        for relative in items:
            if relative.startswith('lua/'):
                line = line.replace(str(ROOT / relative), str(Path(stage) / relative))
        args.append(line)
    result = subprocess.run([str(items['binaries/my/nfqws2']), '--dry-run', *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
    if result.returncode:
        raise ValueError('Новый движок не принял рабочий профиль: ' + result.stdout[-1000:])


def install(expected, engine, log):
    release = check()
    if not release['available'] or release['latest'] != expected:
        raise ValueError('Релиз изменился или уже установлен; проверьте заново')
    with tempfile.TemporaryDirectory(prefix='zapret-linux-update-') as stage:
        os.chmod(stage, 0o755)
        log('Загружаю официальный релиз и проверяю SHA-256…')
        items = prepare(release, stage)
        for path in (Path(stage) / 'lua', Path(stage) / 'binaries', Path(stage) / 'binaries/my'):
            path.chmod(0o755)
        validate(items, stage)
        backup = linux_engine.BACKUPS / ('update-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
        backup.mkdir(parents=True, mode=0o700)
        with open('/run/zapret-maintenance.lock', 'a+') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            was_running = bool(linux_engine.processes())
            before = linux_engine._check_canaries() if was_running else {}
            existed = {}
            for relative in items:
                target = ROOT / relative
                existed[relative] = target.exists()
                if target.exists():
                    dest = backup / relative
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, dest)
            changed = []
            try:
                for relative, source in items.items():
                    target = ROOT / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    temp = target.with_name('.panel-update-' + uuid.uuid4().hex)
                    shutil.copy2(source, temp)
                    os.replace(temp, target)
                    changed.append(relative)
                if was_running:
                    rc, output = linux_engine.command(['systemctl', 'restart', linux_engine.SERVICE], 30)
                    if rc or not linux_engine.processes():
                        raise RuntimeError('Новый nfqws2 не запустился: ' + output)
                    after = linux_engine._check_canaries()
                    failed = [h for h, ok in before.items() if ok and not after.get(h)]
                    if failed:
                        raise RuntimeError('Контрольные хосты недоступны: ' + ', '.join(failed))
                linux_engine._atomic(MARKER, json.dumps({'version': expected, 'ts': time.time()}))
            except Exception:
                for relative in changed:
                    target = ROOT / relative
                    if existed[relative]:
                        shutil.copy2(backup / relative, target)
                    else:
                        target.unlink(missing_ok=True)
                if was_running:
                    linux_engine.command(['systemctl', 'restart', linux_engine.SERVICE], 30)
                raise
        log('Обновление установлено; резервная копия: ' + str(backup))
        return {'installed': expected, 'backup': str(backup)}
