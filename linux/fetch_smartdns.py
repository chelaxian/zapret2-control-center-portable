#!/usr/bin/env python3
"""Fetch a pinned official SmartDNS release and extract only its executable."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import urllib.request

TAG = 'Release48.4'
ASSET = 'smartdns.1.2026.08.05-0921.x86_64-linux-all.tar.gz'
SHA256 = '9d2164922dc8e822935e444d69a678636c5e7f8155e6ab4e81561d2d43cb9a0f'
DEST = Path(__file__).resolve().parent / 'smartdns-official'

req = urllib.request.Request(f'https://api.github.com/repos/pymumu/smartdns/releases/tags/{TAG}',
                             headers={'User-Agent': 'zapret2-linux-port'})
with urllib.request.urlopen(req, timeout=30) as response:
    release = json.load(response)
asset = next(item for item in release['assets'] if item['name'] == ASSET)
if asset.get('digest') != 'sha256:' + SHA256:
    raise ValueError('Official asset digest differs from pinned value')
url = asset['browser_download_url']
if not url.startswith(f'https://github.com/pymumu/smartdns/releases/download/{TAG}/'):
    raise ValueError('Unexpected release asset URL')
with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'zapret2-linux-port'}), timeout=90) as response:
    data = response.read(30_000_001)
if len(data) > 30_000_000 or hashlib.sha256(data).hexdigest() != SHA256:
    raise ValueError('Release asset hash mismatch or size limit exceeded')
with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
    members = [item for item in archive.getmembers() if item.isfile()
               and item.name == 'smartdns/usr/local/lib/smartdns/smartdns']
    if len(members) != 1 or members[0].size > 20_000_000:
        raise ValueError('Unexpected executable layout: ' + repr([(m.name, m.size) for m in members]))
    binary = archive.extractfile(members[0]).read()
DEST.mkdir(mode=0o700, exist_ok=True)
target = DEST / 'smartdns'
target.write_bytes(binary)
target.chmod(0o755)
print('release:', TAG, 'archive sha256:', SHA256, 'executable bytes:', len(binary))
