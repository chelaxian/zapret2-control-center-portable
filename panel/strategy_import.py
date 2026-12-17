"""Import a conservative subset of upstream TLS candidates as data, never code."""
import hashlib
import json
import os
import re
import threading
import urllib.request

SOURCE = 'https://raw.githubusercontent.com/Asterlike/zapret2UI/main/Services/Strategies/ComboStrategyCatalog.cs'
SOURCE_LABEL = 'Asterlike/zapret2UI ComboStrategyCatalog (TLS, адаптировано)'
PATH = os.path.join(os.path.dirname(__file__), 'data', 'imported-strategies.json')
LOCK = threading.Lock()
ENTRY = re.compile(r'new\("([^"\r\n]{1,100})",\s*Build\(\s*new\[\]\s*\{(.*?)\}\s*,\s*QuicFake(?:6|11)\s*\)\)', re.S)
STRING = re.compile(r'"([^"\r\n]+)"')
VERBS = {'fake', 'multisplit', 'multidisorder', 'multidisorder_legacy', 'fakedsplit', 'hostfakesplit'}
KEYS = {'blob', 'pos', 'seqovl', 'seqovl_pattern', 'tcp_md5', 'tcp_seq', 'tcp_ts', 'tcp_ack', 'tcp_ts_up', 'tls_mod', 'repeats', 'ip_autottl', 'ip6_autottl', 'host', 'optional', 'badsum'}
PER_VERB = {
    'fake': {'blob', 'tcp_md5', 'tcp_seq', 'tcp_ts', 'tcp_ack', 'tcp_ts_up', 'tls_mod', 'repeats', 'ip_autottl', 'ip6_autottl', 'badsum'},
    'multisplit': {'pos', 'seqovl', 'seqovl_pattern', 'optional'},
    'multidisorder': {'pos', 'seqovl', 'seqovl_pattern', 'optional'},
    'multidisorder_legacy': {'pos', 'seqovl', 'seqovl_pattern', 'optional'},
    'fakedsplit': {'pos', 'tcp_md5', 'tcp_ts', 'repeats', 'ip_autottl', 'ip6_autottl', 'badsum'},
    'hostfakesplit': {'host', 'tcp_md5', 'tcp_ts', 'repeats', 'ip_autottl', 'ip6_autottl', 'badsum'},
}
VALUE = re.compile(r'^[a-zA-Z0-9_.,+\-]+$')
POSITION = re.compile(r'^(?:[0-9]{1,3}|(?:sld|midsld|endsld|host|endhost|sniext)(?:[+-](?:[0-9]|1[0-9]|20))?)$')

def validate(args):
    if not isinstance(args, list) or not 1 <= len(args) <= 4:
        return None
    result = ['--payload=tls_client_hello']
    for arg in args:
        if not isinstance(arg, str) or not arg.startswith('--lua-desync=') or len(arg) > 400:
            return None
        parts = arg[len('--lua-desync='):].split(':')
        if parts[0] not in VERBS:
            return None
        seen = set()
        for part in parts[1:]:
            key, sep, val = part.partition('=')
            if key not in PER_VERB[parts[0]] or key in seen or (sep and not VALUE.fullmatch(val)):
                return None
            seen.add(key)
            if key in {'blob', 'seqovl_pattern'} and val not in {'tls_google', 'fake_default_tls'}:
                return None
            if key == 'repeats' and (not val.isdigit() or not 1 <= int(val) <= 11):
                return None
            if key == 'host' and val not in {'www.google.com', 'www.microsoft.com', 'vk.com', 'ozon.ru', 'sberbank.ru', 'gosuslugi.ru'}:
                return None
            if key == 'pos' and (len(val.split(',')) > 8 or any(not POSITION.fullmatch(v) for v in val.split(','))):
                return None
            if key == 'seqovl' and not (POSITION.fullmatch(val) and (not val.isdigit() or int(val) <= 999)):
                return None
            if key in {'ip_autottl', 'ip6_autottl'} and val not in {'-1,3-20', '-2,3-20'}:
                return None
            if key == 'tls_mod' and not set(val.split(',')) <= {'rnd', 'dupsid'}:
                return None
            if key in {'tcp_seq', 'tcp_ts', 'tcp_ack'} and val not in {'-1000', '-10000', '-66000'}:
                return None
            if key in {'tcp_md5', 'tcp_ts_up', 'optional', 'badsum'} and sep:
                return None
            if key not in {'tcp_md5', 'tcp_ts_up', 'optional', 'badsum'} and not sep:
                return None
        # The panel already provides fake_default_tls in both scanner and runtime.
        result.append(arg.replace('=tls_google', '=fake_default_tls'))
    return result

def parse_source(source):
    entries = []
    for name, block in ENTRY.findall(source):
        args = STRING.findall(block)
        # Reject expressions, comments and unparsed C# instead of interpreting them.
        if re.sub(r'[\s,]', '', STRING.sub('', block)):
            continue
        validated = validate(args)
        if not validated:
            continue
        fingerprint = hashlib.sha256('\0'.join(validated).encode()).hexdigest()
        entries.append({'id': 'import_' + fingerprint[:20], 'title': name,
                        'note': 'TLS-фрагмент общего профиля; результат нужно проверить на вашем канале.',
                        'args': validated, 'provider_key': 'imported',
                        'provider_group': 'Импортированные', 'source': SOURCE_LABEL})
    return entries

def read(strict=False):
    try:
        with open(PATH, encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError('Неверный формат сохранённых стратегий')
        return data
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        if strict:
            raise
        return []

def valid_saved(entries):
    result = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('args'), list):
            continue
        args = entry['args']
        if not args or args[0] != '--payload=tls_client_hello' or validate(args[1:]) != args:
            continue
        fingerprint = hashlib.sha256('\0'.join(args).encode()).hexdigest()
        if entry.get('id') != 'import_' + fingerprint[:20]:
            continue
        title = entry.get('title')
        if not isinstance(title, str) or not 0 < len(title) <= 100:
            continue
        result.append({'id': entry['id'], 'title': title, 'args': args,
                       'note': 'TLS-фрагмент общего профиля; результат нужно проверить на вашем канале.',
                       'provider_key': 'imported', 'provider_group': 'Импортированные', 'source': SOURCE_LABEL})
    return result

def refresh(builtins):
    req = urllib.request.Request(SOURCE, headers={'User-Agent': 'zapret2-panel/1'})
    with urllib.request.urlopen(req, timeout=30) as response:
        raw = response.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError('Слишком большой ответ источника')
    found = parse_source(raw.decode('utf-8'))
    if not found:
        raise ValueError('Источник не содержит совместимых стратегий или изменил формат')
    with LOCK:
        raw_old = read(strict=True)
        old = valid_saved(raw_old)
        if len(old) != len(raw_old):
            raise ValueError('Сохранённый каталог содержит некорректную запись; изменения не внесены')
        known_args = {tuple(e['args']) for e in builtins + old}
        new = []
        for entry in found:
            if tuple(entry['args']) not in known_args:
                known_args.add(tuple(entry['args']))
                new.append(entry)
        if new:
            os.makedirs(os.path.dirname(PATH), exist_ok=True)
            temp = PATH + '.tmp'
            with open(temp, 'w', encoding='utf-8') as f:
                json.dump(old + new, f, ensure_ascii=False, indent=2)
            os.replace(temp, PATH)
        return old + new, len(new), len(found)
