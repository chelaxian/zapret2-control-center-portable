"""Local, bounded history of measured requests."""
from collections import deque
import json
import logging
import math
import os
from pathlib import Path
import re
import threading
import time

DEFAULTS = {'enabled': False, 'days': 7, 'count': 10000, 'size_mb': 5}
LIMITS = {'days': (1, 365), 'count': (100, 100000), 'size_mb': (1, 32)}
HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


class RequestLog:
    def __init__(self, directory):
        self.path = Path(directory) / 'request-log.jsonl'
        self.settings_path = self.path.with_name('request-log-settings.json')
        self.lock = threading.Lock()
        self.rows = None
        self.size = 0
        try:
            self.settings = self.validate(json.loads(self.settings_path.read_text('utf-8')))
        except (OSError, ValueError):
            self.settings = DEFAULTS.copy()

    @staticmethod
    def validate(settings):
        if not isinstance(settings, dict) or type(settings.get('enabled')) is not bool:
            raise ValueError('Укажите, включён ли журнал')
        result = {'enabled': settings['enabled']}
        for key, (low, high) in LIMITS.items():
            value = settings.get(key)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f'{key}: допустимый диапазон {low}–{high}')
            result[key] = value
        return result

    def _replace(self, path, chunks):
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix('.tmp')
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as out:
            out.writelines(chunks)
        os.replace(temporary, path)

    def _load(self):
        if self.rows is not None:
            return
        self.rows = deque()
        try:
            with self.path.open('rb') as source:
                for line in source:
                    try:
                        row = json.loads(line)
                        if not isinstance(row['ts'], (int, float)) or not isinstance(row['host'], str):
                            continue
                        self.rows.append((row, line))
                        self.size += len(line)
                    except (ValueError, TypeError, KeyError):
                        continue
        except FileNotFoundError:
            pass

    def _prune(self, extra=0):
        cutoff = time.time() - self.settings['days'] * 86400
        full = len(self.rows) + bool(extra) > self.settings['count'] or self.size + extra > self.settings['size_mb'] * 1048576
        # Leave headroom so sustained writes do not rewrite the whole file on every entry.
        fraction = 0.9 if full and extra else 1
        count_limit = int(self.settings['count'] * fraction)
        byte_limit = int(self.settings['size_mb'] * 1048576 * fraction)
        removed = deque()
        while self.rows and (self.rows[0][0]['ts'] < cutoff
                or len(self.rows) + bool(extra) > count_limit or self.size + extra > byte_limit):
            removed.append(self.rows.popleft())
            self.size -= len(removed[-1][1])
        if removed:
            try:
                self._replace(self.path, (line for _, line in self.rows))
            except OSError:
                self.rows.extendleft(reversed(removed))
                self.size += sum(len(line) for _, line in removed)
                raise

    def configure(self, settings):
        settings = self.validate(settings)
        with self.lock:
            self._load()
            self._replace(self.settings_path, [json.dumps(settings).encode()])
            self.settings = settings
            self._prune()
        return settings

    def expire(self):
        with self.lock:
            if self.path.exists():
                self._load()
                self._prune()

    def record(self, host, service, result, source, strategy=None):
        if not self.settings['enabled']:
            return
        state = result.get('state')
        code = result.get('code')
        if result.get('category') == 'ok' and (code is None or 200 <= code < 400):
            action = 'allow'
        elif result.get('category') == 'blocked' or state == 'dns_blocked':
            action = 'block'
        else:
            action = 'other'
        row = {'host': host, 'service': service, 'action': action, 'state': state,
               'code': code, 'ms': result.get('ms'), 'ip': result.get('ip'),
               'target': result.get('via_subdomain'), 'source': source, 'strategy': strategy}
        if result.get('protocol') == 'smtp':
            row['protocol'] = 'smtp'
        with self.lock:
            if not self.settings['enabled']:
                return
            try:
                self._load()
                row['ts'] = time.time()
                if self.rows and row['ts'] <= self.rows[-1][0]['ts']:
                    row['ts'] = math.nextafter(self.rows[-1][0]['ts'], math.inf)
                line = (json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
                self._prune(len(line))
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, 'ab') as out:
                    out.write(line)
                self.rows.append((row, line))
                self.size += len(line)
            except OSError:
                logging.getLogger(__name__).exception('Failed to write request log')

    def _update_rows(self, transform):
        updated = deque()
        changed = 0
        for row, line in self.rows:
            replacement = transform(row)
            if replacement is not row:
                changed += 1
            if replacement is not None:
                if replacement is not row:
                    line = (json.dumps(replacement, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
                updated.append((replacement, line))
        if changed:
            self._replace(self.path, (line for _, line in updated))
            self.rows = updated
            self.size = sum(len(line) for _, line in updated)
        return changed

    def clear(self, start=None, end=None, through=None):
        with self.lock:
            self._load()
            return self._update_rows(lambda row: None if self._in_range(row, start, end, through) else row)

    def resolve(self, hosts, through):
        if hosts:
            with self.lock:
                self._load()
                self._update_rows(lambda row: {**row, 'action': 'unblocked'}
                                  if row['action'] == 'block' and row['host'] in hosts and row['ts'] <= through else row)
                self._prune()

    @staticmethod
    def _in_range(row, start, end, through):
        ts = row['ts']
        return (start is None or ts >= start) and (end is None or ts < end) and (through is None or ts <= through)

    def fetch(self, search='', action='', service='', order='newest', offset=0, limit=100,
              through=None, start=None, end=None):
        with self.lock:
            self._load()
            self._prune()
            rows = [row for row, _ in self.rows]
            settings = self.settings.copy()
            size = self.size
            snapshot = rows[-1]['ts'] if rows else 0
        services = sorted({row['service'] for row in rows if row.get('service')})
        needle = search.casefold()
        records = [row for row in rows
                   if self._in_range(row, start, end, through)
                   and (not action or row['action'] == action)
                   and (not service or row.get('service') == service)
                   and (not needle or any(needle in str(row.get(key) or '').casefold()
                                          for key in ('host', 'service', 'ip', 'state', 'code', 'strategy', 'target')))]
        if order == 'host':
            records.sort(key=lambda row: (row['host'], -row['ts']))
        elif order == 'latency':
            records.sort(key=lambda row: (row.get('ms') is None, -(row.get('ms') or 0), -row['ts']))
        elif order != 'oldest':
            records.reverse()
        end = None if limit is None else offset + limit
        return {'records': records[offset:end], 'total': len(records), 'services': services,
                'count': len(rows), 'bytes': size, 'settings': settings, 'through': snapshot}
