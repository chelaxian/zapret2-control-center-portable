"""Persistent per-device record of repeated exhaustive strategy failures."""
import json
import os
import threading
import time

PATH = os.path.join(os.path.dirname(__file__), 'data', 'failed-hosts.json')
LOCK = threading.RLock()
THRESHOLD = 2


def read():
    with LOCK:
        try:
            with open(PATH, encoding='utf-8') as source:
                result = json.load(source)
            if not isinstance(result, dict):
                raise ValueError('invalid failure registry')
            return result
        except FileNotFoundError:
            return {}


def _write(data):
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    tmp = PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as target:
        json.dump(data, target, ensure_ascii=False)
    os.replace(tmp, PATH)


def record_exhausted(host):
    with LOCK:
        data = read()
        count = int(data.get(host, {}).get('count', 0)) + 1
        data[host] = {'count': count, 'paused': count >= THRESHOLD, 'timestamp': time.time()}
        _write(data)
        return data[host]


def clear(host):
    with LOCK:
        data = read()
        if host in data:
            del data[host]
            _write(data)


def paused(host, snapshot=None):
    return bool((read() if snapshot is None else snapshot).get(host, {}).get('paused'))
