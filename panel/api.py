# -*- coding: utf-8 -*-
"""Клиент панели для командной строки.

Панель работает с правами администратора (нужен драйвер WinDivert), а обычная консоль —
нет. Поэтому управлять zapret и запускать подбор стратегий проще через её же HTTP-API,
чем пытаться поднять winws2 из неповышенного процесса.

    python api.py state
    python api.py zapret start|stop|restart
    python api.py scan host1 host2 ...
    python api.py check
    python api.py report
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8788"


def call(path: str, payload: dict | None = None, timeout: float = 300.0):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path, data=data,
        headers={"Content-Type": "application/json", "Host": "127.0.0.1:8788"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_idle(poll: float = 3.0, quiet: bool = False) -> None:
    """Ждёт, пока очередь заданий панели опустеет, показывая, что выполняется."""
    last = None
    while True:
        tasks = call("/api/state").get("tasks", [])
        active = [t for t in tasks if t["status"] in ("queued", "running")]
        if not active:
            return
        run = next((t for t in active if t["status"] == "running"), active[0])
        line = f'{run["label"]} — {run.get("progress") or run["status"]}'
        if line != last and not quiet:
            print("  ...", line, flush=True)
            last = line
        time.sleep(poll)


def report() -> None:
    data = call("/api/hosts")
    buckets: dict[str, list[str]] = {}
    for svc, meta in data["services"].items():
        for h in meta["hosts"]:
            on = h.get("on") or {}
            key = f'{on.get("category", "нет данных")}/{on.get("state", "-")}'
            buckets.setdefault(key, []).append(f'{svc}:{h["host"]}')
    for key in sorted(buckets):
        hosts = buckets[key]
        print(f"{key}: {len(hosts)}")
        if not key.startswith("ok"):
            for h in sorted(hosts):
                print("   ", h)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    cmd, rest = argv[0], argv[1:]
    if cmd == "state":
        print(json.dumps(call("/api/state"), ensure_ascii=False, indent=1))
    elif cmd == "zapret":
        print(call("/api/zapret", {"action": rest[0]}))
    elif cmd == "scan":
        print(call("/api/scan", {"hosts": rest}))
        wait_idle()
    elif cmd == "scan-service":
        print(call("/api/scan", {"service": rest[0]}))
        wait_idle()
    elif cmd == "check":
        print(call("/api/check", {}, timeout=600))
    elif cmd == "baseline":
        print(call("/api/baseline", {}))
        wait_idle()
    elif cmd == "wait":
        wait_idle()
    elif cmd == "report":
        report()
    else:
        print("не знаю команды", cmd)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
