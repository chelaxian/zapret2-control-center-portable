#!/usr/bin/env python3
import json
import pathlib
import sys
from collections import defaultdict

OK = {"ok", "http_ok", "reachable", "smtp_unverified"}
DIRECT_STRATEGIES = {"bypass", "direct", "none", "skip"}


def load_bundle(path):
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    hosts = data.get("hosts") or {}
    checks = data.get("checks") or {}
    services = data.get("services") or {}
    if isinstance(hosts, list):
        rows = []
        for h in hosts:
            name = h.get("name") or h.get("host") or ""
            rows.append({"name": name, "service": h.get("service"), "strategy": h.get("strategy"), "checks": h.get("checks") or checks.get(name) or {}})
        return rows, services
    rows = []
    for name, meta in hosts.items():
        if not isinstance(meta, dict):
            continue
        rows.append({"name": name, "service": meta.get("service"), "strategy": meta.get("strategy"), "checks": checks.get(name) or {}})
    return rows, services


def mx101_info(rows):
    for h in rows:
        if (h.get("name") or "").lower() == "mx101.telegram.org":
            on = (h.get("checks") or {}).get("on") or {}
            off = (h.get("checks") or {}).get("off") or {}
            return {"on": on.get("state"), "on_cat": on.get("category"), "off": off.get("state"), "off_cat": off.get("category")}
    return None


def on_ok(host_row):
    strat = (host_row.get("strategy") or "").strip().lower()
    if strat in DIRECT_STRATEGIES:
        return True
    on = (host_row.get("checks") or {}).get("on") or {}
    st = (on.get("state") or "").lower()
    cat = on.get("category")
    if st in OK or (st and st.startswith("http")):
        return True
    if cat == "nonblock":
        return True
    return False


def on_bad(host_row):
    if on_ok(host_row):
        return False
    on = (host_row.get("checks") or {}).get("on") or {}
    st = (on.get("state") or "").lower()
    cat = on.get("category")
    return cat == "blocked" or st in ("tls_error", "timeout", "reset", "blocked", "tls_timeout")


def service_metrics(rows, services):
    by_svc = defaultdict(lambda: {"total": 0, "on_ok": 0, "on_bad": 0})
    labels = {sid: (meta.get("title") or meta.get("name") or sid) for sid, meta in (services or {}).items() if isinstance(meta, dict)}
    for h in rows:
        sid = h.get("service") or "?"
        by_svc[sid]["total"] += 1
        if on_ok(h):
            by_svc[sid]["on_ok"] += 1
        elif on_bad(h):
            by_svc[sid]["on_bad"] += 1
        else:
            by_svc[sid]["on_ok"] += 1
    return {labels.get(sid, sid): stats for sid, stats in by_svc.items()}


def main():
    rows, services = load_bundle(sys.argv[1])
    print(json.dumps({"host_count": len(rows), "mx101": mx101_info(rows), "services": service_metrics(rows, services)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
