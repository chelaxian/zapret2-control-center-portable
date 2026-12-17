#!/usr/bin/env python3
import argparse
import base64
import json
import pathlib
import shutil
import time
import urllib.request


def resolve_access_path(root):
    data = root / "data"
    for name in ("access.json", "linux-access.json"):
        path = data / name
        if path.exists():
            return path
    return data / "access.json"


def public_sync(sync_path):
    data = json.loads(sync_path.read_text(encoding="utf-8"))
    last = data.get("last") or {}
    return {
        "paired": bool(data.get("key")),
        "master": data.get("master", ""),
        "auto": bool(data.get("auto")),
        "last": {
            "timestamp": last.get("timestamp"),
            "hosts": last.get("hosts"),
            "changed": last.get("changed"),
        },
    }


def peer_names(peers_path):
    peers = json.loads(peers_path.read_text(encoding="utf-8"))
    items = peers if isinstance(peers, list) else peers.get("peers", [])
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "name": item.get("name"),
                "url": item.get("url"),
                "local": item.get("local"),
            }
        )
    return out


def resolve_master_url(peers_path, master_hint=""):
    hint = (master_hint or "").strip()
    if hint:
        return hint
    peers = json.loads(peers_path.read_text(encoding="utf-8"))
    items = peers if isinstance(peers, list) else peers.get("peers", [])
    remote = [p for p in items if isinstance(p, dict) and not p.get("local")]
    for preferred in ("ПК", "PC", "Пк"):
        for peer in remote:
            if (peer.get("name") or "").strip() == preferred and (peer.get("url") or "").strip():
                return peer["url"].strip()
    for peer in remote:
        url = (peer.get("url") or "").strip()
        if url:
            return url
    return ""


def api(port, access_path, method, path, body=None):
    headers = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}
    if access_path.exists():
        access = json.loads(access_path.read_text(encoding="utf-8"))
        if access.get("enabled") and access.get("password"):
            token = base64.b64encode(
                f"{access['username']}:{access['password']}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {token}"
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw) if raw.strip() else {}


def main():
    parser = argparse.ArgumentParser(description="Read or enable panel peer autosync")
    parser.add_argument("panel_root", type=pathlib.Path)
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--action", choices=("read", "enable"), default="read")
    parser.add_argument("--master", default="")
    parser.add_argument("--wait-seconds", type=int, default=0)
    args = parser.parse_args()

    data = args.panel_root / "data"
    sync_path = data / "panel-sync.json"
    peers_path = data / "panel-peers.json"
    access_path = resolve_access_path(args.panel_root)
    before = public_sync(sync_path)
    out = {"before": before, "peers": peer_names(peers_path)}

    if args.action == "read":
        try:
            status = api(args.port, access_path, "GET", "/api/peers/status")
            out["api_status"] = {k: status.get(k) for k in ("paired", "master", "auto", "last", "error")}
        except Exception as exc:
            out["api_status_error"] = str(exc)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return

    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = data / f"panel-sync.json.bak-autosync-{stamp}"
    shutil.copy2(sync_path, backup)
    master = resolve_master_url(peers_path, args.master)
    out["backup"] = str(backup)
    out["master_chosen"] = master
    try:
        status = api(args.port, access_path, "GET", "/api/peers/status")
        out["api_status_before"] = {k: status.get(k) for k in ("paired", "master", "auto", "last", "error")}
    except Exception as exc:
        out["api_status_before_error"] = str(exc)
    try:
        resp = api(
            args.port,
            access_path,
            "POST",
            "/api/peers/settings",
            {"master": master, "auto": True},
        )
        out["api_settings"] = {k: resp.get(k) for k in ("paired", "master", "auto", "last", "error")}
    except Exception as exc:
        out["api_settings_error"] = str(exc)
    out["after_disk"] = public_sync(sync_path)

    if args.wait_seconds > 0:
        before_ts = (before.get("last") or {}).get("timestamp")
        cycle_note = "pending"
        observed = None
        for _ in range(max(1, args.wait_seconds // 10)):
            time.sleep(10)
            snap = public_sync(sync_path)
            state = api(args.port, access_path, "GET", "/api/state")
            tasks = state.get("tasks", [])
            busy = any(t.get("status") in ("running", "queued") for t in tasks)
            snap["tasks_busy"] = busy
            snap["tasks_tail"] = [
                {"id": t.get("id"), "kind": t.get("kind"), "status": t.get("status")}
                for t in tasks[-4:]
            ]
            observed = snap
            last_ts = (snap.get("last") or {}).get("timestamp")
            if busy:
                cycle_note = "deferred_while_tasks_busy"
                continue
            if snap.get("auto") and last_ts and last_ts != before_ts:
                cycle_note = "auto_cycle_recorded"
                break
        out["after_wait"] = observed
        out["cycle_note"] = cycle_note
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
