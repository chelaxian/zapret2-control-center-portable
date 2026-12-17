#!/usr/bin/env python3
import argparse
import base64
import http.client
import json
import pathlib


def resolve_access_path(root):
    data = root / "data"
    for name in ("access.json", "linux-access.json"):
        path = data / name
        if path.exists():
            return path
    return data / "access.json"


def headers(port, host, access_path):
    h = {"Origin": f"http://{host}:{port}", "Content-Type": "application/json"}
    if access_path.exists():
        access = json.loads(access_path.read_text(encoding="utf-8"))
        if access.get("enabled") and access.get("password"):
            token = base64.b64encode(f"{access['username']}:{access['password']}".encode()).decode()
            h["Authorization"] = f"Basic {token}"
    return h


def main():
    parser = argparse.ArgumentParser(description="Queue /api/scan for hosts")
    parser.add_argument("hosts", nargs="+", help="hostnames to scan")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("panel_root", nargs="?", type=pathlib.Path, default=pathlib.Path("."))
    args = parser.parse_args()
    access_path = resolve_access_path(args.panel_root)
    h = headers(args.port, args.host, access_path)
    conn = http.client.HTTPConnection(args.host, args.port, timeout=120)
    conn.request("GET", "/api/state", headers=h)
    state = json.loads(conn.getresponse().read().decode())
    conn.close()
    busy = any(t.get("status") in ("running", "queued") for t in state.get("tasks", []))
    print("paused", state.get("tasks_paused"), "busy", busy)
    if state.get("tasks_paused") or busy:
        return
    conn = http.client.HTTPConnection(args.host, args.port, timeout=300)
    conn.request("POST", "/api/scan", body=json.dumps({"hosts": list(args.hosts)}).encode(), headers=h)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    print("/api/scan", resp.status, body[:800])


if __name__ == "__main__":
    main()
