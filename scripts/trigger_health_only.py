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
    h = {
        "Origin": f"http://{host}:{port}",
        "Content-Type": "application/json",
    }
    if access_path.exists():
        access = json.loads(access_path.read_text(encoding="utf-8"))
        if access.get("enabled") and access.get("password"):
            token = base64.b64encode(
                f"{access['username']}:{access['password']}".encode()
            ).decode()
            h["Authorization"] = f"Basic {token}"
    return h


def request_state(host, port, headers):
    conn = http.client.HTTPConnection(host, port, timeout=60)
    conn.request("GET", "/api/state", headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    if not raw.strip():
        raise RuntimeError(f"empty /api/state HTTP {resp.status}")
    return json.loads(raw), resp.status


def main():
    parser = argparse.ArgumentParser(description="Queue /api/auto-check when idle")
    parser.add_argument("port", type=int)
    parser.add_argument("panel_root", type=pathlib.Path, nargs="?", default=pathlib.Path("."))
    parser.add_argument("--host", default="127.0.0.1", help="API host (use LAN IP inside Linux LXC)")
    args = parser.parse_args()
    access_path = resolve_access_path(args.panel_root)
    h = headers(args.port, args.host, access_path)
    state, status = request_state(args.host, args.port, h)
    busy = any(t.get("status") in ("running", "queued") for t in state.get("tasks", []))
    print("host", args.host, "state_http", status, "paused", state.get("tasks_paused"), "busy", busy)
    if state.get("tasks_paused"):
        print("SKIP paused")
        return
    if busy:
        print(
            "SKIP busy",
            [
                (t.get("kind"), t.get("status"))
                for t in state.get("tasks", [])
                if t.get("status") in ("running", "queued")
            ],
        )
        return
    conn = http.client.HTTPConnection(args.host, args.port, timeout=300)
    conn.request("POST", "/api/auto-check", body=b"{}", headers=h)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    print("/api/auto-check", resp.status, body[:800])


if __name__ == "__main__":
    main()
