#!/usr/bin/env python3
import base64
import http.client
import json
import pathlib
import sys
import time

def resolve_access_path(root):
    data = root / "data"
    for name in ("access.json", "linux-access.json"):
        path = data / name
        if path.exists():
            return path
    return data / "access.json"


def headers(port, access_path):
    h = {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"}
    if access_path.exists():
        access = json.loads(access_path.read_text(encoding="utf-8"))
        if access.get("enabled") and access.get("password"):
            token = base64.b64encode(f"{access['username']}:{access['password']}".encode()).decode()
            h["Authorization"] = f"Basic {token}"
    return h

def main():
    port = int(sys.argv[1])
    root = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path(".")
    access_path = resolve_access_path(root)
    h = headers(port, access_path)
    def get_state():
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        conn.request("GET", "/api/state", headers=h)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        conn.close()
        if not raw.strip():
            raise RuntimeError(f"empty /api/state HTTP {resp.status}")
        return json.loads(raw)
    def post(path):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=300)
        conn.request("POST", path, body=b"{}", headers=h)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        print(path, resp.status, body[:800])
    state = get_state()
    busy = any(t.get("status") in ("running", "queued") for t in state.get("tasks", []))
    print("paused", state.get("tasks_paused"), "busy", busy)
    if state.get("tasks_paused"):
        print("SKIP paused"); return
    if busy:
        print("SKIP busy", [(t.get("kind"), t.get("status")) for t in state.get("tasks", []) if t.get("status") in ("running", "queued")]); return
    for path in ("/api/baseline", "/api/auto-check"):
        post(path)
        time.sleep(1)

if __name__ == "__main__":
    main()
