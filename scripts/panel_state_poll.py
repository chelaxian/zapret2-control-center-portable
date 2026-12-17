#!/usr/bin/env python3
import base64, json, pathlib, sys, urllib.request


def resolve_access_path(root):
    data = pathlib.Path(root) / "data"
    for name in ("access.json", "linux-access.json"):
        p = data / name
        if p.exists():
            return p
    return data / "access.json"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else r"C:/zapret2/panel"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8788
    ap = resolve_access_path(base)
    access = json.loads(ap.read_text(encoding="utf-8"))
    headers = {}
    if access.get("enabled") and access.get("password"):
        token = base64.b64encode(f"{access['username']}:{access['password']}".encode()).decode()
        headers = {"Authorization": f"Basic {token}"}
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/state", headers=headers)
    state = json.loads(urllib.request.urlopen(req, timeout=60).read().decode())
    tasks = state.get("tasks", [])
    slim = [
        {
            "id": t.get("id"),
            "kind": t.get("kind"),
            "status": t.get("status"),
            "check_done": t.get("check_done"),
            "check_total": t.get("check_total"),
            "eta": t.get("check_eta_seconds"),
        }
        for t in tasks[-12:]
    ]
    print(
        json.dumps(
            {
                "paused": state.get("tasks_paused"),
                "zapret_running": state.get("zapret", {}).get("running"),
                "tasks": slim,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
