#!/usr/bin/env python3
import argparse
import base64
import json
import pathlib
import urllib.request


def resolve_access_path(root):
    data = pathlib.Path(root) / "data"
    for name in ("access.json", "linux-access.json"):
        path = data / name
        if path.exists():
            return path
    return data / "access.json"


def auth_headers(port, host, access_path):
    headers = {"Origin": f"http://{host}:{port}"}
    if access_path.exists():
        access = json.loads(access_path.read_text(encoding="utf-8"))
        if access.get("enabled") and access.get("password"):
            token = base64.b64encode(
                f"{access['username']}:{access['password']}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {token}"
    return headers


def main():
    parser = argparse.ArgumentParser(description="Fetch panel task snapshot")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("panel_root", type=pathlib.Path, nargs="?", default=pathlib.Path("."))
    args = parser.parse_args()
    access_path = resolve_access_path(args.panel_root)
    headers = auth_headers(args.port, args.host, access_path)
    req = urllib.request.Request(
        f"http://{args.host}:{args.port}/api/state", headers=headers
    )
    state = json.loads(urllib.request.urlopen(req, timeout=60).read().decode())
    tasks = []
    for task in state.get("tasks", []):
        tasks.append(
            {
                "id": task.get("id"),
                "kind": task.get("kind"),
                "status": task.get("status"),
                "check_done": task.get("check_done"),
                "check_total": task.get("check_total"),
                "stage": task.get("stage"),
                "log_tail": (task.get("log") or [])[-16:],
                "result_keys": list((task.get("result") or {}).keys())
                if isinstance(task.get("result"), dict)
                else task.get("result"),
            }
        )
    payload = {
        "host": args.host,
        "zapret": state.get("zapret"),
        "paused": state.get("tasks_paused"),
        "tasks": tasks,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
