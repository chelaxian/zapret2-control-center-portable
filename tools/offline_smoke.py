"""Run portable smoke tests with loopback only, without services or child processes."""
from pathlib import Path
import ast
import os
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "panel"))
for folder in ("panel", "linux", "scripts", "tools"):
    for source in (ROOT / folder).rglob("*.py"):
        ast.parse(source.read_bytes(), filename=str(source.relative_to(ROOT)))

DENY = {
    "socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto",
    "socket.bind", "subprocess.Popen", "os.system", "os.posix_spawn",
    "os.spawn", "os.fork", "os.exec", "os.startfile",
}

def deny_external_operations(event, args):
    if event in ("socket.bind", "socket.connect", "socket.sendto"):
        addr = args[-1]
        if isinstance(addr, tuple) and addr[0] in ("127.0.0.1", "::1"):
            return
    if event in ("socket.gethostbyname", "socket.getaddrinfo") and args[0] in ("127.0.0.1", "::1"):
        return
    if event in DENY:
        raise PermissionError(f"Offline test guard: {event}")

sys.addaudithook(deny_external_operations)
loader = unittest.TestLoader()
suite = unittest.TestSuite(
    loader.discover(str(ROOT / "panel" / "tests"), pattern=pattern)
    for pattern in (
        "test_peer_sync.py", "test_access_gateway.py", "test_dns_catalog_refresh.py",
        "test_host_policy.py", "test_unreachable_registry.py"
    )
)
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
