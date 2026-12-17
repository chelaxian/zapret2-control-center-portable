#!/usr/bin/env python3
"""Authenticated LAN gateway for the loopback-only privileged panel (Linux).

The implementation is shared with the Windows panel in access_gateway.py.
"""
import os
from pathlib import Path

from access_gateway import AccessStore, Gateway

HERE = Path(__file__).resolve().parent
CREDENTIALS = HERE / 'data/linux-access.json'
LISTEN_PORT = int(os.environ.get('ZAPRET_PROXY_PORT', '8765'))
BACKEND_PORT = int(os.environ.get('ZAPRET_BACKEND_PORT', '8788'))


def main():
    store = AccessStore(CREDENTIALS, default_enabled=True)
    store.read()
    Gateway(store, LISTEN_PORT, BACKEND_PORT, manage_listener=False).serve_forever()


if __name__ == '__main__':
    main()

