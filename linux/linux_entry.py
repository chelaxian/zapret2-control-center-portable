#!/usr/bin/env python3
"""Linux-specific entry point, keeping the shared web application intact."""
import os
import sys

import engine
import linux_engine
import dns_manager
import linux_dns
import linux_updater
import updater

linux_engine.install()
linux_dns.install()
if os.environ.get('ZAPRET_STAGE') == '1':
    # Staging never takes ownership of the running resolver.
    dns_manager.ensure_desired_runtime = lambda: (True, 'Тестовый запуск', linux_dns.status())

updater.check = linux_updater.check
updater.install = linux_updater.install
updater.VERSION = linux_updater.VERSION

import server
server.PORT = int(os.environ.get('ZAPRET_BACKEND_PORT', '8788'))
server.ALLOWED_HOSTS = {f'127.0.0.1:{server.PORT}', f'localhost:{server.PORT}'}
if '--no-browser' not in sys.argv:
    sys.argv.append('--no-browser')
raise SystemExit(server.main())
