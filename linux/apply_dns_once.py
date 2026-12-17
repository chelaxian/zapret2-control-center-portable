#!/usr/bin/env python3
"""Switch the existing dnsmasq to validated SmartDNS with rollback."""
import json
import linux_dns
linux_dns.install()
ok, message, state = linux_dns.lifecycle('start')
print(json.dumps({'ok': ok, 'message': message, 'running': state.get('running'),
                  'endpoint': state.get('endpoint')}, ensure_ascii=False))
if not ok:
    raise SystemExit(1)
