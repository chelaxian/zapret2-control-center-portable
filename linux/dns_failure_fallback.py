#!/usr/bin/env python3
"""Restore the preexisting DNS upstream when the panel resolver fails."""
import subprocess
import time
import linux_dns

# A manual restart can briefly raise OnFailure before a successful retry.
time.sleep(3)
if not linux_dns.status().get('running'):
    original = linux_dns.DNSMASQ.read_text(encoding='utf-8')
    restored = original.replace(linux_dns.PANEL_UPSTREAM, linux_dns.ORIGINAL_UPSTREAM)
    if restored != original:
        linux_dns.atomic(linux_dns.DNSMASQ, restored, 0o644)
        subprocess.run(['systemctl', 'restart', 'dnsmasq-zapret.service'], timeout=30, check=True)
