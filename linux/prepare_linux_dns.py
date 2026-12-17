#!/usr/bin/env python3
"""Regenerate boot-time SmartDNS configuration using independent bootstrap DNS."""
import dns_manager
import linux_dns
import linux_dns_config

state = dns_manager.load_state()
if int(state.get('listen_port') or 6053) != 6053:
    raise ValueError('Linux DNS endpoint must use port 6053')
linux_dns.atomic(linux_dns.CONFIG, linux_dns_config.generate(state))
