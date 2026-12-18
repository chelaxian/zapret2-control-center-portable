"""Exact hosts excluded from automatic service discovery and probing.

The list is intentionally narrow: missing DNS and failed probes do not prove
that a host is internal or unnecessary for a client.
"""

# Incoming mail for telegram.org, not a Telegram messenger endpoint.
AUTO_EXCLUDED = frozenset({'mx101.telegram.org'})


def auto_excluded(host):
    return host.strip().lower().rstrip('.') in AUTO_EXCLUDED
