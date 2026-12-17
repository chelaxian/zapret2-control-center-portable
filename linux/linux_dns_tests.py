#!/usr/bin/env python3
"""Mock service operations while verifying DNS switching and rollback."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import linux_dns


class DnsSwitchTests(unittest.TestCase):
    def exercise(self, checks):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dnsmasq = root / 'dnsmasq.conf'
            dnsmasq.write_text('port=5454\n' + linux_dns.ORIGINAL_UPSTREAM + '\n')
            config = root / 'smartdns.conf'
            config.write_text('old configuration\n')
            commands = []
            state = {'listen_port': 6053, 'desired_running': False}
            def command(args, timeout=20):
                commands.append(args)
                return 0, ''
            with patch.object(linux_dns, 'DNSMASQ', dnsmasq), \
                 patch.object(linux_dns, 'CONFIG', config), \
                 patch.object(linux_dns, 'status', return_value={'running': False}), \
                 patch.object(linux_dns, 'command', side_effect=command), \
                 patch.object(linux_dns, '_preflight', return_value=True), \
                 patch.object(linux_dns, '_check', side_effect=checks), \
                 patch.object(linux_dns.dns_manager, 'load_state', return_value=state), \
                 patch.object(linux_dns.dns_manager, 'save_state'), \
                 patch.object(linux_dns.linux_dns_config, 'generate', return_value='new configuration\n'):
                result = linux_dns.lifecycle('start')
            return result, dnsmasq.read_text(), config.read_text(), commands, state

    def test_switch_after_resolver_checks(self):
        (ok, _, _), dnsmasq, config, _, state = self.exercise([True, True])
        self.assertTrue(ok)
        self.assertIn(linux_dns.PANEL_UPSTREAM, dnsmasq)
        self.assertEqual(config, 'new configuration\n')
        self.assertTrue(state['desired_running'])

    def test_rollback_if_dnsmasq_does_not_answer(self):
        (ok, _, _), dnsmasq, config, commands, _ = self.exercise([True, False])
        self.assertFalse(ok)
        self.assertIn(linux_dns.ORIGINAL_UPSTREAM, dnsmasq)
        self.assertEqual(config, 'old configuration\n')
        self.assertGreaterEqual(len(commands), 4)


if __name__ == '__main__':
    unittest.main()
