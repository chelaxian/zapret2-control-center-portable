import unittest

import probe


class PanelSmartDNSProbeTests(unittest.TestCase):
    def test_only_auto_routed_domains_use_control_endpoint(self):
        state = {
            "auto_ip_enabled": True,
            "desired_running": True,
            "bind_ip": "192.0.2.53",
            "listen_port": 6053,
            "auto_ip_domains": {"ig.me": {}, "tweetdeck.com": {}},
        }
        self.assertEqual(probe._panel_dns_target_from_state("ig.me", state), ("192.0.2.53", 6053))
        self.assertEqual(probe._panel_dns_target_from_state("www.ig.me", state), ("192.0.2.53", 6053))
        self.assertIsNone(probe._panel_dns_target_from_state("example.com", state))

    def test_disabled_runtime_never_overrides_system_dns(self):
        state = {
            "auto_ip_enabled": False,
            "desired_running": True,
            "bind_ip": "192.0.2.53",
            "listen_port": 6053,
            "auto_ip_domains": {"ig.me": {}},
        }
        self.assertIsNone(probe._panel_dns_target_from_state("ig.me", state))


if __name__ == "__main__":
    unittest.main()
