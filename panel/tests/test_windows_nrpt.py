import unittest
from unittest import mock

import dns_manager


class WindowsNRPTRulesTests(unittest.TestCase):
    def test_routes_only_valid_confirmed_domains(self):
        calls = []

        def runner(script, payload):
            calls.append(payload)
            return {"managed": True, "rules": 2, "error": None}

        state = {
            "auto_ip_enabled": True,
            "auto_ip_domains": {"ig.me": {}, "www.ig.me": {}, "not a domain": {}},
        }
        with mock.patch.object(dns_manager, "_run_nrpt_powershell", side_effect=runner):
            dns_manager._sync_windows_nrpt_rules(
                state, {"running": True, "wsl_ip": "192.0.2.53"}, force_windows=True
            )

        self.assertEqual(calls[-1]["domains"], ["ig.me", "www.ig.me"])
        self.assertEqual(calls[-1]["server"], "192.0.2.53")
        self.assertTrue(dns_manager._nrpt_status["managed"])
        self.assertEqual(dns_manager._nrpt_status["rules"], 2)

    def test_stopped_or_disabled_runtime_removes_owned_rules(self):
        calls = []

        def runner(script, payload):
            calls.append(payload)
            return {"managed": True, "rules": 0, "error": None}

        with mock.patch.object(dns_manager, "_run_nrpt_powershell", side_effect=runner):
            dns_manager._sync_windows_nrpt_rules(
                {"auto_ip_enabled": True, "auto_ip_domains": {"ig.me": {}}},
                {"running": False, "wsl_ip": "192.0.2.53"},
                force_windows=True,
            )

        self.assertEqual(calls[-1]["domains"], [])
        self.assertIsNone(calls[-1]["server"])


if __name__ == "__main__":
    unittest.main()
