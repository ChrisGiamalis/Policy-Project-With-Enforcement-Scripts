"""Unit tests for the output parsing in compliance_check.py and network_check.py.

Commands are mocked, so these run on any OS:  python -m unittest discover tests
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import compliance_check as cc  # noqa: E402
import network_check as nc  # noqa: E402

NETSH_ALL_ON = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
Ok.
"""


class FirewallParsing(unittest.TestCase):
    def test_windows_all_profiles_on(self):
        with mock.patch.object(cc, "SYSTEM", "Windows"), mock.patch.object(cc, "run", return_value=(0, NETSH_ALL_ON)):
            self.assertTrue(cc.check_firewall())

    def test_windows_one_profile_off(self):
        out = NETSH_ALL_ON.replace("State                                 ON\nOk.", "State                                 OFF\nOk.")
        with mock.patch.object(cc, "SYSTEM", "Windows"), mock.patch.object(cc, "run", return_value=(0, out)):
            self.assertFalse(cc.check_firewall())

    def test_ufw_inactive_is_not_active(self):
        # The original script matched "active" inside "inactive" and reported the firewall as on.
        with mock.patch.object(cc, "SYSTEM", "Linux"), \
             mock.patch.object(cc.shutil, "which", side_effect=lambda c: "/usr/sbin/ufw" if c == "ufw" else None), \
             mock.patch.object(cc, "run", return_value=(0, "Status: inactive\n")):
            self.assertFalse(cc.check_firewall())

    def test_ufw_active(self):
        with mock.patch.object(cc, "SYSTEM", "Linux"), \
             mock.patch.object(cc.shutil, "which", side_effect=lambda c: "/usr/sbin/ufw" if c == "ufw" else None), \
             mock.patch.object(cc, "run", return_value=(0, "Status: active\n\nTo Action From\n")):
            self.assertTrue(cc.check_firewall())


class UpdatesParsing(unittest.TestCase):
    def test_apt_pending_updates(self):
        out = "Reading package lists...\nInst openssl [3.0.2] (3.0.13 Ubuntu:22.04/jammy-security)\n"
        with mock.patch.object(cc, "SYSTEM", "Linux"), \
             mock.patch.object(cc.shutil, "which", side_effect=lambda c: "/usr/bin/apt-get" if c == "apt-get" else None), \
             mock.patch.object(cc, "run", return_value=(0, out)):
            self.assertFalse(cc.check_updates())

    def test_windows_update_count(self):
        with mock.patch.object(cc, "SYSTEM", "Windows"), mock.patch.object(cc, "powershell", return_value=(0, "0\n")):
            self.assertTrue(cc.check_updates())
        with mock.patch.object(cc, "SYSTEM", "Windows"), mock.patch.object(cc, "powershell", return_value=(0, "3\n")):
            self.assertFalse(cc.check_updates())

    def test_windows_update_error_is_unknown(self):
        with mock.patch.object(cc, "SYSTEM", "Windows"), mock.patch.object(cc, "powershell", return_value=(1, "Access denied")):
            self.assertIsNone(cc.check_updates())


class FileIntegrity(unittest.TestCase):
    def test_missing_baseline_fails_closed(self):
        result, detail = cc.check_file_integrity("/nonexistent/baseline.json")
        self.assertIsNone(result)
        self.assertIn("baseline missing", detail[0])

    def test_detects_modified_file(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "hosts")
            with open(target, "w") as f:
                f.write("127.0.0.1 localhost\n")
            baseline = os.path.join(d, "baseline.json")
            with mock.patch.object(cc, "CRITICAL_FILES", [target]):
                cc.init_baseline(baseline)
                self.assertEqual(cc.check_file_integrity(baseline), (True, []))
                with open(target, "a") as f:
                    f.write("6.6.6.6 bank.example\n")
                self.assertEqual(cc.check_file_integrity(baseline), (False, [target]))


class NetworkChecks(unittest.TestCase):
    def test_ip_range(self):
        self.assertTrue(nc.check_ip_range("192.168.1.40"))
        self.assertFalse(nc.check_ip_range("192.168.2.40"))
        self.assertIsNone(nc.check_ip_range(None))

    def test_dns_uses_resolver_address(self):
        out = "Server:\t\t1.1.1.1\nAddress:\t1.1.1.1#53\n\nNon-authoritative answer:\nName:\texample.com\nAddress: 93.184.215.14\n"
        with mock.patch.object(nc, "run", return_value=(0, out)):
            self.assertTrue(nc.check_dns())
        with mock.patch.object(nc, "run", return_value=(0, out.replace("1.1.1.1", "9.9.9.9"))):
            self.assertFalse(nc.check_dns())

    def test_stale_compliance_result_fails(self):
        with tempfile.TemporaryDirectory() as d:
            old = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
            with open(os.path.join(d, "compliance_log.json"), "w") as f:
                f.write(json.dumps({"timestamp": old, "status": "PASS"}) + "\n")
            self.assertEqual(nc.load_device_compliance(d, 24), ("STALE", False))

    def test_fresh_pass(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "compliance_log.json"), "w") as f:
                f.write(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "status": "PASS"}) + "\n")
            self.assertEqual(nc.load_device_compliance(d, 24), ("PASS", True))


if __name__ == "__main__":
    unittest.main()
