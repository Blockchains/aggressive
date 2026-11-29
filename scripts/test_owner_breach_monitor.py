#!/usr/bin/env python3
"""Unit tests for the no-key owner-scoped breach monitor."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("owner_breach_monitor", ROOT / "owner_breach_monitor.py")
m = importlib.util.module_from_spec(spec)
sys.modules["owner_breach_monitor"] = m
spec.loader.exec_module(m)


class ParseEmails(unittest.TestCase):
    def test_accepts_only_allowlisted_domain(self):
        accepted, rejected = m._parse_emails(
            "Alice@Hackers.College, other@example.com, not-an-email, alice@hackers.college",
            "hackers.college",
        )
        self.assertEqual(accepted, ["alice@hackers.college"])
        self.assertEqual(rejected, 2)

    def test_empty(self):
        accepted, rejected = m._parse_emails("", "hackers.college")
        self.assertEqual(accepted, [])
        self.assertEqual(rejected, 0)


class IdentifierGuard(unittest.TestCase):
    def test_rejects_email_and_magnet(self):
        self.assertTrue(m._contains_identifiers({"x": "admin@hackers.college"}))
        self.assertTrue(m._contains_identifiers({"x": "magnet:?xt=urn:btih:abc"}))
        self.assertFalse(m._contains_identifiers({
            "domain": "hackers.college",
            "breach_counts": {"Adobe": 1},
            "data_classes": ["Passwords", "Email addresses"],
        }))


class XonNames(unittest.TestCase):
    def test_nested_list_and_not_found(self):
        self.assertEqual(
            m._xon_breach_names({"breaches": [["Adobe", "LinkedIn"]], "status": "success"}),
            ["Adobe", "LinkedIn"],
        )
        self.assertEqual(m._xon_breach_names({"status": "Not found", "Error": "Not found"}), [])
        self.assertEqual(m._xon_breach_names({"status": "Not Found", "message": "No breaches found for the provided criteria", "exposedBreaches": None}), [])


class MonitorRun(unittest.TestCase):
    def test_no_key_run_writes_aggregate_only(self):
        def fake_request(url, headers=None, timeout=30):
            if "haveibeenpwned.com" in url and "breaches" in url:
                return 200, [{"Name": "ExampleCo", "BreachDate": "2020-01-01", "PwnCount": 12, "DataClasses": ["Email addresses"]}], "ok"
            if "xposedornot.com" in url and "breaches" in url:
                return 200, {"status": "success", "exposedBreaches": [{"breachID": "ExampleCo", "breachedDate": "2020-01-01", "exposedRecords": 12, "exposedData": ["Email addresses"]}]}, "ok"
            if "ransomlook.io" in url:
                return 200, {"groups": [], "markets": [], "posts": [{"post_title": "ExampleCo", "group_name": "contoso", "discovered": "2026-11-29", "magnet": "magnet:?xt=urn:btih:abc"}], "leaks": [], "notes": []}, "ok"
            self.fail(f"unexpected url {url}")

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "summary.json"
            with mock.patch.object(m, "_request", side_effect=fake_request):
                rc = m.main(["--domain", "hackers.college", "--allowlist", "hackers.college", "--out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["domain"], "hackers.college")
            self.assertIn("ExampleCo", data["breach_counts"])
            self.assertEqual(data["leak_site_mentions"][0]["title"], "ExampleCo")
            self.assertNotIn("magnet", json.dumps(data).lower())
            self.assertFalse(m._contains_identifiers(data))
            self.assertEqual(data["owner_email_checks"]["configured"], False)
            self.assertFalse(data["hibp_domain_search"]["enabled"])

    def test_owner_emails_are_not_written(self):
        calls = []

        def fake_request(url, headers=None, timeout=30):
            calls.append(url)
            if "check-email" in url:
                return 200, {"breaches": [["Adobe"]], "status": "success", "email": "redacted-fixture@hackers.college"}, "ok"
            if "ransomlook.io" in url:
                return 200, {"groups": [], "markets": [], "posts": [], "leaks": [], "notes": []}, "ok"
            if "xposedornot.com" in url:
                return 200, {"status": "Not Found", "exposedBreaches": None}, "ok"
            if "haveibeenpwned.com" in url:
                return 200, [], "ok"
            self.fail(url)

        with tempfile.TemporaryDirectory() as td:
            emails = Path(td) / "emails.txt"
            emails.write_text("allowlisted-owner@hackers.college\noutsider@example.com\n")
            out = Path(td) / "summary.json"
            with mock.patch.object(m, "_request", side_effect=fake_request):
                with mock.patch.object(m, "XON_EMAIL_PAUSE_SEC", 0):
                    rc = m.main([
                        "--domain", "hackers.college",
                        "--allowlist", "hackers.college",
                        "--emails-file", str(emails),
                        "--out", str(out),
                    ])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
            blob = json.dumps(data)
            self.assertNotIn("founder", blob)
            self.assertNotIn("outsider", blob)
            self.assertNotIn("@", blob)
            self.assertEqual(data["owner_email_checks"]["addresses_supplied"], 1)
            self.assertEqual(data["owner_email_checks"]["addresses_rejected_not_on_domain"], 1)
            self.assertEqual(data["owner_email_checks"]["addresses_in_breaches"], 1)
            self.assertEqual(data["owner_email_checks"]["breach_counts"], {"Adobe": 1})
            self.assertTrue(any("check-email" in u for u in calls))
            # rejected outsider must not have been queried
            self.assertFalse(any("outsider" in u or "example.com" in u for u in calls))

    def test_allowlist_skip(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "summary.json"
            rc = m.main(["--domain", "blockchainlab.com", "--allowlist", "hackers.college", "--out", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text())
            self.assertEqual(data["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
