from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import cast
from unittest.mock import patch

from app import app
from phishguard.analysis import analyze_email, analyze_url, normalize_url
from phishguard.reports import build_report
from phishguard.storage import delete_scan, get_scan, init_db, save_scan


class AnalyzerTests(unittest.TestCase):
    def test_userinfo_and_secret_query_are_removed_from_saved_url(self):
        safe, had_credentials, explicit = normalize_url("https://brand.example@evil.test/login?access_token=supersecret&x=1#auth=fragmentsecret")
        self.assertTrue(had_credentials)
        self.assertTrue(explicit)
        self.assertNotIn("brand.example@", safe)
        self.assertNotIn("supersecret", safe)
        self.assertNotIn("fragmentsecret", safe)
        self.assertIn("%5BREDACTED%5D", safe)
        result = analyze_url("https://brand.example@evil.test/login?access_token=supersecret", domain_lookup=False)
        self.assertTrue(any("user-info" in item["title"] for item in result["reasons"]))
        self.assertNotIn("supersecret", result["input"])

    def test_ip_and_http_are_scored_and_explained(self):
        result = analyze_url("http://192.0.2.10/login", domain_lookup=False)
        titles = {item["title"] for item in result["reasons"]}
        self.assertIn("IP address used as host", titles)
        self.assertIn("No HTTPS protection", titles)
        self.assertGreaterEqual(result["score"], 30)
        self.assertIn(result["risk"], {"MEDIUM RISK", "HIGH RISK"})

    def test_email_detects_pressure_and_embedded_link_without_network(self):
        result = analyze_email("Subject: URGENT\nYour account will be suspended. Reply with your password. https://bit.ly/reset")
        titles = {item["title"] for item in result["reasons"]}
        self.assertIn("Urgency pressure", titles)
        self.assertIn("Threat or account-pressure language", titles)
        self.assertIn("Direct credential request pattern", titles)
        self.assertTrue(result["links"])
        self.assertNotIn("No HTTPS protection", {reason["title"] for reason in result["links"][0]["reasons"]})

    def test_email_redacts_obvious_labeled_secret(self):
        result = analyze_email("Your password: actual-secret-value must be protected")
        self.assertNotIn("actual-secret-value", result["input"])
        self.assertIn("[REDACTED]", result["input"])


class StorageAndRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "test.sqlite3")
        init_db(self.db)
        self.old_db = app.config["DATABASE_PATH"]
        app.config["DATABASE_PATH"] = self.db
        app.testing = True
        self.client = app.test_client()

    def tearDown(self):
        app.config["DATABASE_PATH"] = self.old_db
        self.tmp.cleanup()

    def test_sqlite_history_save_read_delete(self):
        result = {"score": 20, "risk": "LOW RISK", "reasons": [{"title": "Test"}]}
        scan_id = save_scan(self.db, "url", "https://example.com/", result)
        item = cast(dict, get_scan(self.db, scan_id))
        assert item is not None
        self.assertEqual(item["input_text"], "https://example.com/")
        self.assertEqual(item["result"]["score"], 20)
        self.assertTrue(delete_scan(self.db, scan_id))
        self.assertIsNone(get_scan(self.db, scan_id))

    @patch("phishguard.analysis._domain_details", return_value={"hostname":"example.com","registrable_domain":"example.com","dns":{},"age":{"available":False,"note":"unavailable"},"source_note":"not opened"})
    def test_url_scan_route_saves_and_returns_pdf(self, _mock_domain):
        response = self.client.post("/api/scan/url", json={"url":"https://example.com"})
        self.assertEqual(response.status_code, 200)
        data = cast(dict, response.get_json())
        scan_id = data["id"]
        self.assertEqual(data["result"]["input"], "https://example.com/")
        pdf = self.client.get(f"/api/reports/{scan_id}.pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.data.startswith(b"%PDF"))

    @patch("app.check_virustotal", return_value={"status":"found","confirmed_malicious":False,"message":"no existing hits"})
    def test_virustotal_key_is_transient(self, mock_vt):
        response = self.client.post("/api/virustotal", json={"url":"example.com"}, headers={"X-VirusTotal-API-Key":"not-a-real-key"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("not-a-real-key", response.get_data(as_text=True))
        mock_vt.assert_called_once()
        self.assertEqual(mock_vt.call_args.args[1], "not-a-real-key")

    def test_container_health_route_is_unauthenticated(self):
        response = self.client.get("/_app/health")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(cast(dict, response.get_json())["ok"])

    def test_invalid_protocol_is_rejected(self):
        response = self.client.post("/api/scan/url", json={"url":"ftp://example.com/file"})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
