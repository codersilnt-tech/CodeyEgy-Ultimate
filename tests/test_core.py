import json
import tempfile
import unittest
from pathlib import Path

from codyegy.core import (
    assess_website,
    normalize_url,
    osint_lookup,
    redact_url,
    save_report,
)


class CoreTests(unittest.TestCase):
    def test_assessment_requires_authorization(self):
        with self.assertRaises(PermissionError):
            assess_website("https://example.org", authorized=False)

    def test_normalize_url_adds_https(self):
        self.assertEqual(normalize_url("example.org"), "https://example.org/")

    def test_normalize_url_removes_fragment(self):
        self.assertEqual(normalize_url("https://example.org/path#section"), "https://example.org/path")

    def test_normalize_url_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_url("https://user:pass@example.org")

    def test_normalize_url_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.org/file")

    def test_normalize_url_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            normalize_url("https://example.org:99999")

    def test_normalize_url_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.org/file")

    def test_redact_url_hides_query_values(self):
        redacted = redact_url("https://example.org/?token=secret&key=private")
        self.assertIn("token=REDACTED", redacted)
        self.assertIn("key=REDACTED", redacted)
        self.assertNotIn("secret", redacted)
        self.assertNotIn("private", redacted)

    def test_username_sources_include_platforms(self):
        result = osint_lookup("username", "@coder_test")
        names = {item["name"] for item in result["sources"]}
        self.assertEqual(result["query"], "coder_test")
        self.assertIn("GitHub users", names)
        self.assertIn("Reddit", names)
        self.assertTrue(result["limitations"])
        self.assertTrue(all(item["status"] == "not_checked" for item in result["sources"]))

    def test_username_rejects_unsupported_characters(self):
        with self.assertRaises(ValueError):
            osint_lookup("username", "bad name")

    def test_email_hibp_is_not_configured_by_default(self):
        result = osint_lookup("email", "test@example.com")
        self.assertEqual(result["provider_checks"][0]["status"], "not_configured")

    def test_email_validation(self):
        with self.assertRaises(ValueError):
            osint_lookup("email", "not-an-email")

    def test_phone_validation(self):
        result = osint_lookup("phone", "+201000000000")
        self.assertEqual(result["type"], "phone")

    def test_osint_rejects_invalid_inputs(self):
        for kind, value in (("username", "bad name"), ("email", "not-an-email"),
                            ("phone", "123"), ("unsupported", "value")):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                osint_lookup(kind, value)

    def test_save_report_writes_valid_json(self):
        payload = {"type": "username", "query": "sample_user"}
        with tempfile.TemporaryDirectory() as folder:
            saved = Path(save_report(payload, folder))
            self.assertTrue(saved.is_file())
            self.assertEqual(json.loads(saved.read_text(encoding="utf-8")), payload)
        self.assertEqual(result["query"], "+201000000000")

    def test_phone_rejects_short_input(self):
        with self.assertRaises(ValueError):
            osint_lookup("phone", "123")

    def test_save_report_writes_valid_json(self):
        data = {"type": "username", "query": "test_user", "sources": []}
        with tempfile.TemporaryDirectory() as folder:
            report_path = Path(save_report(data, folder))
            self.assertTrue(report_path.is_file())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), data)


if __name__ == "__main__":
    unittest.main()
