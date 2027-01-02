import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.intelligence import (
    image_intelligence, image_search_sources, domain_intelligence,
    ip_intelligence, email_exposure, export_html_report,
)


class IntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "sample.jpg"
        self.path.write_bytes(b"not-a-real-jpeg-but-valid-for-hashing")

    def tearDown(self):
        self.tmp.cleanup()

    def test_image_analysis_hashes_local_file_without_upload(self):
        result = image_intelligence(self.path)
        self.assertEqual(result["module"], "image_intelligence")
        self.assertEqual(len(result["file"]["sha256"]), 64)
        self.assertEqual(result["ocr"]["status"], "not_requested")

    def test_reverse_image_search_only_returns_manual_official_entry_points(self):
        result = image_search_sources(self.path)
        self.assertEqual(result["module"], "reverse_image_search")
        self.assertEqual(len(result["engines"]), 4)
        self.assertTrue(all(item["status"] == "manual_upload_required" for item in result["engines"]))

    @patch("codyegy.intelligence._http_json", return_value={"objectClassName": "domain"})
    @patch("codyegy.intelligence.socket.getaddrinfo", return_value=[
        (2, 1, 6, "", ("203.0.113.7", 0))
    ])
    def test_domain_inventory_reports_dns_and_rdap(self, dns, rdap):
        result = domain_intelligence("example.org")
        self.assertEqual(result["resolved_addresses"], ["203.0.113.7"])
        self.assertEqual(result["rdap"]["objectClassName"], "domain")

    def test_private_ip_does_not_trigger_external_rdap(self):
        result = ip_intelligence("192.168.1.10")
        self.assertTrue(result["is_private"])
        self.assertIsNone(result["rdap"])

    def test_email_exposure_requires_explicit_external_confirmation(self):
        result = email_exposure("person@example.org", allow_external=False)
        self.assertEqual(result["status"], "not_checked")
        self.assertIn("requires explicit", result["note"])

    def test_html_report_is_structured_and_escapes_untrusted_content(self):
        report = Path(self.tmp.name) / "report.json"
        report.write_text(json.dumps({
            "assessment_type": "Web audit",
            "target": "example.test",
            "summary": {"total": 1, "severity_counts": {"HIGH": 1}},
            "findings": [{
                "id": "F-001", "severity": "HIGH", "title": "<script>alert(1)</script>",
                "description": "Missing header", "status": "potential",
                "asset": "example.test", "evidence": {"header": "X-Test"},
                "recommendation": "Configure the header."
            }],
            "limitations": ["Low-impact assessment only."]
        }), encoding="utf-8")
        output = export_html_report(report)
        html = Path(output).read_text(encoding="utf-8")
        self.assertIn("Executive summary", html)
        self.assertIn("Detailed findings", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("F-001", html)

    def test_html_report_uses_rtl_for_arabic_content(self):
        report = Path(self.tmp.name) / "arabic.json"
        report.write_text(json.dumps({
            "assessment_type": "تقرير أمني",
            "findings": [{"title": "مشكلة أمنية", "severity": "LOW"}]
        }, ensure_ascii=False), encoding="utf-8")
        html = Path(export_html_report(report)).read_text(encoding="utf-8")
        self.assertIn('<html lang="ar" dir="rtl">', html)
        self.assertIn("تقرير أمني", html)

    def test_invalid_image_path_is_rejected(self):
        with self.assertRaises(FileNotFoundError):
            image_intelligence(self.path.parent / "missing.png")

    def test_invalid_ip_is_rejected(self):
        with self.assertRaises(ValueError):
            ip_intelligence("not-an-ip")


if __name__ == "__main__":
    unittest.main()
