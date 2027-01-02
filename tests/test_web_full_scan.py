import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.web_full_scan import run_web_full_scan


class WebFullScanTests(unittest.TestCase):
    def _scope(self):
        folder = tempfile.TemporaryDirectory()
        path = Path(folder.name) / "scope.json"
        path.write_text('{"allowed_hosts":["example.test"]}', encoding="utf-8")
        return folder, path

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            run_web_full_scan("https://example.test", "scope.json")

    def test_runs_all_five_core_modules_and_combines_findings(self):
        folder, path = self._scope()
        try:
            with patch("codyegy.web_full_scan.validate_target", return_value=("example.test", "https://example.test/")), \
                 patch("codyegy.web_full_scan.load_scope", return_value={"allowed_hosts": ["example.test"]}), \
                 patch("codyegy.web_full_scan.resolve_public_addresses", return_value=["93.184.216.34"]), \
                 patch("codyegy.web_full_scan.assess_website", return_value={"findings": [{"title": "ports"}]}), \
                 patch("codyegy.web_full_scan.audit_web_surface",
                       return_value={"findings": [{"title": "cors"}]}), \
                 patch("codyegy.web_full_scan.audit_web_target",
                       return_value={"findings": [{"title": "headers"}]}), \
                 patch("codyegy.web_full_scan.crawl_web_target",
                       return_value={"findings": [{"title": "forms"}]}), \
                 patch("codyegy.web_full_scan.inventory_openapi",
                       return_value={"findings": [{"title": "api"}]}), \
                 patch("codyegy.web_full_scan.review_web_inventory",
                       return_value={"findings": [{"title": "form review"}]}):
                result = run_web_full_scan("https://example.test", str(path), authorized=True)
            self.assertEqual(result["execution"]["modules_attempted"], 6)
            self.assertEqual(result["execution"]["modules_completed"], 6)
            self.assertEqual(len(result["findings"]), 6)
            self.assertEqual(result["summary"]["total"], 6)
        finally:
            folder.cleanup()

    def test_deduplicates_same_header_finding_across_modules(self):
        from codyegy.web_full_scan import _deduplicate_findings

        modules = {
            "network_surface": {
                "target": "https://example.test/",
                "findings": [{
                    "title": "Missing Content-Security-Policy",
                    "type": "http_security_header",
                    "severity": "MEDIUM",
                    "description": "Header absent",
                    "evidence": {"response_status": 200},
                }],
            },
            "web_configuration": {
                "target": "https://example.test/",
                "findings": [{
                    "title": "Missing content-security-policy",
                    "category": "http_security_header",
                    "asset": "example.test",
                    "severity": "MEDIUM",
                    "description": "Header absent",
                    "evidence": {"header": "content-security-policy"},
                }],
            },
        }
        findings, raw_count = _deduplicate_findings(modules)
        self.assertEqual(raw_count, 2)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["duplicate_count"], 2)
        self.assertEqual(set(findings[0]["source_modules"]),
                         {"network_surface", "web_configuration"})
        self.assertEqual(len(findings[0]["evidence_variants"]), 2)

    def test_keeps_partial_results_when_one_module_fails(self):
        folder, path = self._scope()
        try:
            with patch("codyegy.web_full_scan.validate_target", return_value=("example.test", "https://example.test/")), \
                 patch("codyegy.web_full_scan.load_scope", return_value={"allowed_hosts": ["example.test"]}), \
                 patch("codyegy.web_full_scan.resolve_public_addresses", return_value=["93.184.216.34"]), \
                 patch("codyegy.web_full_scan.assess_website", return_value={"findings": []}), \
                 patch("codyegy.web_full_scan.audit_web_surface",
                       return_value={"findings": []}), \
                 patch("codyegy.web_full_scan.audit_web_target",
                       side_effect=RuntimeError("synthetic failure")), \
                 patch("codyegy.web_full_scan.crawl_web_target",
                       return_value={"findings": []}), \
                 patch("codyegy.web_full_scan.inventory_openapi",
                       return_value={"findings": []}), \
                 patch("codyegy.web_full_scan.review_web_inventory",
                       return_value={"findings": []}):
                result = run_web_full_scan("https://example.test", str(path), authorized=True)
            self.assertEqual(result["execution"]["modules_completed"], 4)
            self.assertEqual(len(result["execution"]["modules_failed"]), 1)
            self.assertEqual(result["modules"]["web_configuration"]["status"], "failed")
        finally:
            folder.cleanup()


if __name__ == "__main__":
    unittest.main()
