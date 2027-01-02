import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from codyegy.web_scope import load_scope, validate_target
from codyegy.web_findings import make_finding, summarize
from codyegy.web_assessment import audit_web_target, _cookie_findings, _csp_findings, _tls_findings

class WebScopeV2Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.scope = Path(self.temp.name) / "scope.json"
        self.scope.write_text(json.dumps({"project":"Fixture","allowed_hosts":["example.test"]}), encoding="utf-8")
    def tearDown(self):
        self.temp.cleanup()
    def test_exact_scope_required(self):
        scope = load_scope(self.scope)
        with self.assertRaises(PermissionError):
            validate_target("https://outside.test", scope)
    def test_nonstandard_port_rejected(self):
        scope = load_scope(self.scope)
        with self.assertRaises(PermissionError):
            validate_target("https://example.test:8443", scope)
    def test_scheme_port_mismatch_rejected(self):
        scope = load_scope(self.scope)
        with self.assertRaises(PermissionError):
            validate_target("https://example.test:80", scope)
        with self.assertRaises(PermissionError):
            validate_target("http://example.test:443", scope)

    def test_invalid_hostname_syntax_rejected(self):
        self.scope.write_text('{"allowed_hosts":["bad_host.example"]}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_scope(self.scope)

    def test_wildcards_rejected(self):
        self.scope.write_text('{"allowed_hosts":["*.example.test"]}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_scope(self.scope)
    def test_finding_has_stable_id_and_status(self):
        item = make_finding(title="Missing CSP", severity="medium", category="headers",
            asset="example.test", description="Absent", recommendation="Set CSP",
            status="potential")
        again = make_finding(title="Missing CSP", severity="medium", category="headers",
            asset="example.test", description="Absent", recommendation="Set CSP",
            status="potential")
        self.assertEqual(item["id"], again["id"])
        self.assertEqual(summarize([item])["potential"], 1)
    @patch("codyegy.web_assessment.resolve_public_addresses", return_value=["93.184.216.34"])
    @patch("codyegy.web_assessment.urllib.request.build_opener")
    def test_audit_records_missing_headers_without_claiming_confirmed_vulnerability(self, opener, _dns):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = "https://example.test/"
        response.headers = {"Content-Type":"text/html"}
        response.read.return_value = b"<html>fixture</html>"
        opener.return_value.open.return_value.__enter__.return_value = response
        with patch("codyegy.web_assessment.urllib.request.Request"), patch(
                "codyegy.web_assessment._tls_details",
                return_value={"verified": True, "days_until_expiry": 90}):
            result = audit_web_target("https://example.test", str(self.scope), authorized=True)
        self.assertGreater(result["summary"]["total"], 0)
        self.assertTrue(all(item["status"] == "potential" for item in result["findings"]))
    def test_cookie_attributes_are_reported_as_potential(self):
        findings = _cookie_findings("example.test", ["session=abc; Path=/"])
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(item["status"] == "potential" for item in findings))
        self.assertEqual({item["evidence"]["missing_attribute"] for item in findings},
                         {"secure", "httponly", "samesite"})

    def test_cookie_with_required_attributes_has_no_finding(self):
        findings = _cookie_findings(
            "example.test", ["session=abc; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(findings, [])

    def test_csp_unsafe_directives_are_flagged(self):
        findings = _csp_findings(
            "example.test",
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'")
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(item["status"] == "potential" for item in findings))

    def test_csp_without_unsafe_directives_is_not_flagged(self):
        self.assertEqual(
            _csp_findings("example.test", "default-src 'self'; script-src 'self'"), [])

    def test_tls_certificate_expiring_soon_is_confirmed(self):
        findings = _tls_findings("example.test", {
            "days_until_expiry": 12, "not_after": "Jan 14 00:00:00 2027 GMT"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        self.assertEqual(findings[0]["status"], "confirmed")

    def test_valid_tls_certificate_has_no_expiry_finding(self):
        self.assertEqual(_tls_findings("example.test", {"days_until_expiry": 90}), [])

    def test_expired_tls_certificate_is_high_severity(self):
        findings = _tls_findings("example.test", {"days_until_expiry": -2})
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertEqual(findings[0]["status"], "confirmed")

    def test_authorization_confirmation_required(self):
        with self.assertRaises(PermissionError):
            audit_web_target("https://example.test", str(self.scope))

if __name__ == "__main__":
    unittest.main()
