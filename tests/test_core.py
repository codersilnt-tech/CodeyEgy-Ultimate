import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
import urllib.error

from codyegy.core import (
    assess_website,
    normalize_url,
    osint_lookup,
    redact_url,
    save_report,
    _phone_result_matches,
    _phone_search_queries,
)


class CoreTests(unittest.TestCase):
    def test_assessment_requires_authorization(self):
        with self.assertRaises(PermissionError):
            assess_website("https://example.org", authorized=False)

    @patch("codyegy.core._probe_ports", return_value=[])
    @patch("codyegy.core._discover_ct_subdomains", return_value=(["www.example.org"], None))
    @patch("codyegy.core.request_headers", return_value=(200, "http://example.org/", {"Server": "test"}))
    @patch("codyegy.web_checks.run_safe_web_checks", return_value={"findings": []})
    @patch("codyegy.core.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("203.0.113.10", 0))])
    def test_passive_assessment_reports_missing_security_headers(self, _dns, _web, _request, _ct, _ports):
        result = assess_website("http://example.org", authorized=True)
        titles = {finding["title"] for finding in result["findings"]}
        self.assertEqual(result["assessment_type"], "authorized_bounded_surface_and_configuration_assessment")
        self.assertIn("HTTPS not used after request", titles)
        self.assertIn("Missing Content-Security-Policy", titles)
        self.assertEqual(result["evidence"]["http"]["status"], 200)

    @patch("codyegy.core._probe_ports", return_value=[
        {"port": 22, "service": "SSH", "state": "open", "banner": "SSH-2.0-OpenSSH_9.6"},
        {"port": 3306, "service": "MySQL", "state": "open", "banner": None},
    ])
    @patch("codyegy.core._discover_ct_subdomains", return_value=(["www.example.org"], None))
    @patch("codyegy.core.request_headers", return_value=(200, "https://example.org/", {"Strict-Transport-Security": "max-age=31536000"}))
    @patch("codyegy.core._inspect_tls", return_value={
        "verified": True, "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
        "expires_utc": "2030-01-01T00:00:00+00:00", "days_remaining": 1000,
        "subject_alt_names": ["example.org"],
    })
    @patch("codyegy.web_checks.run_safe_web_checks", return_value={"findings": []})
    @patch("codyegy.core.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("203.0.113.10", 0))])
    def test_surface_report_includes_ports_domains_ips_ssh_tls_and_severity(
        self, _dns, _web, _tls, _request, _ct, _ports
    ):
        result = assess_website("https://example.org", authorized=True)
        self.assertEqual(result["summary"]["resolved_ips"], ["203.0.113.10"])
        self.assertEqual(result["summary"]["open_tcp_ports"], [22, 3306])
        self.assertEqual(result["evidence"]["subdomains"], ["www.example.org"])
        self.assertEqual(result["evidence"]["ssh"]["banner"], "SSH-2.0-OpenSSH_9.6")
        self.assertIn("443", result["evidence"]["tls"])
        self.assertEqual(result["findings"][0]["severity"], "MEDIUM")
        self.assertEqual(result["findings"][0]["title"], "Open TCP port 3306 (MySQL)")

    @patch("codyegy.core._github_username_check", return_value={"provider": "GitHub", "status": "mocked"})
    def test_username_sources_include_100_public_platform_queries(self, _github):
        result = osint_lookup("username", "example_user")
        platform_names = {
            "Facebook", "Instagram", "TikTok", "Snapchat", "YouTube",
            "X", "LinkedIn", "Reddit", "GitHub", "Telegram",
        }
        names = {source["name"] for source in result["sources"]}
        self.assertTrue(platform_names.issubset(names))
        self.assertEqual(result["public_platform_catalog_count"], 100)
        self.assertGreaterEqual(len(result["sources"]), 100)
        self.assertTrue(all(source["status"] == "not_checked" for source in result["sources"]))

    @patch("codyegy.web_checks._request")
    def test_safe_web_recon_checks_paths_cors_and_js_without_sensitive_bodies(self, request):
        def fake(url, method="HEAD", headers=None, timeout=5):
            if method == "GET":
                return 200, {"Content-Type": "text/html", "Server": "nginx"}, b'<script src="/app.js"></script>'
            if method == "OPTIONS":
                return 204, {"Access-Control-Allow-Origin": "https://codyegy.invalid"}, b""
            if url.endswith("/.env"):
                return 200, {}, b""
            return 404, {}, b""
        request.side_effect = fake
        from codyegy.web_checks import run_safe_web_checks
        result = run_safe_web_checks("https://example.org/")
        self.assertEqual(result["sensitive_path_status"][0]["status"], 200)
        self.assertIn("https://example.org/app.js", result["javascript_references"])
        self.assertTrue(any(f["type"] == "exposed_file_check" for f in result["findings"]))
        self.assertTrue(any(f["type"] == "cors_configuration" for f in result["findings"]))

    def test_normalize_url_adds_https(self):
        self.assertEqual(normalize_url("example.org"), "https://example.org/")

    def test_normalize_url_removes_fragment(self):
        self.assertEqual(
            normalize_url("https://example.org/path#section"),
            "https://example.org/path",
        )

    def test_normalize_url_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_url("https://user:pass@example.org")

    def test_normalize_url_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.org/file")

    def test_normalize_url_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            normalize_url("https://example.org:99999")

    def test_redact_url_hides_query_values(self):
        redacted = redact_url("https://example.org/?token=secret&key=private")
        self.assertIn("token=REDACTED", redacted)
        self.assertIn("key=REDACTED", redacted)
        self.assertNotIn("secret", redacted)
        self.assertNotIn("private", redacted)

    def test_username_sources_are_explicitly_unverified(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "html_url": "https://github.com/coder_test",
            "type": "User",
            "public_repos": 3,
            "created_at": "2020-01-01T00:00:00Z",
        }).encode("utf-8")
        with patch("codyegy.core.urllib.request.urlopen", return_value=response):
            result = osint_lookup("username", "@coder_test")
        names = {item["name"] for item in result["sources"]}
        self.assertEqual(result["query"], "coder_test")
        self.assertIn("GitHub users", names)
        self.assertIn("Reddit", names)
        self.assertTrue(result["limitations"])
        self.assertTrue(all(item["status"] == "not_checked" for item in result["sources"]))
        self.assertEqual(result["provider_checks"][0]["provider"], "GitHub")
        self.assertEqual(result["provider_checks"][0]["status"], "found")
        self.assertEqual(result["provider_checks"][0]["public_repos"], 3)

    def test_github_username_check_reports_not_found(self):
        error = urllib.error.HTTPError(
            "https://api.github.com/users/missing_user",
            404,
            "Not Found",
            {},
            None,
        )
        with patch("codyegy.core.urllib.request.urlopen", side_effect=error):
            result = osint_lookup("username", "missing_user")
        self.assertEqual(result["provider_checks"][0]["status"], "not_found")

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
        self.assertEqual(result["query"], "+201000000000")

    def test_phone_00_prefix_is_normalized_to_plus(self):
        result = osint_lookup("phone", "0020123456789")
        self.assertEqual(result["query"], "+20123456789")

    def test_phone_search_builds_international_and_egyptian_national_queries(self):
        queries = _phone_search_queries("+201012345678")
        self.assertEqual(queries, ['"+201012345678"', '"01012345678"', '"00201012345678"'])

    def test_phone_relevance_accepts_exact_egyptian_national_format(self):
        result = {"title": "Contact number", "snippet": "Call 010 1234 5678"}
        self.assertTrue(_phone_result_matches(result, "+201012345678"))
        unrelated = {"title": "Contact number", "snippet": "Call 010 1234 5679"}
        self.assertFalse(_phone_result_matches(unrelated, "+201012345678"))

    @patch("codyegy.core._search_with_bing_rss", return_value=[
        {"title": "Cheap flights from Cairo", "url": "https://example.org/flights",
         "snippet": "Compare flight prices and book online."}
    ])
    @patch("codyegy.core._search_with_duckduckgo", side_effect=RuntimeError("blocked"))
    def test_phone_search_rejects_irrelevant_search_results(self, _ddg, _bing):
        result = osint_lookup("phone", "+20123456789", allow_external_search=True)
        search = result["public_web_search"]
        self.assertEqual(search["status"], "no_relevant_matches")
        self.assertEqual(search["results"], [])
        self.assertEqual(search["attempts"][-1]["status"], "irrelevant_results")

    @patch("codyegy.core._search_with_bing_rss", return_value=[
        {"title": "Contact: +20 123 456 789", "url": "https://example.org/contact",
         "snippet": "Call +20 123 456 789 for details."}
    ])
    @patch("codyegy.core._search_with_duckduckgo", side_effect=RuntimeError("blocked"))
    def test_phone_search_keeps_exact_number_matches(self, _ddg, _bing):
        result = osint_lookup("phone", "+20123456789", allow_external_search=True)
        self.assertEqual(result["public_web_search"]["status"], "found")
        self.assertEqual(result["public_web_search"]["result_count"], 1)

    def test_phone_rejects_short_input(self):
        with self.assertRaises(ValueError):
            osint_lookup("phone", "123")

    def test_unsupported_osint_type_is_rejected(self):
        with self.assertRaises(ValueError):
            osint_lookup("unknown", "value")


    @patch("codyegy.core._search_with_duckduckgo", return_value=[
        {"title": "Public page", "url": "https://example.org", "snippet": "Public snippet"}
    ])
    def test_keyless_search_uses_real_public_fallback(self, _ddg):
        result = osint_lookup("username", "public_handle", allow_external_search=True)
        self.assertEqual(result["public_web_search"]["provider"], "DuckDuckGo")
        self.assertEqual(result["public_web_search"]["status"], "found")
        self.assertEqual(result["public_web_search"]["results"][0]["url"], "https://example.org")

    @patch("codyegy.core._search_with_bing_rss", return_value=[
        {"title": "Backup page", "url": "https://backup.example", "snippet": "Backup"}
    ])
    @patch("codyegy.core._search_with_duckduckgo", side_effect=RuntimeError("blocked"))
    def test_search_falls_back_when_first_free_provider_fails(self, _ddg, _bing):
        result = osint_lookup("username", "public_handle", allow_external_search=True)
        self.assertEqual(result["public_web_search"]["provider"], "Bing RSS")
        self.assertEqual(result["public_web_search"]["status"], "found")
        self.assertEqual(result["public_web_search"]["attempts"][0]["provider"], "DuckDuckGo")

    @patch("codyegy.core._search_with_bing_rss", side_effect=RuntimeError("blocked"))
    @patch("codyegy.core._search_with_duckduckgo", side_effect=RuntimeError("blocked"))
    def test_search_reports_all_providers_failed_without_fake_results(self, _ddg, _bing):
        result = osint_lookup("username", "public_handle", allow_external_search=True)
        self.assertEqual(result["public_web_search"]["status"], "all_providers_failed")
        self.assertEqual(result["public_web_search"]["results"], [])
        self.assertEqual(len(result["public_web_search"]["attempts"]), 2)

    def test_external_search_requires_explicit_consent(self):
        result = osint_lookup("username", "public_handle")
        self.assertEqual(result["public_web_search"]["status"], "consent_required")

    def test_save_report_writes_valid_json(self):
        data = {"type": "username", "query": "test_user", "sources": []}
        with tempfile.TemporaryDirectory() as folder:
            report_path = Path(save_report(data, folder))
            self.assertTrue(report_path.is_file())
            self.assertEqual(
                json.loads(report_path.read_text(encoding="utf-8")),
                data,
            )


if __name__ == "__main__":
    unittest.main()
