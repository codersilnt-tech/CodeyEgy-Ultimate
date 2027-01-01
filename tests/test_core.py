import unittest
from codyegy.core import assess_website, normalize_url, osint_lookup, redact_url

class CoreTests(unittest.TestCase):
    def test_assessment_requires_authorization(self):
        with self.assertRaises(PermissionError):
            assess_website("https://example.org", authorized=False)

    def test_normalize_url_adds_https(self):
        self.assertEqual(normalize_url("example.org"), "https://example.org/")

    def test_normalize_url_rejects_credentials(self):
        with self.assertRaises(ValueError):
            normalize_url("https://user:pass@example.org")

    def test_redact_url_hides_query_values(self):
        self.assertIn("token=REDACTED", redact_url("https://example.org/?token=secret"))
        self.assertNotIn("secret", redact_url("https://example.org/?token=secret"))

    def test_username_sources_include_platforms(self):
        result = osint_lookup("username", "coder_test")
        names = {x["name"] for x in result["sources"]}
        self.assertIn("GitHub users", names)
        self.assertIn("Reddit", names)
        self.assertTrue(result["limitations"])

    def test_email_hibp_is_not_configured_by_default(self):
        result = osint_lookup("email", "test@example.com")
        self.assertEqual(result["provider_checks"][0]["status"], "not_configured")

    def test_phone_validation(self):
        result = osint_lookup("phone", "+201000000000")
        self.assertEqual(result["type"], "phone")

if __name__ == "__main__":
    unittest.main()
