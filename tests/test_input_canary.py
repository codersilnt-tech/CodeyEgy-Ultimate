import unittest
from unittest.mock import patch

from codyegy.input_canary import probe_get_parameters


class _Response:
    status = 200
    headers = {"Content-Type": "text/html"}

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.body[:limit]


class _Opener:
    def open(self, request, timeout):
        if "CODYEGY_REFLECT_" in request.full_url:
            return _Response(request.full_url.encode("utf-8"))
        return _Response(b"SQLSTATE: syntax error")


class InputCanaryTests(unittest.TestCase):
    def test_requires_authorization_and_explicit_parameters(self):
        with self.assertRaises(PermissionError):
            probe_get_parameters("https://example.test/", "scope.txt", ["q"])
        with self.assertRaisesRegex(ValueError, "between 1 and 10"):
            probe_get_parameters("https://example.test/", "scope.txt", [], authorized=True)

    def test_reports_reflection_and_database_error_as_review_leads(self):
        with patch("codyegy.input_canary.load_scope", return_value={"allowed_hosts": ["example.test"]}), \
             patch("codyegy.input_canary.validate_target", return_value=("example.test", "https://example.test/search")), \
             patch("codyegy.input_canary.resolve_public_addresses", return_value=["93.184.216.34"]), \
             patch("codyegy.input_canary.urllib.request.build_opener", return_value=_Opener()), \
             patch("codyegy.input_canary.time.sleep"):
            result = probe_get_parameters("https://example.test/search", "scope.txt", ["q"], authorized=True)
        self.assertEqual(result["coverage"]["requests_attempted"], 2)
        categories = {item["category"] for item in result["findings"]}
        self.assertIn("input_reflection", categories)
        self.assertIn("injection_error_disclosure", categories)
        self.assertTrue(all(item["status"] == "needs_review" for item in result["findings"]))


if __name__ == "__main__":
    unittest.main()
