import unittest
from unittest.mock import patch

from codyegy.web_surface_audit import audit_web_surface


class _Response:
    def __init__(self, request, status, headers=None):
        self.status = status
        self.headers = headers or {}
        self._url = request.full_url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self._url


class _Opener:
    def __init__(self):
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request.full_url, request.get_method()))
        if request.full_url.endswith("/.well-known/security.txt"):
            return _Response(request, 302, {
                "Location": "http://example.test/he/.well-known/security.txt"
            })
        if request.get_method() == "OPTIONS":
            return _Response(request, 204, {})
        return _Response(request, 404, {})


class WebSurfaceAuditTests(unittest.TestCase):
    def test_reports_https_to_http_redirect_without_following_it(self):
        opener = _Opener()
        with patch("codyegy.web_surface_audit.load_scope",
                   return_value={"project": "test", "allowed_hosts": ["example.test"]}), \
             patch("codyegy.web_surface_audit.validate_target",
                   return_value=("example.test", "https://example.test/")), \
             patch("codyegy.web_surface_audit.resolve_public_addresses",
                   return_value=["93.184.216.34"]), \
             patch("codyegy.web_surface_audit.urllib.request.build_opener",
                   return_value=opener), \
             patch("codyegy.web_surface_audit.time.sleep"):
            result = audit_web_surface("https://example.test/", "scope.json",
                                       authorized=True)

        finding = next(item for item in result["findings"]
                       if item["title"] == "HTTPS endpoint redirects to HTTP")
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["status"], "potential")
        self.assertTrue(any(url.startswith("https://example.test/") for url, _ in opener.requests))
        self.assertFalse(any(url.startswith("http://example.test/") for url, _ in opener.requests))


if __name__ == "__main__":
    unittest.main()
