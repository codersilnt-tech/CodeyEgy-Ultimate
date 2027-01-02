import json
import unittest
from unittest.mock import patch
from codyegy.api_spec import inventory_openapi

class FakeResponse:
    status = 200
    def __init__(self, body):
        self.body = body
        self.headers = {"Content-Type": "application/json"}
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, size=-1): return self.body[:size]

class FakeOpener:
    def __init__(self, responses):
        self.responses, self.urls = responses, []
    def open(self, request, timeout=0):
        self.urls.append(request.full_url)
        return self.responses.get(request.full_url, FakeResponse(b"{}"))

class ApiSpecTests(unittest.TestCase):
    def test_requires_authorization_and_bounds(self):
        with self.assertRaises(PermissionError):
            inventory_openapi("https://example.com", "scope.json")
        for kwargs in ({"timeout": 31}, {"max_bytes": 100}, {"delay": 6}, {"max_routes": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                inventory_openapi("https://example.com", "scope.json", authorized=True, **kwargs)

    @patch("codyegy.api_spec.resolve_public_addresses", return_value=["203.0.113.10"])
    @patch("codyegy.api_spec.validate_target", return_value=("example.com", "https://example.com/"))
    @patch("codyegy.api_spec.load_scope", return_value={"allowed_hosts": ["example.com"],
           "authorization_reference": "TEST-123"})
    @patch("codyegy.api_spec.time.sleep")
    def test_discovers_operations_without_calling_api_routes(self, _sleep, _scope, _target, _dns):
        spec = {"openapi": "3.0.0", "paths": {
            "/v1/profile": {"get": {"operationId": "getProfile"}, "patch": {"summary": "Update"}},
            "/v1/admin": {"post": {"summary": "Admin"}}}}
        opener = FakeOpener({"https://example.com/openapi.json":
                             FakeResponse(json.dumps(spec).encode())})
        with patch("codyegy.api_spec.urllib.request.build_opener", return_value=opener):
            result = inventory_openapi("https://example.com", "scope.json", authorized=True, delay=0)
        self.assertEqual(result["operations_discovered"], 3)
        self.assertEqual(result["operations"][0]["path"], "/v1/profile")
        self.assertTrue(all(url.startswith("https://example.com/") for url in opener.urls))
        self.assertFalse(any("/v1/profile" in url or "/v1/admin" in url for url in opener.urls))
        self.assertEqual(result["findings"][0]["severity"], "INFO")

    @patch("codyegy.api_spec.resolve_public_addresses", return_value=["203.0.113.10"])
    @patch("codyegy.api_spec.validate_target", return_value=("example.com", "https://example.com/"))
    @patch("codyegy.api_spec.load_scope", return_value={"allowed_hosts": ["example.com"],
           "authorization_reference": "TEST-123"})
    @patch("codyegy.api_spec.time.sleep")
    def test_malformed_and_oversized_specs_are_not_parsed(self, _sleep, _scope, _target, _dns):
        opener = FakeOpener({"https://example.com/openapi.json": FakeResponse(b"{bad json"),
                             "https://example.com/swagger.json": FakeResponse(b"x" * 4096)})
        with patch("codyegy.api_spec.urllib.request.build_opener", return_value=opener):
            result = inventory_openapi("https://example.com", "scope.json",
                authorized=True, max_bytes=1024, delay=0)
        self.assertEqual(result["specifications_found"], [])
        self.assertEqual(result["operations_discovered"], 0)
        self.assertTrue(result["specifications_checked"][1]["truncated_at_limit"])

if __name__ == "__main__":
    unittest.main()
