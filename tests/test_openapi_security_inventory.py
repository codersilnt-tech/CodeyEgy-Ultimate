import unittest
from unittest.mock import patch

from codyegy.advanced import discover_api_descriptions


class _Response:
    status = 200
    headers = {"Content-Type": "application/json"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return b'{"openapi":"3.0.0","components":[],"paths":{"/public":{"get":{}},"/private":{"get":{"security":[{"bearerAuth":[]}]}},"/override":{"get":{"security":[]}}},"security":[{"bearerAuth":[]}]} '


class _Opener:
    def open(self, request, timeout):
        return _Response()


class OpenAPISecurityInventoryTests(unittest.TestCase):
    def test_extracts_operation_security_overrides_and_handles_bad_components(self):
        with patch("codyegy.advanced.resolve_public_addresses", return_value=["93.184.216.34"]), \
             patch("urllib.request.build_opener", return_value=_Opener()):
            result = discover_api_descriptions("https://example.test")
        item = result["descriptions"][0]
        self.assertEqual(item["operation_count"], 3)
        self.assertEqual(item["operations_without_declared_security"], 1)
        self.assertEqual(item["security_scheme_names"], [])
        self.assertEqual(item["operation_inventory"][2]["security_declared"], False)


if __name__ == "__main__":
    unittest.main()
