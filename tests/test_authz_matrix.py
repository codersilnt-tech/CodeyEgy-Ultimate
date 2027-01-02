import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.authz_matrix import run_authorization_matrix


class _Response:
    status = 200
    headers = {"Content-Type": "application/json"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return b'{"synthetic":true}'


class AuthorizationMatrixTests(unittest.TestCase):
    def test_requires_explicit_authorization(self):
        with self.assertRaises(PermissionError):
            run_authorization_matrix("missing.json")

    def test_missing_session_env_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "matrix.json"
            config.write_text(json.dumps({
                "base_url": "https://example.test/",
                "scope_file": "scope.txt",
                "routes": [{"path": "/api/me"}],
                "accounts": {"user": {"env": "CODYEGY_TEST_SESSION_MISSING"}}
            }), encoding="utf-8")
            with patch("codyegy.authz_matrix.load_scope", return_value={"allowed_hosts": ["example.test"]}), \
                 patch("codyegy.authz_matrix.validate_target", return_value=("example.test", "https://example.test/")), \
                 patch("codyegy.authz_matrix.resolve_public_addresses", return_value=["93.184.216.34"]), \
                 patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(ValueError, "not set"):
                    run_authorization_matrix(config, authorized=True)

    def test_get_only_matrix_redacts_session_values(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "matrix.json"
            config.write_text(json.dumps({
                "base_url": "https://example.test/",
                "scope_file": "scope.txt",
                "routes": [{"name": "profile", "path": "/api/me",
                            "expected_status_by_role": {"anonymous": [401, 403], "user": [200]}}],
                "accounts": {"user": {"env": "CODYEGY_TEST_SESSION", "header": "Authorization", "prefix": "Bearer "}}
            }), encoding="utf-8")
            with patch("codyegy.authz_matrix.load_scope", return_value={"allowed_hosts": ["example.test"]}), \
                 patch("codyegy.authz_matrix.validate_target", return_value=("example.test", "https://example.test/")), \
                 patch("codyegy.authz_matrix.resolve_public_addresses", return_value=["93.184.216.34"]), \
                 patch("codyegy.authz_matrix.urllib.request.build_opener") as opener, \
                 patch("codyegy.authz_matrix.time.sleep"), \
                 patch.dict(os.environ, {"CODYEGY_TEST_SESSION": "SECRET_TEST_TOKEN"}):
                opener.return_value.open.return_value = _Response()
                result = run_authorization_matrix(config, authorized=True)
            self.assertEqual(result["coverage"]["requests_completed"], 2)
            self.assertEqual(len(result["findings"]), 1)
            serialized = json.dumps(result)
            self.assertNotIn("SECRET_TEST_TOKEN", serialized)
            self.assertEqual(result["findings"][0]["category"], "access_control")


if __name__ == "__main__":
    unittest.main()
