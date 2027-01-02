import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.session_audit import run_session_audit


class _Response:
    def __init__(self, status):
        self.status = status
        self.headers = {"Content-Type": "text/plain"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return b"synthetic"


class _Opener:
    def __init__(self):
        self.statuses = iter([200, 302, 200, 204, 401])
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        return _Response(next(self.statuses))


class SessionAuditTests(unittest.TestCase):
    def _config(self, folder):
        path = Path(folder) / "session.json"
        path.write_text(json.dumps({
            "base_url": "https://example.test/",
            "scope_file": "scope.txt",
            "endpoints": {
                "prelogin": "/login",
                "login": "/login",
                "protected": "/api/test-profile",
                "logout": "/logout"
            },
            "credentials": {
                "username_env": "CODYEGY_TEST_USERNAME",
                "password_env": "CODYEGY_TEST_PASSWORD"
            },
            "username_field": "email",
            "password_field": "password",
            "login_encoding": "form"
        }), encoding="utf-8")
        return path

    def _patch_scope(self):
        return (
            patch("codyegy.session_audit.load_scope", return_value={"allowed_hosts": ["example.test"]}),
            patch("codyegy.session_audit.validate_target",
                  return_value=("example.test", "https://example.test/")),
            patch("codyegy.session_audit.resolve_public_addresses",
                  return_value=["93.184.216.34"])
        )

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            run_session_audit("missing.json")

    def test_rejects_cross_host_endpoint(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._config(folder)
            data = json.loads(path.read_text())
            data["endpoints"]["logout"] = "//other.example/logout"
            path.write_text(json.dumps(data), encoding="utf-8")
            p1, p2, p3 = self._patch_scope()
            with p1, p2, p3:
                with self.assertRaises(PermissionError):
                    run_session_audit(path, authorized=True)

    def test_runs_lifecycle_without_retaining_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._config(folder)
            opener = _Opener()
            p1, p2, p3 = self._patch_scope()
            with p1, p2, p3, \
                 patch("codyegy.session_audit.urllib.request.build_opener", return_value=opener), \
                 patch("codyegy.session_audit.time.sleep"), \
                 patch.dict(os.environ, {
                     "CODYEGY_TEST_USERNAME": "synthetic-user",
                     "CODYEGY_TEST_PASSWORD": "synthetic-password"
                 }):
                result = run_session_audit(path, authorized=True)
            self.assertEqual(len(opener.requests), 5)
            self.assertEqual([item["status"] for item in result["results"]],
                             [200, 302, 200, 204, 401])
            serialized = json.dumps(result)
            self.assertNotIn("synthetic-user", serialized)
            self.assertNotIn("synthetic-password", serialized)
            self.assertEqual(result["coverage"]["logout_invalidation"],
                             "passed_expected_response")


if __name__ == "__main__":
    unittest.main()
