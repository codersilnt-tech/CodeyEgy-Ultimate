import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.object_access_audit import run_object_access_audit


class _Response:
    def __init__(self, status):
        self.status = status
        self.headers = {"Content-Type": "application/json"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return b'{"synthetic":true}'


class _Opener:
    def __init__(self, statuses):
        self.statuses = iter(statuses)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        return _Response(next(self.statuses))


class ObjectAccessAuditTests(unittest.TestCase):
    def _config(self, folder):
        path = Path(folder) / "objects.json"
        path.write_text(json.dumps({
            "base_url": "https://example.test/",
            "scope_file": "scope.json",
            "accounts": {
                "owner": {"env": "CODYEGY_OWNER_SESSION"},
                "other": {"env": "CODYEGY_OTHER_SESSION"},
            },
            "objects": [{
                "name": "synthetic-invoice",
                "path_template": "/api/invoices/{object_id}",
                "object_id": "synthetic-123",
                "owner_role": "owner",
                "other_roles": ["other"],
                "expected_owner_statuses": [200],
                "expected_other_statuses": [403, 404],
            }],
        }), encoding="utf-8")
        return path

    def _scope_patches(self):
        return (
            patch("codyegy.object_access_audit.load_scope",
                  return_value={"allowed_hosts": ["example.test"]}),
            patch("codyegy.object_access_audit.validate_target",
                  return_value=("example.test", "https://example.test/")),
            patch("codyegy.object_access_audit.resolve_public_addresses",
                  return_value=["93.184.216.34"]),
        )

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            run_object_access_audit("missing.json")

    def test_detects_non_owner_success_as_high_priority_review(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._config(folder)
            opener = _Opener([200, 200])
            p1, p2, p3 = self._scope_patches()
            with p1, p2, p3, \
                 patch("codyegy.object_access_audit.urllib.request.build_opener",
                       return_value=opener), \
                 patch("codyegy.object_access_audit.time.sleep"), \
                 patch.dict(os.environ, {
                     "CODYEGY_OWNER_SESSION": "owner-secret",
                     "CODYEGY_OTHER_SESSION": "other-secret",
                 }):
                result = run_object_access_audit(path, authorized=True)
            finding = next(item for item in result["findings"]
                           if item["category"] == "object_level_authorization")
            self.assertEqual(finding["severity"], "HIGH")
            self.assertEqual(finding["status"], "needs_review")
            self.assertEqual(len(opener.requests), 2)
            serialized = json.dumps(result)
            self.assertNotIn("owner-secret", serialized)
            self.assertNotIn("other-secret", serialized)
            self.assertNotIn('{"synthetic":true}', serialized)

    def test_rejects_cross_host_scope_escape(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._config(folder)
            config = json.loads(path.read_text())
            config["objects"][0]["path_template"] = "//evil.example/{object_id}"
            path.write_text(json.dumps(config), encoding="utf-8")
            p1, p2, p3 = self._scope_patches()
            with p1, p2, p3, patch.dict(os.environ, {
                "CODYEGY_OWNER_SESSION": "owner-secret",
                "CODYEGY_OTHER_SESSION": "other-secret",
            }):
                with self.assertRaises(ValueError):
                    run_object_access_audit(path, authorized=True)


if __name__ == "__main__":
    unittest.main()
