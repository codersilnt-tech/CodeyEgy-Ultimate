import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from codyegy.advanced import _load_scope, run_advanced_audit, discover_api_descriptions


class AdvancedAuditTests(unittest.TestCase):
    def test_scope_requires_exact_hostnames_and_rejects_wildcards(self):
        with tempfile.TemporaryDirectory() as folder:
            scope = Path(folder) / "scope.txt"
            scope.write_text("# approved\nexample.org\n", encoding="utf-8")
            self.assertEqual(_load_scope(scope), {"example.org"})
            scope.write_text("*.example.org\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                _load_scope(scope)

    def test_target_must_be_exactly_in_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            scope = Path(folder) / "scope.txt"
            scope.write_text("example.org\n", encoding="utf-8")
            with self.assertRaises(PermissionError):
                run_advanced_audit("https://sub.example.org", scope,
                                   ["whatweb"], authorized=True)

    def test_authorization_is_required(self):
        with tempfile.TemporaryDirectory() as folder:
            scope = Path(folder) / "scope.txt"
            scope.write_text("example.org\n", encoding="utf-8")
            with self.assertRaises(PermissionError):
                run_advanced_audit("https://example.org", scope,
                                   ["whatweb"], authorized=False)

    @patch("codyegy.advanced._tool_path", return_value="/usr/bin/whatweb")
    @patch("codyegy.advanced.subprocess.run")
    def test_tool_runs_without_shell_and_writes_report(self, run, _path):
        run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        with tempfile.TemporaryDirectory() as folder:
            scope = Path(folder) / "scope.txt"
            scope.write_text("example.org\n", encoding="utf-8")
            report = run_advanced_audit(
                "https://example.org", scope, ["whatweb"],
                authorized=True, output_dir=Path(folder) / "reports"
            )
            self.assertEqual(report["results"][0]["status"], "completed")
            self.assertTrue(Path(report["report_file"]).is_file())
            self.assertIs(run.call_args.kwargs.get("shell", False), False)
            command = run.call_args.args[0]
            self.assertIn("https://example.org", command)


if __name__ == "__main__":
    unittest.main()
