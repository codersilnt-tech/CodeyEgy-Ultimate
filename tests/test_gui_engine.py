import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codyegy.gui_engine import run_authorized_web_assessment


class GuiEngineTests(unittest.TestCase):
    def test_requires_explicit_authorization(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(PermissionError):
                run_authorized_web_assessment("example.test", folder)

    def test_creates_exact_host_scope_and_calls_shared_engine(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch("codyegy.gui_engine.run_web_full_scan",
                       return_value={"assessment_type": "web_full_scan"}) as engine:
                result = run_authorized_web_assessment(
                    "https://www.example.test/path", folder, authorized=True)
            self.assertEqual(result["assessment_type"], "web_full_scan")
            args, kwargs = engine.call_args
            self.assertEqual(args[0], "https://www.example.test/path")
            self.assertTrue(kwargs["authorized"])
            scope = json.loads(Path(args[1]).read_text(encoding="utf-8"))
            self.assertEqual(scope["allowed_hosts"], ["www.example.test"])

    def test_adds_https_when_scheme_is_omitted(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch("codyegy.gui_engine.run_web_full_scan",
                       return_value={"ok": True}) as engine:
                run_authorized_web_assessment("example.test", folder, authorized=True)
            self.assertEqual(engine.call_args.args[0], "https://example.test/")


if __name__ == "__main__":
    unittest.main()
