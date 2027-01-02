import json
import tempfile
import unittest
from pathlib import Path

from codyegy.report_bundle import combine_assessment_files


class ReportBundleTests(unittest.TestCase):
    def test_combines_same_target_and_deduplicates_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "crawl.json"
            second = Path(folder) / "audit.json"
            output = Path(folder) / "combined.json"
            finding = {"id": "WEB-123", "title": "Missing header", "severity": "LOW",
                       "category": "headers", "asset": "example.test", "status": "potential"}
            first.write_text(json.dumps({"target": "https://example.test/", "assessment_type": "crawl",
                                         "findings": [finding], "summary": {"total": 1},
                                         "limitations": ["crawl only"]}), encoding="utf-8")
            second.write_text(json.dumps({"target": "example.test", "assessment_type": "audit",
                                          "findings": [finding], "summary": {"total": 1},
                                          "limitations": ["audit only"]}), encoding="utf-8")
            result = combine_assessment_files([first, second], output)
            self.assertEqual(result["summary"]["total"], 1)
            self.assertEqual(len(result["components"]), 2)
            self.assertEqual(len(result["limitations"]), 2)
            self.assertTrue(output.is_file())
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["target"], "example.test")

    def test_rejects_different_targets(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "a.json"
            second = Path(folder) / "b.json"
            first.write_text('{"target":"https://one.example"}', encoding="utf-8")
            second.write_text('{"target":"https://two.example"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "same exact"):
                combine_assessment_files([first, second], Path(folder) / "out.json")

    def test_requires_two_reports(self):
        with self.assertRaisesRegex(ValueError, "between 2 and 10"):
            combine_assessment_files(["one.json"], "out.json")


if __name__ == "__main__":
    unittest.main()
