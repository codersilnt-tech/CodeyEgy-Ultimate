import json
import tempfile
import unittest
from pathlib import Path

from codyegy.history import compare_reports, compare_report_files


class AssessmentHistoryTests(unittest.TestCase):
    def test_detects_added_resolved_changed_and_unchanged(self):
        baseline = {
            "target": "example.test",
            "findings": [
                {"title": "Missing CSP", "type": "header", "asset": "example.test",
                 "severity": "LOW", "description": "Old description"},
                {"title": "Old issue", "asset": "example.test", "severity": "INFO"},
                {"title": "Stable issue", "asset": "example.test", "severity": "LOW"},
            ],
        }
        current = {
            "target": "example.test",
            "findings": [
                {"title": "Missing CSP", "type": "header", "asset": "example.test",
                 "severity": "HIGH", "description": "Old description"},
                {"title": "Stable issue", "asset": "example.test", "severity": "LOW"},
                {"title": "New issue", "asset": "example.test", "severity": "MEDIUM"},
            ],
        }
        result = compare_reports(baseline, current)
        self.assertEqual(result["summary"], {"added": 1, "resolved": 1, "changed": 1, "unchanged": 1})
        self.assertEqual(result["changed"][0]["changes"]["severity"]["after"], "HIGH")

    def test_rejects_different_targets(self):
        with self.assertRaises(ValueError):
            compare_reports({"target": "one.test"}, {"target": "two.test"})

    def test_does_not_copy_raw_evidence(self):
        old_secret = "private-evidence-payload-old"
        new_secret = "private-evidence-payload-new"
        result = compare_reports(
            {"target": "example.test", "findings": [{"title": "Issue", "evidence": {"secret": old_secret}}]},
            {"target": "example.test", "findings": [{"title": "Issue", "evidence": {"secret": new_secret}}]},
        )
        serialized = json.dumps(result)
        self.assertNotIn(old_secret, serialized)
        self.assertNotIn(new_secret, serialized)
        self.assertEqual(result["summary"]["unchanged"], 1)

    def test_writes_comparison_json(self):
        with tempfile.TemporaryDirectory() as folder:
            old = Path(folder) / "old.json"
            new = Path(folder) / "new.json"
            output = Path(folder) / "history" / "comparison.json"
            old.write_text(json.dumps({"target": "example.test", "findings": []}), encoding="utf-8")
            new.write_text(json.dumps({"target": "example.test", "findings": []}), encoding="utf-8")
            self.assertEqual(compare_report_files(old, new, output), str(output))
            self.assertTrue(output.is_file())


if __name__ == "__main__":
    unittest.main()
