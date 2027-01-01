import json
import tempfile
import unittest
from pathlib import Path

import codyegy
from codyegy.core import save_report


class PackageMetadataTests(unittest.TestCase):
    def test_package_version_matches_release(self):
        self.assertEqual(codyegy.__version__, "4.2.0")


class ReportStorageTests(unittest.TestCase):
    def test_report_is_saved_and_round_trips_as_json(self):
        payload = {
            "project": "CodyEgy",
            "version": "4.0.0",
            "type": "username",
            "query": "sample_user",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(save_report(payload, temp_dir))
            self.assertTrue(report_path.is_file())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), payload)

    def test_report_filenames_do_not_overwrite(self):
        payload = {"type": "test", "query": "same"}
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(save_report(payload, temp_dir))
            second = Path(save_report(payload, temp_dir))
            self.assertNotEqual(first.name, second.name)
            self.assertTrue(first.exists())
            self.assertTrue(second.exists())


if __name__ == "__main__":
    unittest.main()
