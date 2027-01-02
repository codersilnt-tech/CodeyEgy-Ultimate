import sys
import tempfile
import types
import unittest
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch
import hashlib

from codyegy.apk_analyzer import analyze_apk

ANDROID = "{http://schemas.android.com/apk/res/android}"


class FakeAPK:
    def __init__(self, path, skip_analysis=True):
        self.path = path

    def get_android_manifest_xml(self):
        root = ET.Element("manifest", {"package": "org.example.demo"})
        ET.SubElement(root, "uses-permission", {ANDROID + "name": "android.permission.INTERNET"})
        app = ET.SubElement(root, "application", {
            ANDROID + "debuggable": "true",
            ANDROID + "allowBackup": "true",
            ANDROID + "usesCleartextTraffic": "true",
        })
        activity = ET.SubElement(app, "activity", {
            ANDROID + "name": ".MainActivity",
            ANDROID + "exported": "true",
        })
        ET.SubElement(activity, "intent-filter")
        return root

    def get_package(self): return "org.example.demo"
    def get_android_version_name(self): return "1.2"
    def get_android_version_code(self): return "12"
    def get_min_sdk_version(self): return "23"
    def get_target_sdk_version(self): return "27"
    def get_permissions(self): return ["android.permission.INTERNET"]
    def get_certificates(self): return []


class APKAnalyzerTests(unittest.TestCase):
    def _apk(self, folder):
        path = Path(folder) / "sample.apk"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"binary fixture")
            archive.writestr("classes.dex", b"fixture")
        return path

    def test_reports_manifest_flags_permissions_and_exported_components(self):
        fake = types.ModuleType("androguard.core.apk")
        fake.APK = FakeAPK
        with tempfile.TemporaryDirectory() as folder:
            path = self._apk(folder)
            expected_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            with patch.dict(sys.modules, {"androguard.core.apk": fake}):
                result = analyze_apk(path)
        self.assertEqual(result["application"]["package"], "org.example.demo")
        self.assertEqual(result["permissions"], ["android.permission.INTERNET"])
        self.assertEqual(result["summary"]["components"], 1)
        titles = {item["title"] for item in result["findings"]}
        self.assertIn("Application is debuggable", titles)
        self.assertIn("Cleartext traffic is enabled", titles)
        self.assertIn("Exported activity without an explicit permission", titles)
        self.assertEqual(result["file"]["sha256"], expected_hash)

    def test_rejects_non_apk_input_before_parser_import(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "not.apk"
            path.write_bytes(b"not a zip")
            with self.assertRaisesRegex(ValueError, "valid APK"):
                analyze_apk(path)

    def test_missing_file_is_reported(self):
        with self.assertRaises(FileNotFoundError):
            analyze_apk("/definitely/missing/codyegy.apk")


if __name__ == "__main__":
    unittest.main()
