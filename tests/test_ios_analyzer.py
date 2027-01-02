import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from codyegy.ios_analyzer import analyze_ipa, _macho_review


class IOSAnalyzerTests(unittest.TestCase):
    def _ipa(self, folder, info=None, binary=b"not-a-macho"):
        path = Path(folder) / "sample.ipa"
        metadata = info or {
            "CFBundleIdentifier": "org.example.demo",
            "CFBundleName": "Demo",
            "CFBundleExecutable": "Demo",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "10",
            "MinimumOSVersion": "14.0",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}],
        }
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(metadata))
            archive.writestr("Payload/Demo.app/Demo", binary)
        return path

    def test_reads_metadata_and_flags_unsafe_ats_and_url_scheme(self):
        with tempfile.TemporaryDirectory() as folder:
            result = analyze_ipa(self._ipa(folder))
        self.assertEqual(result["target"], "org.example.demo")
        self.assertTrue(result["application"]["ats"]["allows_arbitrary_loads"])
        self.assertIn("demoapp", result["application"]["url_schemes"])
        titles = {item["title"] for item in result["findings"]}
        self.assertIn("App Transport Security arbitrary loads enabled", titles)
        self.assertIn("Custom URL schemes declared", titles)

    def test_recognizes_pie_flag_in_thin_macho_header(self):
        header = bytearray(32)
        header[:4] = b"\xcf\xfa\xed\xfe"
        header[24:28] = (0x200000).to_bytes(4, "little")
        self.assertTrue(_macho_review(bytes(header))["pie"])

    def test_rejects_invalid_archive_and_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.ipa"
            path.write_bytes(b"not zip")
            with self.assertRaisesRegex(ValueError, "valid IPA"):
                analyze_ipa(path)
        with self.assertRaises(FileNotFoundError):
            analyze_ipa("/definitely/missing/codyegy.ipa")

    def test_rejects_ambiguous_app_layout(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ambiguous.ipa"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Payload/A.app/Info.plist", plistlib.dumps({}))
                archive.writestr("Payload/B.app/Info.plist", plistlib.dumps({}))
            with self.assertRaisesRegex(ValueError, "exactly one"):
                analyze_ipa(path)


if __name__ == "__main__":
    unittest.main()
