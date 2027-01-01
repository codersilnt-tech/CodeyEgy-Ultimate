import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

class BrandAssetTests(unittest.TestCase):
    def test_coder4silnt_wolf_svg_is_valid_and_branded(self):
        path = Path(__file__).resolve().parents[1] / "assets" / "coder4silnt-wolf.svg"
        root = ET.parse(path).getroot()
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("CODER4SILNT", path.read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()
