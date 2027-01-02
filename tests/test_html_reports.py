import tempfile
import unittest
from pathlib import Path

from codyegy.intelligence import export_html_report


class HtmlReportTests(unittest.TestCase):
    def test_exports_escaped_standalone_html(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "report.json"
            source.write_text(
                '{"assessment_type":"<script>alert(1)</script>","summary":{"total":0},"findings":[]}',
                encoding="utf-8",
            )
            output = Path(export_html_report(source))
            html = output.read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("Executive summary", html)
            self.assertIn("Detailed findings", html)
            self.assertTrue(output.is_file())


if __name__ == "__main__":
    unittest.main()
