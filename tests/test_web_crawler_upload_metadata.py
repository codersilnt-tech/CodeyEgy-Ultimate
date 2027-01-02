import unittest

from codyegy.web_crawler import _InventoryParser


class WebCrawlerUploadMetadataTests(unittest.TestCase):
    def test_parser_records_file_upload_metadata(self):
        parser = _InventoryParser()
        parser.feed('<form method="post" enctype="multipart/form-data" action="/upload"><input type="file" name="doc" accept=".pdf" required multiple></form>')
        form = parser.forms[0]
        self.assertEqual(form["enctype"], "multipart/form-data")
        self.assertEqual(form["inputs"][0]["type"], "file")
        self.assertEqual(form["inputs"][0]["accept"], ".pdf")
        self.assertTrue(form["inputs"][0]["required"])
        self.assertTrue(form["inputs"][0]["multiple"])


if __name__ == "__main__":
    unittest.main()
