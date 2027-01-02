import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path

from codyegy.web_crawler import _safe_url, _extract_api_paths, _InventoryParser, crawl_web_target


class WebCrawlerTests(unittest.TestCase):
    def test_safe_url_keeps_exact_host_and_drops_query(self):
        self.assertEqual(_safe_url("https://example.com/a", "/b?token=secret#x", "example.com"),
                         "https://example.com/b")
        self.assertIsNone(_safe_url("https://example.com/a", "https://other.example/b", "example.com"))
        self.assertIsNone(_safe_url("https://example.com/a", "//other.example/b", "example.com"))

    def test_extract_api_paths_from_javascript_without_cross_host_routes(self):
        script = """
        fetch('/api/v1/profile');
        axios.get('/graphql');
        fetch('https://evil.example/collect');
        const route = "/api/v2/items";
        """
        found = _extract_api_paths(script, "https://example.com/assets/app.js", "example.com")
        self.assertIn("https://example.com/api/v1/profile", found)
        self.assertIn("https://example.com/graphql", found)
        self.assertIn("https://example.com/api/v2/items", found)
        self.assertFalse(any("evil.example" in item for item in found))

    def test_parser_inventories_forms_and_scripts(self):
        parser = _InventoryParser()
        parser.feed('<form method="post" action="/login"><input type="password" name="pw"></form><script src="/app.js"></script><a href="/about">About</a>')
        self.assertEqual(parser.links, ["/about"])
        self.assertEqual(parser.scripts, ["/app.js"])
        self.assertTrue(parser.forms[0]["has_password"])
        self.assertEqual(parser.forms[0]["method"], "post")

    def test_parser_records_file_upload_metadata(self):
        parser = _InventoryParser()
        parser.feed('<form method="post" enctype="multipart/form-data" action="/upload"><input type="file" name="doc" accept=".pdf" required multiple></form>')
        form = parser.forms[0]
        self.assertEqual(form["enctype"], "multipart/form-data")
        self.assertEqual(form["inputs"][0]["type"], "file")
        self.assertEqual(form["inputs"][0]["accept"], ".pdf")
        self.assertTrue(form["inputs"][0]["required"])
        self.assertTrue(form["inputs"][0]["multiple"])

    def test_crawl_requires_explicit_authorization(self):
        with TemporaryDirectory() as directory:
            scope = Path(directory) / "scope.json"
            scope.write_text(json.dumps({"allowed_hosts": ["example.com"]}), encoding="utf-8")
            with self.assertRaises(PermissionError):
                crawl_web_target("https://example.com", str(scope))

    def test_crawl_rejects_unbounded_settings(self):
        with TemporaryDirectory() as directory:
            scope = Path(directory) / "scope.json"
            scope.write_text(json.dumps({"allowed_hosts": ["example.com"]}), encoding="utf-8")
            cases = ({"max_pages": 0}, {"max_pages": 201}, {"max_depth": 9},
                     {"timeout": 31}, {"max_bytes": 100}, {"delay": 6})
            for kwargs in cases:
                with self.subTest(kwargs=kwargs):
                    with self.assertRaises(ValueError):
                        crawl_web_target("https://example.com", str(scope),
                                         authorized=True, **kwargs)


if __name__ == "__main__":
    unittest.main()
