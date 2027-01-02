import json

import pytest

from codyegy.web_crawler import _safe_url, _InventoryParser, crawl_web_target


def test_safe_url_keeps_exact_host_and_drops_query():
    assert _safe_url("https://example.com/a", "/b?token=secret#x", "example.com") == "https://example.com/b"
    assert _safe_url("https://example.com/a", "https://other.example/b", "example.com") is None
    assert _safe_url("https://example.com/a", "//other.example/b", "example.com") is None


def test_parser_inventories_forms_and_scripts():
    parser = _InventoryParser()
    parser.feed('<form method="post" action="/login"><input type="password" name="pw"></form><script src="/app.js"></script><a href="/about">About</a>')
    assert parser.links == ["/about"]
    assert parser.scripts == ["/app.js"]
    assert parser.forms[0]["has_password"] is True
    assert parser.forms[0]["method"] == "post"


def test_crawl_requires_explicit_authorization(tmp_path):
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["example.com"]}), encoding="utf-8")
    with pytest.raises(PermissionError):
        crawl_web_target("https://example.com", str(scope))


@pytest.mark.parametrize("kwargs", [
    {"max_pages": 0}, {"max_pages": 201}, {"max_depth": 9},
    {"timeout": 31}, {"max_bytes": 100}, {"delay": 6},
])
def test_crawl_rejects_unbounded_settings(tmp_path, kwargs):
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"allowed_hosts": ["example.com"]}), encoding="utf-8")
    with pytest.raises(ValueError):
        crawl_web_target("https://example.com", str(scope), authorized=True, **kwargs)
