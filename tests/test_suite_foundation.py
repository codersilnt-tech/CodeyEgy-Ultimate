import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from codyegy.plugins import BasePlugin, PluginContext, PluginRegistry
from codyegy.reporting import to_sarif, export_html, export_sarif
from codyegy.rules import load_rules
from codyegy.async_engine import TokenBucket


class _DemoPlugin(BasePlugin):
    name = "demo"
    active = True

    async def run(self, context):
        return [{"title": context.hostname}]


class SuiteFoundationTests(unittest.TestCase):
    def test_plugin_registry_requires_authorization_and_runs_plugin(self):
        registry = PluginRegistry()
        registry.register(_DemoPlugin())
        with self.assertRaises(PermissionError):
            asyncio.run(registry.run(PluginContext("https://example.test", "example.test", False)))
        result = asyncio.run(registry.run(PluginContext("https://example.test", "example.test", True)))
        self.assertEqual(result["demo"]["findings"][0]["title"], "example.test")

    def test_token_bucket_throttles_on_429(self):
        async def scenario():
            bucket = TokenBucket(rate=2, capacity=2, min_rate=0.25)
            await bucket.throttle(429)
            return bucket.rate
        self.assertEqual(asyncio.run(scenario()), 1)

    def test_rules_load_from_json_compatible_yaml(self):
        rules = load_rules(Path(__file__).parents[1] / "rules" / "core.yaml")
        self.assertGreaterEqual(len(rules), 2)

    def test_sarif_and_html_exports(self):
        report = {"target": "example.test", "findings": [{
            "title": "Missing header", "severity": "MEDIUM", "type": "headers",
            "description": "CSP is absent", "recommendation": "Configure CSP",
            "evidence": {"header": "Content-Security-Policy"}
        }]}
        sarif = to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "warning")
        with tempfile.TemporaryDirectory() as folder:
            s = Path(export_sarif(report, Path(folder) / "out.sarif"))
            h = Path(export_html(report, Path(folder) / "out.html"))
            self.assertEqual(json.loads(s.read_text())["version"], "2.1.0")
            self.assertIn("CodyEgy Security Assessment", h.read_text())


if __name__ == "__main__":
    unittest.main()
