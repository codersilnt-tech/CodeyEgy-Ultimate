import sys
import unittest
from unittest.mock import patch

from codyegy.intelligence import _domain_dns_posture


class DomainDnsPostureTests(unittest.TestCase):
    def test_missing_optional_dependency_is_reported(self):
        with patch.dict(sys.modules, {"dns": None, "dns.resolver": None}):
            result = _domain_dns_posture("example.test")
        self.assertEqual(result["status"], "optional_dependency_missing")
        self.assertIn("codyegy[osint]", result["install"])


if __name__ == "__main__":
    unittest.main()
