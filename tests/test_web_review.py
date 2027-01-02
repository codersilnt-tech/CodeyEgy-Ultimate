import unittest

from codyegy.web_review import review_web_inventory


class WebReviewTests(unittest.TestCase):
    def test_reviews_login_post_and_upload_surfaces(self):
        crawl = {
            "target": "https://example.test/",
            "scope": {"active_host": "example.test", "allowed_hosts": ["example.test"]},
            "forms": [
                {"page": "https://example.test/login", "method": "post",
                 "has_password_field": True, "has_csrf_named_field": False,
                 "inputs": [{"name": "password", "type": "password"}], "action": "/login"},
                {"page": "https://example.test/upload", "method": "post",
                 "has_password_field": False, "has_csrf_named_field": True,
                 "inputs": [{"name": "document", "type": "file"}], "action": "/upload"},
            ],
        }
        result = review_web_inventory(crawl)
        categories = {item["category"] for item in result["findings"]}
        self.assertIn("authentication_review", categories)
        self.assertIn("csrf_review", categories)
        self.assertIn("file_upload_review", categories)
        self.assertEqual(result["coverage"]["upload_forms"], 1)
        self.assertTrue(all(item["status"] == "not_run" for item in result["test_plan"]))

    def test_flags_password_form_over_http(self):
        crawl = {
            "target": "http://example.test/",
            "scope": {"active_host": "example.test"},
            "forms": [{"page": "http://example.test/login", "method": "post",
                       "has_password_field": True, "has_csrf_named_field": True,
                       "inputs": []}],
        }
        result = review_web_inventory(crawl)
        self.assertEqual(result["findings"][0]["severity"], "HIGH")
        self.assertEqual(result["findings"][0]["status"], "confirmed")

    def test_flags_hidden_financial_fields_personal_data_and_duplicate_parameters(self):
        crawl = {
            "target": "https://example.test/transfer",
            "scope": {"active_host": "example.test"},
            "forms": [{
                "page": "https://example.test/transfer",
                "method": "post",
                "has_password_field": False,
                "has_csrf_named_field": True,
                "inputs": [
                    {"name": "MoneyTransferForm[commission]", "type": "hidden"},
                    {"name": "MoneyTransferForm[commission]", "type": "hidden"},
                    {"name": "MoneyTransferForm[send_amount]", "type": "hidden"},
                    {"name": "PersonalDataForm[passport]", "type": "text"},
                    {"name": "PersonalDataForm[email]", "type": "text"},
                ],
            }],
        }
        result = review_web_inventory(crawl)
        categories = {item["category"] for item in result["findings"]}
        self.assertIn("business_logic_review", categories)
        self.assertIn("personal_data_review", categories)
        self.assertIn("form_parameter_review", categories)
        self.assertEqual(result["coverage"]["business_logic_forms"], 1)
        self.assertEqual(result["coverage"]["personal_data_forms"], 1)
        self.assertEqual(result["coverage"]["duplicate_parameter_forms"], 1)
        finding = next(item for item in result["findings"]
                       if item["category"] == "business_logic_review")
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["status"], "needs_review")

    def test_rejects_mismatched_api_host(self):
        crawl = {"target": "https://example.test/", "scope": {"active_host": "example.test"}, "forms": []}
        with self.assertRaisesRegex(ValueError, "same hostname"):
            review_web_inventory(crawl, {"origin": "https://other.test", "descriptions": []})

    def test_api_without_declared_security_is_review_not_confirmed(self):
        crawl = {"target": "https://example.test/", "scope": {"active_host": "example.test"}, "forms": []}
        api = {"origin": "https://example.test", "descriptions": [
            {"api_path_count": 3, "security_scheme_names": [], "operation_count": 4,
             "operations_without_declared_security": 2}
        ]}
        result = review_web_inventory(crawl, api)
        finding = next(item for item in result["findings"] if item["category"] == "api_authentication_review")
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["status"], "needs_review")
        self.assertEqual(result["coverage"]["api"]["operations_without_declared_security"], 2)

    def test_accepts_api_inventory_wrapped_by_advanced_report(self):
        crawl = {"target": "https://example.test/", "scope": {"active_host": "example.test"}, "forms": []}
        advanced = {"api_inventory": {"origin": "https://example.test", "descriptions": [
            {"api_path_count": 1, "operation_count": 1, "operations_without_declared_security": 1,
             "security_scheme_names": []}
        ]}}
        result = review_web_inventory(crawl, advanced)
        self.assertEqual(result["coverage"]["api"]["operations"], 1)


if __name__ == "__main__":
    unittest.main()
