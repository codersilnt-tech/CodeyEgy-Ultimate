import unittest

from codyegy.egyptian_plate import normalize_plate, validate_egyptian_plate


class EgyptianPlateTests(unittest.TestCase):
    def test_normalizes_arabic_digits_and_separators(self):
        self.assertEqual(normalize_plate(" ١٢٣ - س د ر "), "123سدر")

    def test_common_cairo_shape(self):
        result = validate_egyptian_plate("123 أ ب ج")
        self.assertTrue(result["valid_format"])
        self.assertEqual(result["format_class"], "common_cairo_shape")
        self.assertEqual(result["lookup_status"], "not_configured")

    def test_common_giza_shape(self):
        result = validate_egyptian_plate("١٢٣٤ ج ب")
        self.assertTrue(result["valid_format"])
        self.assertEqual(result["format_class"], "common_giza_shape")

    def test_rejects_unsupported_characters(self):
        result = validate_egyptian_plate("123ABC@")
        self.assertFalse(result["valid_format"])
        self.assertEqual(result["status"], "invalid_characters")

    def test_does_not_claim_registry_or_owner_lookup(self):
        result = validate_egyptian_plate("123سدر")
        self.assertEqual(result["lookup_status"], "not_configured")
        self.assertIn("No owner identity", result["privacy"])


if __name__ == "__main__":
    unittest.main()
