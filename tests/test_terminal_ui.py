import unittest
from unittest.mock import patch
from codyegy.terminal_ui import WOLF

class TerminalBrandTests(unittest.TestCase):
    def test_wolf_banner_exists(self):
        self.assertIn("/\\_/", WOLF)
        self.assertIn("o o", WOLF)

if __name__ == "__main__":
    unittest.main()
