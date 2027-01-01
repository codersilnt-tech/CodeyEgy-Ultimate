import unittest
from codyegy.terminal_ui import WOLF

class TerminalBrandTests(unittest.TestCase):
    def test_wolf_banner_has_distinctive_features(self):
        self.assertIn("o o", WOLF)
        self.assertIn("^", WOLF)
        self.assertIn("/_", WOLF)

if __name__ == "__main__":
    unittest.main()
