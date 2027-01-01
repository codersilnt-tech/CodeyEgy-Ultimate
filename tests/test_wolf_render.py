import tempfile
import unittest
from pathlib import Path

from PIL import Image

from codyegy.wolf import render_wolf_mark


class WolfRenderTests(unittest.TestCase):
    def test_renders_branded_png_for_kivy(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "coder4silnt-wolf.png"
            returned = render_wolf_mark(target, size=256)
            self.assertEqual(returned, target)
            self.assertTrue(target.is_file())
            with Image.open(target) as rendered:
                self.assertEqual(rendered.format, "PNG")
                self.assertEqual(rendered.size, (256, 256))
                self.assertEqual(rendered.mode, "RGBA")
                colors = rendered.convert("RGB").getcolors(256 * 256)
                self.assertTrue(any(r > 180 and g < 100 and b < 150 for _, (r, g, b) in colors))


    def test_rejects_too_small_badge(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                render_wolf_mark(Path(folder) / "bad.png", size=64)


if __name__ == "__main__":
    unittest.main()
