import unittest
from pathlib import Path

from letters.build import page

ROOT = Path(__file__).resolve().parents[1]


class LettersTests(unittest.TestCase):
    def test_page_is_current(self):
        self.assertEqual((ROOT / "letters/index.html").read_text(encoding="utf-8"), page())


if __name__ == "__main__":
    unittest.main()
