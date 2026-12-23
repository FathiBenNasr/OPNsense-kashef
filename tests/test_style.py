"""PHP lines at most 120 characters (0.12.1), counted in characters as phpcs does in `make style` on the build host:
accented letters made two lines of 0.12.0 too long there although a byte count saw only one."""
import glob
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "security", "kashef", "src")


class LineLength(unittest.TestCase):
    def test_php_lines(self):
        long = [f"{os.path.relpath(f, SRC)}:{i} ({len(line)})"
                for f in glob.glob(os.path.join(SRC, "**", "*.php"), recursive=True)
                for i, line in enumerate(open(f, encoding="utf-8").read().split("\n"), 1) if len(line) > 120]
        self.assertEqual(long, [])


if __name__ == "__main__":
    unittest.main()
