"""PHP lines at most 120 characters (0.12.1), counted both in characters and in bytes: `make style` on the build host
flagged lines of 0.12.0 by characters and lines of 0.13.1 by bytes (accented letters), so neither count alone is enough."""
import glob
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "security", "kashef", "src")


class LineLength(unittest.TestCase):
    def test_php_lines(self):
        long = [f"{os.path.relpath(f, SRC)}:{i} ({len(line)}, {len(line.encode())} bytes)"
                for f in glob.glob(os.path.join(SRC, "**", "*.php"), recursive=True)
                for i, line in enumerate(open(f, encoding="utf-8").read().split("\n"), 1) if max(len(line), len(line.encode())) > 120]
        self.assertEqual(long, [])


if __name__ == "__main__":
    unittest.main()
