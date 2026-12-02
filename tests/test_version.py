"""One plugin version everywhere: Makefile PLUGIN_VERSION, the model constant shown on the page, the backend script."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B = os.path.join(ROOT, "security", "kashef")


def grab(path, pattern):
    with open(os.path.join(B, path), encoding="utf-8") as fh:
        return re.search(pattern, fh.read()).group(1)


class Version(unittest.TestCase):
    def test_same_version_everywhere(self):
        mk = grab("Makefile", r"PLUGIN_VERSION=\s+(\S+)")
        php = grab("src/opnsense/mvc/app/models/OPNsense/Kashef/Kashef.php", r"const VERSION = '([^']+)'")
        py = grab("src/opnsense/scripts/OPNsense/Kashef/kashef.py", r'(?m)^VERSION = "([^"]+)"')
        self.assertEqual((mk, php), (py, py))
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            self.assertIn(f"## [{mk}]", fh.read())


if __name__ == "__main__":
    unittest.main()
