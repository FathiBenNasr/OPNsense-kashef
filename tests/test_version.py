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


class Package(unittest.TestCase):
    def test_configd_scripts_executable_in_git(self):
        """make package copies the mode Git records: a script configd runs must be 100755 there, or every action of
        the plugin fails with "Execute error" (0.4.2)."""
        import subprocess
        try:
            out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "security/kashef/src/opnsense/scripts"],
                                 capture_output=True, text=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("not a Git checkout")
        scripts = [line.split() for line in out.splitlines() if line.endswith(".py")]
        self.assertTrue(scripts)
        for mode, _, _, path in scripts:
            self.assertEqual("100755", mode, path)


if __name__ == "__main__":
    unittest.main()
