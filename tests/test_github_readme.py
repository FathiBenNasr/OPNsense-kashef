"""GitHub shows .github/README.md (English) before the root README.md (French): it must be README.en.md as is."""
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("github_readme", os.path.join(ROOT, "tools", "github_readme.py"))
gr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gr)


class GithubReadme(unittest.TestCase):
    def test_in_sync_with_readme_en(self):
        with open(os.path.join(ROOT, ".github", "README.md"), encoding="utf-8") as fh:
            self.assertEqual(gr.render(), fh.read(), "run tools/github_readme.py")

    def test_links_absolute(self):
        text = gr.render()
        self.assertIn("](https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/docs/GUIDE.en.md)", text)
        self.assertNotIn("](docs/", text)
        self.assertIn("](https://kashef.convergent.tn)", text)


if __name__ == "__main__":
    unittest.main()
