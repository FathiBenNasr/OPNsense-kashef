#!/usr/bin/env python3
"""Writes .github/README.md, the page GitHub shows first (it takes precedence over the root README.md): the English
README with its relative links made absolute. The root README.md stays in French (house documentation standard).
Run after any change to README.en.md; tests/test_github_readme.py fails while they differ."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://github.com/FathiBenNasr/OPNsense-kashef/blob/main/"
NOTE = "<!-- Generated from README.en.md by tools/github_readme.py: edit README.en.md, then run the tool. -->\n"


def render():
    with open(os.path.join(ROOT, "README.en.md"), encoding="utf-8") as fh:
        text = fh.read()
    text = re.sub(r"\]\((?!https?://|#|mailto:)([^)\s]+)\)", lambda m: f"]({BASE}{m.group(1)})", text)
    return NOTE + text


if __name__ == "__main__":
    with open(os.path.join(ROOT, ".github", "README.md"), "w", encoding="utf-8") as fh:
        fh.write(render())
