#!/usr/bin/env python3
"""The README names the local gate instead of keeping a second suite list."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


class ReadmeGateTests(unittest.TestCase):
    maxDiff = None

    def test_readme_names_make_test_scripts(self):
        self.assertTrue(
            "`make test-scripts`" in README,
            "README must name `make test-scripts` as the rootless suite command",
        )

    def test_readme_does_not_repeat_suite_invocations(self):
        repeated = re.findall(r"^(?:python3|bash) tests/\S+", README, re.MULTILINE)
        self.assertEqual(
            [],
            repeated,
            "README repeats the Makefile suite list; name the target instead",
        )


if __name__ == "__main__":
    unittest.main()
