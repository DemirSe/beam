#!/usr/bin/env python3
"""Rootless contract tests for pinned stock-client and lab tool versions.

Every workflow that downloads sing-box, Xray-core, or static-curl must read its
version and SHA-256 digest from `tests/stress/pinned_versions.env` rather than
hardcoding literals that can drift across workflows.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS_FILE = ROOT / "tests" / "stress" / "pinned_versions.env"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

REQUIRED_KEYS = (
    "SING_BOX_VERSION",
    "SING_BOX_SHA256",
    "SING_BOX_WIN_SHA256",
    "XRAY_VERSION",
    "XRAY_SHA256",
    "CURL_VERSION",
    "CURL_SHA256",
)

EXPECTED_WORKFLOWS = (
    "interop.yml",
    "pressure.yml",
    "soak.yml",
    "lab-hosted.yml",
    "windows-live-e2e.yml",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LINE_RE = re.compile(r'^([A-Z0-9_]+)="([^"]+)"$')


def load_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in PINS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = LINE_RE.match(line)
        if not match:
            raise AssertionError(f"Malformed line in {PINS_FILE.name}: {raw!r}")
        key, value = match.groups()
        if key in pins:
            raise AssertionError(f"Duplicate key in {PINS_FILE.name}: {key}")
        pins[key] = value
    return pins


class PinnedVersionsContractTest(unittest.TestCase):
    def test_pins_file_has_valid_versions_and_digests(self) -> None:
        pins = load_pins()
        for key in REQUIRED_KEYS:
            self.assertIn(key, pins, f"missing {key} in {PINS_FILE.name}")
            if key.endswith("_SHA256"):
                self.assertRegex(
                    pins[key],
                    HEX64_RE,
                    f"{key} must be a 64-char lowercase hex SHA-256",
                )
            else:
                self.assertTrue(pins[key].strip(), f"{key} must be non-empty")

    def test_workflows_source_pins_and_avoid_hardcoded_digests(self) -> None:
        pins = load_pins()
        digests = {
            k: v for k, v in pins.items() if k.endswith("_SHA256")
        }
        versions = {
            k: v for k, v in pins.items() if k.endswith("_VERSION")
        }

        for name in EXPECTED_WORKFLOWS:
            path = WORKFLOWS_DIR / name
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn(
                    "tests/stress/pinned_versions.env",
                    text,
                    f"{name} must load tests/stress/pinned_versions.env",
                )
                for key, digest in digests.items():
                    self.assertNotIn(
                        digest,
                        text,
                        f"{name} hardcodes {key} instead of reading pinned_versions.env",
                    )
                for key, version in versions.items():
                    self.assertNotIn(
                        f'"{version}"',
                        text,
                        f"{name} hardcodes {key} instead of reading pinned_versions.env",
                    )
                    self.assertNotIn(
                        f"'{version}'",
                        text,
                        f"{name} hardcodes {key} instead of reading pinned_versions.env",
                    )
                    self.assertNotIn(
                        f"v{version}/",
                        text,
                        f"{name} hardcodes {key} in download URL",
                    )

    def test_no_other_workflow_hardcodes_pinned_tool_digests(self) -> None:
        pins = load_pins()
        digests = {
            k: v for k, v in pins.items() if k.endswith("_SHA256")
        }
        for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            for key, digest in digests.items():
                self.assertNotIn(
                    digest,
                    text,
                    f"{path.name} hardcodes {key}; use tests/stress/pinned_versions.env",
                )


if __name__ == "__main__":
    unittest.main()
