#!/usr/bin/env python3
"""Rootless contract tests for pinned lab tool versions.

The pins file must carry valid versions and SHA-256 digests. No workflow may
hardcode those versions or digests; a workflow that downloads static-curl or
iperf3 must read them from `tests/stress/pinned_versions.env`.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS_FILE = ROOT / "tests" / "stress" / "pinned_versions.env"
WORKFLOWS_DIR = ROOT / ".github" / "workflows"

REQUIRED_KEYS = (
    "CURL_VERSION",
    "CURL_SHA256",
    "IPERF3_VERSION",
    "IPERF3_SHA256",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LINE_RE = re.compile(r'^([A-Z0-9_]+)="([^"]+)"$')


def load_pins() -> dict[str, str]:
    raw_bytes = PINS_FILE.read_bytes()
    if b"\r" in raw_bytes:
        raise AssertionError(f"{PINS_FILE.name} must use LF line endings only")
    pins: dict[str, str] = {}
    for raw in raw_bytes.decode("utf-8").splitlines():
        if not raw or raw.startswith("#"):
            continue
        match = LINE_RE.match(raw)
        if not match:
            raise AssertionError(f"Malformed line in {PINS_FILE.name}: {raw!r}")
        key, value = match.groups()
        if key in pins:
            raise AssertionError(f"Duplicate key in {PINS_FILE.name}: {key}")
        pins[key] = value
    return pins


def strip_yaml_comments(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


class PinnedVersionsContractTest(unittest.TestCase):
    def test_pins_file_has_valid_versions_and_digests(self) -> None:
        pins = load_pins()
        self.assertEqual(
            set(pins),
            set(REQUIRED_KEYS),
            f"{PINS_FILE.name} keys must match REQUIRED_KEYS exactly",
        )
        for key in REQUIRED_KEYS:
            if key.endswith("_SHA256"):
                self.assertRegex(
                    pins[key],
                    HEX64_RE,
                    f"{key} must be a 64-char lowercase hex SHA-256",
                )
            else:
                self.assertTrue(pins[key].strip(), f"{key} must be non-empty")

    def test_no_workflow_hardcodes_pinned_versions_or_digests(self) -> None:
        pins = load_pins()
        digests = {k: v for k, v in pins.items() if k.endswith("_SHA256")}
        version_patterns = {
            k: re.compile(rf"(?<![\d.]){re.escape(v)}(?![\d.])")
            for k, v in pins.items()
            if k.endswith("_VERSION")
        }

        for path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            raw = path.read_text(encoding="utf-8")
            active = strip_yaml_comments(raw)
            with self.subTest(workflow=path.name):
                for key, digest in digests.items():
                    self.assertNotIn(
                        digest,
                        raw,
                        f"{path.name} hardcodes {key}; use tests/stress/pinned_versions.env",
                    )
                for key, pattern in version_patterns.items():
                    self.assertNotRegex(
                        active,
                        pattern,
                        f"{path.name} hardcodes {key} ({pins[key]}); use tests/stress/pinned_versions.env",
                    )


if __name__ == "__main__":
    unittest.main()
