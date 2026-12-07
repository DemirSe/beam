#!/usr/bin/env python3
"""Rootless contract tests for pinned stock-client and lab tool versions.

Every workflow that downloads sing-box, Xray-core, static-curl, or iperf3 must
read its version and SHA-256 digest from `tests/stress/pinned_versions.env`
rather than hardcoding literals that can drift across workflows.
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
    "IPERF3_VERSION",
    "IPERF3_SHA256",
)

# Per-workflow required and forbidden pin variables to catch both unused pins
# and accidental Linux/Windows digest swaps.
WORKFLOW_EXPECTATIONS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "interop.yml": (
        ("SING_BOX_VERSION", "SING_BOX_SHA256", "XRAY_VERSION", "XRAY_SHA256"),
        ("SING_BOX_WIN_SHA256",),
    ),
    "pressure.yml": (
        ("SING_BOX_VERSION", "SING_BOX_SHA256"),
        ("SING_BOX_WIN_SHA256",),
    ),
    "soak.yml": (
        ("SING_BOX_VERSION", "SING_BOX_SHA256"),
        ("SING_BOX_WIN_SHA256",),
    ),
    "lab-hosted.yml": (
        (
            "SING_BOX_VERSION",
            "SING_BOX_SHA256",
            "XRAY_VERSION",
            "XRAY_SHA256",
            "CURL_VERSION",
            "CURL_SHA256",
            "IPERF3_VERSION",
            "IPERF3_SHA256",
        ),
        ("SING_BOX_WIN_SHA256",),
    ),
    "windows-live-e2e.yml": (
        ("SING_BOX_VERSION", "SING_BOX_WIN_SHA256"),
        ("SING_BOX_SHA256",),
    ),
}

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

    def test_expected_workflows_load_and_consume_the_right_pins(self) -> None:
        for name, (required_vars, forbidden_vars) in WORKFLOW_EXPECTATIONS.items():
            text = strip_yaml_comments(
                (WORKFLOWS_DIR / name).read_text(encoding="utf-8")
            )
            with self.subTest(workflow=name):
                self.assertIn(
                    "tests/stress/pinned_versions.env",
                    text,
                    f"{name} must load tests/stress/pinned_versions.env",
                )
                for var in required_vars:
                    self.assertIn(
                        var,
                        text,
                        f"{name} must consume {var} from pinned_versions.env",
                    )
                for var in forbidden_vars:
                    self.assertNotIn(
                        var,
                        text,
                        f"{name} must not reference {var} (wrong platform digest)",
                    )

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
