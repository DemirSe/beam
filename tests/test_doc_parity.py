#!/usr/bin/env python3
"""Rootless parity tests for docs, fuzz targets, client drop counters, and CLI scripts."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None

ROOT = Path(__file__).resolve().parents[1]

FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*)$")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
INLINE_CODE_RE = re.compile(r"`[^`]*`")


def iter_non_fenced_lines(text: str):
    """Yield (lineno, line) outside fenced code blocks."""
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        if fence_char:
            close_re = re.compile(rf"^\s{{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$")
            if close_re.match(line):
                fence_char = ""
                fence_len = 0
            continue
        match = FENCE_OPEN_RE.match(line)
        if match:
            fence = match.group(1)
            fence_char = fence[0]
            fence_len = len(fence)
            continue
        yield lineno, line


def github_heading_slug(raw_heading: str) -> str:
    """Convert a Markdown ATX heading to its GitHub-flavored anchor slug."""
    heading = re.sub(r"\s+#+\s*$", "", raw_heading).strip()
    heading = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", heading)
    heading = heading.replace("`", "")
    heading = re.sub(r"<[^>]+>", "", heading)
    heading = heading.lower()
    heading = re.sub(r"[^\w\s-]", "", heading)
    return heading.replace(" ", "-")


def extract_heading_anchors(md_path: Path) -> set[str]:
    """Return the set of GitHub-flavored heading anchors for a Markdown file."""
    anchors: set[str] = set()
    for _, line in iter_non_fenced_lines(md_path.read_text(encoding="utf-8")):
        match = HEADING_RE.match(line)
        if not match:
            continue
        slug = github_heading_slug(match.group(1))
        if not slug:
            continue
        if slug not in anchors:
            anchors.add(slug)
        else:
            suffix = 1
            while f"{slug}-{suffix}" in anchors:
                suffix += 1
            anchors.add(f"{slug}-{suffix}")
    return anchors


def parse_fuzz_cargo_targets(cargo_toml: Path) -> list[str]:
    """Parse [[bin]] target names from fuzz/Cargo.toml."""
    raw = cargo_toml.read_bytes()
    if tomllib is not None:
        data = tomllib.loads(raw.decode("utf-8"))
        return [entry["name"] for entry in data.get("bin", []) if "name" in entry]
    names: list[str] = []
    in_bin = False
    for line in raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_bin = stripped == "[[bin]]"
            continue
        if in_bin:
            match = re.match(r'^name\s*=\s*"([^"]+)"', stripped)
            if match:
                names.append(match.group(1))
    return names


def parse_drop_status_keys(stats_rs: Path) -> list[str]:
    """Extract the compact key names emitted by DropSnapshot::as_status_value."""
    text = stats_rs.read_text(encoding="utf-8")
    fn_match = re.search(
        r"pub\s+fn\s+as_status_value\s*\([^)]*\)\s*->\s*String\s*\{(?P<body>.*?)\n\s*\}",
        text,
        re.DOTALL,
    )
    if not fn_match:
        raise AssertionError(
            f"could not locate DropSnapshot::as_status_value in {stats_rs.relative_to(ROOT)}"
        )
    body = fn_match.group("body")
    fmt_match = re.search(r'format!\s*\(\s*"([^"]+)"', body, re.DOTALL)
    if not fmt_match:
        raise AssertionError(
            f"could not locate format! template in DropSnapshot::as_status_value ({stats_rs.relative_to(ROOT)})"
        )
    return re.findall(r"([a-z0-9_]+):\{\}", fmt_match.group(1))


class DocParityTests(unittest.TestCase):
    maxDiff = None

    def test_markdown_internal_anchors(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "*.md"],
            cwd=ROOT,
            text=True,
        ).splitlines()
        md_files = [
            ROOT / rel
            for rel in tracked
            if "_local" not in Path(rel).parts
        ]
        self.assertTrue(md_files, "expected at least one tracked markdown file")

        anchor_cache: dict[Path, set[str]] = {}
        broken: list[str] = []

        for md_file in md_files:
            rel_src = md_file.relative_to(ROOT)
            for lineno, line in iter_non_fenced_lines(md_file.read_text(encoding="utf-8")):
                scrubbed = INLINE_CODE_RE.sub("", line)
                for match in MD_LINK_RE.finditer(scrubbed):
                    raw_target = match.group(1).strip()
                    if not raw_target:
                        continue
                    target = raw_target.split()[0].strip("<>")
                    if "#" not in target:
                        continue
                    if "://" in target or target.startswith("mailto:"):
                        continue

                    path_part, anchor = target.split("#", 1)
                    if not anchor:
                        continue

                    if path_part == "":
                        target_file = md_file.resolve()
                    else:
                        target_file = (md_file.parent / path_part).resolve()
                        if target_file.suffix.lower() != ".md":
                            continue

                    if not target_file.is_file():
                        broken.append(
                            f"{rel_src}:{lineno}: missing target file for link ({target})"
                        )
                        continue

                    if target_file not in anchor_cache:
                        anchor_cache[target_file] = extract_heading_anchors(target_file)

                    if anchor not in anchor_cache[target_file]:
                        rel_dst = target_file.relative_to(ROOT)
                        broken.append(
                            f"{rel_src}:{lineno}: anchor #{anchor} not found in {rel_dst}"
                        )

        self.assertEqual(
            [],
            broken,
            "Broken internal markdown anchors:\n" + "\n".join(broken),
        )

    def test_fuzz_targets_parity(self) -> None:
        cargo_targets = parse_fuzz_cargo_targets(ROOT / "fuzz" / "Cargo.toml")
        self.assertTrue(cargo_targets, "no [[bin]] targets parsed from fuzz/Cargo.toml")
        self.assertEqual(
            len(cargo_targets),
            len(set(cargo_targets)),
            "duplicate [[bin]] targets in fuzz/Cargo.toml",
        )
        expected = set(cargo_targets)

        readme_text = (ROOT / "fuzz" / "README.md").read_text(encoding="utf-8")
        readme_targets = re.findall(r"^- `([a-z0-9_]+)`\s*$", readme_text, re.MULTILINE)
        self.assertEqual(
            len(readme_targets),
            len(set(readme_targets)),
            "duplicate targets in fuzz/README.md",
        )
        self.assertEqual(
            expected,
            set(readme_targets),
            "fuzz/README.md bullet list must match fuzz/Cargo.toml [[bin]] targets",
        )

        smoke_text = (ROOT / "scripts" / "fuzz-smoke.sh").read_text(encoding="utf-8")
        smoke_match = re.search(
            r'^TARGETS="\$\{BEAM_FUZZ_TARGETS:-([^}]+)\}"',
            smoke_text,
            re.MULTILINE,
        )
        self.assertIsNotNone(
            smoke_match,
            "could not parse TARGETS default from scripts/fuzz-smoke.sh",
        )
        smoke_targets = smoke_match.group(1).split()
        self.assertEqual(
            len(smoke_targets),
            len(set(smoke_targets)),
            "duplicate targets in scripts/fuzz-smoke.sh TARGETS",
        )
        self.assertEqual(
            expected,
            set(smoke_targets),
            "scripts/fuzz-smoke.sh TARGETS default must match fuzz/Cargo.toml [[bin]] targets",
        )

        workflow_lines = [
            line
            for line in (ROOT / ".github" / "workflows" / "fuzz.yml")
            .read_text(encoding="utf-8")
            .splitlines()
            if not line.lstrip().startswith("#")
        ]
        workflow_targets = re.findall(
            r"\bcargo\s+(?:\+nightly\s+)?fuzz\s+run\s+([a-z0-9_]+)\b",
            "\n".join(workflow_lines),
        )
        self.assertEqual(
            len(workflow_targets),
            len(set(workflow_targets)),
            "duplicate cargo fuzz run targets in .github/workflows/fuzz.yml",
        )
        self.assertEqual(
            expected,
            set(workflow_targets),
            ".github/workflows/fuzz.yml must run the exact fuzz/Cargo.toml [[bin]] targets",
        )

    def test_client_doc_drop_keys(self) -> None:
        drop_keys = parse_drop_status_keys(ROOT / "crates" / "beam-tun" / "src" / "stats.rs")
        self.assertTrue(
            drop_keys,
            "no drop keys parsed from DropSnapshot::as_status_value",
        )
        client_doc = (ROOT / "docs" / "CLIENT.md").read_text(encoding="utf-8")
        missing = [
            key
            for key in drop_keys
            if f"`{key}`" not in client_doc
        ]
        self.assertEqual(
            [],
            missing,
            f"docs/CLIENT.md is missing DropSnapshot::as_status_value keys: {missing}",
        )

    def test_fleet_script_cli(self) -> None:
        script = ROOT / "scripts" / "fleet.sh"
        self.assertTrue(script.is_file(), "missing scripts/fleet.sh")

        syntax = subprocess.run(
            ["bash", "-n", str(script)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            0,
            syntax.returncode,
            f"bash -n scripts/fleet.sh failed:\n{syntax.stderr}",
        )

        help_run = subprocess.run(
            ["bash", str(script), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            0,
            help_run.returncode,
            f"bash scripts/fleet.sh --help failed:\n{help_run.stderr}",
        )
        usage = (help_run.stdout + help_run.stderr).strip()
        self.assertTrue(usage, "scripts/fleet.sh --help produced empty usage output")


if __name__ == "__main__":
    unittest.main()
