#!/usr/bin/env python3
"""Contract tests for the benchmark record's provenance check."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load():
    spec = importlib.util.spec_from_file_location(
        "bench_meta", ROOT / "bench" / "meta.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


meta = load()


def record(*, commit="abc123", arms=("beam",), beam_sha="deadbeef", load=1.0, baseline_commit=None):
    return {
        "git": {"commit": commit},
        "baseline_git": {"commit": baseline_commit},
        "arms": list(arms),
        "binaries": {"beam": {"sha256": beam_sha}},
        "host_load1_before": load,
        "host_load1_after": load,
    }


class ProvenanceGapsTest(unittest.TestCase):
    def test_complete_record_has_no_gaps(self):
        gaps, warnings = meta.provenance_gaps(record())
        self.assertEqual(gaps, [])
        self.assertEqual(warnings, [])

    def test_missing_commit_is_a_gap(self):
        gaps, _ = meta.provenance_gaps(record(commit=None))
        self.assertEqual(gaps, ["git.commit"])

    def test_missing_beam_hash_is_a_gap_once(self):
        gaps, _ = meta.provenance_gaps(record(arms=("beam", "stock"), beam_sha=None))
        self.assertEqual(gaps, ["binaries.beam.sha256"])

    def test_unrequested_binary_is_not_a_gap(self):
        gaps, _ = meta.provenance_gaps(record(arms=("beam",)))
        self.assertEqual(gaps, [])

    def test_control_arm_without_a_hash_warns(self):
        gaps, warnings = meta.provenance_gaps(record(arms=("baseline", "beam")))
        self.assertEqual(gaps, [])
        self.assertTrue(any("baseline" in w for w in warnings))

    def test_baseline_commit_is_recorded_for_the_baseline_arm(self):
        _, warnings = meta.provenance_gaps(record(arms=("baseline", "beam")))
        self.assertTrue(any("baseline git commit" in w for w in warnings), warnings)
        _, warnings = meta.provenance_gaps(record(arms=("baseline", "beam"), baseline_commit="b" * 40))
        self.assertFalse(any("baseline git commit" in w for w in warnings), warnings)

    def test_missing_host_load_warns_but_passes(self):
        gaps, warnings = meta.provenance_gaps(record(load=None))
        self.assertEqual(gaps, [])
        self.assertEqual(len(warnings), 1)


class MainWiringTest(unittest.TestCase):
    def test_main_records_baseline_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            beam_bin = root / "beam"
            beam_bin.write_bytes(b"fake-beam")
            out = root / "meta.json"
            baseline = "b" * 40
            argv = [
                "meta.py", "--out", str(out), "--run-id", "t",
                "--started-at", "2026-01-01T00:00:00Z", "--finished-at", "2026-01-01T00:01:00Z",
                "--arms", "baseline,beam", "--reps", "5", "--duration", "10",
                "--server-cpu", "1", "--client-cpu", "2", "--target-cpu", "3", "--driver-cpu", "4",
                "--rtt-ms", "250", "--beam-bin", str(beam_bin),
                "--baseline-commit", baseline,
                "--host-load-before", "0.1", "--host-load-after", "0.2",
            ]
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(meta.main(), 0)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(payload["baseline_git"]["commit"], baseline)
            self.assertEqual(payload["arms"], ["baseline", "beam"])


if __name__ == "__main__":
    unittest.main()
