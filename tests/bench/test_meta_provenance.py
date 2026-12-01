#!/usr/bin/env python3
"""Contract tests for the benchmark record's provenance check."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load():
    spec = importlib.util.spec_from_file_location(
        "bench_meta", ROOT / "bench" / "meta.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


meta = load()


def record(*, commit="abc123", arms=("beam",), beam_sha="deadbeef", load=1.0):
    return {
        "git": {"commit": commit},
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

    def test_missing_host_load_warns_but_passes(self):
        gaps, warnings = meta.provenance_gaps(record(load=None))
        self.assertEqual(gaps, [])
        self.assertEqual(len(warnings), 1)


if __name__ == "__main__":
    unittest.main()
