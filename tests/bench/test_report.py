#!/usr/bin/env python3
"""Contract tests for the benchmark report and metadata parsers.

Fixtures are generated in a temporary directory: no network, no namespaces,
no keys. Every test pins one decision that the hosted lab depends on.
"""

import argparse
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


report = _load("bench_report", ROOT / "bench" / "report.py")
meta = _load("bench_meta", ROOT / "bench" / "meta.py")
measure = _load("bench_measure", ROOT / "bench" / "measure.py")

sys.path.insert(0, str(ROOT / "bench"))
import preprod
sys.path.pop(0)

SCENARIOS = (
    "tcp-dl-1",
    "tcp-dl-4",
    "tcp-ul-1",
    "tcp-ul-4",
    "https-bulk",
    "udp-echo",
    "dns-a",
    "h3-latency",
)


def _result(scenario, arm, rep, *, busy=30.0, throughput=1.2e9):
    return {
        "schema": "beam-bench-run/1",
        "scenario": scenario,
        "arm": arm,
        "rep": rep,
        "status": "ok",
        "reason": None,
        "metrics": {
            "throughput_bps": throughput,
            "mib_per_s": 120.0,
            "pps": 90000.0,
            "mbps": 900.0,
            "loss_pct": 0.0,
            "rtt_samples_us": [250000.0, 251000.0],
            "latency_samples_us": [250000.0, 251000.0],
        },
        "cpu": {
            "server_s": 1.0,
            "client_s": 0.5,
            "target_s": 0.2,
            "server_core_busy_pct": 40.0,
            "client_core_busy_pct": busy,
            "target_core_busy_pct": busy,
            "driver_core_busy_pct": busy,
            "server_s_per_gib": 0.5,
            "client_s_per_gib": 0.2,
            "server_cpu_max": "50000 100000",
            "server_memory_max": "1073741824",
            "server_memory_peak": "33554432",
        },
        "mem": {
            "rss_after_warmup_kib": 9000,
            "rss_kib": 9500,
            "fds": 30,
            "threads": 4,
        },
    }


def _qdisc(rtt_ms, loss_pct, drops=0):
    entry = {
        "source": "json",
        "kind": "netem",
        "final": True,
        "delay_ms": rtt_ms / 2 if rtt_ms else None,
        "loss_pct": loss_pct if loss_pct else None,
        "drops": drops,
        "overlimits": 0,
        "qlen": 0,
        "backlog": 0,
    }
    return {"client": dict(entry), "server": dict(entry)}


def _meta(reps, **overrides):
    data = {
        "schema": "beam-bench-meta/1",
        "run_id": "fixture",
        "reps": reps,
        "duration_s": 5,
        "rtt_ms": 250,
        "loss_pct": 0.0,
        "bench_max_load": 4.0,
        "arms": ["stock", "beam"],
        "cpu_roles": {
            "server": 0,
            "client": 1,
            "client_cores": [1],
            "target": 2,
            "driver": 1,
        },
        "host": {"logical_cpus": 4, "model": "test"},
        "git": {"commit": "0" * 40, "dirty": False},
        "binaries": {},
        "versions": {},
        "h3": {"available": True, "blocked_reason": None},
        "warnings": [],
        "host_load1_before": 0.05,
        "host_load1_after": 0.05,
        "qdisc": _qdisc(250, 0.0),
    }
    data.update(overrides)
    return data


def _results(
    reps,
    *,
    busy=30.0,
    busy_overrides=None,
    skip=(),
    scenarios=SCENARIOS,
    arms=("stock", "beam"),
):
    overrides = busy_overrides or {}
    items = []
    for arm in arms:
        for scenario in scenarios:
            for rep in range(1, reps + 1):
                if (scenario, arm, rep) in skip:
                    continue
                value = overrides.get((scenario, arm, rep), busy)
                items.append(_result(scenario, arm, rep, busy=value))
    return items


def _write(tmp, results, meta_data):
    root = Path(tmp)
    (root / "raw").mkdir(parents=True)
    (root / "logs").mkdir()
    for index, item in enumerate(results):
        (root / "raw" / f"{index:03d}.json").write_text(
            json.dumps(item), encoding="utf-8"
        )
    (root / "meta.json").write_text(json.dumps(meta_data), encoding="utf-8")
    return root


def _section(markdown, title, next_title):
    start = markdown.index(title)
    end = markdown.index(next_title, start)
    return markdown[start:end]


class ReportContractTests(unittest.TestCase):
    def test_median_saturation_decides(self):
        import tempfile

        overrides = {("tcp-dl-1", "beam", 10): 99.0}
        results = _results(10, busy_overrides=overrides)
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(10))
            summary = report.build(root)
        self.assertTrue(summary["valid"], summary["invalid_reasons"])

        results = _results(10, busy_overrides={
            ("tcp-dl-1", "beam", rep): 90.0 for rep in range(1, 11)
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(10))
            summary = report.build(root)
        self.assertFalse(summary["valid"])
        self.assertTrue(
            any("role core saturated" in reason for reason in summary["invalid_reasons"])
        )

    def test_wide_within_arm_spread_is_flagged(self):
        """A 2x outlier inside one arm must surface as a spread, not as a ratio."""
        import tempfile

        # Everything steady except one beam repetition 4x above the rest.
        results = _results(4)
        for item in results:
            if (
                item["scenario"] == "tcp-dl-1"
                and item["arm"] == "beam"
                and item["rep"] == 1
            ):
                item["metrics"]["throughput_bps"] *= 4.0
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(4))
            summary = report.build(root)
        spread = summary["comparisons"]["tcp-dl-1"]["spread"]
        self.assertIsNotNone(spread)
        self.assertGreater(spread, report.NOISY_CELL_SPREAD)

        # A steady cell reports a spread near 1.
        steady = _results(4)
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, steady, _meta(4))
            summary = report.build(root)
        self.assertAlmostEqual(summary["comparisons"]["tcp-dl-1"]["spread"], 1.0)

    def test_paired_ratio_catches_consistent_per_rep_regression(self):
        import tempfile

        # Pooled medians say 1.5x, but the candidate loses reps 2-5 paired
        # against the same-rep baseline: the paired median exposes it.
        ref = [100e6, 200e6, 100e6, 200e6, 100e6]
        beam = [150e6, 190e6, 95e6, 190e6, 95e6]
        results = _results(5)
        for item in results:
            if item["scenario"] != "tcp-dl-1":
                continue
            values = ref if item["arm"] == "stock" else beam
            item["metrics"]["throughput_bps"] = values[item["rep"] - 1]
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(5))
            summary = report.build(root)
        entry = summary["comparisons"]["tcp-dl-1"]
        self.assertAlmostEqual(entry["ratio"], 1.5)
        self.assertAlmostEqual(entry["paired_ratio"], 0.95)
        self.assertEqual(entry["paired_reps"], [1, 2, 3, 4, 5])
        self.assertEqual(len(entry["paired_ratios"]), 5)

    def test_server_log_gate_and_diagnostics(self):
        import tempfile

        warn = (
            "2026-01-01T00:00:00Z  WARN beam: process soft fd limit is below "
            "the deployment floor actual_fd_limit=1024 deployment_floor=65536\n"
            "2026-01-01T00:01:00Z  INFO beam: preauth_rejected=0 "
            "connection_limited=0 accept_errors=0 accept_errors_resource=0\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2))
            for rep in (1, 2):
                (root / "logs" / f"beam-r{rep}-server.log").write_text(warn, encoding="utf-8")
            (root / "logs" / "baseline-r1-server.log").write_text(
                warn + "2026-01-01T00:00:01Z ERROR beam: baseline only\n", encoding="utf-8"
            )
            (root / "logs" / "baseline-tcp-dl-1-r1-t3.txt").write_text(
                "ESTAB 0 0 10.10.1.1:443 10.10.1.2:1 cwnd:10 rwnd:100 "
                "rtt:250.0/1.0 retrans:1/7 rwnd_limited 2048 bytes\n",
                encoding="utf-8",
            )
            clean = report.build(root)
            self.assertTrue(clean["valid"], clean["invalid_reasons"])
            self.assertEqual(clean["server_log_gate"]["status"], "pass")
            self.assertEqual(clean["server_log_gate"]["candidate_files_scanned"], 2)
            self.assertEqual(clean["diagnostics"]["server_logs"]["baseline"]["hits"]["error"]["count"], 1)
            self.assertTrue(clean["diagnostics"]["tcp_dl_1"][0]["degraded"])
            markdown = report.render_markdown(clean)
            self.assertIn("## Diagnostics", markdown)
            self.assertIn("rwnd_limited", markdown)
            (root / "logs" / "beam-r1-server.log").write_text(
                warn + "2026-01-01T00:02:00Z ERROR beam: boom connection_limited=3\n",
                encoding="utf-8",
            )
            dirty = report.build(root)
        self.assertFalse(dirty["valid"])
        self.assertEqual(dirty["server_log_gate"]["status"], "fail")
        hits = dirty["server_log_gate"]["candidate_hits"]
        self.assertEqual(hits["error"], 1)
        self.assertEqual(hits["connection_limited"], 1)
        self.assertTrue(any("server log gate" in r for r in dirty["invalid_reasons"]))

    def test_paired_latency_drops_unmatched_repetitions(self):
        import tempfile

        results = _results(2, skip={("dns-a", "beam", 2)})
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(2))
            summary = report.build(root)
        details = summary["latency_repetitions"]["dns-a"]
        self.assertEqual(details["paired_repetitions"], 1)
        self.assertEqual(details["dropped_repetitions"], [2])
        self.assertEqual(
            summary["comparisons"]["latency"]["dns-a"]["samples"]["stock"],
            summary["comparisons"]["latency"]["dns-a"]["samples"]["beam"],
        )

    def test_drop_rule_is_loss_aware(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, qdisc=_qdisc(250, 0.0, drops=5)))
            summary = report.build(root)
        self.assertTrue(
            any("netem qdisc dropped 5 packets" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(
                tmp,
                _results(2),
                _meta(2, loss_pct=1.0, qdisc=_qdisc(250, 1.0, drops=50)),
            )
            summary = report.build(root)
        self.assertEqual(summary["qdisc_drops"]["client"], 50)
        self.assertFalse(
            any("dropped" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        text = (
            "qdisc netem 8001: root refcnt 2 limit 20000 "
            "delay 12.5ms loss 1%\n"
            " Sent 100 bytes 1 pkt (dropped 123, overlimits 0 requeues 0)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tc.txt"
            path.write_text(text, encoding="utf-8")
            parsed = meta.parse_qdisc_text(path)
        self.assertEqual(parsed["drops"], 123)
        self.assertEqual(parsed["delay_ms"], 12.5)
        self.assertEqual(parsed["loss_pct"], 1.0)
        self.assertEqual(parsed["source"], "text")

        # `tc -j -s qdisc show` keeps the counters at the top level of the
        # qdisc object; do not lose them behind a non-existent "stats" key.
        payload = [
            {
                "kind": "netem",
                "options": {
                    "limit": 20000,
                    "delay": {"delay": 0.025, "jitter": 0},
                    "loss-random": {"loss": 0.01},
                },
                "drops": 7,
                "overlimits": 1,
                "qlen": 0,
                "backlog": 0,
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tc.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            parsed = meta.parse_qdisc_json(path)
        self.assertEqual(parsed["drops"], 7)
        self.assertEqual(parsed["overlimits"], 1)
        self.assertEqual(parsed["delay_ms"], 25.0)
        self.assertEqual(parsed["loss_pct"], 1.0)
        self.assertEqual(parsed["source"], "json")

    def test_qdisc_evidence_prefers_final_counters(self):
        import tempfile

        initial = [{
            "kind": "netem",
            "options": {"delay": {"delay": 0.025}, "loss-random": {"loss": 0.01}},
            "drops": 0, "overlimits": 0, "qlen": 0, "backlog": 0,
        }]
        final = [{
            "kind": "netem",
            "options": {"delay": {"delay": 0.025}, "loss-random": {"loss": 0.01}},
            "drops": 732, "overlimits": 0, "qlen": 0, "backlog": 0,
        }]
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp)
            for role in ("client", "server"):
                (logs / f"tc-{role}-initial.json").write_text(
                    json.dumps(initial), encoding="utf-8"
                )
                (logs / f"tc-{role}-final.json").write_text(
                    json.dumps(final), encoding="utf-8"
                )
            evidence = meta.qdisc_evidence(logs)
        for role in ("client", "server"):
            self.assertEqual(evidence[role]["drops"], 732)
            self.assertEqual(evidence[role]["delay_ms"], 25.0)
            self.assertTrue(evidence[role]["final"])

        # Without a final capture the counters are initial-only, so the
        # preprod gate must see the evidence as incomplete.
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp)
            (logs / "tc-client-initial.json").write_text(
                json.dumps(initial), encoding="utf-8"
            )
            evidence = meta.qdisc_evidence(logs)
        self.assertFalse(evidence["client"]["final"])
        self.assertEqual(evidence["server"], {"source": "unavailable"})

    def test_qdisc_evidence_is_verified(self):
        import tempfile

        matching = _qdisc(25, 0.0)
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=25, qdisc=matching))
            summary = report.build(root)
        self.assertFalse(
            any("netem delay" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        wrong = _qdisc(25, 0.0)
        wrong["client"]["delay_ms"] = 20.0
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=25, qdisc=wrong))
            summary = report.build(root)
        self.assertTrue(
            any("client: netem delay 20.0ms" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        nan_delay = _qdisc(25, 0.0)
        nan_delay["client"]["delay_ms"] = float("nan")
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=25, qdisc=nan_delay))
            summary = report.build(root)
        self.assertTrue(
            any("netem delay" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        huge_delay = _qdisc(25, 0.0)
        huge_delay["client"]["delay_ms"] = 10**400
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=25, qdisc=huge_delay))
            summary = report.build(root)
        self.assertTrue(
            any("netem delay" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        nan_rtt = _meta(2, rtt_ms=float("nan"), qdisc=_qdisc(250, 0.0))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), nan_rtt)
            summary = report.build(root)
        self.assertTrue(
            any("wanted delay" in reason and "invalid" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        nan_loss_meta = _meta(2, loss_pct=float("nan"), qdisc=_qdisc(250, 1.0))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), nan_loss_meta)
            summary = report.build(root)
        self.assertTrue(
            any("wanted loss" in reason and "invalid" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        nan_loss_got = _meta(2, loss_pct=1.0, qdisc=_qdisc(250, float("nan")))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), nan_loss_got)
            summary = report.build(root)
        self.assertTrue(
            any("netem loss" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        for forged_drops in (-1, "5", 1.5, True):
            with tempfile.TemporaryDirectory() as tmp:
                root = _write(
                    tmp, _results(2), _meta(2, qdisc=_qdisc(250, 0.0, drops=forged_drops))
                )
                summary = report.build(root)
            self.assertTrue(
                any("netem drops" in reason and "invalid" in reason
                    for reason in summary["invalid_reasons"]),
                (forged_drops, summary["invalid_reasons"]),
            )

        # Invalid wants fail even with no qdisc evidence at all.
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=float("nan"), qdisc={}))
            summary = report.build(root)
        self.assertTrue(
            any("wanted delay" in reason and "invalid" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        # want==0 still finite-checks a present got (NaN delay fails).
        zero_want = _qdisc(0, 0.0)
        zero_want["client"]["delay_ms"] = float("nan")
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, rtt_ms=0, qdisc=zero_want))
            summary = report.build(root)
        self.assertTrue(
            any("netem delay" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        unavailable = {
            "client": {"source": "unavailable"},
            "server": {"source": "unavailable"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, qdisc=unavailable))
            summary = report.build(root)
        self.assertTrue(
            any("client: netem evidence unavailable" in reason
                for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

    def test_saturation_unreadable_values_fail_closed(self):
        import tempfile

        results = _results(2)
        for row in results:
            row["cpu"]["client_core_busy_pct"] = float("nan")
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(2, qdisc=_qdisc(250, 0.0)))
            summary = report.build(root)
        self.assertTrue(
            any("saturated" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

        # One unreadable repetition among readable ones still fails closed.
        results = _results(2)
        results[0]["cpu"]["client_core_busy_pct"] = float("nan")
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(2, qdisc=_qdisc(250, 0.0)))
            summary = report.build(root)
        self.assertTrue(
            any("saturated" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

    def test_rss_bool_values_are_excluded(self):
        import tempfile

        results = _results(2)
        for row in results:
            row["mem"]["rss_after_warmup_kib"] = True
            row["mem"]["rss_kib"] = True
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(2, qdisc=_qdisc(250, 0.0)))
            summary = report.build(root)
        rss = summary["resources"]["rss"]
        self.assertTrue(rss)
        for entry in rss.values():
            self.assertIsNone(entry["after_warmup_median_kib"])
            self.assertIsNone(entry["peak_max_kib"])
        self.assertFalse(
            any("saturated" in reason for reason in summary["invalid_reasons"]),
            summary["invalid_reasons"],
        )

    def test_forged_extremes_do_not_crash_build(self):
        import tempfile

        results = _results(2)
        for row in results:
            row["mem"]["rss_after_warmup_kib"] = 10**400
            row["mem"]["rss_kib"] = 10**400
            row["cpu"]["client_core_busy_pct"] = "90"
            row["metrics"]["throughput_bps"] = 10**400
            row["metrics"]["pps"] = 10**400
            row["metrics"]["latency_samples_us"] = [10**400, "x", None]
        # String rep (sort), missing/non-dict containers, failed+huge bps.
        results[0]["rep"] = "1"
        del results[0]["cpu"]
        results[1]["mem"] = "x"
        results[1]["metrics"] = "x"
        results[2]["status"] = "failed"
        results[2]["metrics"]["throughput_bps"] = 10**400
        results[3]["cpu"] = "x"
        results[4]["metrics"] = None
        results[5]["cpu"]["server_memory_peak"] = "9" * 5000
        results[6]["cpu"]["server_memory_peak"] = 10**400
        results[7]["arm"] = ["beam"]  # unhashable forged arm
        results[8]["rep"] = ["x"]  # unhashable forged latency rep
        results[9]["cpu"]["server_memory_peak"] = "\u00b2"  # non-ASCII digit
        qdisc = _qdisc(250, 0.0)
        qdisc["client"] = "x"
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(2, qdisc=qdisc))
            summary = report.build(root)
        self.assertTrue(summary["invalid_reasons"], summary)
        self.assertTrue(any("netem drops" in r for r in summary["invalid_reasons"]), summary["invalid_reasons"])
        self.assertTrue(any("saturated" in r for r in summary["invalid_reasons"]), summary["invalid_reasons"])
        self.assertTrue(
            all(entry["after_warmup_median_kib"] is None
                for entry in summary["resources"]["rss"].values()),
            summary["resources"]["rss"],
        )

    def test_require_complete_rejects_missing_repetitions(self):
        import tempfile

        results = _results(2)
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(3))
            permissive = report.build(root)
            strict = report.build(root, require_complete=True)
        self.assertTrue(permissive["valid"], permissive["invalid_reasons"])
        self.assertFalse(strict["valid"])
        self.assertTrue(
            any("2/3 repetitions" in reason for reason in strict["invalid_reasons"]),
            strict["invalid_reasons"],
        )

        without_h3 = _results(2, scenarios=SCENARIOS[:-1])
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, without_h3, _meta(2))
            missing = report.build(root, require_complete=True)
        self.assertTrue(
            any(reason == "h3-latency: missing repetitions"
                for reason in missing["invalid_reasons"]),
            missing["invalid_reasons"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(
                tmp,
                without_h3,
                _meta(2, h3={"available": False, "blocked_reason": "no HTTP/3"}),
            )
            blocked = report.build(root, require_complete=True)
        self.assertFalse(
            any("h3-latency" in reason for reason in blocked["invalid_reasons"]),
            blocked["invalid_reasons"],
        )

    def test_scenario_filter_validates_only_measured_scenarios(self):
        import tempfile

        results = _results(3, scenarios=("https-bulk",))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(3))
            filtered = report.build(root, scenarios=("https-bulk",))
            unfiltered = report.build(root)
        self.assertTrue(filtered["valid"], filtered["invalid_reasons"])
        self.assertFalse(unfiltered["valid"])
        self.assertTrue(
            any(
                "missing required data" in reason
                for reason in unfiltered["invalid_reasons"]
            )
        )

    def test_baseline_arm_pair_is_valid_and_informational(self):
        import tempfile

        results = _results(3, arms=("baseline", "beam"))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(3))
            summary = report.build(root, scenarios=SCENARIOS)
        self.assertTrue(summary["valid"], summary["invalid_reasons"])
        self.assertEqual(summary["reference_arm"], "baseline")
        self.assertEqual(summary["candidate_arm"], "beam")
        self.assertEqual(summary["hard_requirements_status"], "INFORMATIONAL")
        self.assertEqual(summary["numeric_gates_status"], "INFORMATIONAL")
        self.assertIn("stock", summary["comparisons"]["tcp-dl-1"])
        self.assertIn("beam", summary["comparisons"]["tcp-dl-1"])

    def test_perf_csv_is_aggregated(self):
        import tempfile

        results = _results(1, arms=("baseline", "beam"))
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, results, _meta(1))
            (root / "raw" / "baseline-udp-echo-r1.json.perf.csv").write_text(
                "100,,task-clock,100,100.00\n"
                "4,,syscalls:sys_enter_splice,4,100.00\n"
                "<not supported>,,cycles,0,0.00\n",
                encoding="utf-8",
            )
            (root / "raw" / "beam-udp-echo-r1.json.perf.csv").write_text(
                "100,,task-clock,100,100.00\n"
                "8,,syscalls:sys_enter_splice,8,100.00\n",
                encoding="utf-8",
            )
            summary = report.build(root, scenarios=("udp-echo",))
        self.assertTrue(summary["perf_present"])
        counters = summary["counters"]["udp-echo"]
        self.assertEqual(counters["syscalls:sys_enter_splice"]["reference"], 4.0)
        self.assertEqual(counters["syscalls:sys_enter_splice"]["candidate"], 8.0)
        self.assertAlmostEqual(
            counters["syscalls:sys_enter_splice"]["ratio"], 2.0, places=4
        )
        self.assertEqual(counters["task-clock"]["ratio"], 1.0)
        self.assertNotIn("cycles", counters)

    def test_ratio_only_keeps_json_but_hides_verdicts(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2))
            summary = report.build(root)
            again = report.build(root)
        strict = report.render_markdown(summary)
        soft = report.render_markdown(summary, ratio_only=True)

        self.assertIn("FAIL", _section(strict, "## Gates", "## Throughput"))
        gates = _section(soft, "## Gates", "## Throughput")
        self.assertNotIn("PASS", gates)
        self.assertNotIn("FAIL", gates)
        self.assertIn("INFO", gates)
        self.assertNotIn("Headline eligible", soft)
        self.assertEqual(summary["valid"], again["valid"])
        self.assertEqual(summary["gates"], again["gates"])
        self.assertIn("hard_requirements_status", summary)

    def test_load_threshold_comes_from_meta(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, bench_max_load=4.0,
                                                 host_load1_after=2.5))
            quiet = report.build(root)
        self.assertEqual(quiet["host_noise"], [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2, bench_max_load=4.0,
                                                 host_load1_after=4.5))
            noisy = report.build(root)
        self.assertTrue(
            any("threshold 4" in reason for reason in noisy["host_noise"]),
            noisy["host_noise"],
        )

    def test_resource_rows_are_informational(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, _results(2), _meta(2))
            (root / "masks.tsv").write_text(
                "beam\t1\tserver-resources\t-\t"
                "memory_peak=33554432 oom=0 oom_kill=0 "
                "memory_max=1073741824 cgroup=/test.scope\n",
                encoding="utf-8",
            )
            summary = report.build(root)
        rows = {row["label"]: row for row in summary["table_rows"]["resources"]}
        for label in (
            "Server cgroup CPU ceiling (cpu.max)",
            "Server cgroup memory ceiling (memory.max)",
            "Server memory peak (memory.peak)",
            "Server OOM kills (memory.events)",
        ):
            self.assertIn(label, rows)
            self.assertEqual(report.row_status(rows[label]), "INFO", label)
        self.assertEqual(rows["Server memory peak (memory.peak)"]["beam"], "32.0 MiB")
        self.assertEqual(rows["Server OOM kills (memory.events)"]["beam"], "0")


class PreprodTests(unittest.TestCase):
    def test_preprod_requires_five_repetitions(self):
        self.assertEqual(preprod.REPS, (1, 2, 3, 4, 5))

    def setUp(self):
        self.results = _results(len(preprod.REPS), arms=preprod.ARMS)
        for row in self.results:
            row["cpu"]["server_memory_max"] = str(preprod.MEMORY_MAX)
            metrics = row["metrics"]
            if row["scenario"] == "dns-a":
                metrics.update(planned=200, sent=200, received=200, errors=[],
                                 latency_samples_us=[250000.0] * 200)
            elif row["scenario"] == "udp-echo":
                metrics.update(sent=2500, received=2500, latency_sent=48,
                                 rtt_samples_us=[250000.0] * 48)
            elif row["scenario"] == "h3-latency":
                metrics.update(attempts=10, latency_samples_us=[1000000.0] * 10)
        self.resources = "\n".join(
            f"{arm}\t{rep}\tserver-resources\t-\tmemory_max={preprod.MEMORY_MAX} "
            "memory_peak=1000 oom=0 oom_kill=0"
            for arm in preprod.ARMS for rep in preprod.REPS
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = _write(tmp, self.results, _meta(len(preprod.REPS), arms=list(preprod.ARMS)))
            for rep in preprod.REPS:
                (root / "logs" / f"beam-r{rep}-server.log").write_text(
                    "2026-01-01T00:00:00Z  WARN beam: process soft fd limit "
                    "actual_fd_limit=1024\n",
                    encoding="utf-8",
                )
            self.summary = report.build(root, require_complete=True)

    def test_complete_paired_evidence_passes(self):
        self.assertEqual(preprod.failures(self.summary, self.results, self.resources), [])

    def test_speed_latency_and_delivery_fail_closed(self):
        self.summary["comparisons"]["tcp-dl-1"]["ratio"] = 0.97
        self.summary["comparisons"]["latency"]["dns-a"]["p99_ratio"] = 1.03
        self.summary["comparisons"]["latency"]["h3-latency"]["p95_ratio"] = float("nan")
        for row in self.results:
            if row["scenario"] == "dns-a":
                row["metrics"]["received"] = 1
        errors = preprod.failures(self.summary, self.results, self.resources)
        for reason in ("tcp-dl-1: throughput", "dns-a: p99", "h3-latency: p95", "receive a reply"):
            self.assertTrue(any(reason in error for error in errors), errors)

    def test_missing_repetition_and_bad_resource_readbacks_fail(self):
        self.results.pop()
        self.results[0]["cpu"]["server_cpu_max"] = "max 100000"
        resources = self.resources.replace("oom_kill=0", "oom_kill=1", 1)
        errors = preprod.failures(self.summary, self.results, resources)
        for reason in ("successful result", "limit readback", "OOM evidence"):
            self.assertTrue(any(reason in error for error in errors), errors)

    def test_dns_requires_the_planned_error_free_run(self):
        for row in self.results:
            if row["scenario"] == "dns-a":
                row["metrics"]["planned"] = 3
                row["metrics"]["errors"] = ["timeout"]
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("planned 3" in error for error in errors), errors)
        self.assertTrue(any("DNS errors" in error for error in errors), errors)

    def test_initial_only_netem_counters_fail(self):
        self.summary["meta"]["qdisc"]["client"]["final"] = False
        self.summary["meta"]["qdisc"]["server"]["drops"] = None
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("client: no final netem counters" in error for error in errors), errors)
        self.assertTrue(any("server: no final netem counters" in error for error in errors), errors)

    def test_paired_regression_and_server_log_gate_fail(self):
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratio"] = 0.97
        self.summary["server_log_gate"] = {
            "status": "fail", "candidate_files_scanned": 5,
            "candidate_hits": {"error": 1},
        }
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)
        self.assertTrue(any("server log gate" in e for e in errors), errors)

    def test_forged_containers_fail_closed(self):
        self.summary["comparisons"]["tcp-dl-1"] = 5
        self.summary["server_log_gate"] = "x"
        self.summary["meta"]["qdisc"]["client"] = "x"
        for row in self.results:
            if row["scenario"] == "tcp-dl-1" and row["arm"] == "beam":
                row["cpu"] = "x"
                row["mem"] = "x"
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("throughput ratio" in e for e in errors), errors)
        self.assertTrue(any("server log gate" in e for e in errors), errors)
        self.assertTrue(any("CPU/GiB" in e for e in errors), errors)
        self.assertTrue(any("rss_after_warmup_kib" in e for e in errors), errors)

    def test_forged_bool_ratios_fail_closed(self):
        self.summary["comparisons"]["tcp-dl-1"]["ratio"] = True
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratio"] = True
        self.summary["comparisons"]["tcp-dl-1"]["paired_reps"] = 5
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("throughput ratio" in e for e in errors), errors)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)

    def test_forged_log_hits_and_paired_reps_fail_closed(self):
        # Status says pass, but hits are present: must fail (mirrors final gate).
        self.summary["server_log_gate"]["candidate_hits"] = {"error": 1}
        # Any five ints are not the paired reps 1..5.
        self.summary["comparisons"]["tcp-dl-1"]["paired_reps"] = [1, 1, 1, 1, 1]
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("server log gate" in e for e in errors), errors)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)
        self.summary["server_log_gate"]["candidate_hits"] = []
        self.summary["comparisons"]["tcp-dl-1"]["paired_reps"] = list(preprod.REPS)
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [0.0] * len(preprod.REPS)
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("server log gate" in e for e in errors), errors)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [float("nan")] * len(preprod.REPS)
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)
        for row in self.results:
            if row["scenario"] == "udp-echo" and row["arm"] == "beam":
                row["metrics"]["received"] = float(row["metrics"]["sent"])
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("receive a reply" in e for e in errors), errors)
        # A huge JSON int must fail closed, not overflow float()/isfinite.
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [10**400] * len(preprod.REPS)
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("paired throughput ratio" in e for e in errors), errors)
        # Float attempts and bool RSS must fail closed in the preprod gate.
        for row in self.results:
            if row["scenario"] == "h3-latency":
                row["metrics"]["attempts"] = 10.0
            if row["scenario"] == "tcp-dl-1" and row["arm"] == "baseline":
                row["mem"]["rss_after_warmup_kib"] = True
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("retries or incomplete" in e for e in errors), errors)
        self.assertTrue(any("rss_after_warmup_kib" in e for e in errors), errors)
        # Forged netem evidence in the summary meta must fail the preprod gate.
        self.summary["meta"]["qdisc"]["client"]["drops"] = 999
        self.summary["meta"]["qdisc"]["server"]["delay_ms"] = 1.0
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("netem counters" in e for e in errors), errors)
        self.assertTrue(any("netem delay" in e for e in errors), errors)
        # Loss branches: NaN want fails; want != got (incl. got vs want 0) fails.
        self.summary["meta"]["loss_pct"] = float("nan")
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("wanted loss" in e and "invalid" in e for e in errors), errors)
        self.summary["meta"]["loss_pct"] = 1.0
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("netem loss" in e for e in errors), errors)
        self.summary["meta"]["loss_pct"] = 0.0
        self.summary["meta"]["qdisc"]["client"]["loss_pct"] = 9.9
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("netem loss" in e for e in errors), errors)
        # Strict-int paired_reps: bool/float reps must not pass as 1..5.
        # Reset ratios first so only the reps mutation can trip the message.
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [1.0] * len(preprod.REPS)
        self.summary["comparisons"]["tcp-dl-1"]["paired_ratio"] = 1.0
        for forged_reps in ([True, 2, 3, 4, 5], [1.0, 2.0, 3.0, 4.0, 5.0]):
            self.summary["comparisons"]["tcp-dl-1"]["paired_reps"] = forged_reps
            errors = preprod.failures(self.summary, self.results, self.resources)
            self.assertTrue(any("paired throughput ratio" in e for e in errors), (forged_reps, errors))

        # A 5000-digit memory_peak must fail closed, not crash int().
        huge_resources = self.resources.replace("memory_peak=1000", "memory_peak=" + "9" * 5000, 1)
        errors = preprod.failures(self.summary, self.results, huge_resources)
        self.assertTrue(any("memory or OOM" in e for e in errors), errors)

    def test_cpu_per_gib_paired_regression_fails(self):
        for row in self.results:
            if row["arm"] == "beam" and row["scenario"] == "tcp-dl-1":
                row["cpu"]["server_s_per_gib"] = 1.0
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("CPU/GiB" in e for e in errors), errors)

    def test_count_minimums_fail_closed(self):
        for row in self.results:
            if row["scenario"] == "dns-a":
                row["metrics"].update(planned=100, sent=100, received=100,
                                        latency_samples_us=[250000.0] * 100)
            elif row["scenario"] == "udp-echo":
                row["metrics"].update(sent=100, received=100, latency_sent=10,
                                        rtt_samples_us=[250000.0] * 10)
            elif row["scenario"] == "h3-latency":
                row["metrics"].update(attempts=5,
                                        latency_samples_us=[1000000.0] * 5)
        errors = preprod.failures(self.summary, self.results, self.resources)
        self.assertTrue(any("expected >= 200" in e for e in errors), errors)
        self.assertTrue(any("expected >= 2500" in e for e in errors), errors)
        self.assertTrue(any("expected >= 48" in e for e in errors), errors)
        self.assertTrue(any("expected >= 10" in e for e in errors), errors)

    def test_fixed_window_udp_pps_no_longer_gates(self):
        self.summary["comparisons"]["udp"]["pps"]["ratio"] = 0.5
        self.assertEqual(preprod.failures(self.summary, self.results, self.resources), [])


class UdpMeasurementTests(unittest.TestCase):
    def _server(self, reply):
        import socket
        import threading

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        stop = threading.Event()

        def serve():
            server.settimeout(0.1)
            while not stop.is_set():
                try:
                    data, peer = server.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                answer = reply(data)
                if answer is not None:
                    try:
                        server.sendto(answer, peer)
                    except OSError:
                        return

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        # addCleanup is LIFO: close must be registered first to run last,
        # after the serve thread has stopped and been joined.
        self.addCleanup(server.close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(stop.set)
        return server.getsockname()[1]

    def test_pipelined_dns_silent_server_fails_bounded(self):
        import time

        port = self._server(lambda _data: None)
        args = argparse.Namespace(dns_server="127.0.0.1", dns_count=8,
                                  dns_window=4, dns_port=port, timeout=0.3)
        started = time.monotonic()
        outcome, _ = measure.run_dns(args)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(outcome["status"], "fail")
        self.assertEqual(outcome["metrics"]["sent"], 8)
        self.assertEqual(outcome["metrics"]["received"], 0)

    def test_pipelined_dns_short_flood_fails_bounded(self):
        import time

        port = self._server(lambda _data: b"x")
        args = argparse.Namespace(dns_server="127.0.0.1", dns_count=20,
                                  dns_window=4, dns_port=port, timeout=0.3)
        started = time.monotonic()
        outcome, _ = measure.run_dns(args)
        self.assertLess(time.monotonic() - started, 6)
        self.assertEqual(outcome["status"], "fail")
        self.assertEqual(outcome["metrics"]["sent"], 20)
        self.assertEqual(outcome["metrics"]["received"], 0)

    def test_pipelined_dns_receive_bound_trips_on_flood(self):
        # The run_dns flood test only reaches per-query deadline expiry: its
        # 20 replies stay far below max_recvs. This drives _dns_pipelined
        # directly past the receive bound and checks the bound error itself.
        import socket
        import time

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        import threading
        stop = threading.Event()
        def serve():
            server.settimeout(0.1)
            burst_done = False
            while not stop.is_set():
                try:
                    data, peer = server.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not burst_done:
                    burst_done = True
                    for _ in range(3000):
                        try:
                            server.sendto(b"x", peer)
                        except OSError:
                            return
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        # addCleanup is LIFO: close must be registered first to run last,
        # after the serve thread has stopped and been joined.
        self.addCleanup(server.close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(stop.set)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.connect(("127.0.0.1", port))
        args = argparse.Namespace(timeout=5)
        started = time.monotonic()
        samples, errors, sent, received = measure._dns_pipelined(args, sock, 20, 4)
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(any("exceeded its bound" in e for e in errors), errors[:5])
        self.assertEqual(received, 0)
        self.assertEqual(samples, [])

    def test_pipelined_udp_latency_drop_terminates_bounded(self):
        import time

        # Echo the 1200-byte window phase; drop the 256-byte latency probes.
        port = self._server(lambda data: data if len(data) == 1200 else None)
        args = argparse.Namespace(host="127.0.0.1", port=port, payload=1200,
                                  packet_count=16, window=4, latency_count=24,
                                  latency_window=8, timeout=0.3)
        started = time.monotonic()
        outcome, _ = measure.run_udp(args)
        self.assertLess(time.monotonic() - started, 6)
        metrics = outcome["metrics"]
        self.assertEqual(metrics["received"], 16)
        self.assertEqual(metrics["latency_sent"], 24)
        self.assertEqual(metrics["rtt_samples_us"], [])

    def test_pipelined_latency_matches_by_sequence(self):
        import socket
        import threading

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve():
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    data, peer = server.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                server.sendto(data, peer)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            args = argparse.Namespace(host="127.0.0.1", port=port, payload=1200,
                                      packet_count=16, window=4, latency_count=24,
                                      latency_window=8, timeout=2)
            outcome, _ = measure.run_udp(args)
        finally:
            stop.set()
            thread.join(timeout=2)
            server.close()
        self.assertEqual(outcome["status"], "ok", outcome)
        metrics = outcome["metrics"]
        self.assertEqual(metrics["sent"], 16)
        self.assertEqual(metrics["received"], 16)
        self.assertEqual(metrics["latency_sent"], 24)
        self.assertEqual(metrics["latency_window"], 8)
        self.assertEqual(len(metrics["rtt_samples_us"]), 24)

    def test_sequential_udp_latency_window_one(self):
        # latency_window=1 takes the sequential probe path, not pipelined.
        port = self._server(lambda data: data)
        args = argparse.Namespace(host="127.0.0.1", port=port, payload=1200,
                                  packet_count=16, window=4, latency_count=24,
                                  latency_window=1, timeout=2)
        outcome, _ = measure.run_udp(args)
        self.assertEqual(outcome["status"], "ok", outcome)
        metrics = outcome["metrics"]
        self.assertEqual(metrics["latency_sent"], 24)
        self.assertEqual(metrics["latency_window"], 1)
        self.assertEqual(len(metrics["rtt_samples_us"]), 24)
        self.assertTrue(all(sample > 0 for sample in metrics["rtt_samples_us"]))


class DnsMeasurementTests(unittest.TestCase):
    def test_pipelined_dns_matches_replies_by_id(self):
        import socket
        import threading

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve():
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    data, peer = server.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                qid = struct.unpack("!H", data[:2])[0]
                reply = (
                    struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
                    + data[12:]
                    + struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
                    + b"\x0a\x0a\x02\x02"
                )
                server.sendto(reply, peer)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            args = argparse.Namespace(dns_server="127.0.0.1", dns_count=40,
                                      dns_window=8, dns_port=port, timeout=2)
            outcome, _ = measure.run_dns(args)
        finally:
            stop.set()
            thread.join(timeout=2)
            server.close()
        self.assertEqual(outcome["status"], "ok", outcome)
        metrics = outcome["metrics"]
        self.assertEqual(metrics["sent"], 40)
        self.assertEqual(metrics["received"], 40)
        self.assertEqual(metrics["window"], 8)
        self.assertEqual(metrics["errors"], [])
        self.assertEqual(len(metrics["latency_samples_us"]), 40)

    def test_truncated_run_fails_even_when_an_answer_arrived(self):
        class FakeSocket:
            def __init__(self, *_args, **_kwargs):
                self.sends = 0

            def settimeout(self, _value):
                pass

            def connect(self, _address):
                pass

            def send(self, _payload):
                self.sends += 1
                if self.sends > 1:
                    raise OSError("interface down")

            def recv(self, _size):
                return struct.pack("!HHHHHH", 0, 0x8180, 1, 1, 0, 0) + b"\x0a\x0a\x02\x02"

            def close(self):
                pass

        args = argparse.Namespace(dns_server="10.10.2.2", dns_count=3, timeout=1)
        with mock.patch("socket.socket", FakeSocket):
            outcome, _ = measure.run_dns(args)
        self.assertEqual(outcome["status"], "fail")
        self.assertEqual(outcome["metrics"]["planned"], 3)
        self.assertEqual(outcome["metrics"]["sent"], 1)
        self.assertEqual(outcome["metrics"]["received"], 1)
        self.assertIn("incomplete DNS run", outcome["reason"])


class Bench3WaySummaryTest(unittest.TestCase):
    """Runs the real embedded report builder from scripts/bench-3way.sh."""

    def test_embedded_summary_builder_produces_two_arm_tables(self):
        script = (ROOT / "scripts" / "bench-3way.sh").read_text(encoding="utf-8")
        match = re.search(
            r'python3 - "\$out_dir".*?<<\'PY\'\n(.*?)\nPY\n', script, re.DOTALL
        )
        self.assertIsNotNone(match, "bench-3way.sh summary heredoc not found")
        code = match.group(1)
        compile(code, "bench-3way-summary", "exec")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsv = root / "runs.tsv"
            tsv.write_text(
                "round\tseq\tarm\tlabel\tport\tstatus\terrors\t"
                "tcp_single_bytes\ttcp_single_s\tudp_sent\tudp_lost\n"
                "1\t1\tA\tsing-box\t443\tok\t\t1000000\t1.0\t40\t0\n"
                "1\t2\tB\tBeam v2\t443\tok\t\t1000000\t1.0\t40\t0\n",
                encoding="utf-8",
            )
            args = [
                str(root), str(tsv), "1", "10", "1",
                "https://example.test/data", "https://example.test/health",
                "1.1.1.1:53", "40", "100", "5", "0", "1", "0", "0",
                "notes", "", "", "", "", "", "", "0", "", "0",
            ]
            result = subprocess.run(
                ["python3", "-", *args], input=code, text=True,
                capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["arms"]["B"]["label"], "Beam v2")
            self.assertEqual(len(summary["runs"]), 2)
            markdown = (root / "summary.md").read_text(encoding="utf-8")
            self.assertIn("| TCP single-flow Mbps | 8 | 8 |", markdown)
            self.assertIn("| Arm | Role |", markdown)


if __name__ == "__main__":
    unittest.main()
