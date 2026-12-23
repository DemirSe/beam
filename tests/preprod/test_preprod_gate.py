#!/usr/bin/env python3
"""Rootless contract tests for the parallel preprod workflow and final gate."""

from __future__ import annotations

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("beam_preprod_gate", ROOT / "tests" / "preprod" / "gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

COMMIT = "a" * 40
BASELINE = "b" * 40
RUN_ID = "12345"
WORKFLOW = ROOT / ".github" / "workflows" / "lab-hosted.yml"


def _job(name: str) -> str:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = lines.index(f"  {name}:")
    end = next(
        (index for index in range(start + 1, len(lines))
         if re.fullmatch(r"  [a-z][a-z-]+:", lines[index])),
        len(lines),
    )
    return "\n".join(lines[start:end])


class GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _good(self) -> None:
        for phase in gate.PHASES:
            gate.record(self.root / f"evidence-{phase}.json", phase, COMMIT, BASELINE, RUN_ID)
        for mode in gate.MODES:
            base = self.root / "tun" / mode
            base.mkdir(parents=True)
            (base / "environment.txt").write_text(
                f"commit={COMMIT}\nudp_mode={mode}\nrtt_ms=250\nloss_pct=0\n", encoding="utf-8"
            )
            (base / "results-beam.tsv").write_text(
                "".join(
                    f"{probe}\tPASS\tdetail\n"
                    for probe in (*gate.PROBES, *gate.CLIENT_PROBES)
                ),
                encoding="utf-8",
            )
        protocols = self.root / "protocols"
        protocols.mkdir()
        (protocols / "protocol-report-beam.json").write_text(json.dumps({
            "commit": COMMIT, "arm": "beam", "complete": True,
            "missing": [], "duplicates": [],
            "cases": [{"name": name, "status": "PASS"} for name in gate._protocol_cases()],
        }), encoding="utf-8")
        (protocols / "environment.txt").write_text(
            "rtt_ms=250\nloss_pct=0\nudp_mode=xudp\n", encoding="utf-8"
        )
        bench = self.root / "bench"
        bench.mkdir()
        (bench / "meta.json").write_text(json.dumps({
            "git": {"commit": COMMIT, "dirty": False},
            "baseline_git": {"commit": BASELINE},
            "arms": ["baseline", "beam"], "reps": gate.BENCH_REPS,
            "duration_s": 10, "rtt_ms": 250, "loss_pct": 0.0,
        }), encoding="utf-8")
        comparisons = {
            scenario: {"ratio": 1.0, "paired_ratio": 1.0, "paired_ratios": [1.0] * gate.BENCH_REPS, "paired_reps": list(gate.REPS)}
            for scenario in (*gate.TCP_SCENARIOS, "https-bulk")
        }
        comparisons["latency"] = {
            scenario: {"p50_ratio": 1.0, "p95_ratio": 1.0, "p99_ratio": 1.0}
            for scenario in ("dns-a", "h3-latency", "udp-echo")
        }
        (bench / "summary.json").write_text(json.dumps({
            "valid": True, "headline_eligible": True,
            "reference_arm": "baseline", "candidate_arm": "beam",
            "meta": {
                "git": {"commit": COMMIT, "dirty": False},
                "baseline_git": {"commit": BASELINE},
                "rtt_ms": 250, "loss_pct": 0.0,
                "qdisc": {
                    role: {"source": "json", "final": True, "drops": 0, "delay_ms": 125.0, "loss_pct": 0.0}
                    for role in ("client", "server")
                },
            },
            "server_log_gate": {"status": "pass", "candidate_files_scanned": gate.BENCH_REPS, "candidate_hits": {}},
            "comparisons": comparisons,
        }), encoding="utf-8")
        (bench / "environment.txt").write_text(
            "arms=baseline,beam\nrtt_ms=250\nloss_pct=0\n", encoding="utf-8"
        )
        raw = bench / "raw"
        raw.mkdir()
        for arm in gate.ARMS:
            for rep in gate.REPS:
                for scenario in gate.BENCH_SCENARIOS:
                    metrics = {"throughput_bps": 1.2e9, "mib_per_s": 120.0}
                    if scenario == "dns-a":
                        metrics.update(planned=200, sent=200, received=200, errors=[], latency_samples_us=[250000.0] * 200)
                    elif scenario == "udp-echo":
                        metrics.update(sent=2500, received=2500, latency_sent=48, rtt_samples_us=[250000.0] * 48)
                    elif scenario == "h3-latency":
                        metrics.update(attempts=10, latency_samples_us=[1000000.0] * 10)
                    row = {
                        "schema": "beam-bench-run/1", "arm": arm, "rep": rep,
                        "scenario": scenario, "status": "ok", "metrics": metrics,
                        "cpu": {"server_cpu_max": gate.CPU_MAX, "server_memory_max": str(gate.MEMORY_MAX), "server_s_per_gib": 0.5},
                        "mem": {"rss_after_warmup_kib": 9000},
                    }
                    (raw / f"{arm}-{scenario}-r{rep}.json").write_text(json.dumps(row), encoding="utf-8")
        logs = bench / "logs"
        logs.mkdir()
        for rep in gate.REPS:
            (logs / f"beam-r{rep}-server.log").write_text(
                "2026-01-01T00:00:00Z  WARN beam: process soft fd limit actual_fd_limit=1024\n"
                "2026-01-01T00:00:00Z  WARN beam: sample identity values are unchanged\n"
                "2026-01-01T00:01:00Z  INFO beam: replay_rejected=0 connection_limited=0 splice_permit_exhausted=0 splice_fd_error=0\n",
                encoding="utf-8",
            )
        (bench / "masks.tsv").write_text("".join(
            f"{arm}\t{rep}\tserver-resources\t-\tmemory_peak=1000 oom=0 oom_kill=0 memory_max={gate.MEMORY_MAX}\n"
            for arm in gate.ARMS for rep in gate.REPS
        ), encoding="utf-8")
        stress = self.root / "stress"
        stress.mkdir()
        (stress / "summary.json").write_text(json.dumps({
            "ok": True,
            "checks": [{"name": f"check-{index}", "ok": True} for index in range(13)],
        }), encoding="utf-8")

    def _check(self, **overrides) -> list[str]:
        options = {
            "commit": COMMIT, "baseline": BASELINE, "run_id": RUN_ID,
            "lab_result": "success",
        }
        options.update(overrides)
        return gate.check(self.root, **options)

    def test_complete_evidence_passes(self) -> None:
        self._good()
        self.assertEqual(self._check(), [])

    def test_bench_reps_pinned_to_five(self) -> None:
        self.assertEqual(gate.BENCH_REPS, 5)
        self._good()
        path = self.root / "bench" / "meta.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["reps"] = 3
        path.write_text(json.dumps(payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(
            any("5-repetition baseline cell" in item for item in problems), problems
        )

    def test_missing_phase_or_cancelled_matrix_fails(self) -> None:
        self._good()
        (self.root / "evidence-stress.json").unlink()
        problems = self._check()
        self.assertTrue(any("missing evidence for phase stress" in item for item in problems))
        self.assertTrue(any("lab matrix result is 'cancelled'" in item
                            for item in self._check(lab_result="cancelled")))

    def test_wrong_commit_or_baseline_fails(self) -> None:
        self._good()
        path = self.root / "evidence-protocols.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["commit"] = "c" * 40
        path.write_text(json.dumps(payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("evidence-protocols.json: commit" in item for item in problems))
        self.assertTrue(any("protocols: commit=" in item
                            for item in self._check(commit="c" * 40)))

        payload["commit"] = COMMIT
        payload["baseline"] = "d" * 40
        path.write_text(json.dumps(payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("evidence-protocols.json: baseline" in item for item in problems))

    def test_duplicate_phase_evidence_fails(self) -> None:
        self._good()
        (self.root / "evidence-extra.json").write_text(
            (self.root / "evidence-tun.json").read_text(encoding="utf-8"), encoding="utf-8"
        )
        problems = self._check()
        self.assertTrue(any("duplicate evidence for phase tun" in item for item in problems))

    def test_failed_component_report_fails(self) -> None:
        self._good()
        path = self.root / "stress" / "summary.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["checks"][0]["ok"] = False
        path.write_text(json.dumps(payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("stress: failed checks" in item for item in problems))

        path = self.root / "tun" / "xudp" / "results-beam.tsv"
        rows = path.read_text(encoding="utf-8")
        path.write_text(rows.replace(f"{gate.PROBES[0]}\tPASS", f"{gate.PROBES[0]}\tFAIL"), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any(f"tun/xudp: {gate.PROBES[0]}" in item for item in problems))

    def test_a_missing_beam_client_row_fails(self) -> None:
        # The inner-datagram sizes are decided only by beam's own TUN stack,
        # so a SKIP or a missing udp-inner-size row must not pass.
        self._good()
        path = self.root / "tun" / "xudp" / "results-beam.tsv"
        rows = path.read_text(encoding="utf-8")
        path.write_text(
            rows.replace("udp-inner-size\tPASS", "udp-inner-size\tSKIP"),
            encoding="utf-8",
        )
        problems = self._check()
        self.assertTrue(any("udp-inner-size" in item for item in problems))
        rows = "".join(
            line for line in rows.splitlines(keepends=True)
            if not line.startswith("udp-inner-size\t")
        )
        path.write_text(rows, encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("udp-inner-size" in item for item in problems))

    def test_dirty_stale_baseline_or_log_gate_fails(self) -> None:
        self._good()
        meta_path = self.root / "bench" / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["git"]["dirty"] = True
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertTrue(any("clean candidate" in p for p in self._check()))
        meta["git"]["dirty"] = False
        meta["baseline_git"]["commit"] = "c" * 40
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertTrue(any("baseline commit" in p for p in self._check()))
        meta["baseline_git"]["commit"] = BASELINE
        meta["duration_s"] = 3
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertTrue(any("standard 10 s" in p for p in self._check()))
        meta["duration_s"] = 10
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertEqual(self._check(), [])

        summary_path = self.root / "bench" / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["server_log_gate"] = {"status": "fail", "candidate_files_scanned": 5, "candidate_hits": {"error": 2}}
        summary["comparisons"]["tcp-dl-1"]["paired_ratio"] = 0.9
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("server log gate" in p for p in problems), problems)
        self.assertTrue(any("paired ratio" in p for p in problems), problems)

    def test_raw_row_regression_fails_the_final_gate(self) -> None:
        self._good()
        path = self.root / "bench" / "raw" / "beam-dns-a-r1.json"
        row = json.loads(path.read_text(encoding="utf-8"))
        row["metrics"]["received"] = 199
        path.write_text(json.dumps(row), encoding="utf-8")
        self.assertTrue(any("receive a reply" in p for p in self._check()))
        row["metrics"]["received"] = 200
        path.write_text(json.dumps(row), encoding="utf-8")
        for rep in gate.REPS:
            cpu_path = self.root / "bench" / "raw" / f"beam-tcp-dl-1-r{rep}.json"
            cpu_row = json.loads(cpu_path.read_text(encoding="utf-8"))
            cpu_row["cpu"]["server_s_per_gib"] = 5.0
            cpu_path.write_text(json.dumps(cpu_row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("CPU/GiB" in p for p in problems), problems)

    def test_tampered_summary_cannot_hide_raw_regressions(self) -> None:
        self._good()
        # Summary still claims ratio 1.0; raw beam throughput is halved.
        for rep in gate.REPS:
            path = self.root / "bench" / "raw" / f"beam-tcp-dl-1-r{rep}.json"
            row = json.loads(path.read_text(encoding="utf-8"))
            row["metrics"]["throughput_bps"] *= 0.5
            path.write_text(json.dumps(row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("raw throughput" in p for p in problems), problems)
        # Restore throughput; inflate beam DNS latency 2x in raw only.
        for rep in gate.REPS:
            path = self.root / "bench" / "raw" / f"beam-tcp-dl-1-r{rep}.json"
            row = json.loads(path.read_text(encoding="utf-8"))
            row["metrics"]["throughput_bps"] *= 2.0
            path.write_text(json.dumps(row), encoding="utf-8")
            dns_path = self.root / "bench" / "raw" / f"beam-dns-a-r{rep}.json"
            dns_row = json.loads(dns_path.read_text(encoding="utf-8"))
            dns_row["metrics"]["latency_samples_us"] = [s * 2 for s in dns_row["metrics"]["latency_samples_us"]]
            dns_path.write_text(json.dumps(dns_row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("raw p50 latency" in p for p in problems), problems)
        # Forged non-numeric evidence fails closed instead of crashing or
        # passing as 1.0 (bool is an int subclass; samples must be a list).
        summary_path = self.root / "bench" / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["comparisons"]["tcp-dl-1"]["ratio"] = True
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        dns_path = self.root / "bench" / "raw" / "beam-dns-a-r1.json"
        dns_row = json.loads(dns_path.read_text(encoding="utf-8"))
        dns_row["metrics"]["latency_samples_us"] = 5
        dns_path.write_text(json.dumps(dns_row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("throughput ratio" in p for p in problems), problems)
        self.assertTrue(any("invalid latency samples" in p for p in problems), problems)
        # A staged ERROR line fails the rescan even though summary says pass.
        log_path = self.root / "bench" / "logs" / "beam-r1-server.log"
        log_path.write_text(log_path.read_text(encoding="utf-8") + "2026-01-01T00:02:00Z ERROR beam: boom\n", encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("rescan hits" in p for p in problems), problems)

    def test_forged_containers_fail_closed(self) -> None:
        self._good()
        meta_path = self.root / "bench" / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["git"] = "x"
        meta["loss_pct"] = False
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        summary_path = self.root / "bench" / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["comparisons"]["tcp-dl-1"] = 5
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("candidate commit" in p for p in problems), problems)
        self.assertTrue(any("standard 10 s" in p for p in problems), problems)
        self.assertTrue(any("throughput ratio" in p for p in problems), problems)

    def test_non_list_paired_ratios_fail_closed(self) -> None:
        self._good()
        path = self.root / "bench" / "summary.json"
        summary = json.loads(path.read_text(encoding="utf-8"))
        summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = 5
        path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("paired ratio" in p for p in problems), problems)

    def test_bool_udp_counts_fail_closed(self) -> None:
        # bool is an int subclass: sent==received holds for True, so only a
        # strict type check rejects it (2500/48 minima would also miss True).
        self._good()
        path = self.root / "bench" / "raw" / "beam-udp-echo-r1.json"
        row = json.loads(path.read_text(encoding="utf-8"))
        row["metrics"].update(sent=True, received=True, latency_sent=True)
        path.write_text(json.dumps(row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("receive a reply" in p for p in problems), problems)
        self.assertTrue(any("expected >= 2500" in p for p in problems), problems)

    def test_forged_paired_hits_and_float_counts_fail_closed(self) -> None:
        self._good()
        summary_path = self.root / "bench" / "summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [0.0] * gate.BENCH_REPS
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("paired ratio" in p for p in problems), problems)
        summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [1.0] * gate.BENCH_REPS
        summary["comparisons"]["tcp-dl-1"]["paired_reps"] = [1, 1, 1, 1, 1]
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("paired ratio" in p for p in problems), problems)
        summary["comparisons"]["tcp-dl-1"]["paired_reps"] = list(gate.REPS)
        summary["server_log_gate"]["candidate_hits"] = []
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("candidate server log gate" in p for p in problems), problems)
        summary["server_log_gate"]["candidate_hits"] = {}
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        self.assertEqual(self._check(), [], self._check())
        path = self.root / "bench" / "raw" / "beam-dns-a-r1.json"
        row = json.loads(path.read_text(encoding="utf-8"))
        row["metrics"]["received"] = 200.0
        path.write_text(json.dumps(row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("receive a reply" in p for p in problems), problems)
        # A huge JSON int must fail closed, not overflow float() in the gate.
        path.write_text(json.dumps(row), encoding="utf-8")
        row["metrics"]["received"] = 200
        path.write_text(json.dumps(row), encoding="utf-8")
        summary["comparisons"]["tcp-dl-1"]["paired_ratios"] = [10**400] * gate.BENCH_REPS
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("paired ratio" in p for p in problems), problems)
        # Strict-int paired_reps: True==1 and 1.0==1 must not pass as rep 1.
        entry = summary["comparisons"]["tcp-dl-1"]
        entry["paired_ratios"] = [1.0] * gate.BENCH_REPS
        for forged_reps in ([True, 2, 3, 4, 5], [1.0, 2.0, 3.0, 4.0, 5.0]):
            entry["paired_reps"] = forged_reps
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            problems = self._check()
            self.assertTrue(any("paired ratio" in p for p in problems), (forged_reps, problems))
        entry["paired_reps"] = list(gate.REPS)
        entry["paired_ratios"] = [float("nan")] * gate.BENCH_REPS
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("paired ratio" in p for p in problems), problems)
        entry["paired_ratios"] = [1.0] * gate.BENCH_REPS
        # Forged netem evidence in the summary meta must fail the final gate.
        summary["meta"]["qdisc"]["client"]["drops"] = 999
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("netem counters" in p for p in problems), problems)
        summary["meta"]["qdisc"]["client"]["drops"] = 0
        summary["meta"]["qdisc"]["server"]["delay_ms"] = 1.0
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("netem delay" in p for p in problems), problems)
        summary["meta"]["qdisc"]["server"]["delay_ms"] = 125.0
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        self.assertEqual(self._check(), [], self._check())
        # Float attempts on a raw h3-latency row must fail closed.
        h3_path = self.root / "bench" / "raw" / "beam-h3-latency-r1.json"
        h3_row = json.loads(h3_path.read_text(encoding="utf-8"))
        h3_row["metrics"]["attempts"] = 10.0
        h3_path.write_text(json.dumps(h3_row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("retries or incomplete" in p for p in problems), problems)
        # A forged summary cannot lower its own qdisc bar: wants come from
        # meta.json (250 ms), so delay=1.0 under a forged rtt=2 still fails.
        summary["meta"]["rtt_ms"] = 2
        for role in ("client", "server"):
            summary["meta"]["qdisc"][role]["delay_ms"] = 1.0
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("netem delay" in p for p in problems), problems)
        # All-zero baseline latency samples must fail closed, not crash.
        for rep in gate.REPS:
            zero_path = self.root / "bench" / "raw" / f"baseline-dns-a-r{rep}.json"
            zero_row = json.loads(zero_path.read_text(encoding="utf-8"))
            zero_row["metrics"]["latency_samples_us"] = [0.0] * 200
            zero_path.write_text(json.dumps(zero_row), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("latency baseline" in p and "expected > 0" in p for p in problems), problems)
        # Loss branch: got loss vs want 0 (from meta.json) must fail; a NaN
        # loss in meta.json must fail the standard-cell pin.
        summary["meta"]["qdisc"]["client"]["loss_pct"] = 9.9
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("netem loss" in p for p in problems), problems)
        summary["meta"]["qdisc"]["client"]["loss_pct"] = 0.0
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        meta_path = self.root / "bench" / "meta.json"
        meta_payload = json.loads(meta_path.read_text(encoding="utf-8"))
        meta_payload["loss_pct"] = float("nan")
        meta_path.write_text(json.dumps(meta_payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("standard 10 s" in p for p in problems), problems)
        self.assertTrue(any("wanted loss" in p and "invalid" in p for p in problems), problems)

    def test_missing_or_null_meta_fails_closed(self) -> None:
        self._good()
        meta_path = self.root / "bench" / "meta.json"
        meta_path.unlink()
        problems = self._check()
        self.assertTrue(any("meta.json" in p for p in problems), problems)
        meta_path.write_text("null", encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("meta.json" in p or "netem wanted" in p for p in problems), problems)

    def test_huge_memory_peak_fails_closed(self) -> None:
        # A 5000-digit memory_peak must be a problem, not an int() crash.
        self._good()
        masks_path = self.root / "bench" / "masks.tsv"
        text = masks_path.read_text(encoding="utf-8")
        masks_path.write_text(text.replace("memory_peak=1000", "memory_peak=" + "9" * 5000, 1), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("memory or OOM" in p for p in problems), problems)

    def test_null_evidence_containers_fail_closed(self) -> None:
        # Literal null parses cleanly but must never pass or crash a gate.
        self._good()
        for relative in ("bench/summary.json", "protocols/protocol-report-beam.json", "stress/summary.json"):
            path = self.root / relative
            original = path.read_text(encoding="utf-8")
            path.write_text("null", encoding="utf-8")
            problems = self._check()
            self.assertTrue(problems, (relative, problems))
            path.write_text(original, encoding="utf-8")
        self.assertEqual(self._check(), [], self._check())
        # Forged non-list/non-dict case manifests must fail, not crash.
        path = self.root / "protocols" / "protocol-report-beam.json"
        original = path.read_text(encoding="utf-8")
        payload = json.loads(original)
        for forged_cases in (5, [5], "x"):
            payload["cases"] = forged_cases
            path.write_text(json.dumps(payload), encoding="utf-8")
            problems = self._check()
            self.assertTrue(any("protocols:" in p for p in problems), (forged_cases, problems))
        path.write_text(original, encoding="utf-8")
        self.assertEqual(self._check(), [], self._check())

    def test_wrong_sha_in_a_report_fails(self) -> None:
        self._good()
        path = self.root / "bench" / "meta.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["git"]["commit"] = "e" * 40
        path.write_text(json.dumps(payload), encoding="utf-8")
        problems = self._check()
        self.assertTrue(any("bench: meta.json does not name" in item for item in problems))


class WorkflowTests(unittest.TestCase):
    def test_parallel_phases_keep_every_preprod_gate(self) -> None:
        lab = _job("lab")
        for phase in gate.PHASES:
            self.assertIn(f"matrix.phase == '{phase}'", lab)
        self.assertIn("fromJSON(inputs.suite == 'preprod' && '[\"tun\",\"protocols\",\"bench\",\"stress\"]'", lab)
        self.assertIn("fail-fast: false", lab)
        self.assertIn("timeout-minutes: ${{ fromJSON(inputs.job_timeout_minutes) }}", lab)
        self.assertIn("make verify", lab)
        self.assertIn("config_matrix.py", lab)
        self.assertIn("python3 bench/preprod.py", lab)
        self.assertIn('cp -a "$RUNNER_TEMP/bench-out/raw" "$stage/bench/"', lab)
        self.assertIn("protocol_report.py", lab)
        # The capability gate, the tool cache and the install step all skip
        # the stress suite and preprod stress phase, which need neither.
        self.assertEqual(lab.count("if: inputs.suite != 'stress' && matrix.phase != 'stress'"), 3)
        self.assertIn("name: Restore pinned lab tools", lab)
        self.assertIn("(inputs.suite != 'preprod' || matrix.phase == 'bench')", lab)
        self.assertIn("inputs.suite == 'both' || inputs.suite == 'bench'", lab)
        self.assertIn("name: preprod-gate-${{ github.run_id }}-${{ matrix.phase }}", lab)
        self.assertIn("if: always() && inputs.publish && inputs.suite != 'preprod'", lab)

    def test_final_gate_is_fail_closed_and_pinned(self) -> None:
        gate_job = _job("preprod-gate")
        self.assertIn("needs: lab", gate_job)
        self.assertIn("if: ${{ always() && inputs.suite == 'preprod' }}", gate_job)
        self.assertIn("ref: ${{ github.sha }}", gate_job)
        self.assertIn("refs/remotes/origin/prod", gate_job)
        self.assertIn("pattern: preprod-gate-${{ github.run_id }}-*", gate_job)
        self.assertIn("merge-multiple: true", gate_job)
        self.assertIn("LAB_RESULT: ${{ needs.lab.result }}", gate_job)
        self.assertIn('tests/preprod/gate.py" check', gate_job)
        self.assertNotIn("git push", gate_job)


if __name__ == "__main__":
    unittest.main()
