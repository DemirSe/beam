#!/usr/bin/env python3
"""Contract tests for the tcp-dl-1 socket diagnostics (bench/diag.py)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load():
    spec = importlib.util.spec_from_file_location("bench_diag", ROOT / "bench" / "diag.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


diag = _load()

SS_LINE = (
    "ESTAB 0 1234 10.10.1.1:443 10.10.1.2:54321 "
    "cwnd:10 ssthresh:7 rwnd:262144 rtt:250.123/12.5 retrans:0/3 "
    "skmem:(r0,w0,f0,t0) bytes_acked:999999\n"
)


def _fake(cmd):
    if "ss" in cmd:
        return SS_LINE
    return "qdisc netem 8001: root refcnt 2 limit 20000 delay 125ms\n"


class DiagTests(unittest.TestCase):
    def test_snapshot_covers_all_namespaces_and_sockets(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = diag.snapshot(tmp, "beam", 2, "t3", capture=_fake)
            text = out.read_text(encoding="utf-8")
        self.assertEqual(out.name, "beam-tcp-dl-1-r2-t3.txt")
        for ns in ("tun-client", "tun-server", "tun-target"):
            self.assertIn(f"{ns}: ss -tin", text)
        for ns in ("tun-client", "tun-server"):
            self.assertIn(f"{ns}: tc -s qdisc show", text)
        for key in ("cwnd:", "rwnd:", "rtt:", "retrans:", "skmem:"):
            self.assertIn(key, text)

    def test_snapshot_is_bounded(self):
        def big(_cmd):
            return "x" * 100000 + "\n"

        self.assertEqual(diag.MAX_BYTES, 256 * 1024)
        with tempfile.TemporaryDirectory() as tmp:
            out = diag.snapshot(tmp, "baseline", 1, "t6", capture=big, max_bytes=1024)
            self.assertLessEqual(out.stat().st_size, 1024)
            out = diag.snapshot(tmp, "baseline", 1, "final", capture=big)
            self.assertLessEqual(out.stat().st_size, diag.MAX_BYTES)
            # Odd bound cuts mid-character: decode-replace would re-expand.
            unicode_big = diag.snapshot(
                tmp, "baseline", 1, "t3", capture=lambda _cmd: "é" * 100000,
                max_bytes=diag.MAX_BYTES - 1,
            )
            self.assertLessEqual(unicode_big.stat().st_size, diag.MAX_BYTES - 1)

    def test_missing_tool_never_fails(self):
        def missing(_cmd):
            raise FileNotFoundError("ss")

        with tempfile.TemporaryDirectory() as tmp:
            out = diag.snapshot(tmp, "baseline", 1, "final", capture=missing)
            text = out.read_text(encoding="utf-8")
            self.assertEqual(diag.main([
                "--log-dir", tmp, "--arm", "baseline", "--rep", "1",
                "--mode", "snapshot", "--tag", "final",
            ]), 0)
        self.assertIn("[unavailable:", text)

    def test_sampler_writes_each_delay_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            diag.sampler(tmp, "beam", 3, delays=(0,), capture=_fake)
            self.assertTrue((Path(tmp) / "beam-tcp-dl-1-r3-t0.txt").is_file())

    def test_sampler_uses_absolute_delays(self):
        # Regression: cumulative sleeps put the t6 snapshot at ~t9, and an
        # incremental-sleep mutant drifts by the snapshot cost. Each capture
        # advances the fake clock 0.5s, so a snapshot costs 2.5s: absolute
        # deadlines sleep [3, 0.5], anything incremental sleeps [3, 3].
        clock = [0.0]
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        def slow_capture(cmd):
            clock[0] += 0.5
            return _fake(cmd)

        with tempfile.TemporaryDirectory() as tmp:
            diag.sampler(tmp, "beam", 1, delays=(3, 6), capture=slow_capture,
                         now=lambda: clock[0], sleep=fake_sleep)
            self.assertTrue((Path(tmp) / "beam-tcp-dl-1-r1-t3.txt").is_file())
            self.assertTrue((Path(tmp) / "beam-tcp-dl-1-r1-t6.txt").is_file())
        self.assertEqual(sleeps, [3, 0.5])

        # Overrun: if a snapshot passes the next deadline, no sleep follows.
        clock = [0.0]
        sleeps = []

        def overrun_capture(cmd):
            clock[0] += 10.0
            return _fake(cmd)

        with tempfile.TemporaryDirectory() as tmp:
            diag.sampler(tmp, "beam", 1, delays=(3, 6), capture=overrun_capture,
                         now=lambda: clock[0], sleep=fake_sleep)
        self.assertEqual(sleeps, [3])

    def test_summarize_extracts_stall_signals(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = diag.snapshot(tmp, "beam", 1, "t3", capture=_fake)
            stalled = SS_LINE.replace("retrans:0/3", "retrans:2/9") + "rwnd_limited 1234 bytes\n"
            (Path(tmp) / "beam-tcp-dl-1-r1-t6.txt").write_text(stalled, encoding="utf-8")
            rows = diag.summarize(tmp)
            self.assertEqual(diag.summarize(Path(tmp) / "missing"), [])
        self.assertEqual(out.name, "beam-tcp-dl-1-r1-t3.txt")
        by_tag = {row["tag"]: row for row in rows}
        self.assertEqual(by_tag["t3"]["retrans_max"], 3)
        self.assertFalse(by_tag["t3"]["degraded"])
        self.assertEqual(by_tag["t6"]["rwnd_limited_hits"], 1)
        self.assertEqual(by_tag["t6"]["retrans_max"], 9)
        self.assertEqual(by_tag["t6"]["cwnd_min"], 10)
        self.assertTrue(by_tag["t6"]["degraded"])

    def test_summarize_skips_overlong_digit_strings(self):
        # >4300-digit retrans/cwnd values must not crash int() parsing.
        with tempfile.TemporaryDirectory() as tmp:
            diag.snapshot(tmp, "beam", 1, "t3", capture=_fake)
            forged = SS_LINE.replace("retrans:0/3", "retrans:" + "9" * 5000 + "/3")
            forged = forged.replace("cwnd:10", "cwnd:" + "9" * 5000)
            (Path(tmp) / "beam-tcp-dl-1-r1-t6.txt").write_text(forged, encoding="utf-8")
            rows = diag.summarize(tmp)
        self.assertEqual([row["tag"] for row in rows], ["t3"])

    def test_run_sh_wires_sampler_and_final_snapshot(self):
        text = (ROOT / "bench" / "run.sh").read_text(encoding="utf-8")
        self.assertIn("diag.py", text)
        self.assertIn("--mode sampler", text)
        self.assertIn("--mode snapshot --tag final", text)
        sampler_at = text.index("--mode sampler")
        measure_at = text.index('measure "$arm" "$rep" tcp-dl-1')
        final_at = text.index("--mode snapshot --tag final")
        self.assertLess(sampler_at, measure_at)
        self.assertLess(measure_at, final_at)
        self.assertIn('scenario_enabled "tcp-dl-1"', text)
        self.assertIn('kill "$diag_pid"', text)
        self.assertIn("|| dl1_rc=$?", text)
        self.assertIn('[ "$dl1_rc" = "0" ] || die "measure.py failed for tcp-dl-1/$arm"', text)
        die_at = text.index('[ "$dl1_rc" = "0" ]')
        dl4_at = text.index('measure "$arm" "$rep" tcp-dl-4')
        self.assertLess(final_at, die_at)
        self.assertLess(final_at, dl4_at)
        self.assertIn('REPS="${BENCH_REPS:-5}"', text)
        self.assertIn('default="3,6"', (ROOT / "bench" / "diag.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
