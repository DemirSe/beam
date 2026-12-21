#!/usr/bin/env python3
"""Acceptance gate for the hosted paired production rehearsal."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

from report import REQUIRED, TCP_SCENARIOS, load_results

ARMS = ("baseline", "beam")
REPS = (1, 2, 3, 4, 5)
MEMORY_MAX = 768 * 1024 * 1024
CPU_MAX = "50000 100000"
# Minimum sample counts per repetition. bench/run.sh defaults sit exactly
# here; a smaller count must fail instead of quietly weakening the gate.
MIN_DNS_PLANNED = 200
MIN_UDP_SENT = 2500
MIN_UDP_LATENCY = 48
MIN_H3_SAMPLES = 10
# Relative budgets against the prod baseline arm, as paired per-rep medians.
# Absolute cgroup caps alone would let a large CPU/RSS regression pass as
# long as it stayed under the ceiling; these match the final gate exactly.
CPU_PER_GIB_PAIRED_MAX = 1.25
RSS_PAIRED_MAX = 1.5


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _num(value) -> bool:
    # A forged huge JSON int overflows math.isfinite/float(); fail closed.
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def failures(summary: dict, results: list[dict], resource_rows: str) -> list[str]:
    problems = []
    summary = _dict(summary)
    if not isinstance(results, list):
        return problems + ["benchmark results are not a list"]
    clean_results = []
    for row in results:
        if not isinstance(row, dict):
            problems.append("benchmark result row is not an object")
            continue
        if type(row.get("rep")) is not int:
            problems.append(f"benchmark result row has non-integer rep {row.get('rep')!r}")
        clean_results.append(row)
    results = clean_results
    if summary.get("headline_eligible") is not True or summary.get("valid") is not True:
        detail = [
            str(item)
            for key in ("invalid_reasons", "host_noise")
            for item in (summary.get(key) if isinstance(summary.get(key), list) else [])
        ]
        problems.append("benchmark evidence invalid or noisy: " + ", ".join(detail))
    if (summary.get("reference_arm"), summary.get("candidate_arm")) != ARMS:
        problems.append("benchmark arms must be baseline and beam")
    if _dict(summary.get("meta")).get("reps") != len(REPS):
        problems.append(f"benchmark requires {len(REPS)} repetitions")

    comparisons = _dict(summary.get("comparisons"))
    throughput = {
        scenario: _dict(comparisons.get(scenario)).get("ratio")
        for scenario in (*TCP_SCENARIOS, "https-bulk")
    }
    for scenario, value in throughput.items():
        if not type(value) in (int, float) or not _num(value) or value < 0.98:
            problems.append(f"{scenario}: throughput ratio {value!r}, expected >= 0.98")
        entry = _dict(comparisons.get(scenario))
        paired = entry.get("paired_ratio")
        paired_reps = entry.get("paired_reps")
        if not isinstance(paired_reps, list) or any(type(r) is not int for r in paired_reps):
            paired_reps = []
        paired_ratios = entry.get("paired_ratios")
        ratios_ok = (
            isinstance(paired_ratios, list)
            and len(paired_ratios) == len(REPS)
            and all(_num(x) for x in paired_ratios)
            and type(paired) in (int, float)
            and _num(paired)
            and paired == sorted(float(x) for x in paired_ratios)[len(REPS) // 2]
        )
        if (
            not type(paired) in (int, float)
            or not _num(paired)
            or paired < 0.98
            or paired_reps != list(REPS)
            or not ratios_ok
        ):
            problems.append(
                f"{scenario}: paired throughput ratio {paired!r} over "
                f"{len(paired_reps)} reps, expected >= 0.98 over {len(REPS)} reps"
            )
    log_gate = _dict(summary.get("server_log_gate"))
    if log_gate.get("status") != "pass" or log_gate.get("candidate_hits") != {}:
        problems.append(
            f"beam server log gate: status {log_gate.get('status')!r}, "
            f"hits {log_gate.get('candidate_hits')!r}, expected pass"
        )
    scanned = log_gate.get("candidate_files_scanned")
    if type(scanned) is not int or scanned < len(REPS):
        problems.append(
            f"beam server log gate: scanned {scanned!r} candidate logs, expected >= {len(REPS)}"
        )
    for scenario in ("dns-a", "h3-latency", "udp-echo"):
        entry = _dict(_dict(comparisons.get("latency")).get(scenario))
        for percentile in ("p50", "p95", "p99"):
            value = entry.get(f"{percentile}_ratio")
            if not type(value) in (int, float) or not _num(value) or not 0 < value <= 1.02:
                problems.append(f"{scenario}: {percentile} ratio {value!r}, expected <= 1.02")

    for arm in ARMS:
        for rep in REPS:
            for scenario in (*REQUIRED, "h3-latency"):
                label = f"{arm}/{rep}/{scenario}"
                rows = [
                    item for item in results
                    if (item.get("arm"), item.get("rep"), item.get("scenario")) == (arm, rep, scenario)
                ]
                if len(rows) != 1 or rows[0].get("status") != "ok":
                    problems.append(f"{label}: expected exactly one successful result")
                    continue
                row = rows[0]
                cpu = _dict(row.get("cpu"))
                if cpu.get("server_cpu_max") != CPU_MAX or cpu.get("server_memory_max") != str(MEMORY_MAX):
                    problems.append(f"{label}: missing expected CPU or memory limit readback")
                metrics = _dict(row.get("metrics"))
                if scenario in ("dns-a", "udp-echo"):
                    sent = metrics.get("sent")
                    if type(sent) is not int or sent <= 0 or type(metrics.get("received")) is not int or sent != metrics.get("received"):
                        problems.append(f"{label}: expected all UDP requests to receive a reply")
                if scenario == "udp-echo":
                    sent = metrics.get("sent")
                    if type(sent) is not int or sent < MIN_UDP_SENT:
                        problems.append(f"{label}: sent {sent!r}, expected >= {MIN_UDP_SENT} packets")
                    latency_sent = metrics.get("latency_sent")
                    if type(latency_sent) is not int or latency_sent < MIN_UDP_LATENCY:
                        problems.append(f"{label}: latency_sent {latency_sent!r}, expected >= {MIN_UDP_LATENCY}")
                if scenario == "dns-a":
                    planned = metrics.get("planned")
                    if type(planned) is not int or planned <= 0 or planned != metrics.get("sent"):
                        problems.append(
                            f"{label}: planned {planned!r} != sent {metrics.get('sent')!r}"
                        )
                    if type(planned) is int and planned < MIN_DNS_PLANNED:
                        problems.append(f"{label}: planned {planned!r}, expected >= {MIN_DNS_PLANNED} queries")
                    if metrics.get("errors") != []:
                        problems.append(f"{label}: DNS errors {metrics.get('errors')!r}")
                if scenario in ("dns-a", "h3-latency", "udp-echo"):
                    key = "rtt_samples_us" if scenario == "udp-echo" else "latency_samples_us"
                    samples = metrics.get(key, [])
                    if not isinstance(samples, list):
                        samples = []
                    if not samples or any(
                        not _num(sample) or sample <= 0
                        for sample in samples
                    ):
                        problems.append(f"{label}: missing or invalid latency samples")
                    count_key = {
                        "dns-a": "sent",
                        "h3-latency": "attempts",
                        "udp-echo": "latency_sent",
                    }[scenario]
                    if type(metrics.get(count_key)) is not int or metrics.get(count_key) != len(samples):
                        problems.append(f"{label}: retries or incomplete latency samples")
                    minimum = {"h3-latency": MIN_H3_SAMPLES}.get(scenario)
                    if minimum is not None and len(samples) < minimum:
                        problems.append(f"{label}: {len(samples)} latency samples, expected >= {minimum}")

            scope_rows = []
            for line in resource_rows.splitlines():
                fields = line.split("\t")
                if len(fields) == 5 and fields[:3] == [arm, str(rep), "server-resources"]:
                    scope_rows.append(dict(field.split("=", 1) for field in fields[4].split() if "=" in field))
            if len(scope_rows) != 1:
                problems.append(f"{arm}/{rep}: expected one server resource sample")
                continue
            scope = scope_rows[0]
            peak = scope.get("memory_peak", "")
            if (
                scope.get("memory_max") != str(MEMORY_MAX)
                or not peak.isdecimal()
                or len(peak) > len(str(MEMORY_MAX))
                or not 0 < int(peak) <= MEMORY_MAX
                or scope.get("oom") != "0"
                or scope.get("oom_kill") != "0"
            ):
                problems.append(f"{arm}/{rep}: invalid memory or OOM evidence: {scope}")

    def paired_median(scenario, extract):
        by_arm = {}
        for arm in ARMS:
            values = {}
            for row in results:
                if row.get("arm") == arm and row.get("scenario") == scenario and row.get("status") == "ok":
                    value = extract(row)
                    if _num(value) and value > 0 and type(row.get("rep")) is int:
                        values[row["rep"]] = float(value)
            by_arm[arm] = values
        ratios = [
            by_arm["beam"][rep] / by_arm["baseline"][rep]
            for rep in sorted(set(by_arm["beam"]) & set(by_arm["baseline"]))
        ]
        if len(ratios) != len(REPS):
            return None, len(ratios)
        ratios.sort()
        return ratios[len(ratios) // 2], len(ratios)

    for scenario in TCP_SCENARIOS:
        median, count = paired_median(scenario, lambda row: _dict(row.get("cpu")).get("server_s_per_gib"))
        if median is None or median >= CPU_PER_GIB_PAIRED_MAX:
            problems.append(
                f"{scenario}: paired server CPU/GiB median {median!r} over {count} reps, expected < {CPU_PER_GIB_PAIRED_MAX}"
            )
    # RSS pairing is per-rep across every scenario row, not one scenario.
    # Any measured row with unreadable RSS evidence fails closed instead of
    # being silently dropped from the pairing.
    for row in results:
        if row.get("status") != "ok":
            continue
        rss_value = _dict(row.get("mem")).get("rss_after_warmup_kib")
        if not _num(rss_value) or rss_value <= 0:
            problems.append(
                f"{row.get('arm')}/{row.get('rep')}/{row.get('scenario')}: "
                f"invalid rss_after_warmup_kib {rss_value!r}"
            )
    rss_ratios = []
    for rep in REPS:
        pair = {}
        for arm in ARMS:
            values = [
                float(_dict(row.get("mem"))["rss_after_warmup_kib"])
                for row in results
                if row.get("arm") == arm and row.get("rep") == rep and row.get("status") == "ok"
                and _num(_dict(row.get("mem")).get("rss_after_warmup_kib"))
                and _dict(row.get("mem")).get("rss_after_warmup_kib") > 0
            ]
            if values:
                pair[arm] = sorted(values)[len(values) // 2]
        if len(pair) == 2:
            rss_ratios.append(pair["beam"] / pair["baseline"])
    if len(rss_ratios) != len(REPS):
        problems.append(f"RSS: paired after-warmup ratios over {len(rss_ratios)} reps, expected {len(REPS)}")
    else:
        rss_sorted = sorted(rss_ratios)
        rss_median = rss_sorted[len(rss_sorted) // 2]
        if rss_median >= RSS_PAIRED_MAX:
            problems.append(f"RSS: paired after-warmup median {rss_median!r}, expected < {RSS_PAIRED_MAX}")

    meta = _dict(summary.get("meta"))
    qdisc = _dict(meta.get("qdisc"))
    raw_rtt = meta.get("rtt_ms")
    raw_loss = meta.get("loss_pct")
    want_delay = float(raw_rtt) / 2 if _num(raw_rtt) else None
    want_loss = float(raw_loss) if _num(raw_loss) else None
    for role in ("client", "server"):
        info = _dict(qdisc.get(role))
        drops = info.get("drops")
        if info.get("final") is not True or type(drops) is not int or drops != 0:
            problems.append(
                f"{role}: no final netem counters "
                f"(source={info.get('source')!r}, final={info.get('final')!r}, drops={drops!r})"
            )
        if want_delay is None:
            problems.append(f"{role}: netem wanted delay {raw_rtt!r}ms is invalid")
        elif want_delay is not None:
            got = info.get("delay_ms")
            if (want_delay and got is None) or (got is not None and (not _num(got) or abs(got - want_delay) > 0.5)):
                problems.append(f"{role}: netem delay {got!r}ms, wanted {want_delay:.3f}ms")
        if want_loss is None:
            problems.append(f"{role}: netem wanted loss {raw_loss!r}% is invalid")
        elif want_loss is not None:
            got = info.get("loss_pct")
            if (want_loss and got is None) or (got is not None and (not _num(got) or abs(got - want_loss) > 0.05)):
                problems.append(f"{role}: netem loss {got!r}%, wanted {want_loss:.3f}%")

    return problems


def main() -> int:
    run_dir = Path(sys.argv[1])
    try:
        summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
        resources = (run_dir / "masks.tsv").read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"::error::missing or invalid preprod evidence: {error}", file=sys.stderr)
        return 1
    problems = failures(summary, load_results(run_dir), resources)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if not problems:
        print("Preprod benchmark passed throughput, latency, delivery and server resource gates")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
