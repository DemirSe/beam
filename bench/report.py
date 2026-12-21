#!/usr/bin/env python3
"""Aggregate benchmark runs into summary.json and summary.md.

The report is deliberately conservative:

* throughput and latency use the median of the per-repetition values,
* latency percentiles pool the raw samples from every repetition,
* a scenario whose median client, target or driver core utilisation exceeded
  85% is marked producer-bound and makes the measurement invalid for the
  headline; single-repetition peaks are reported but do not condemn a scenario,
* a missing or failed scenario is never replaced by a guessed value: it is
  reported as BLOCKED or FAIL with the exact reason.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import re
import statistics
import sys
from pathlib import Path

TCP_SCENARIOS = ("tcp-dl-1", "tcp-dl-4", "tcp-ul-1", "tcp-ul-4")
REQUIRED = TCP_SCENARIOS + ("https-bulk", "udp-echo", "dns-a")
LATENCY_SCENARIOS = ("dns-a", "h3-latency", "udp-echo")
# measure.py flags a single repetition at this utilisation; build() aggregates
# the repetitions with the median before a scenario is condemned.
SATURATION_PCT = 85.0
# Above this within-arm spread the repetitions disagree and the ratio is noise.
NOISY_CELL_SPREAD = 1.5


def _finite_number(value) -> bool:
    # A forged huge JSON int overflows math.isfinite/float(); fail closed.
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _subdict(item, key) -> dict:
    value = item.get(key) if isinstance(item, dict) else None
    return value if isinstance(value, dict) else {}


def _load_perf_module():
    path = Path(__file__).with_name("perf.py")
    spec = importlib.util.spec_from_file_location("bench_perf", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PERF = _load_perf_module()


def _load_diag_module():
    path = Path(__file__).with_name("diag.py")
    spec = importlib.util.spec_from_file_location("bench_diag", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIAG = _load_diag_module()

SCENARIO_META = {
    "tcp-dl-1": {"label": "TCP download, 1 flow", "unit": "Mbit/s"},
    "tcp-dl-4": {"label": "TCP download, 4 flows", "unit": "Mbit/s"},
    "tcp-ul-1": {"label": "TCP upload, 1 flow", "unit": "Mbit/s"},
    "tcp-ul-4": {"label": "TCP upload, 4 flows", "unit": "Mbit/s"},
    "https-bulk": {"label": "HTTPS Vision Direct, 64 MiB", "unit": "MiB/s"},
    "udp-echo": {"label": "UDP echo", "unit": "kpps"},
    "dns-a": {"label": "DNS A over UDP", "unit": "ms"},
    "h3-latency": {"label": "QUIC/HTTP3 requests", "unit": "ms"},
}


def load_meta(run_dir: Path) -> dict:
    path = run_dir / "meta.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def load_results(run_dir: Path) -> list[dict]:
    results = []
    for path in sorted((run_dir / "raw").glob("*.json")):
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # JSONDecodeError, plus int digit-limit ValueError on forged rows.
            continue
        if isinstance(result, dict) and result.get("schema") == "beam-bench-run/1":
            results.append(result)
    return results


def stats(values: list[float]) -> dict | None:
    # Forged strings/huge ints must not crash sorting or median arithmetic.
    values = [value for value in values if _finite_number(value)]
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    return {
        "n": len(ordered),
        "median": statistics.median(ordered),
        "min": ordered[0],
        "max": ordered[-1],
    }


def percentile(values: list[float], pct: float) -> float | None:
    values = [value for value in values if _finite_number(value)]
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    index = min(len(ordered) - 1, max(0, int(round(pct / 100.0 * (len(ordered) - 1)))))
    return ordered[index]


def by_arm(results: list[dict], scenario: str) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for result in results:
        if result.get("scenario") != scenario:
            continue
        arm = result.get("arm", "?")
        grouped.setdefault(arm if isinstance(arm, str) else "?", []).append(result)
    for arm in grouped:
        # Forged non-int reps must not crash sorting (mixed-type TypeError).
        grouped[arm].sort(
            key=lambda item: (0, item.get("rep")) if type(item.get("rep")) is int else (1, 0)
        )
    return grouped


def ok(results: list[dict]) -> list[dict]:
    return [item for item in results if item.get("status") == "ok"]


def scenario_values(
    results: list[dict], scenario: str, arm: str, extract
) -> list[float]:
    values: list[float] = []
    for result in ok(by_arm(results, scenario).get(arm, [])):
        try:
            value = extract(result)
        except (AttributeError, KeyError, TypeError, OverflowError):
            continue
        if _finite_number(value):
            values.append(float(value))
    return values


def _arm_spread(results: list[dict], scenario: str, arm: str) -> float | None:
    """Widest-to-narrowest repetition ratio for one arm's throughput."""
    values = [value for value in scenario_values(
        results, scenario, arm, lambda item: item["metrics"]["throughput_bps"]
    ) if value and value > 0]
    if len(values) < 2:
        return None
    return max(values) / min(values)


def scenario_stats(results: list[dict], scenario: str, arm: str, extract) -> dict | None:
    return stats(scenario_values(results, scenario, arm, extract))


def latency_pairs(
    results: list[dict], scenario: str, reference: str, candidate: str
) -> tuple[dict[str, list[float]], dict]:
    """Pool latency samples from the repetitions that succeeded in both arms.

    Pooling an asymmetric repetition set shifts the sample count and therefore
    the tail percentiles, so the comparison always uses the same repetitions on
    both sides and reports which ones were dropped.
    """
    key = "rtt_samples_us" if scenario == "udp-echo" else "latency_samples_us"
    per_arm: dict[str, dict[int, list[float]]] = {"stock": {}, "beam": {}}
    for role, arm in (("stock", reference), ("beam", candidate)):
        for result in ok(by_arm(results, scenario).get(arm, [])):
            rep = result.get("rep")
            if type(rep) is not int:
                continue
            samples = _subdict(result, "metrics").get(key, [])
            if not isinstance(samples, list):
                samples = []
            per_arm[role][rep] = [
                float(value) for value in samples if _finite_number(value)
            ]
    stock_reps = set(per_arm["stock"])
    beam_reps = set(per_arm["beam"])
    paired = sorted(stock_reps & beam_reps)
    samples = {
        arm: [value for rep in paired for value in per_arm[arm][rep]]
        for arm in ("stock", "beam")
    }
    details = {
        "paired_repetitions": len(paired),
        "stock_repetitions": len(stock_reps),
        "beam_repetitions": len(beam_reps),
        "dropped_repetitions": sorted(stock_reps ^ beam_reps),
    }
    return samples, details


def fmt_value(value: float | None, unit: str | None = None) -> str:
    if value is None:
        return "n/a"
    if unit == "MiB/s":
        return f"{value:,.1f} MiB/s"
    if unit == "Mbit/s":
        return f"{value:,.1f} Mbit/s"
    if unit == "kpps":
        return f"{value:,.2f} kpps"
    if unit == "ms":
        return f"{value:,.3f} ms"
    if unit == "s/GiB":
        return f"{value:,.3f} s/GiB"
    if unit == "MiB":
        return f"{value:,.1f} MiB"
    if unit == "%":
        return f"{value:,.2f}%"
    return f"{value:,.2f}"


def fmt_stats(value: dict | None, unit: str | None = None) -> str:
    if value is None:
        return "n/a"
    return (
        f"{fmt_value(value['median'], unit)} "
        f"({fmt_value(value['min'])}–{fmt_value(value['max'])})"
    )


def fmt_ratio(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}x"


def ratio(beam: dict | None, stock: dict | None) -> float | None:
    if not beam or not stock or not stock.get("median"):
        return None
    return beam["median"] / stock["median"]


def paired_values(results, scenario, reference, candidate, extract) -> dict:
    """Per-repetition candidate/reference ratios for reps both arms ran.

    The interleaved A/B order makes same-rep pairs share runner conditions,
    so the median pair ratio stays near 1 when both arms blip together and
    drops below 0.98 only when the candidate loses rep after rep.
    """
    def by_rep(arm):
        values = {}
        for item in ok(by_arm(results, scenario).get(arm, [])):
            try:
                value = extract(item)
            except (AttributeError, KeyError, TypeError, OverflowError):
                continue
            if _finite_number(value) and value > 0 and type(item.get("rep")) is int:
                values[item["rep"]] = float(value)
        return values

    ref = by_rep(reference)
    cand = by_rep(candidate)
    reps = sorted(set(ref) & set(cand))
    ratios = [cand[rep] / ref[rep] for rep in reps]
    return {
        "paired_ratio": statistics.median(ratios) if ratios else None,
        "paired_ratios": ratios,
        "paired_reps": reps,
        "paired_spread": max(ratios) / min(ratios) if len(ratios) >= 2 else None,
    }


# Beam server log lines that must never appear in a measured rep. The two
# known startup WARNs (fd_limit, sample identity) are WARN level and match
# none of these; the counters are matched only at a non-zero value because
# the periodic metrics line prints every counter, mostly zeros.
SERVER_LOG_PATTERNS = {
    "error": re.compile(r"\bERROR\b"),
    "panic": re.compile(r"panic"),
    "replay_rejected": re.compile(r"replay_rejected=[1-9]\d*"),
    "connection_limited": re.compile(r"connection_limited=[1-9]\d*"),
    "splice_permit_exhausted": re.compile(r"splice_permit_exhausted=[1-9]\d*"),
    "splice_fd_error": re.compile(r"splice_fd_error=[1-9]\d*"),
}


def scan_server_logs(run_dir: Path) -> dict:
    """Scan the beam-binary server logs (candidate and prod baseline arms).

    Stock Xray logs are named `<arm>-r*-server.log` with a stock arm name and
    are not scanned: their format has none of these fields.
    """
    arms: dict[str, dict] = {}
    logs = run_dir / "logs"
    for arm in ("baseline", "beam"):
        files = sorted(logs.glob(f"{arm}-r*-server.log")) if logs.is_dir() else []
        hits: dict[str, dict] = {}
        scanned = 0
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            # Only a successfully read file counts as scanned evidence.
            scanned += 1
            for name, pattern in SERVER_LOG_PATTERNS.items():
                # Pattern name + count only: never copy a raw log line into
                # summary.json, which is staged as shared preprod evidence.
                found = len(pattern.findall(text))
                if found:
                    hits[name] = {"count": hits.get(name, {}).get("count", 0) + found}
        arms[arm] = {"files_scanned": scanned, "hits": hits}
    return arms


def gate_row(
    label: str,
    stock: dict | None,
    beam: dict | None,
    unit: str | None,
    comparison: float | None,
    requirement: str,
    passed: bool | None,
) -> dict:
    return {
        "label": label,
        "stock": fmt_stats(stock, unit),
        "beam": fmt_stats(beam, unit),
        "ratio": fmt_ratio(comparison),
        "requirement": requirement,
        "pass": passed,
    }


def geomean(values: list[float]) -> float | None:
    if not values or any(value <= 0 for value in values):
        return None
    return math.exp(sum(math.log(value) for value in values) / len(values))


def status_word(passed: bool | None, informational: bool = False) -> str:
    if passed is None:
        return "INFO" if informational else "BLOCKED"
    return "PASS" if passed else "FAIL"


def row_status(row: dict) -> str:
    if row.get("invalid"):
        return "INVALID"
    return status_word(row.get("pass"), bool(row.get("informational")))


def markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def build(
    run_dir: Path,
    *,
    require_complete: bool = False,
    scenarios: tuple[str, ...] | None = None,
) -> dict:
    meta = load_meta(run_dir)
    results = load_results(run_dir)
    if meta.get("large_file"):
        mib = meta["large_file"].get("bytes", 0) / 1048576.0
        SCENARIO_META["https-bulk"]["label"] = f"HTTPS Vision Direct, {mib:.0f} MiB"
    arms_present = sorted({
        item.get("arm") for item in results if isinstance(item.get("arm"), str) and item.get("arm")
    })
    reference_arm = "baseline" if "baseline" in arms_present else "stock"
    candidate_arm = "beam"
    arms = [arm for arm in (reference_arm, candidate_arm) if arm in arms_present]
    if not arms or candidate_arm not in arms_present:
        raise SystemExit(f"no benchmark results under {run_dir / 'raw'}")
    perf_data = PERF.load_perf(run_dir)
    counters = (
        PERF.summarize(perf_data, reference_arm, candidate_arm) if perf_data else {}
    )
    required = REQUIRED
    h3_required = True
    if scenarios is not None:
        allowed = set(scenarios)
        required = tuple(name for name in REQUIRED if name in allowed)
        h3_required = "h3-latency" in allowed

    comparisons: dict[str, dict] = {}
    rows: dict[str, list[dict]] = {
        "throughput": [],
        "latency": [],
        "udp": [],
        "resources": [],
    }
    blocked: list[dict] = []
    failed: list[dict] = []

    # Collect statuses once so blocked/failed rows are explicit.
    for scenario in SCENARIO_META:
        grouped = by_arm(results, scenario)
        for arm in (reference_arm, candidate_arm):
            for result in grouped.get(arm, []):
                status = result.get("status")
                if status == "blocked":
                    blocked.append(
                        {
                            "scenario": scenario,
                            "arm": arm,
                            "rep": result.get("rep"),
                            "reason": result.get("reason") or "blocked",
                        }
                    )
                elif status == "fail":
                    failed.append(
                        {
                            "scenario": scenario,
                            "arm": arm,
                            "rep": result.get("rep"),
                            "reason": result.get("reason") or "failed",
                        }
                    )

    # A saturated client/target/driver makes the throughput number a property of
    # the harness, not of the server. measure.py flags a single 10 s window, so
    # one anomalous repetition must not condemn a scenario: the median across
    # repetitions decides (like every other statistic here) and the peak is kept
    # in the reason for context.
    saturation: dict[tuple[str, str], dict[str, tuple[float, float, int]]] = {}
    for scenario in TCP_SCENARIOS + ("https-bulk",):
        for arm in (reference_arm, candidate_arm):
            samples = ok(by_arm(results, scenario).get(arm, []))
            for role, key in (
                ("client", "client_core_busy_pct"),
                ("target", "target_core_busy_pct"),
                ("driver", "driver_core_busy_pct"),
            ):
                raw_values = [_subdict(item, "cpu").get(key) for item in samples]
                values = [value for value in raw_values if _finite_number(value)]
                if any(value is not None and not _finite_number(value) for value in raw_values):
                    # Present but unreadable (NaN/bool/forged): fail closed,
                    # even when other repetitions are readable.
                    saturation.setdefault((scenario, arm), {})[role] = (
                        float("inf"),
                        float("inf"),
                        len(raw_values),
                    )
                    continue
                if not values:
                    continue
                median = statistics.median(values)
                if median >= SATURATION_PCT:
                    saturation.setdefault((scenario, arm), {})[role] = (
                        median,
                        max(values),
                        len(values),
                    )
    invalid_scenarios: set[str] = {scenario for scenario, _ in saturation}

    # --- Throughput -------------------------------------------------------
    tcp_ratios: dict[str, float | None] = {}
    for scenario in TCP_SCENARIOS:
        stock = scenario_stats(
            results, scenario, reference_arm, lambda item: item["metrics"]["throughput_bps"]
        )
        beam = scenario_stats(
            results, scenario, candidate_arm, lambda item: item["metrics"]["throughput_bps"]
        )
        current = ratio(beam, stock)
        tcp_ratios[scenario] = current
        # A wide within-arm spread means the repetitions disagree with each
        # other, so the ratio between the arms is not a measurement. Report it
        # instead of letting a 2x outlier pose as a result.
        widest = max(
            (
                value
                for value in (
                    _arm_spread(results, scenario, reference_arm),
                    _arm_spread(results, scenario, candidate_arm),
                )
                if value is not None
            ),
            default=None,
        )
        if widest is not None and widest >= NOISY_CELL_SPREAD:
            print(
                f"::warning::{scenario}: repetitions spread {widest:.2f}x within one arm; "
                "the ratio is not decision-grade"
            )
        comparisons[scenario] = {
            "stock": stock,
            "beam": beam,
            "ratio": current,
            "unit": "Mbit/s",
            "spread": widest,
            **paired_values(results, scenario, reference_arm, candidate_arm,
                            lambda item: item["metrics"]["throughput_bps"]),
        }
        scale = lambda value: value / 1e6  # noqa: E731 - local formatting only
        stock_m = stats([scale(value) for value in scenario_values(
            results, scenario, reference_arm, lambda item: item["metrics"]["throughput_bps"]
        )])
        beam_m = stats([scale(value) for value in scenario_values(
            results, scenario, candidate_arm, lambda item: item["metrics"]["throughput_bps"]
        )])
        gate = 1.15 if scenario in ("tcp-dl-1", "tcp-ul-1") else 1.10
        invalid = scenario in invalid_scenarios
        passed = None if invalid or current is None else current >= gate
        row = gate_row(
            SCENARIO_META[scenario]["label"],
            stock_m,
            beam_m,
            "Mbit/s",
            current,
            f">= {gate:.2f}x",
            passed,
        )
        row["invalid"] = invalid
        rows["throughput"].append(row)

    https_stock = scenario_stats(
        results, "https-bulk", reference_arm, lambda item: item["metrics"].get("mib_per_s")
    )
    https_beam = scenario_stats(
        results, "https-bulk", candidate_arm, lambda item: item["metrics"].get("mib_per_s")
    )
    https_ratio = ratio(https_beam, https_stock)
    comparisons["https-bulk"] = {
        "stock": https_stock,
        "beam": https_beam,
        "ratio": https_ratio,
        "unit": "MiB/s",
        **paired_values(results, "https-bulk", reference_arm, candidate_arm,
                        lambda item: item["metrics"].get("mib_per_s")),
    }
    https_invalid = "https-bulk" in invalid_scenarios
    https_row = gate_row(
        SCENARIO_META["https-bulk"]["label"],
        https_stock,
        https_beam,
        "MiB/s",
        https_ratio,
        ">= 0.98x (no regression)",
        None if https_invalid or https_ratio is None else https_ratio >= 0.98,
    )
    https_row["invalid"] = https_invalid
    rows["throughput"].append(https_row)

    # --- Latency ----------------------------------------------------------
    latency_comparisons: dict[str, dict] = {}
    latency_repetitions: dict[str, dict] = {}
    for scenario in LATENCY_SCENARIOS:
        samples_by_arm, repetition_details = latency_pairs(
            results, scenario, reference_arm, candidate_arm
        )
        latency_repetitions[scenario] = repetition_details
        stock_samples = samples_by_arm["stock"]
        beam_samples = samples_by_arm["beam"]
        entry = {
            "stock": latency_stats(stock_samples),
            "beam": latency_stats(beam_samples),
            "samples": {"stock": len(stock_samples), "beam": len(beam_samples)},
            "repetitions": repetition_details,
        }
        for percentile_name in ("p50", "p95", "p99"):
            stock_value = entry["stock"].get(percentile_name)
            beam_value = entry["beam"].get(percentile_name)
            entry[f"{percentile_name}_ratio"] = (
                beam_value / stock_value
                if stock_value and beam_value is not None
                else None
            )
        latency_comparisons[scenario] = entry
        gated = scenario in ("dns-a", "h3-latency")
        for percentile_name in ("p50", "p95", "p99"):
            stock_value = entry["stock"].get(percentile_name)
            beam_value = entry["beam"].get(percentile_name)
            current = entry[f"{percentile_name}_ratio"]
            is_gate = gated and percentile_name == "p99"
            rows["latency"].append(
                {
                    "label": f"{SCENARIO_META[scenario]['label']} {percentile_name}",
                    "stock": f"{stock_value:,.3f} ms" if stock_value is not None else "n/a",
                    "beam": f"{beam_value:,.3f} ms" if beam_value is not None else "n/a",
                    "ratio": fmt_ratio(current),
                    "requirement": "<= 1.00x" if is_gate else "informational",
                    "pass": None
                    if current is None or not is_gate
                    else current <= 1.0,
                    "informational": not is_gate,
                }
            )
    comparisons["latency"] = latency_comparisons

    # --- UDP --------------------------------------------------------------
    udp_metrics = {
        "pps": ("UDP echo packet rate", "kpps", lambda item: item["metrics"]["pps"] / 1000.0),
        "mbps": ("UDP echo throughput", "Mbit/s", lambda item: item["metrics"]["mbps"]),
        "loss_pct": ("UDP echo loss", "%", lambda item: item["metrics"]["loss_pct"]),
    }
    udp_comparisons: dict[str, dict] = {}
    for key, (label, unit, extract) in udp_metrics.items():
        stock = scenario_stats(results, "udp-echo", reference_arm, extract)
        beam = scenario_stats(results, "udp-echo", candidate_arm, extract)
        current = ratio(beam, stock)
        udp_comparisons[key] = {
            "stock": stock,
            "beam": beam,
            "ratio": current,
            **paired_values(results, "udp-echo", reference_arm, candidate_arm, extract),
        }
        if key == "loss_pct":
            passed = None
            requirement = "informational"
        else:
            passed = None if current is None else current >= 0.98
            requirement = ">= 0.98x (no regression)"
        rows["udp"].append(
            {
                "label": label,
                "stock": fmt_stats(stock, unit),
                "beam": fmt_stats(beam, unit),
                "ratio": fmt_ratio(current),
                "requirement": requirement,
                "pass": passed,
                "informational": key == "loss_pct",
            }
        )
    comparisons["udp"] = udp_comparisons

    # --- Resources --------------------------------------------------------
    cpu_ratios: dict[str, float | None] = {}
    for scenario in TCP_SCENARIOS:
        stock = scenario_stats(
            results, scenario, reference_arm, lambda item: item["cpu"].get("server_s_per_gib")
        )
        beam = scenario_stats(
            results, scenario, candidate_arm, lambda item: item["cpu"].get("server_s_per_gib")
        )
        current = ratio(beam, stock)
        cpu_ratios[scenario] = current
        rows["resources"].append(
            {
                "label": f"Server CPU per GiB, {SCENARIO_META[scenario]['label']}",
                "stock": fmt_stats(stock, "s/GiB"),
                "beam": fmt_stats(beam, "s/GiB"),
                "ratio": fmt_ratio(current),
                "requirement": "< 1.00x",
                "pass": None if current is None else current < 1.0,
            }
        )

    rss = {}
    for role, arm in (("stock", reference_arm), ("beam", candidate_arm)):
        arm_results = [
            item
            for item in results
            if item.get("arm") == arm and item.get("status") == "ok"
        ]
        warm = [_subdict(item, "mem").get("rss_after_warmup_kib") for item in arm_results]
        warm = [value for value in warm if _finite_number(value) and value > 0]
        peak = [_subdict(item, "mem").get("rss_kib") for item in arm_results]
        peak = [value for value in peak if _finite_number(value) and value > 0]
        rss[role] = {
            "after_warmup_median_kib": statistics.median(warm) if warm else None,
            "after_warmup_max_kib": max(warm) if warm else None,
            "peak_max_kib": max(peak) if peak else None,
            "fds_max": max(
                (
                    _subdict(item, "mem").get("fds", -1)
                    for item in arm_results
                    if _finite_number(_subdict(item, "mem").get("fds", -1))
                ),
                default=None,
            ),
            "threads_max": max(
                (
                    _subdict(item, "mem").get("threads", -1)
                    for item in arm_results
                    if _finite_number(_subdict(item, "mem").get("threads", -1))
                ),
                default=None,
            ),
            "client_rss_max_kib": max(
                (
                    _subdict(item, "mem").get("client_rss_kib", -1)
                    for item in arm_results
                    if _finite_number(_subdict(item, "mem").get("client_rss_kib", -1))
                    and _subdict(item, "mem").get("client_rss_kib", -1) > 0
                ),
                default=None,
            ),
        }
    rss_ratio = None
    if (
        rss.get("stock", {}).get("after_warmup_max_kib")
        and rss.get("beam", {}).get("after_warmup_max_kib")
    ):
        rss_ratio = rss["beam"]["after_warmup_max_kib"] / rss["stock"]["after_warmup_max_kib"]
    https_cpu_stock = scenario_stats(
        results, "https-bulk", reference_arm, lambda item: item["cpu"].get("server_s_per_gib")
    )
    https_cpu_beam = scenario_stats(
        results, "https-bulk", candidate_arm, lambda item: item["cpu"].get("server_s_per_gib")
    )
    rows["resources"].append(
        {
            "label": "Server CPU per GiB, HTTPS Vision Direct",
            "stock": fmt_stats(https_cpu_stock, "s/GiB"),
            "beam": fmt_stats(https_cpu_beam, "s/GiB"),
            "ratio": fmt_ratio(ratio(https_cpu_beam, https_cpu_stock)),
            "requirement": "informational",
            "pass": None,
            "informational": True,
        }
    )
    client_cpu = {}
    for role, arm in (("stock", reference_arm), ("beam", candidate_arm)):
        medians = []
        for scenario in TCP_SCENARIOS:
            value = scenario_stats(
                results,
                scenario,
                arm,
                lambda item: item["cpu"].get("client_s_per_gib"),
            )
            if value:
                medians.append(value["median"])
        client_cpu[role] = statistics.median(medians) if medians else None
    client_cpu_ratio = None
    if client_cpu.get("stock") and client_cpu.get("beam"):
        client_cpu_ratio = client_cpu["beam"] / client_cpu["stock"]
    rows["resources"].append(
        {
            "label": "Client proxy CPU per GiB (TCP median)",
            "stock": f"{client_cpu['stock']:,.3f} s/GiB"
            if client_cpu.get("stock") is not None
            else "n/a",
            "beam": f"{client_cpu['beam']:,.3f} s/GiB"
            if client_cpu.get("beam") is not None
            else "n/a",
            "ratio": fmt_ratio(client_cpu_ratio),
            "requirement": "informational",
            "pass": None,
            "informational": True,
        }
    )
    rows["resources"].append(
        {
            "label": "Server RSS after warm-up (peak)",
            "stock": f"{rss.get('stock', {}).get('after_warmup_max_kib', 0) / 1024:,.1f} MiB"
            if rss.get("stock", {}).get("after_warmup_max_kib")
            else "n/a",
            "beam": f"{rss.get('beam', {}).get('after_warmup_max_kib', 0) / 1024:,.1f} MiB"
            if rss.get("beam", {}).get("after_warmup_max_kib")
            else "n/a",
            "ratio": fmt_ratio(rss_ratio),
            "requirement": "<= 0.50x",
            "pass": None if rss_ratio is None else rss_ratio <= 0.5,
        }
    )
    rows["resources"].append(
        {
            "label": "Server file descriptors (max)",
            "stock": str(rss.get("stock", {}).get("fds_max", "n/a")),
            "beam": str(rss.get("beam", {}).get("fds_max", "n/a")),
            "ratio": "n/a",
            "requirement": "no leak",
            "pass": None,
            "informational": True,
        }
    )
    rows["resources"].append(
        {
            "label": "Server threads (max)",
            "stock": str(rss.get("stock", {}).get("threads_max", "n/a")),
            "beam": str(rss.get("beam", {}).get("threads_max", "n/a")),
            "ratio": "n/a",
            "requirement": "no leak",
            "pass": None,
            "informational": True,
        }
    )

    # Core saturation is a validity condition, not a performance result.
    core_stats: dict[str, dict] = {}
    for slot, arm in (("stock", reference_arm), ("beam", candidate_arm)):
        arm_results = [
            item
            for item in results
            if item.get("arm") == arm
            and item.get("status") == "ok"
            and item.get("scenario") in TCP_SCENARIOS
        ]
        core_stats[slot] = {}
        for role in ("server", "client", "target", "driver"):
            values = [
                _subdict(item, "cpu").get(f"{role}_core_busy_pct")
                for item in arm_results
                if _subdict(item, "cpu").get(f"{role}_core_busy_pct") is not None
            ]
            core_stats[slot][role] = stats(values)
    meta_roles = meta.get("cpu_roles", {})
    meta_client_cores = meta_roles.get("client_cores") or [meta_roles.get("client")]
    driver_shared = meta_roles.get("driver") in meta_client_cores
    rows["resources"].append(
        {
            "label": "Client + driver core busy (TCP scenarios)"
            if driver_shared
            else "Client proxy core busy (TCP scenarios)",
            "stock": fmt_stats(core_stats.get("stock", {}).get("client"), "%"),
            "beam": fmt_stats(core_stats.get("beam", {}).get("client"), "%"),
            "ratio": "n/a",
            "requirement": "< 85% (median)",
            "pass": None
            if not core_stats.get("beam", {}).get("client")
            else core_stats["beam"]["client"]["median"] < 85,
        }
    )
    rows["resources"].append(
        {
            "label": "Target core busy (TCP scenarios)",
            "stock": fmt_stats(core_stats.get("stock", {}).get("target"), "%"),
            "beam": fmt_stats(core_stats.get("beam", {}).get("target"), "%"),
            "ratio": "n/a",
            "requirement": "< 85% (median)",
            "pass": None
            if not core_stats.get("beam", {}).get("target")
            else core_stats["beam"]["target"]["median"] < 85,
        }
    )
    if not driver_shared:
        rows["resources"].append(
            {
                "label": "Driver core busy (TCP scenarios)",
                "stock": fmt_stats(core_stats.get("stock", {}).get("driver"), "%"),
                "beam": fmt_stats(core_stats.get("beam", {}).get("driver"), "%"),
                "ratio": "n/a",
                "requirement": "< 85% (median)",
                "pass": None
                if not core_stats.get("beam", {}).get("driver")
                else core_stats["beam"]["driver"]["median"] < 85,
            }
        )
    quotas = sorted({
        value
        for result in results
        for value in [_subdict(result, "cpu").get("server_cpu_max")]
        if isinstance(value, str)
    })
    if quotas:
        rows["resources"].append(
            {
                "label": "Server cgroup CPU ceiling (cpu.max)",
                "stock": ", ".join(quotas),
                "beam": ", ".join(quotas),
                "ratio": "n/a",
                "requirement": "informational",
                "pass": None,
                "informational": True,
            }
        )

    def memory_peak_mib(arm: str) -> str:
        values = [
            int(value)
            for result in results
            if result.get("arm") == arm
            for value in [str(_subdict(result, "cpu").get("server_memory_peak") or "")]
            if value.isascii() and value.isdigit() and len(value) <= 18
        ]
        return f"{max(values) / 1048576:.1f} MiB" if values else "unavailable"

    memory_maxes = {
        role: sorted({
            str(_subdict(result, "cpu").get("server_memory_max"))
            for result in results
            if result.get("arm") == arm
            and _subdict(result, "cpu").get("server_memory_max")
        })
        for role, arm in (("stock", reference_arm), ("beam", candidate_arm))
    }
    if any(memory_maxes.values()) or any(
        memory_peak_mib(arm) != "unavailable"
        for arm in (reference_arm, candidate_arm)
    ):
        rows["resources"].append(
            {
                "label": "Server cgroup memory ceiling (memory.max)",
                "stock": ", ".join(memory_maxes["stock"]) or "unavailable",
                "beam": ", ".join(memory_maxes["beam"]) or "unavailable",
                "ratio": "n/a",
                "requirement": "informational",
                "pass": None,
                "informational": True,
            }
        )
        rows["resources"].append(
            {
                "label": "Server memory peak (memory.peak)",
                "stock": memory_peak_mib("stock"),
                "beam": memory_peak_mib("beam"),
                "ratio": "n/a",
                "requirement": "informational",
                "pass": None,
                "informational": True,
            }
        )

    oom_kills: dict[str, set[str]] = {"stock": set(), "beam": set()}
    masks_path = run_dir / "masks.tsv"
    if masks_path.is_file():
        for line in masks_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) < 5 or parts[2] != "server-resources":
                continue
            if parts[0] not in oom_kills:
                continue
            for token in parts[4].split():
                key, _, value = token.partition("=")
                if key == "oom_kill":
                    oom_kills[parts[0]].add(value)
    if any(oom_kills.values()):
        rows["resources"].append(
            {
                "label": "Server OOM kills (memory.events)",
                "stock": ", ".join(sorted(oom_kills["stock"])) or "unavailable",
                "beam": ", ".join(sorted(oom_kills["beam"])) or "unavailable",
                "ratio": "n/a",
                "requirement": "informational",
                "pass": None,
                "informational": True,
            }
        )

    rows["resources"].append(
        {
            "label": "Server core busy (TCP scenarios)",
            "stock": fmt_stats(core_stats.get("stock", {}).get("server"), "%"),
            "beam": fmt_stats(core_stats.get("beam", {}).get("server"), "%"),
            "ratio": "n/a",
            "requirement": "1-vCPU model",
            "pass": None,
            "informational": True,
        }
    )

    # --- Gates ------------------------------------------------------------
    single_ratios = [tcp_ratios.get("tcp-dl-1"), tcp_ratios.get("tcp-ul-1")]
    multi_ratios = [tcp_ratios.get("tcp-dl-4"), tcp_ratios.get("tcp-ul-4")]
    p99_ratios = {
        scenario: latency_comparisons.get(scenario, {}).get("p99_ratio")
        for scenario in ("dns-a", "h3-latency")
    }
    cpu_values = [value for value in cpu_ratios.values() if value is not None]
    throughput_ratios = [
        value
        for value in list(tcp_ratios.values()) + [https_ratio]
        if value is not None
    ]
    latency_all = [
        latency_comparisons.get(scenario, {}).get(f"{name}_ratio")
        for scenario in ("dns-a", "h3-latency")
        for name in ("p50", "p95", "p99")
    ]
    latency_all = [value for value in latency_all if value is not None]

    def all_at_least(values: list[float | None], threshold: float) -> bool | None:
        if not values or any(value is None for value in values):
            return None
        return all(value >= threshold for value in values if value is not None)

    def all_at_most(values: list[float | None], threshold: float) -> bool | None:
        if not values or any(value is None for value in values):
            return None
        return all(value <= threshold for value in values if value is not None)

    aggregate = geomean([value for value in tcp_ratios.values() if value is not None])
    no_regression = None
    if throughput_ratios and latency_all:
        no_regression = all(value >= 0.98 for value in throughput_ratios) and all(
            value <= 1.02 for value in latency_all
        )
    p99_gate = all_at_most(
        [value for value in p99_ratios.values() if value is not None], 1.0
    )

    def throughput_gate(ratios: list[float | None], threshold: float,
                        scenarios: tuple[str, ...]) -> tuple[bool | None, str]:
        if any(scenario in invalid_scenarios for scenario in scenarios):
            return None, "INVALID"
        result = all_at_least(ratios, threshold)
        return result, status_word(result)

    single_pass, single_status = throughput_gate(
        single_ratios, 1.15, ("tcp-dl-1", "tcp-ul-1")
    )
    multi_pass, multi_status = throughput_gate(
        multi_ratios, 1.10, ("tcp-dl-4", "tcp-ul-4")
    )
    aggregate_invalid = any(
        scenario in invalid_scenarios for scenario in TCP_SCENARIOS
    )
    aggregate_pass = None if aggregate_invalid or aggregate is None else aggregate > 1.0
    regression_invalid = bool(invalid_scenarios)
    no_regression_pass = None if regression_invalid else no_regression
    gates = {
        "single_flow_throughput": {
            "requirement": "beam >= 1.15x stock for 1-flow download and upload",
            "pass": single_pass,
            "status": single_status,
            "ratios": single_ratios,
        },
        "multi_flow_throughput": {
            "requirement": "beam >= 1.10x stock for 4-flow download and upload",
            "pass": multi_pass,
            "status": multi_status,
            "ratios": multi_ratios,
        },
        "p99_latency": {
            "requirement": "beam p99 <= stock p99 (DNS, HTTP/3)",
            "pass": p99_gate,
            "status": status_word(p99_gate),
            "ratios": p99_ratios,
        },
        "rss_after_warmup": {
            "requirement": "beam <= 50% of stock RSS after warm-up",
            "pass": None if rss_ratio is None else rss_ratio <= 0.5,
            "status": status_word(None if rss_ratio is None else rss_ratio <= 0.5),
            "ratio": rss_ratio,
        },
        "cpu_per_gib": {
            "requirement": "beam server CPU per GiB < stock in every TCP scenario",
            "pass": None if not cpu_values else all(value < 1.0 for value in cpu_values),
            "status": status_word(
                None if not cpu_values else all(value < 1.0 for value in cpu_values)
            ),
            "ratios": cpu_ratios,
        },
        "aggregate_throughput": {
            "requirement": "geometric mean of TCP throughput ratios > 1.0",
            "pass": aggregate_pass,
            "status": "INVALID" if aggregate_invalid else status_word(aggregate_pass),
            "geomean": aggregate,
        },
        "no_regression": {
            "requirement": "no throughput < 0.98x and no latency > 1.02x",
            "pass": no_regression_pass,
            "status": "INVALID" if regression_invalid else status_word(no_regression_pass),
        },
    }
    if reference_arm != "stock":
        for gate in gates.values():
            gate["pass"] = None
            gate["requirement"] = "informational (baseline comparison)"
            gate["status"] = "INFORMATIONAL"

    # --- Validity ---------------------------------------------------------
    # netem evidence: meta.json carries the qdisc state captured right after
    # setup. A cell that requested an impairment must be able to prove it; when
    # the JSON capture failed, meta falls back to `tc` text and says so.
    raw_loss = meta.get("loss_pct")
    loss_pct = float(raw_loss) if _finite_number(raw_loss) else 0.0
    loss_invalid = raw_loss is not None and not _finite_number(raw_loss)
    raw_rtt = meta.get("rtt_ms")
    rtt_invalid = raw_rtt is not None and not _finite_number(raw_rtt)
    want_delay = float(raw_rtt) / 2 if _finite_number(raw_rtt) else 0.0
    qdisc = meta.get("qdisc") if isinstance(meta.get("qdisc"), dict) else {}
    qdisc_drops: dict[str, int] = {}
    qdisc_problems: list[str] = []
    if rtt_invalid:
        qdisc_problems.append(f"netem wanted delay {raw_rtt!r}ms is invalid")
    if loss_invalid:
        qdisc_problems.append(f"netem wanted loss {raw_loss!r}% is invalid")
    if qdisc:
        for role in ("client", "server"):
            info = qdisc.get(role) if isinstance(qdisc.get(role), dict) else {}
            if info.get("source") == "unavailable":
                if meta.get("rtt_ms") or loss_pct:
                    qdisc_problems.append(f"{role}: netem evidence unavailable")
                continue
            drops = info.get("drops")
            if type(drops) is int and drops >= 0:
                qdisc_drops[role] = drops
            else:
                qdisc_problems.append(f"{role}: netem drops {drops!r} invalid")
            got = info.get("delay_ms")
            if (want_delay and got is None) or (got is not None and (not _finite_number(got) or abs(got - want_delay) > 0.5)):
                qdisc_problems.append(
                    f"{role}: netem delay {got}ms, wanted {want_delay:.3f}ms"
                )
            got = info.get("loss_pct")
            if (loss_pct and got is None) or (got is not None and (not _finite_number(got) or abs(got - loss_pct) > 0.05)):
                qdisc_problems.append(
                    f"{role}: netem loss {got}%, wanted {loss_pct:.3f}%"
                )
    else:
        # Legacy runs have no structured evidence; keep reading their text dump
        # and strip the thousands separators `tc` prints ("dropped 1,234,").
        for name in ("tc-client-final.txt", "tc-server-final.txt"):
            path = run_dir / "logs" / name
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            drops = 0
            for line in text.splitlines():
                if "dropped" not in line:
                    continue
                parts = line.split()
                for index, part in enumerate(parts):
                    if part == "dropped" and index + 1 < len(parts):
                        digits = parts[index + 1].replace(",", "").rstrip(",")
                        if digits.isdigit():
                            drops += int(digits)
            qdisc_drops[name] = drops
    invalid: dict[str, str] = {}
    for problem in qdisc_problems:
        invalid[problem] = ""
    for (scenario, arm), roles in sorted(saturation.items()):
        detail = ", ".join(
            f"{role} median {median:.1f}%, peak {peak:.1f}%, n={count}"
            for role, (median, peak, count) in sorted(roles.items())
        )
        invalid[f"{scenario}/{arm}: role core saturated"] = detail
    for scenario in required:
        for role, arm in (("stock", reference_arm), ("beam", candidate_arm)):
            if not ok(by_arm(results, scenario).get(arm, [])):
                invalid[f"{scenario}/{arm}: missing required data"] = ""
    if len(set(arms)) < 2:
        invalid["both arms were not measured"] = ""
    # Deliberate loss makes netem drop packets by design. Its aggregate counter
    # cannot separate those from queue overflow, so a lossy cell reports device
    # drops without condemning itself (and cannot claim a drop-free result).
    if loss_pct == 0:
        for name, drops in qdisc_drops.items():
            if drops > 0:
                invalid[f"{name}: netem qdisc dropped {drops} packets"] = ""
    if require_complete:
        reps = meta.get("reps")
        for scenario in required:
            for role, arm in (("stock", reference_arm), ("beam", candidate_arm)):
                reps_seen = {
                    item.get("rep")
                    for item in ok(by_arm(results, scenario).get(arm, []))
                }
                if isinstance(reps, int) and len(reps_seen) < reps:
                    invalid[
                        f"{scenario}/{arm}: {len(reps_seen)}/{reps} repetitions"
                    ] = ""
        if h3_required and not meta.get("h3", {}).get("blocked_reason"):
            for role, arm in (("stock", reference_arm), ("beam", candidate_arm)):
                if not ok(by_arm(results, "h3-latency").get(arm, [])):
                    invalid["h3-latency: missing repetitions"] = ""

    # Server-log and socket diagnostics. Only the candidate arm gates: the
    # prod baseline arm is the reference, and its hits are reported for
    # context without condemning the candidate for a pre-existing condition.
    server_logs = scan_server_logs(run_dir)
    candidate_log = server_logs.get(candidate_arm) or {"files_scanned": 0, "hits": {}}
    candidate_hits = candidate_log.get("hits") or {}
    if candidate_hits:
        detail = ", ".join(
            f"{name} x{entry['count']}"
            for name, entry in sorted(candidate_hits.items())
        )
        invalid[f"{candidate_arm} server log gate failed"] = detail
    tcp_dl1_diag = DIAG.summarize(run_dir / "logs")
    zero_throughput = []
    for item in results:
        if item.get("scenario") != "tcp-dl-1":
            continue
        bps = _subdict(item, "metrics").get("throughput_bps")
        if item.get("status") != "ok" or not _finite_number(bps) or bps < 5e6:
            zero_throughput.append({
                "arm": item.get("arm"),
                "rep": item.get("rep"),
                "status": item.get("status"),
                "throughput_mbps": round(bps / 1e6, 3) if _finite_number(bps) else None,
            })
    diagnostics = {
        "server_logs": server_logs,
        "tcp_dl_1": tcp_dl1_diag,
        "zero_throughput_tcp_dl_1": zero_throughput,
    }
    server_log_gate = {
        "status": (
            "fail" if candidate_hits
            else "pass" if candidate_log.get("files_scanned")
            else "no-evidence"
        ),
        "candidate_arm": candidate_arm,
        "candidate_files_scanned": candidate_log.get("files_scanned", 0),
        "candidate_hits": {
            name: entry["count"] for name, entry in sorted(candidate_hits.items())
        },
        "baseline_files_scanned": (server_logs.get("baseline") or {}).get("files_scanned", 0),
    }

    invalid_reasons = [
        f"{key} ({detail})" if detail else key for key, detail in invalid.items()
    ]

    host_keys: set[str] = set()
    non_role: dict[str, list[float]] = {}
    load_threshold = meta.get("bench_max_load")
    if not isinstance(load_threshold, (int, float)):
        load_threshold = 0.3
    for key, label in (
        ("host_load1_before", "before"),
        ("host_load1_after", "after"),
    ):
        if meta.get(key) is not None and meta.get(key) > load_threshold:
            host_keys.add(
                f"host load {label}={meta[key]} "
                f"(warning threshold {load_threshold:g})"
            )
    for warning in meta.get("warnings", []):
        if not str(warning).startswith("host load"):
            host_keys.add(str(warning))
    for result in results:
        for warning in result.get("warnings", []):
            if "non-role CPU busy" in warning:
                try:
                    value = float(warning.split("(")[-1].rstrip("%)"))
                except ValueError:
                    value = None
                if value is not None:
                    non_role.setdefault(
                        f"{result['scenario']}/{result['arm']}: non-role CPU busy", []
                    ).append(value)
    noise_values = [
        _subdict(result, "cpu").get("non_role_core_busy_pct_max") for result in results
    ]
    observed_noise = [
        value for value in noise_values if _finite_number(value)
    ]
    noise_coverage = {
        "samples_total": len(noise_values),
        "samples_with_observable_cores": len(observed_noise),
        "max_pct": max(observed_noise) if observed_noise else None,
    }
    host_noise = sorted(host_keys)
    for key, values in sorted(non_role.items()):
        host_noise.append(f"{key} (max {max(values):.1f}%)")

    valid = not invalid_reasons
    headline_eligible = valid and not host_noise
    numeric_gates = [gate.get("pass") for gate in gates.values()]
    numeric_pass = (
        None if any(value is None for value in numeric_gates)
        else all(bool(value) for value in numeric_gates)
    )
    hard_requirements = {
        "aggregate_throughput": gates["aggregate_throughput"]["pass"],
        "no_regression": gates["no_regression"]["pass"],
        "valid": valid,
        "headline_eligible": headline_eligible,
    }
    hard_pass = (
        None
        if any(value is None for value in hard_requirements.values())
        else all(bool(value) for value in hard_requirements.values())
    )
    numeric_status = (
        "INFORMATIONAL"
        if reference_arm != "stock"
        else (
            "INVALID"
            if any(gate.get("status") == "INVALID" for gate in gates.values())
            else status_word(numeric_pass)
        )
    )
    hard_status = (
        "INFORMATIONAL"
        if reference_arm != "stock"
        else (
            "INVALID"
            if not valid
            or any(gate.get("status") == "INVALID" for gate in gates.values())
            else status_word(hard_pass)
        )
    )

    summary = {
        "schema": "beam-bench-summary/1",
        "run_dir": str(run_dir),
        "meta": meta,
        "arms": arms,
        "reference_arm": reference_arm,
        "candidate_arm": candidate_arm,
        "perf_present": bool(perf_data),
        "counters": counters,
        "valid": valid,
        "headline_eligible": headline_eligible,
        "invalid_reasons": invalid_reasons,
        "host_noise": host_noise,
        "noise_coverage": noise_coverage,
        "blocked": blocked,
        "failed": failed,
        "qdisc_drops": qdisc_drops,
        "diagnostics": diagnostics,
        "server_log_gate": server_log_gate,
        "gates": gates,
        "numeric_gates_pass": numeric_pass,
        "numeric_gates_status": numeric_status,
        "hard_requirements": hard_requirements,
        "hard_requirements_pass": hard_pass,
        "hard_requirements_status": hard_status,
        "comparisons": comparisons,
        "latency_repetitions": latency_repetitions,
        "resources": {
            "rss": rss,
            "cores": core_stats,
            "cpu_per_gib_ratios": cpu_ratios,
            "client_cpu_per_gib_median": client_cpu,
        },
        "scenario_meta": SCENARIO_META,
        "table_rows": rows,
    }
    return summary


def latency_stats(samples_us: list[float]) -> dict:
    samples_ms = [value / 1000.0 for value in samples_us]
    return {
        "n": len(samples_ms),
        "p50": percentile(samples_ms, 50),
        "p95": percentile(samples_ms, 95),
        "p99": percentile(samples_ms, 99),
        "min": min(samples_ms) if samples_ms else None,
        "max": max(samples_ms) if samples_ms else None,
        "unit": "ms",
    }


def render_markdown(summary: dict, *, ratio_only: bool = False) -> str:
    meta = summary.get("meta", {})
    host = meta.get("host", {})
    roles = meta.get("cpu_roles", {})
    lines: list[str] = []
    lines.append("# Local benchmark: stock Xray v26.3.27 vs beam")
    lines.append("")
    lines.append(f"Run: `{meta.get('run_id', 'unknown')}`  ")
    lines.append(f"Generated: {meta.get('finished_at', 'unknown')}  ")
    lines.append(f"Worktree: `{meta.get('worktree', 'unknown')}`  ")
    lines.append(
        f"Commit: `{meta.get('git', {}).get('commit', 'unknown')}`"
        f" (dirty={meta.get('git', {}).get('dirty', 'unknown')})  "
    )
    lines.append(
        f"Kernel: `{meta.get('kernel', 'unknown')}`  "
        f"CPU: {host.get('model', 'unknown')} "
        f"({host.get('logical_cpus', '?')} logical threads)"
    )
    lines.append("")
    lines.append("## Conditions")
    lines.append("")
    client_cores = roles.get("client_cores") or [roles.get("client")]
    shared_driver = roles.get("driver") in client_cores
    client_label = (
        f"client + driver `CPU {','.join(str(core) for core in client_cores)}`"
        if shared_driver
        else f"client proxy `CPU {','.join(str(core) for core in client_cores)}`"
    )
    driver_label = (
        ""
        if shared_driver
        else f", driver `CPU {roles.get('driver')}`"
    )
    lines.append(
        f"- CPU roles: server `CPU {roles.get('server')}`, "
        f"{client_label}, "
        f"target `CPU {roles.get('target')}`{driver_label}; free: "
        f"{', '.join(str(core) for core in roles.get('free', []))}"
    )
    masks = roles.get("masks") or {}
    if any(masks.values()):
        lines.append(
            f"- Actual affinity masks: server `{masks.get('server')}`, "
            f"client `{masks.get('client')}`, target `{masks.get('target')}`"
        )
    lines.append(
        f"- Repetitions: {meta.get('reps', '?')} per arm, "
        f"{meta.get('duration_s', '?')} s per bulk scenario, warm-up excluded."
    )
    lines.append(
        f"- netem RTT: {meta.get('rtt_ms', 0)} ms total "
        f"({meta.get('rtt_ms', 0) / 2:.3g} ms on each veth); "
        f"injected loss: {meta.get('loss_pct', 0)}%; target link clean."
    )
    lines.append(
        f"- Host load threshold: {meta.get('bench_max_load', 0.3)} "
        "(1-minute average)."
    )
    lines.append(
        "- Client: sing-box v1.14.3 full TUN, utls chrome, "
        "VLESS + REALITY + Vision, XUDP; byte-identical config for both arms."
    )
    binaries = meta.get("binaries", {})
    for name in ("beam", "stock", "singbox", "iperf3", "h3_origin"):
        item = binaries.get(name) or {}
        if item.get("sha256"):
            lines.append(f"- {name}: `{item['path']}` sha256 `{item['sha256'][:16]}…`")
    lines.append(
        f"- Host load: before {meta.get('host_load1_before', 'n/a')}, "
        f"after {meta.get('host_load1_after', 'n/a')}."
    )
    if meta.get("large_file"):
        lines.append(
            f"- HTTPS payload: {meta['large_file']['bytes'] / 1048576:.0f} MiB, "
            f"sha256 `{(meta['large_file'].get('sha256') or '')[:16]}…`."
        )
    h3 = meta.get("h3", {})
    lines.append(
        f"- HTTP/3 origin: {'ready' if h3.get('available') else 'BLOCKED'}"
        + (f" ({h3.get('blocked_reason')})" if not h3.get("available") else "")
    )
    lines.append("")

    lines.append("## Gates")
    lines.append("")
    gate_rows = []
    for key, gate in summary["gates"].items():
        gate_rows.append(
            [
                key,
                gate.get("requirement", ""),
                "INFO"
                if ratio_only
                else gate.get("status", status_word(gate.get("pass"))),
            ]
        )
    lines.append(
        markdown_table(["Gate", "Requirement", "Result"], gate_rows)
    )
    lines.append("")

    lines.append("## Throughput (median, min–max over repetitions)")
    lines.append("")
    lines.append(
        markdown_table(
            ["Metric", "stock Xray", "beam", "ratio (beam/stock)", "Gate", "Result"],
            [
                [
                    row["label"],
                    row["stock"],
                    row["beam"],
                    row["ratio"],
                    row["requirement"],
                    row_status(row),
                ]
                for row in summary["table_rows"]["throughput"]
            ],
        )
    )
    lines.append("")

    lines.append("## UDP")
    lines.append("")
    lines.append(
        markdown_table(
            ["Metric", "stock Xray", "beam", "ratio (beam/stock)", "Requirement", "Result"],
            [
                [
                    row["label"],
                    row["stock"],
                    row["beam"],
                    row["ratio"],
                    row["requirement"],
                    row_status(row),
                ]
                for row in summary["table_rows"]["udp"]
            ],
        )
    )
    lines.append("")

    lines.append("## Latency (pooled samples, p50/p95/p99)")
    lines.append("")
    dropped = {
        scenario: details
        for scenario, details in (summary.get("latency_repetitions") or {}).items()
        if details.get("dropped_repetitions")
    }
    if dropped:
        lines.append(
            "Pooling uses only the repetitions that succeeded in both arms; the "
            "following repetitions were dropped from both sides:"
        )
        lines.append("")
        for scenario, details in sorted(dropped.items()):
            lines.append(
                f"- `{scenario}`: paired {details['paired_repetitions']} of "
                f"{max(details['stock_repetitions'], details['beam_repetitions'])}, "
                f"dropped repetitions {details['dropped_repetitions']} "
                f"(stock {details['stock_repetitions']}, beam {details['beam_repetitions']})"
            )
        lines.append("")
    lines.append(
        markdown_table(
            ["Metric", "stock Xray", "beam", "ratio (beam/stock)", "Requirement", "Result"],
            [
                [
                    row["label"],
                    row["stock"],
                    row["beam"],
                    row["ratio"],
                    row["requirement"],
                    row_status(row),
                ]
                for row in summary["table_rows"]["latency"]
            ],
        )
    )
    lines.append("")

    lines.append("## Resources")
    lines.append("")
    lines.append(
        markdown_table(
            ["Metric", "stock Xray", "beam", "ratio", "Requirement", "Result"],
            [
                [
                    row["label"],
                    row["stock"],
                    row["beam"],
                    row["ratio"],
                    row["requirement"],
                    row_status(row),
                ]
                for row in summary["table_rows"]["resources"]
            ],
        )
    )
    lines.append("")

    lines.append("## Validity")
    lines.append("")
    if ratio_only:
        lines.append(
            "- Ratio-only mode: gate results are informational; summary.json "
            "keeps the strict verdicts."
        )
    else:
        lines.append(
            f"- Measurement valid (no client/target saturation, required data present): "
            f"**{'yes' if summary['valid'] else 'no'}**"
        )
        lines.append(
            f"- Headline eligible (also free of host noise): "
            f"**{'yes' if summary['headline_eligible'] else 'no'}**"
        )
        lines.append(
            f"- All numeric gates: **{summary.get('numeric_gates_status', 'BLOCKED')}**"
        )
        lines.append(
            f"- Hard requirements (aggregate + no regression + valid + clean host): "
            f"**{summary.get('hard_requirements_status', 'BLOCKED')}**"
        )
    if summary["invalid_reasons"]:
        lines.append("- Invalidating conditions:")
        for reason in summary["invalid_reasons"]:
            lines.append(f"  - {reason}")
    if summary["host_noise"]:
        lines.append("- Host noise:")
        for reason in summary["host_noise"]:
            lines.append(f"  - {reason}")
    if summary["blocked"]:
        lines.append("")
        lines.append("### BLOCKED")
        lines.append("")
        lines.append(markdown_table(
            ["Scenario", "Arm", "Reason"],
            [
                [item["scenario"], item["arm"], item["reason"]]
                for item in summary["blocked"]
            ],
        ))
    if summary["failed"]:
        lines.append("")
        lines.append("### FAILED")
        lines.append("")
        lines.append(markdown_table(
            ["Scenario", "Arm", "Reason"],
            [
                [item["scenario"], item["arm"], item["reason"]]
                for item in summary["failed"]
            ],
        ))
    diagnostics = summary.get("diagnostics") or {}
    server_logs = diagnostics.get("server_logs") or {}
    diag_rows = diagnostics.get("tcp_dl_1") or []
    zero_rows = diagnostics.get("zero_throughput_tcp_dl_1") or []
    if server_logs or diag_rows or zero_rows:
        lines.append("")
        lines.append("## Diagnostics")
        lines.append("")
        lines.append("### Server logs")
        lines.append("")
        for arm in ("baseline", "beam"):
            entry = server_logs.get(arm)
            if not entry:
                continue
            hits = entry.get("hits") or {}
            if hits:
                detail = ", ".join(
                    f"{name} x{item['count']}"
                    for name, item in sorted(hits.items())
                )
            else:
                detail = "no ERROR, panic or non-zero replay/connection/splice counter"
            lines.append(
                f"- `{arm}`: {entry.get('files_scanned', 0)} log file(s) scanned; {detail}."
            )
        paired_rows = []
        for scenario in (*TCP_SCENARIOS, "https-bulk"):
            entry = (summary.get("comparisons") or {}).get(scenario) or {}
            if entry.get("paired_ratios") is None:
                continue
            paired_rows.append([
                scenario,
                fmt_ratio(entry.get("paired_ratio")),
                str(len(entry.get("paired_ratios") or [])),
                fmt_ratio(entry.get("paired_spread")),
            ])
        if paired_rows:
            lines.append("")
            lines.append("### Paired ratios (median of per-repetition candidate/reference)")
            lines.append("")
            lines.append(markdown_table(["Scenario", "Paired median", "Reps", "Spread"], paired_rows))
        if diag_rows:
            lines.append("")
            lines.append("### tcp-dl-1 socket snapshots")
            lines.append("")
            lines.append(markdown_table(
                ["Arm", "Rep", "Tag", "rwnd_limited", "Retrans max", "cwnd min", "Degraded"],
                [
                    [
                        str(row.get("arm")),
                        str(row.get("rep")),
                        str(row.get("tag")),
                        str(row.get("rwnd_limited_hits")),
                        str(row.get("retrans_max")),
                        str(row.get("cwnd_min")),
                        "yes" if row.get("degraded") else "no",
                    ]
                    for row in diag_rows
                ],
            ))
        lines.append("")
        if zero_rows:
            lines.append("Zero/degraded-throughput tcp-dl-1 intervals (< 5 Mbit/s or not ok):")
            lines.append("")
            for row in zero_rows:
                lines.append(
                    f"- `{row.get('arm')}` r{row.get('rep')}: "
                    f"{row.get('status')} "
                    f"({row.get('throughput_mbps')} Mbit/s)"
                )
            lines.append("")
        else:
            lines.append("No zero-throughput tcp-dl-1 interval.")
            lines.append("")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- Unprivileged user namespace: perf tracepoints, IRQ affinity and "
        "sysctls are unavailable, so syscall/wakeup/splice gates are not "
        "measured. Use the privileged acceptance run for those."
    )
    lines.append(
        "- A throughput scenario whose client, target or driver core median is "
        "at or above 85% is reported as INVALID, not as a pass or fail. "
        "Single-repetition peaks are shown in the resource rows but do not "
        "condemn a scenario."
    )
    coverage = summary.get("noise_coverage") or {}
    observed = coverage.get("samples_with_observable_cores") or 0
    total = coverage.get("samples_total") or 0
    if total and not observed:
        lines.append(
            "- Host-noise coverage: role cores and their hyperthread siblings "
            "claimed every logical CPU, so no core was left to observe and the "
            "CPU noise metric is empty. Only the settled host load average "
            "reports interference here, and it cannot see load that exists "
            "solely inside the measurement windows."
        )
    else:
        lines.append(
            f"- Host-noise coverage: {observed} of {total} measurements had an "
            "observable non-role core (a role core's hyperthread siblings are "
            f"excluded); observed peak {coverage.get('max_pct')}%."
        )
    lines.append(
        "- HTTP/3 uses the test-only local origin; it is not a general QUIC "
        "capacity test."
    )
    if (meta.get("loss_pct") or 0) > 0:
        lines.append(
            "- Packet loss is injected deliberately. netem's aggregate drop "
            "counter does not separate intended loss from queue overflow, so "
            "this cell cannot claim a drop-free measurement and overlimits do "
            "not prove the difference."
        )
    if any(
        (meta.get("qdisc") or {}).get(role, {}).get("source") == "text"
        for role in ("client", "server")
    ):
        lines.append(
            "- netem evidence came from text `tc` output, so the applied delay "
            "and loss were not re-verified from JSON."
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument("--markdown", type=Path, default=None)
    parser.add_argument("--ratio-only", action="store_true")
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument(
        "--scenarios",
        default="all",
        help="comma list of measured scenarios (all = every required scenario)",
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    scenarios = None
    if args.scenarios != "all":
        scenarios = tuple(
            part for part in args.scenarios.split(",") if part
        )
    summary = build(
        args.run,
        require_complete=args.require_complete,
        scenarios=scenarios,
    )
    json_path = args.json or args.run / "summary.json"
    markdown_path = args.markdown or args.run / "summary.md"
    markdown = render_markdown(summary, ratio_only=args.ratio_only)
    json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    markdown_path.write_text(markdown, encoding="utf-8")

    if not args.quiet:
        print()
        print(f"== benchmark summary: {args.run} ==")
        print()
        print(markdown)
    print(f"summary: {json_path}")
    print(f"markdown: {markdown_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
