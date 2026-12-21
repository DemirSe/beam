#!/usr/bin/env python3
"""Record and check evidence from the four parallel preprod phases.

The phase jobs write one provenance file and their own report files. The final
gate reads those artifacts and fails closed when a phase is missing, failed,
duplicated, or tested different commits.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "beam-preprod-evidence/1"
PHASES = ("tun", "protocols", "bench", "stress")
MODES = ("xudp", "legacy", "packetaddr")
PROBES = (
    "tcp-http-v4", "tcp-http-v6", "udp-echo", "udp-echo-v6",
    "dns-udp", "dns-udp-v6", "quic-udp", "https-direct",
)
# Probes that only the beam-client TUN arm can decide: sing-tun drops every
# IPv4 fragment, so the inner-datagram sizes above the MTU are unobservable on
# the sing-box arm and it reports SKIP there.
CLIENT_PROBES = ("udp-inner-size",)
SHA = re.compile(r"^[0-9a-f]{40}$")
BENCH_REPS = 5
TCP_SCENARIOS = ("tcp-dl-1", "tcp-dl-4", "tcp-ul-1", "tcp-ul-4")
BENCH_SCENARIOS = (*TCP_SCENARIOS, "https-bulk", "udp-echo", "dns-a", "h3-latency")
MEMORY_MAX = 768 * 1024 * 1024
CPU_MAX = "50000 100000"
# Mirrors bench/preprod.py exactly; the final gate re-derives these from the
# staged raw rows instead of trusting summary.json alone.
MIN_DNS_PLANNED = 200
MIN_UDP_SENT = 2500
MIN_UDP_LATENCY = 48
MIN_H3_SAMPLES = 10
CPU_PER_GIB_PAIRED_MAX = 1.25
RSS_PAIRED_MAX = 1.5
ARMS = ("baseline", "beam")
REPS = (1, 2, 3, 4, 5)


def _protocol_cases() -> list[str]:
    path = ROOT / "tests" / "tun" / "protocol_report.py"
    spec = importlib.util.spec_from_file_location("beam_protocol_report", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the protocol case contract")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return list(module.REQUIRED_CASES)


def record(out: Path, phase: str, commit: str, baseline: str, run_id: str) -> None:
    """Write the provenance file that a phase uploads after its gates pass."""
    if phase not in PHASES:
        raise ValueError(f"unknown preprod phase: {phase}")
    if not SHA.fullmatch(commit) or not SHA.fullmatch(baseline):
        raise ValueError("candidate and baseline must be full commit SHAs")
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": SCHEMA,
        "phase": phase,
        "commit": commit,
        "baseline": baseline,
        "suite": "preprod",
        "profile": "standard",
        "publish": False,
        "run_id": run_id,
    }
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _json(path: Path, problems: list[str]):
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        problems.append(f"{path}: unreadable JSON: {error}")
        return None
    if parsed is None:
        # A literal null parses cleanly but is never valid evidence.
        problems.append(f"{path}: JSON is null")
    return parsed


def _text(path: Path, problems: list[str]):
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        problems.append(f"{path}: unreadable file: {error}")
        return None


def _tun(root: Path, commit: str, problems: list[str]) -> None:
    for mode in MODES:
        base = root / "tun" / mode
        env = _text(base / "environment.txt", problems)
        if env is not None:
            for expected in (f"commit={commit}", f"udp_mode={mode}"):
                if expected not in env.splitlines():
                    problems.append(f"tun/{mode}: environment.txt has no {expected}")
        rows = _text(base / "results-beam.tsv", problems)
        if rows is None:
            continue
        for probe in PROBES:
            statuses = [
                fields[1]
                for line in rows.splitlines()
                if len(fields := line.split("\t")) >= 2 and fields[0] == probe
            ]
            if statuses != ["PASS"]:
                problems.append(f"tun/{mode}: {probe}={statuses or ['MISSING']}")
        client_rows = _text(base / "results-beam-client.tsv", problems)
        if client_rows is None:
            problems.append(
                f"tun/{mode}: beam-client evidence missing "
                f"(results-beam-client.tsv, needed for {', '.join(CLIENT_PROBES)})"
            )
            continue
        for probe in CLIENT_PROBES:
            statuses = [
                fields[1]
                for line in client_rows.splitlines()
                if len(fields := line.split("\t")) >= 2 and fields[0] == probe
            ]
            if statuses != ["PASS"]:
                problems.append(
                    f"tun/{mode}: beam-client {probe}={statuses or ['MISSING']}"
                )


def _protocols(root: Path, commit: str, problems: list[str]) -> None:
    report = _dict(_json(root / "protocols" / "protocol-report-beam.json", problems))
    if report is not None:
        for key, want in (
            ("commit", commit), ("arm", "beam"), ("complete", True),
            ("missing", []), ("duplicates", []),
        ):
            if report.get(key) != want:
                problems.append(f"protocols: {key}={report.get(key)!r}, expected {want!r}")
        try:
            required = _protocol_cases()
        except RuntimeError as error:
            problems.append(str(error))
            required = []
        cases = report.get("cases")
        if not isinstance(cases, list):
            cases = []
        cases = [_dict(case) for case in cases]
        names = [case.get("name") for case in cases]
        if len(names) != len(required) or len(set(names)) != len(names) or set(names) != set(required):
            problems.append(f"protocols: case manifest has {len(names)} rows, expected {len(required)} unique cases")
        bad = [case.get("name") for case in cases if case.get("status") not in ("PASS", "WARN", "INFO")]
        if bad:
            problems.append(f"protocols: rejected case statuses: {bad}")
    env = _text(root / "protocols" / "environment.txt", problems)
    if env is not None:
        for expected in ("rtt_ms=250", "loss_pct=0", "udp_mode=xudp"):
            if expected not in env.splitlines():
                problems.append(f"protocols: environment.txt has no {expected}")


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _finite(value) -> bool:
    # bool is an int subclass: a forged `true` must not pass as 1.0. A huge
    # JSON int overflows float() downstream; reject it here instead.
    if type(value) not in (int, float):
        return False
    try:
        float(value)
    except OverflowError:
        return False
    return value == value and value not in (float("inf"), float("-inf"))


def _bench(root: Path, commit: str, baseline: str, problems: list[str]) -> None:
    meta = _dict(_json(root / "bench" / "meta.json", problems))
    if meta:
        git = _dict(meta.get("git"))
        if git.get("commit") != commit:
            problems.append("bench: meta.json does not name the candidate commit")
        if git.get("dirty") is not False:
            problems.append("bench: meta.json does not prove a clean candidate worktree")
        if meta.get("arms") != ["baseline", "beam"] or meta.get("reps") != BENCH_REPS:
            problems.append(f"bench: meta.json does not name the {BENCH_REPS}-repetition baseline cell")
        if _dict(meta.get("baseline_git")).get("commit") != baseline:
            problems.append("bench: meta.json does not name the prod baseline commit the baseline binary was built from")
        if meta.get("duration_s") != 10 or meta.get("rtt_ms") != 250 or type(meta.get("loss_pct")) not in (int, float) or meta.get("loss_pct") != 0:
            problems.append("bench: meta.json does not prove the standard 10 s / 250 ms / 0% loss cell")
    summary = _json(root / "bench" / "summary.json", problems)
    if summary is not None:
        summary = _dict(summary)
        if summary.get("valid") is not True or summary.get("headline_eligible") is not True:
            problems.append("bench: summary.json is not valid and headline eligible")
        if (summary.get("reference_arm"), summary.get("candidate_arm")) != ("baseline", "beam"):
            problems.append("bench: summary.json has the wrong arms")
        summary_meta = _dict(summary.get("meta"))
        if _dict(summary_meta.get("git")).get("commit") != commit:
            problems.append("bench: summary.json does not name the candidate commit")
        if _dict(summary_meta.get("baseline_git")).get("commit") != baseline:
            problems.append("bench: summary.json does not name the prod baseline commit")
        log_gate = _dict(summary.get("server_log_gate"))
        scanned = log_gate.get("candidate_files_scanned")
        if log_gate.get("status") != "pass" or log_gate.get("candidate_hits") != {}:
            problems.append(f"bench: candidate server log gate is {log_gate.get('status')!r} with hits {log_gate.get('candidate_hits')!r}")
        if type(scanned) is not int or scanned < BENCH_REPS:
            problems.append(f"bench: candidate server log gate scanned {scanned!r} logs, expected >= {BENCH_REPS}")
        qdisc = _dict(summary_meta.get("qdisc"))
        # Wants come from meta.json (pinned above), never from the summary
        # being checked: a forged summary cannot lower its own bar.
        raw_rtt = meta.get("rtt_ms")
        raw_loss = meta.get("loss_pct")
        want_delay = float(raw_rtt) / 2 if _finite(raw_rtt) else None
        want_loss = float(raw_loss) if _finite(raw_loss) else None
        for role in ("client", "server"):
            info = _dict(qdisc.get(role))
            drops = info.get("drops")
            if info.get("final") is not True or type(drops) is not int or drops != 0:
                problems.append(f"bench: {role} netem counters source={info.get('source')!r} final={info.get('final')!r} drops={drops!r}")
            if want_delay is None:
                problems.append(f"bench: {role} netem wanted delay {raw_rtt!r}ms is invalid")
            elif want_delay is not None:
                got = info.get("delay_ms")
                if (want_delay and got is None) or (got is not None and (not _finite(got) or abs(got - want_delay) > 0.5)):
                    problems.append(f"bench: {role} netem delay {got!r}ms, wanted {want_delay:.3f}ms")
            if want_loss is None:
                problems.append(f"bench: {role} netem wanted loss {raw_loss!r}% is invalid")
            elif want_loss is not None:
                got = info.get("loss_pct")
                if (want_loss and got is None) or (got is not None and (not _finite(got) or abs(got - want_loss) > 0.05)):
                    problems.append(f"bench: {role} netem loss {got!r}%, wanted {want_loss:.3f}%")
        comparisons = _dict(summary.get("comparisons"))
        for scenario in (*TCP_SCENARIOS, "https-bulk"):
            entry = _dict(comparisons.get(scenario))
            ratio = entry.get("ratio")
            paired = entry.get("paired_ratio")
            paired_ratios = entry.get("paired_ratios")
            if not isinstance(paired_ratios, list):
                paired_ratios = []
            ratios_ok = (
                len(paired_ratios) == BENCH_REPS
                and all(_finite(x) for x in paired_ratios)
                and _finite(paired)
                and paired == sorted(float(x) for x in paired_ratios)[BENCH_REPS // 2]
            )
            if not _finite(ratio) or ratio < 0.98:
                problems.append(f"bench: {scenario} throughput ratio {ratio!r}, expected >= 0.98")
            paired_reps = entry.get("paired_reps")
            reps_ok = (
                isinstance(paired_reps, list)
                and all(type(r) is int for r in paired_reps)
                and paired_reps == list(REPS)
            )
            if not _finite(paired) or paired < 0.98 or not ratios_ok or not reps_ok:
                problems.append(f"bench: {scenario} paired ratio {paired!r} over {len(paired_ratios)} reps, expected >= 0.98 over {BENCH_REPS} reps")
        for scenario in ("dns-a", "h3-latency", "udp-echo"):
            entry = _dict(_dict(comparisons.get("latency")).get(scenario))
            for percentile in ("p50", "p95", "p99"):
                value = entry.get(f"{percentile}_ratio")
                if not _finite(value) or not 0 < value <= 1.02:
                    problems.append(f"bench: {scenario} {percentile} ratio {value!r}, expected <= 1.02")
        _bench_rows(root, problems)


def _bench_rows(root: Path, problems: list[str]) -> None:
    """Re-derive per-repetition delivery, limits and relative budgets.

    Mirrors bench/preprod.py from the staged raw rows and masks.tsv, so a
    summary.json edited after the bench job cannot pass this final gate.
    """
    raw_dir = root / "bench" / "raw"
    rows: list[dict] = []
    if raw_dir.is_dir():
        for path in sorted(raw_dir.glob("*.json")):
            try:
                row = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                problems.append(f"bench: unreadable raw result {path.name}")
                continue
            if isinstance(row, dict):
                rows.append(row)
    if not rows:
        problems.append("bench: no staged raw results")
        return
    for row in rows:
        if type(row.get("rep")) is not int:
            problems.append(f"bench: raw result has non-integer rep {row.get('rep')!r}")
        if row.get("status") == "ok":
            rss_value = _dict(row.get("mem")).get("rss_after_warmup_kib")
            if not _finite(rss_value) or rss_value <= 0:
                problems.append(
                    f"bench: {row.get('arm')}/{row.get('rep')}/{row.get('scenario')}: "
                    f"invalid rss_after_warmup_kib {rss_value!r}"
                )
    for arm in ARMS:
        for rep in REPS:
            for scenario in BENCH_SCENARIOS:
                label = f"bench: {arm}/{rep}/{scenario}"
                matched = [r for r in rows if (r.get("arm"), r.get("rep"), r.get("scenario")) == (arm, rep, scenario)]
                if len(matched) != 1 or matched[0].get("status") != "ok":
                    problems.append(f"{label}: expected exactly one successful result")
                    continue
                row = matched[0]
                cpu = _dict(row.get("cpu"))
                if cpu.get("server_cpu_max") != CPU_MAX or cpu.get("server_memory_max") != str(MEMORY_MAX):
                    problems.append(f"{label}: missing expected CPU or memory limit readback")
                metrics = _dict(row.get("metrics"))
                if scenario in ("dns-a", "udp-echo"):
                    sent = metrics.get("sent")
                    if type(sent) is not int or sent <= 0 or type(metrics.get("received")) is not int or sent != metrics.get("received"):
                        problems.append(f"{label}: expected all UDP requests to receive a reply")
                if scenario == "udp-echo":
                    if type(metrics.get("sent")) is not int or metrics["sent"] < MIN_UDP_SENT:
                        problems.append(f"{label}: sent {metrics.get('sent')!r}, expected >= {MIN_UDP_SENT} packets")
                    if type(metrics.get("latency_sent")) is not int or metrics["latency_sent"] < MIN_UDP_LATENCY:
                        problems.append(f"{label}: latency_sent {metrics.get('latency_sent')!r}, expected >= {MIN_UDP_LATENCY}")
                if scenario == "dns-a":
                    planned = metrics.get("planned")
                    if type(planned) is not int or planned < MIN_DNS_PLANNED or planned != metrics.get("sent"):
                        problems.append(f"{label}: planned {planned!r} != sent {metrics.get('sent')!r} or below {MIN_DNS_PLANNED}")
                    if metrics.get("errors") != []:
                        problems.append(f"{label}: DNS errors {metrics.get('errors')!r}")
                if scenario in ("dns-a", "h3-latency", "udp-echo"):
                    key = "rtt_samples_us" if scenario == "udp-echo" else "latency_samples_us"
                    samples = metrics.get(key)
                    if not isinstance(samples, list):
                        samples = []
                    if not samples or any(not _finite(s) or s <= 0 for s in samples):
                        problems.append(f"{label}: missing or invalid latency samples")
                    count_key = {"dns-a": "sent", "h3-latency": "attempts", "udp-echo": "latency_sent"}[scenario]
                    if type(metrics.get(count_key)) is not int or metrics.get(count_key) != len(samples):
                        problems.append(f"{label}: retries or incomplete latency samples")
                    if scenario == "h3-latency" and len(samples) < MIN_H3_SAMPLES:
                        problems.append(f"{label}: {len(samples)} latency samples, expected >= {MIN_H3_SAMPLES}")
    resources = _text(root / "bench" / "masks.tsv", problems) or ""
    for arm in ARMS:
        for rep in REPS:
            scoped = []
            for line in resources.splitlines():
                fields = line.split("\t")
                if len(fields) == 5 and fields[:3] == [arm, str(rep), "server-resources"]:
                    scoped.append(dict(f.split("=", 1) for f in fields[4].split() if "=" in f))
            if len(scoped) != 1:
                problems.append(f"bench: {arm}/{rep}: expected one server resource sample")
                continue
            scope = scoped[0]
            peak = scope.get("memory_peak", "")
            if scope.get("memory_max") != str(MEMORY_MAX) or not peak.isdecimal() or len(peak) > len(str(MEMORY_MAX)) or not 0 < int(peak) <= MEMORY_MAX or scope.get("oom") != "0" or scope.get("oom_kill") != "0":
                problems.append(f"bench: {arm}/{rep}: invalid memory or OOM evidence: {scope}")
    def paired_median(scenario, extract):
        by_arm = {}
        for arm in ARMS:
            values = {}
            for row in rows:
                if row.get("arm") == arm and row.get("scenario") == scenario and row.get("status") == "ok":
                    value = extract(row)
                    if _finite(value) and value > 0 and type(row.get("rep")) is int:
                        values[row["rep"]] = float(value)
            by_arm[arm] = values
        ratios = sorted(by_arm["beam"][rep] / by_arm["baseline"][rep] for rep in set(by_arm["beam"]) & set(by_arm["baseline"]))
        if len(ratios) != len(REPS):
            return None
        return ratios[len(ratios) // 2]
    for scenario in TCP_SCENARIOS:
        median = paired_median(scenario, lambda r: _dict(r.get("cpu")).get("server_s_per_gib"))
        if median is None or median >= CPU_PER_GIB_PAIRED_MAX:
            problems.append(f"bench: {scenario} paired server CPU/GiB median {median!r}, expected < {CPU_PER_GIB_PAIRED_MAX} over {BENCH_REPS} reps")
    # Recompute throughput and latency verdicts from raw rows; nothing in
    # summary.json comparisons is trusted without this cross-check.
    def median(values):
        ordered = sorted(values)
        return ordered[len(ordered) // 2] if len(ordered) % 2 else (ordered[len(ordered) // 2 - 1] + ordered[len(ordered) // 2]) / 2
    def percentile(values, pct):
        ordered = sorted(values)
        return ordered[min(len(ordered) - 1, max(0, round(pct / 100.0 * (len(ordered) - 1))))]
    def values_by_arm(scenario, extract):
        by_arm = {}
        for arm in ARMS:
            values = {}
            for row in rows:
                if row.get("arm") == arm and row.get("scenario") == scenario and row.get("status") == "ok":
                    value = extract(row)
                    if _finite(value) and value > 0 and type(row.get("rep")) is int:
                        values[row["rep"]] = float(value)
            by_arm[arm] = values
        return by_arm
    for scenario in (*TCP_SCENARIOS, "https-bulk"):
        key = "mib_per_s" if scenario == "https-bulk" else "throughput_bps"
        by_arm = values_by_arm(scenario, lambda r, k=key: _dict(r.get("metrics")).get(k))
        paired = sorted(by_arm["beam"][rep] / by_arm["baseline"][rep] for rep in set(by_arm["beam"]) & set(by_arm["baseline"]))
        if len(paired) != len(REPS):
            problems.append(f"bench: {scenario} raw paired throughput over {len(paired)} reps, expected {len(REPS)}")
            continue
        pooled = median(list(by_arm["beam"].values())) / median(list(by_arm["baseline"].values()))
        if pooled < 0.98 or median(paired) < 0.98:
            problems.append(f"bench: {scenario} raw throughput pooled {pooled:.4f} paired {median(paired):.4f}, expected >= 0.98")
    for scenario in ("dns-a", "h3-latency", "udp-echo"):
        key = "rtt_samples_us" if scenario == "udp-echo" else "latency_samples_us"
        pooled = {}
        for arm in ARMS:
            samples = []
            for row in rows:
                if row.get("arm") == arm and row.get("scenario") == scenario and row.get("status") == "ok":
                    raw_samples = _dict(row.get("metrics")).get(key)
                    if isinstance(raw_samples, list):
                        samples.extend(float(s) for s in raw_samples if _finite(s))
            pooled[arm] = samples
        if not pooled["beam"] or not pooled["baseline"]:
            continue
        for pct in (50, 95, 99):
            base = percentile(pooled["baseline"], pct)
            if base <= 0:
                problems.append(f"bench: {scenario} raw p{pct} latency baseline {base!r}, expected > 0")
                continue
            ratio = percentile(pooled["beam"], pct) / base
            if not _finite(ratio) or not 0 < ratio <= 1.02:
                problems.append(f"bench: {scenario} raw p{pct} latency ratio {ratio!r}, expected <= 1.02")
    # Rescan the staged candidate server logs with the same patterns as
    # bench/report.py; the summary server_log_gate block alone is not proof.
    log_patterns = {
        "error": re.compile(r"\bERROR\b"),
        "panic": re.compile(r"panic"),
        "replay_rejected": re.compile(r"replay_rejected=[1-9]\d*"),
        "connection_limited": re.compile(r"connection_limited=[1-9]\d*"),
        "splice_permit_exhausted": re.compile(r"splice_permit_exhausted=[1-9]\d*"),
        "splice_fd_error": re.compile(r"splice_fd_error=[1-9]\d*"),
    }
    log_dir = root / "bench" / "logs"
    scanned = 0
    hits: dict[str, int] = {}
    if log_dir.is_dir():
        for path in sorted(log_dir.glob("beam-r*-server.log")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            for name, pattern in log_patterns.items():
                found = len(pattern.findall(text))
                if found:
                    hits[name] = hits.get(name, 0) + found
    if scanned < BENCH_REPS:
        problems.append(f"bench: rescanned {scanned} candidate server logs, expected >= {BENCH_REPS}")
    if hits:
        problems.append(f"bench: candidate server log rescan hits {hits}")
    rss_ratios = []
    for rep in REPS:
        pair = {}
        for arm in ARMS:
            values = sorted(float(_dict(r.get("mem"))["rss_after_warmup_kib"]) for r in rows if r.get("arm") == arm and r.get("rep") == rep and r.get("status") == "ok" and _finite(_dict(r.get("mem")).get("rss_after_warmup_kib")) and _dict(r.get("mem")).get("rss_after_warmup_kib", 0) > 0)
            if values:
                pair[arm] = values[len(values) // 2]
        if len(pair) == 2:
            rss_ratios.append(pair["beam"] / pair["baseline"])
    if len(rss_ratios) != len(REPS):
        problems.append(f"bench: RSS paired ratios over {len(rss_ratios)} reps, expected {len(REPS)}")
    else:
        rss_ratios.sort()
        median = rss_ratios[len(rss_ratios) // 2]
        if median >= RSS_PAIRED_MAX:
            problems.append(f"bench: RSS paired after-warmup median {median!r}, expected < {RSS_PAIRED_MAX}")
    env = _text(root / "bench" / "environment.txt", problems)
    if env is not None:
        for expected in ("arms=baseline,beam", "rtt_ms=250", "loss_pct=0"):
            if expected not in env.splitlines():
                problems.append(f"bench: environment.txt has no {expected}")


def _stress(root: Path, problems: list[str]) -> None:
    summary = _json(root / "stress" / "summary.json", problems)
    if summary is None:
        return
    summary = _dict(summary)
    checks = summary.get("checks")
    if not isinstance(checks, list):
        checks = []
    checks = [_dict(check) for check in checks]
    names = [check.get("name") for check in checks]
    if summary.get("ok") is not True or len(checks) != 13 or len(set(names)) != 13:
        problems.append(f"stress: expected 13 unique passing gates, got {len(checks)} with ok={summary.get('ok')!r}")
    failed = [check.get("name") for check in checks if check.get("ok") is not True]
    if failed:
        problems.append(f"stress: failed checks: {failed}")


def check(root: Path, commit: str, baseline: str, run_id: str, lab_result: str = "success") -> list[str]:
    """Return all reasons why the final preprod gate must fail."""
    problems: list[str] = []
    if lab_result != "success":
        problems.append(f"lab matrix result is {lab_result!r}, not 'success'")
    if not SHA.fullmatch(commit or ""):
        problems.append(f"candidate {commit!r} is not a full commit SHA")
    if not SHA.fullmatch(baseline or ""):
        problems.append(f"baseline {baseline!r} is not a full commit SHA")

    files = sorted(root.glob("evidence-*.json"))
    if len(files) != len(PHASES):
        problems.append(f"expected {len(PHASES)} phase evidence files, found {len(files)}")
    seen: dict[str, dict] = {}
    for path in files:
        payload = _json(path, problems)
        if not isinstance(payload, dict):
            continue
        phase = payload.get("phase")
        if phase in seen:
            problems.append(f"duplicate evidence for phase {phase}: {path.name}")
        elif phase in PHASES:
            seen[phase] = payload
        else:
            problems.append(f"{path.name}: unknown phase {phase!r}")
        if phase in PHASES and path.name != f"evidence-{phase}.json":
            problems.append(f"{path.name}: file name does not match phase {phase}")
        expected = {
            "schema": SCHEMA, "phase": phase, "suite": "preprod",
            "profile": "standard", "publish": False,
            "commit": commit, "baseline": baseline, "run_id": run_id,
        }
        for key, want in expected.items():
            if payload.get(key) != want:
                problems.append(f"{path.name}: {key}={payload.get(key)!r}, expected {want!r}")

    for phase in PHASES:
        if phase not in seen:
            problems.append(f"missing evidence for phase {phase}")
    if "tun" in seen:
        _tun(root, commit, problems)
    if "protocols" in seen:
        _protocols(root, commit, problems)
    if "bench" in seen:
        _bench(root, commit, baseline, problems)
    if "stress" in seen:
        _stress(root, problems)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    writer = commands.add_parser("record")
    writer.add_argument("--out", type=Path, required=True)
    writer.add_argument("--phase", required=True)
    writer.add_argument("--commit", required=True)
    writer.add_argument("--baseline", required=True)
    writer.add_argument("--run-id", required=True)
    reader = commands.add_parser("check")
    reader.add_argument("--root", type=Path, required=True)
    reader.add_argument("--commit", required=True)
    reader.add_argument("--baseline", required=True)
    reader.add_argument("--run-id", required=True)
    reader.add_argument("--lab-result", default="success")
    args = parser.parse_args(argv)

    if args.command == "record":
        try:
            record(args.out, args.phase, args.commit, args.baseline, args.run_id)
        except (ValueError, OSError) as error:
            print(f"::error::{error}", file=sys.stderr)
            return 1
        return 0

    problems = check(args.root, args.commit, args.baseline, args.run_id, args.lab_result)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1
    print("preprod final gate: all four phases passed on the candidate and prod baseline")
    return 0


if __name__ == "__main__":
    sys.exit(main())
