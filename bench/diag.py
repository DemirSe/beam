#!/usr/bin/env python3
"""Best-effort socket diagnostics for the tcp-dl-1 stall.

Captures `ss -tin` (rwnd/cwnd/rtt/retrans/skmem) in the client, server and
target namespaces plus `tc -s qdisc show` on the client/server veths, so a
stalled 1-flow download shows both the inner and the outer TCP socket.
Every failure is recorded in the file, never raised: a missing tool must
not fail a benchmark run. Output is bounded to MAX_BYTES per snapshot.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

MAX_BYTES = 256 * 1024
NAMESPACES = ("tun-client", "tun-server", "tun-target")
QDISC_NAMESPACES = ("tun-client", "tun-server")


def _capture(cmd: list[str]) -> str:
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
    text = (done.stdout or "") + (done.stderr or "")
    if done.returncode != 0:
        raise OSError(f"exit {done.returncode}: {text.strip()[-200:]}")
    return text


def snapshot(log_dir, arm, rep, tag, *, tc="tc", capture=_capture,
             max_bytes=MAX_BYTES) -> Path:
    sections = [
        f"arm={arm} rep={rep} tag={tag}",
        f"captured_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
    ]
    commands = []
    for ns in NAMESPACES:
        commands.append((f"== {ns}: ss -tin ==", ["ip", "netns", "exec", ns, "ss", "-tin"]))
    for ns in QDISC_NAMESPACES:
        commands.append(
            (f"== {ns}: tc -s qdisc show ==", ["ip", "netns", "exec", ns, tc, "-s", "qdisc", "show"])
        )
    for header, cmd in commands:
        sections.append(header)
        try:
            sections.append(capture(cmd).rstrip())
        except Exception as error:  # noqa: BLE001 - diagnostics are best-effort
            sections.append(f"[unavailable: {error}]")
    text = "\n".join(sections) + "\n"
    # Decode with ignore (not replace) so a split multibyte char cannot
    # re-expand to U+FFFD and exceed the byte bound.
    text = text.encode("utf-8", errors="replace")[:max_bytes].decode("utf-8", errors="ignore")
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    out = log_dir / f"{arm}-tcp-dl-1-r{rep}-{tag}.txt"
    tmp = out.with_suffix(".txt.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(out)
    return out


def sampler(log_dir, arm, rep, delays=(3, 6), *, now=time.monotonic,
            sleep=time.sleep, **kwargs) -> None:
    # Delays are absolute offsets from sampler start (t=3s, t=6s), not
    # cumulative sleeps: snapshot cost must not push the t6 sample to ~t9.
    start = now()
    for delay in delays:
        remaining = delay - (now() - start)
        if remaining > 0:
            sleep(remaining)
        snapshot(log_dir, arm, rep, f"t{delay:g}", **kwargs)


_NAME = re.compile(r"^(?P<arm>.+)-tcp-dl-1-r(?P<rep>\d+)-(?P<tag>.+)\.txt$")
_RETRANS = re.compile(r"retrans:(\d+)/(\d+)")
_CWND = re.compile(r"cwnd:(\d+)")


def summarize(log_dir) -> list[dict]:
    """Bounded extraction of stall signals from every snapshot file.

    One row per snapshot: rwnd_limited hits, the worst retrans total and the
    smallest cwnd seen. A row is degraded when a receiver-window limit or a
    retransmission appears, which is exactly the tcp-dl-1 stall signature.
    """
    rows: list[dict] = []
    log_dir = Path(log_dir)
    if not log_dir.is_dir():
        return rows
    for path in sorted(log_dir.glob("*-tcp-dl-1-*.txt")):
        match = _NAME.match(path.name)
        if match is None:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            pairs = [(int(seen), int(total)) for seen, total in _RETRANS.findall(text)]
            cwnd = [int(value) for value in _CWND.findall(text)]
            rep = int(match.group("rep"))
        except ValueError:
            # Digit strings beyond Python's int conversion limit: skip file.
            continue
        rwnd_hits = text.count("rwnd_limited")
        # ss prints retrans:<seen>/<total>; a healthy socket still shows a
        # non-zero total, so degradation keys on the seen count only.
        retrans_seen_max = max((seen for seen, _total in pairs), default=0)
        retrans_max = max((total for _seen, total in pairs), default=0)
        rows.append({
            "arm": match.group("arm"),
            "rep": rep,
            "tag": match.group("tag"),
            "rwnd_limited_hits": rwnd_hits,
            "retrans_seen_max": retrans_seen_max,
            "retrans_max": retrans_max,
            "cwnd_min": min(cwnd) if cwnd else None,
            "degraded": rwnd_hits > 0 or retrans_seen_max > 0,
        })
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log-dir", required=True, type=Path)
    parser.add_argument("--arm", required=True, choices=("stock", "beam", "baseline"))
    parser.add_argument("--rep", required=True, type=int)
    parser.add_argument("--mode", choices=("snapshot", "sampler"), default="snapshot")
    parser.add_argument("--tag", default="final")
    parser.add_argument("--delays", default="3,6")
    parser.add_argument("--tc", default="tc")
    args = parser.parse_args(argv)
    try:
        if args.mode == "sampler":
            delays = tuple(float(v) for v in args.delays.split(",") if v)
            sampler(args.log_dir, args.arm, args.rep, delays, tc=args.tc)
        else:
            snapshot(args.log_dir, args.arm, args.rep, args.tag, tc=args.tc)
    except Exception as error:  # noqa: BLE001 - diagnostics are best-effort
        print(f"diag: unavailable: {error}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
