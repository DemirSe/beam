#!/usr/bin/env bash
# Live tunnel benchmark through an active beamtun0 (or another interface).
#
# Measures real-world latency, burst connection setup, cold/warm DNS,
# single/4-stream throughput, and bufferbloat while the tunnel is running.
# Prints a human-readable Markdown summary to stdout and writes the full
# JSON result (samples, summaries, resource deltas) to --out (or a timestamped
# file under bench/results/). The script is non-destructive: it does not
# change routes, sysctls, qdiscs, resolver settings, or service state, and it
# does not read client configuration or secret material.
#
# Usage:
#   bash bench/live_tunnel_bench.sh [--iface IFACE] [--out FILE] [--samples N]
#
# Environment:
#   CURL    curl binary to use (default: curl)
#
# Requirements: bash, curl with HTTP/2, python3 (standard library only), and
# an active tunnel route for 1.1.1.1 through the selected interface.

set -euo pipefail

IFACE="beamtun0"
OUT=""
SAMPLES="8"
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SELF_DIR/.." && pwd)"
CURL="${CURL:-curl}"

usage() {
    cat <<'EOF'
Usage: bench/live_tunnel_bench.sh [--iface IFACE] [--out FILE] [--samples N]

Measures cold/warm HTTP/2 latency, burst connection setup, cold/warm DNS,
single/4-stream download and upload throughput, and bufferbloat through an
active tunnel interface (default: beamtun0). Prints a Markdown summary to
stdout and writes the complete JSON result to FILE (default:
bench/results/live_tunnel_<UTC timestamp>.json).

Options:
  --iface, --interface IFACE  tunnel interface to measure (default: beamtun0)
  --out FILE                  write the JSON result to FILE
  --samples N                 HTTP/2 latency sample count (default: 8)
  --help, -h                  show this help

Environment:
  CURL                        curl binary to use (default: curl)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --iface|--interface)
            [ "$#" -ge 2 ] || { echo "bench: $1 needs an interface name" >&2; exit 2; }
            IFACE="$2"
            shift 2
            ;;
        --out)
            [ "$#" -ge 2 ] || { echo "bench: --out needs a file path" >&2; exit 2; }
            OUT="$2"
            shift 2
            ;;
        --samples)
            [ "$#" -ge 2 ] || { echo "bench: --samples needs an integer" >&2; exit 2; }
            SAMPLES="$2"
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "bench: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$IFACE" in
    ''|*[!A-Za-z0-9_.-]*)
        echo "bench: invalid interface name: $IFACE" >&2
        exit 2
        ;;
esac
case "$SAMPLES" in
    ''|*[!0-9]*)
        echo "bench: --samples must be a positive integer" >&2
        exit 2
        ;;
esac
if [ "$SAMPLES" -lt 2 ]; then
    echo "bench: --samples must be at least 2" >&2
    exit 2
fi

command -v python3 >/dev/null 2>&1 || {
    echo "bench: python3 is required" >&2
    exit 1
}
if ! command -v "$CURL" >/dev/null 2>&1; then
    echo "bench: curl not found (set CURL or install curl)" >&2
    exit 1
fi
if ! "$CURL" --version 2>/dev/null | grep -q 'HTTP2'; then
    echo "bench: $CURL lacks HTTP/2 support" >&2
    exit 1
fi
if [ ! -d "/sys/class/net/$IFACE" ]; then
    echo "bench: interface $IFACE not found (is the tunnel running?)" >&2
    exit 1
fi
read -r iface_flags < "/sys/class/net/$IFACE/flags" || iface_flags=0
if [ $((iface_flags & 1)) -eq 0 ]; then
    echo "bench: interface $IFACE is down" >&2
    exit 1
fi

# Verify traffic for the fixed latency target leaves through the requested
# interface; suppress the route line so no host addresses are printed.
if command -v ip >/dev/null 2>&1; then
    route_line="$(ip -4 route get 1.1.1.1 2>/dev/null || true)"
    if ! printf '%s\n' "$route_line" | awk -v dev="$IFACE" '
        {
            for (i = 1; i < NF; i++) {
                if ($i == "dev" && $(i + 1) == dev) found = 1
            }
        }
        END { exit !found }
    '; then
        echo "bench: 1.1.1.1 is not routed through $IFACE; activate the tunnel or pass --iface" >&2
        exit 1
    fi
fi

exec python3 - "$IFACE" "$OUT" "$SAMPLES" "$ROOT" <<'PY'
import datetime
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

IFACE = sys.argv[1]
OUT_ARG = sys.argv[2]
SAMPLES = int(sys.argv[3])
ROOT = sys.argv[4]

TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
GOOGLE_URL = "https://www.google.com/generate_204"
HTTP_URLS = (TRACE_URL, GOOGLE_URL)
BURST_URLS = (TRACE_URL, GOOGLE_URL)
BURST_CONCURRENCY = 32

DNS_BASE_DOMAIN = "example.com"
DNS_COLD_SEQ = 10
DNS_COLD_PARALLEL = 20
DNS_WARM = 10
DNS_TIMEOUT_S = 4.0

DOWN_URL = "https://speed.cloudflare.com/__down?bytes=25000000"
DOWN_BYTES = 25_000_000
UP_URL = "https://speed.cloudflare.com/__up"
# 10 MB upload body per stream.
UPLOAD_BYTES = 10_000_000

HTTP_TIMEOUT_S = 15
BURST_TIMEOUT_S = 20
BULK_TIMEOUT_S = 120
SATURATION_STREAMS = 4

CURL = os.environ.get("CURL", "curl")
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100

IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IDENTIFIER_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
IFACE_FIELDS = (
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_dropped",
    "tx_dropped",
    "rx_errors",
    "tx_errors",
)


def sanitize(text):
    """Strip addresses and identifiers before keeping any tool error text."""
    if text is None:
        return ""
    value = str(text)
    value = IPV4_RE.sub("<ip>", value)
    value = IDENTIFIER_RE.sub("<id>", value)
    value = re.sub(
        r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![\w:])",
        "<ip6>",
        value,
    )
    value = " ".join(value.split())
    return value[:200]


def stats_ms(values):
    vals = [v for v in values if isinstance(v, (int, float))]
    if not vals:
        return {
            "n": 0,
            "median_ms": None,
            "p95_ms": None,
            "min_ms": None,
            "max_ms": None,
            "mean_ms": None,
        }
    ordered = sorted(vals)
    rank = (len(ordered) - 1) * 0.95
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    p95 = ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)
    return {
        "n": len(vals),
        "median_ms": round(statistics.median(vals), 3),
        "p95_ms": round(p95, 3),
        "min_ms": round(min(vals), 3),
        "max_ms": round(max(vals), 3),
        "mean_ms": round(statistics.fmean(vals), 3),
    }


def failed_sample(error):
    return {
        "ok": False,
        "http_code": 0,
        "http_version": "",
        "dns_ms": None,
        "connect_ms": None,
        "tls_appconnect_ms": None,
        "ttfb_ms": None,
        "total_ms": None,
        "num_connects": 0,
        "size_download": 0,
        "size_upload": 0,
        "reused": False,
        "error": sanitize(error),
    }


WRITE_OUT = (
    "__BEAM_SAMPLE__ "
    "http=%{http_code} ver=%{http_version} "
    "dns=%{time_namelookup} conn=%{time_connect} "
    "tls=%{time_appconnect} start=%{time_starttransfer} total=%{time_total} "
    "newc=%{num_connects} down=%{size_download} up=%{size_upload}\n"
)


def curl_command(urls, *, max_time, extra=None, upload_file=None):
    cmd = [
        CURL,
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--http2",
        "--max-time",
        str(max_time),
    ]
    if extra:
        cmd.extend(extra)
    if upload_file is not None:
        cmd.extend(
            [
                "--request",
                "POST",
                "--header",
                "Content-Type: application/octet-stream",
                "--header",
                "Expect:",
                "--data-binary",
                f"@{upload_file}",
            ]
        )
    cmd.extend(["--write-out", WRITE_OUT])
    for url in urls:
        cmd.extend(["--output", os.devnull, url])
    return cmd


def parse_curl_sample(line):
    if not line.startswith("__BEAM_SAMPLE__ "):
        return None
    fields = {}
    for token in line[len("__BEAM_SAMPLE__ ") :].split():
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value

    def as_float(key):
        try:
            return float(fields.get(key, "0") or 0)
        except ValueError:
            return 0.0

    def as_int(key):
        try:
            return int(float(fields.get(key, "0") or 0))
        except ValueError:
            return 0

    def as_ms(key):
        return round(as_float(key) * 1000.0, 3)

    new_connects = as_int("newc")
    tls_ms = as_ms("tls")
    return {
        "ok": False,
        "http_code": as_int("http"),
        "http_version": fields.get("ver", ""),
        "dns_ms": as_ms("dns"),
        "connect_ms": as_ms("conn"),
        "tls_appconnect_ms": (
            tls_ms if (new_connects > 0 or tls_ms > 0.0) else None
        ),
        "ttfb_ms": as_ms("start"),
        "total_ms": as_ms("total"),
        "num_connects": new_connects,
        "size_download": as_int("down"),
        "size_upload": as_int("up"),
        "reused": new_connects == 0 and tls_ms <= 0.0,
    }


def run_curl_samples(urls, *, max_time, extra=None, upload_file=None):
    cmd = curl_command(
        urls, max_time=max_time, extra=extra, upload_file=upload_file
    )
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max_time + 10,
        )
    except subprocess.TimeoutExpired:
        return {
            "rc": -1,
            "samples": [failed_sample("curl timeout") for _ in urls],
            "error": "timeout",
        }
    except OSError as exc:
        error = sanitize(type(exc).__name__)
        return {
            "rc": -1,
            "samples": [failed_sample(error) for _ in urls],
            "error": error,
        }

    err_text = sanitize(proc.stderr)
    samples = []
    for line in proc.stdout.splitlines():
        sample = parse_curl_sample(line)
        if sample is None:
            continue
        sample["ok"] = (
            proc.returncode == 0 and 200 <= sample["http_code"] < 400
        )
        if not sample["ok"]:
            sample["error"] = err_text or f"curl exit {proc.returncode}"
        samples.append(sample)

    if len(samples) < len(urls):
        fallback = (
            err_text or f"curl exit {proc.returncode} (no timing sample)"
        )
        while len(samples) < len(urls):
            samples.append(failed_sample(fallback))
    return {"rc": proc.returncode, "samples": samples, "error": err_text or None}


def measure_cold(url):
    samples = []
    for _ in range(SAMPLES):
        result = run_curl_samples([url], max_time=HTTP_TIMEOUT_S)
        samples.append(result["samples"][0])
    ok = [sample for sample in samples if sample.get("ok")]
    return {
        "ok": len(ok),
        "failed": len(samples) - len(ok),
        "samples": samples,
        "dns_ms": stats_ms([s.get("dns_ms") for s in ok]),
        "tls_appconnect_ms": stats_ms(
            [s.get("tls_appconnect_ms") for s in ok]
        ),
        "ttfb_ms": stats_ms([s.get("ttfb_ms") for s in ok]),
        "protocols": sorted(
            {s.get("http_version", "") for s in ok if s.get("http_version")}
        ),
    }


def measure_warm(url):
    # One curl process, one prime request, then SAMPLES reused requests on the
    # same persistent HTTP/2 connection.
    urls = [url] * (SAMPLES + 1)
    result = run_curl_samples(urls, max_time=HTTP_TIMEOUT_S)
    all_samples = result["samples"]
    while len(all_samples) < len(urls):
        all_samples.append(failed_sample(result.get("error") or "missing sample"))
    warm_samples = all_samples[1 : 1 + SAMPLES]
    ok = [sample for sample in warm_samples if sample.get("ok")]
    return {
        "ok": len(ok),
        "failed": len(warm_samples) - len(ok),
        "reused": sum(1 for sample in ok if sample.get("reused")),
        "samples": warm_samples,
        "ttfb_ms": stats_ms([s.get("ttfb_ms") for s in ok]),
        # A reused HTTP/2 connection performs no TLS handshake.
        "tls_appconnect_ms": stats_ms(
            [s.get("tls_appconnect_ms") for s in ok]
        ),
    }


def measure_http2():
    results = {}
    for url in HTTP_URLS:
        cold = measure_cold(url)
        warm = measure_warm(url)
        results[url] = {"cold": cold, "warm": warm}
    return results


def measure_burst(url):
    barrier = threading.Barrier(BURST_CONCURRENCY)
    results = [None] * BURST_CONCURRENCY

    def worker(index):
        try:
            barrier.wait(timeout=10)
        except threading.BrokenBarrierError:
            pass
        # A separate curl process per worker is a distinct handle and forces a
        # fresh connection; Connection: close keeps the server from reusing it.
        result = run_curl_samples(
            [url],
            max_time=BURST_TIMEOUT_S,
            extra=["--header", "Connection: close"],
        )
        results[index] = result["samples"][0]

    threads = [
        threading.Thread(target=worker, args=(index,), daemon=True)
        for index in range(BURST_CONCURRENCY)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=BURST_TIMEOUT_S + 15)

    samples = [
        sample if sample is not None else failed_sample("worker timeout")
        for sample in results
    ]
    ok = [sample for sample in samples if sample.get("ok")]
    return {
        "concurrency": BURST_CONCURRENCY,
        "ok": len(ok),
        "failed": len(samples) - len(ok),
        "tls_appconnect_ms": stats_ms(
            [s.get("tls_appconnect_ms") for s in ok]
        ),
        "ttfb_ms": stats_ms([s.get("ttfb_ms") for s in ok]),
        "samples": samples,
    }


def measure_bursts():
    return {url: measure_burst(url) for url in BURST_URLS}


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

USED_DNS_NAMES = set()
DNS_NAME_LOCK = threading.Lock()


def fresh_dns_name():
    while True:
        name = f"b{secrets.token_hex(8)}.{DNS_BASE_DOMAIN}"
        with DNS_NAME_LOCK:
            if name not in USED_DNS_NAMES:
                USED_DNS_NAMES.add(name)
                return name


def build_dns_query(name):
    qname = (
        b"".join(
            bytes([len(part)]) + part.encode("ascii")
            for part in name.rstrip(".").split(".")
        )
        + b"\x00"
    )
    txid = secrets.randbelow(65536)
    packet = (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )
    return txid, packet


def dns_query_udp(server, name, timeout=DNS_TIMEOUT_S):
    txid, packet = build_dns_query(name)
    try:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            start = time.perf_counter()
            sock.sendto(packet, (server, 53))
            deadline = start + timeout
            while True:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    raise socket.timeout("dns timeout")
                sock.settimeout(remaining)
                data, _ = sock.recvfrom(4096)
                if len(data) < 12:
                    continue
                resp_id, flags = struct.unpack("!HH", data[:4])
                if resp_id != txid or not (flags & 0x8000):
                    continue
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return {
                    "ok": True,
                    "ms": round(elapsed_ms, 3),
                    "rcode": flags & 0x0F,
                    "truncated": bool(flags & 0x0200),
                }
    except socket.timeout:
        return {"ok": False, "ms": None, "error": "timeout"}
    except OSError as exc:
        return {"ok": False, "ms": None, "error": type(exc).__name__}


def read_system_resolvers():
    servers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.split("#", 1)[0].split(";", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2 or parts[0] != "nameserver":
                    continue
                try:
                    address = ipaddress.ip_address(parts[1].split("%", 1)[0])
                except ValueError:
                    continue
                if not address.is_unspecified:
                    servers.append(str(address))
    except OSError:
        pass
    return servers


IPV4_ADDR_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def detect_direct_tun_resolver(iface):
    """Detect the TUN DNS peer without reading client configuration."""
    resolvectl = shutil.which("resolvectl")
    if resolvectl is None:
        if os.path.exists("/usr/bin/resolvectl"):
            resolvectl = "/usr/bin/resolvectl"
        elif os.path.exists("/bin/resolvectl"):
            resolvectl = "/bin/resolvectl"
    if resolvectl:
        try:
            proc = subprocess.run(
                [resolvectl, "dns", iface],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                for match in IPV4_ADDR_RE.findall(proc.stdout):
                    try:
                        address = ipaddress.IPv4Address(match)
                    except ValueError:
                        continue
                    if not address.is_unspecified:
                        return str(address), "resolvectl"
        except (OSError, subprocess.SubprocessError):
            pass

    ip = shutil.which("ip")
    if ip:
        try:
            proc = subprocess.run(
                [ip, "-4", "-o", "addr", "show", "dev", iface],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                match = re.search(
                    r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\b",
                    proc.stdout,
                )
                if match:
                    address = ipaddress.IPv4Address(match.group(1))
                    prefix = int(match.group(2))
                    if prefix < 31:
                        raw = int(address)
                        mask = (
                            0
                            if prefix == 0
                            else (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                        )
                        network = raw & mask
                        broadcast = network | (~mask & 0xFFFFFFFF)
                        candidate = None
                        if raw + 1 < broadcast:
                            candidate = raw + 1
                        elif raw - 1 > network:
                            candidate = raw - 1
                        if candidate is not None:
                            return (
                                str(ipaddress.IPv4Address(candidate)),
                                "interface-peer",
                            )
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return None, None


def dns_block(results, wall_ms):
    ok = [result for result in results if result.get("ok")]
    return {
        "count": len(results),
        "ok": len(ok),
        "failed": len(results) - len(ok),
        "wall_ms": round(wall_ms, 3),
        "latency_ms": stats_ms([result.get("ms") for result in ok]),
        "samples": results,
    }


def dns_sequential(server, names):
    start = time.perf_counter()
    results = [dns_query_udp(server, name, DNS_TIMEOUT_S) for name in names]
    wall_ms = (time.perf_counter() - start) * 1000.0
    return dns_block(results, wall_ms)


def dns_parallel(server, names):
    barrier = threading.Barrier(len(names))
    results = [None] * len(names)

    def worker(index, name):
        try:
            barrier.wait(timeout=5)
        except threading.BrokenBarrierError:
            pass
        results[index] = dns_query_udp(server, name, DNS_TIMEOUT_S)

    threads = [
        threading.Thread(target=worker, args=(index, name), daemon=True)
        for index, name in enumerate(names)
    ]
    start = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=DNS_TIMEOUT_S + 5)
    wall_ms = (time.perf_counter() - start) * 1000.0
    fallback = {"ok": False, "ms": None, "error": "worker timeout"}
    return dns_block([r if r is not None else fallback for r in results], wall_ms)


def measure_dns_resolver(server, source):
    cold_names = [fresh_dns_name() for _ in range(DNS_COLD_SEQ)]
    cold_sequence = dns_sequential(server, cold_names)
    parallel_names = [fresh_dns_name() for _ in range(DNS_COLD_PARALLEL)]
    cold_parallel = dns_parallel(server, parallel_names)
    warm_names = cold_names[:DNS_WARM]
    warm_cached = dns_sequential(server, warm_names)
    return {
        "available": True,
        "source": source,
        "cold_sequential": cold_sequence,
        "cold_parallel": cold_parallel,
        "warm_cached": warm_cached,
    }


def resolver_works(server):
    return bool(dns_query_udp(server, fresh_dns_name(), DNS_TIMEOUT_S).get("ok"))


def measure_dns():
    system_servers = read_system_resolvers()
    system_server = None
    for candidate in system_servers:
        if resolver_works(candidate):
            system_server = candidate
            break
    if system_server is None:
        system_result = {
            "available": False,
            "source": "resolv.conf",
            "reason": "no reachable nameserver" if system_servers else "no nameserver",
        }
    else:
        system_result = measure_dns_resolver(system_server, "resolv.conf")

    direct_server, direct_source = detect_direct_tun_resolver(IFACE)
    if direct_server is None:
        direct_result = {
            "available": False,
            "source": None,
            "reason": "not detected",
        }
    elif not resolver_works(direct_server):
        direct_result = {
            "available": False,
            "source": direct_source,
            "reason": "resolver probe failed",
        }
    else:
        direct_result = measure_dns_resolver(direct_server, direct_source)

    return {"system": system_result, "direct_tun": direct_result}


# ---------------------------------------------------------------------------
# Throughput and resource deltas
# ---------------------------------------------------------------------------


def find_beam_client_pids():
    pids = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            comm = Path(f"/proc/{entry}/comm").read_text(
                encoding="utf-8", errors="replace"
            ).strip()
        except OSError:
            continue
        if comm == "beam-client":
            pids.append(int(entry))
    return sorted(pids)


def snapshot_beam_client():
    pids = find_beam_client_pids()
    tasks = {}
    for pid in pids:
        task_dir = f"/proc/{pid}/task"
        try:
            tids = os.listdir(task_dir)
        except OSError:
            continue
        for tid in tids:
            if not tid.isdigit():
                continue
            try:
                stat_text = Path(f"{task_dir}/{tid}/stat").read_text(
                    encoding="utf-8", errors="replace"
                )
                close = stat_text.rfind(")")
                if close < 0:
                    continue
                fields = stat_text[close + 2 :].split()
                utime = int(fields[11])
                stime = int(fields[12])
            except (OSError, IndexError, ValueError):
                continue
            vctx = None
            nctx = None
            try:
                status_text = Path(f"{task_dir}/{tid}/status").read_text(
                    encoding="utf-8", errors="replace"
                )
                for line in status_text.splitlines():
                    if line.startswith("voluntary_ctxt_switches:"):
                        vctx = int(line.split()[1])
                    elif line.startswith("nonvoluntary_ctxt_switches:"):
                        nctx = int(line.split()[1])
            except (OSError, IndexError, ValueError):
                pass
            tasks[(pid, int(tid))] = {
                "utime": utime,
                "stime": stime,
                "vctx": vctx,
                "nctx": nctx,
            }
    return {"pids": pids, "tasks": tasks}


def diff_beam_client(before, after, wall_s):
    pids = after.get("pids", [])
    common = sorted(set(before["tasks"]) & set(after["tasks"]))
    result = {
        "found": bool(pids),
        "pids": pids,
        "cpu_user_s": None,
        "cpu_sys_s": None,
        "cpu_user_pct": None,
        "cpu_sys_pct": None,
        "cpu_total_pct": None,
        "voluntary_ctxt_switches": None,
        "nonvoluntary_ctxt_switches": None,
    }
    if not common:
        return result
    user_ticks = sum(
        after["tasks"][key]["utime"] - before["tasks"][key]["utime"]
        for key in common
    )
    sys_ticks = sum(
        after["tasks"][key]["stime"] - before["tasks"][key]["stime"]
        for key in common
    )
    user_s = max(0, user_ticks) / CLK_TCK
    sys_s = max(0, sys_ticks) / CLK_TCK
    result["cpu_user_s"] = round(user_s, 4)
    result["cpu_sys_s"] = round(sys_s, 4)
    if wall_s > 0:
        result["cpu_user_pct"] = round(100.0 * user_s / wall_s, 3)
        result["cpu_sys_pct"] = round(100.0 * sys_s / wall_s, 3)
        result["cpu_total_pct"] = round(100.0 * (user_s + sys_s) / wall_s, 3)

    vctx_deltas = []
    nctx_deltas = []
    for key in common:
        first = before["tasks"][key]
        last = after["tasks"][key]
        if first["vctx"] is not None and last["vctx"] is not None:
            vctx_deltas.append(max(0, last["vctx"] - first["vctx"]))
        if first["nctx"] is not None and last["nctx"] is not None:
            nctx_deltas.append(max(0, last["nctx"] - first["nctx"]))
    if vctx_deltas:
        result["voluntary_ctxt_switches"] = sum(vctx_deltas)
    if nctx_deltas:
        result["nonvoluntary_ctxt_switches"] = sum(nctx_deltas)
    return result


def read_iface_stats():
    stats = {}
    for field in IFACE_FIELDS:
        try:
            stats[field] = int(
                Path(f"/sys/class/net/{IFACE}/statistics/{field}")
                .read_text(encoding="utf-8")
                .strip()
            )
        except (OSError, ValueError):
            stats[field] = None
    return stats


def diff_iface(before, after):
    result = {"name": IFACE}
    for field in IFACE_FIELDS:
        first = before.get(field)
        last = after.get(field)
        result[field] = (
            last - first
            if first is not None and last is not None
            else None
        )
    return result


def run_throughput_scenario(name, direction, streams, upload_file):
    samples = [None] * streams
    barrier = threading.Barrier(streams + 1)

    def worker(index):
        try:
            barrier.wait(timeout=15)
        except threading.BrokenBarrierError:
            pass
        if direction == "upload":
            result = run_curl_samples(
                [UP_URL], max_time=BULK_TIMEOUT_S, upload_file=upload_file
            )
        else:
            result = run_curl_samples([DOWN_URL], max_time=BULK_TIMEOUT_S)
        samples[index] = result["samples"][0]

    threads = [
        threading.Thread(target=worker, args=(index,), daemon=True)
        for index in range(streams)
    ]
    for thread in threads:
        thread.start()

    iface_before = read_iface_stats()
    beam_before = snapshot_beam_client()
    start = time.monotonic()
    try:
        barrier.wait(timeout=15)
    except threading.BrokenBarrierError:
        pass
    for thread in threads:
        thread.join(timeout=BULK_TIMEOUT_S + 15)
    end = time.monotonic()
    beam_after = snapshot_beam_client()
    iface_after = read_iface_stats()

    samples = [
        sample if sample is not None else failed_sample("stream timeout")
        for sample in samples
    ]
    ok = [sample for sample in samples if sample.get("ok")]
    failed = len(samples) - len(ok)
    bytes_field = "size_upload" if direction == "upload" else "size_download"
    total_bytes = sum(sample.get(bytes_field, 0) for sample in ok)
    wall_s = max(0.0, end - start)
    mbps = (
        round(total_bytes * 8.0 / 1_000_000.0 / wall_s, 3)
        if wall_s > 0 and total_bytes > 0
        else None
    )
    mb_per_s = (
        round(total_bytes / 1_000_000.0 / wall_s, 3)
        if wall_s > 0 and total_bytes > 0
        else None
    )
    expected_per_stream = UPLOAD_BYTES if direction == "upload" else DOWN_BYTES
    return {
        "scenario": name,
        "direction": direction,
        "streams": streams,
        "ok": failed == 0 and total_bytes > 0,
        "successful_streams": len(ok),
        "failed_streams": failed,
        "bytes_requested": expected_per_stream * streams,
        "bytes": total_bytes,
        "wall_s": round(wall_s, 4),
        "mbps": mbps,
        "mb_per_s": mb_per_s,
        "beam_client": diff_beam_client(beam_before, beam_after, wall_s),
        "interface": diff_iface(iface_before, iface_after),
        "samples": samples,
    }


def measure_throughput(upload_file):
    return {
        "download_single": run_throughput_scenario(
            "download_single", "download", 1, upload_file
        ),
        "download_4_stream": run_throughput_scenario(
            "download_4_stream", "download", 4, upload_file
        ),
        "upload_single": run_throughput_scenario(
            "upload_single", "upload", 1, upload_file
        ),
        "upload_4_stream": run_throughput_scenario(
            "upload_4_stream", "upload", 4, upload_file
        ),
    }


# ---------------------------------------------------------------------------
# Bufferbloat during 4-stream download saturation
# ---------------------------------------------------------------------------


def measure_bufferbloat():
    stop_event = threading.Event()
    lock = threading.Lock()
    active_procs = set()
    counters = {"started": 0, "completed": 0, "errors": 0, "active": 0}

    def sat_worker():
        while not stop_event.is_set():
            cmd = [
                CURL,
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--http2",
                "--max-time",
                str(BULK_TIMEOUT_S),
                "--output",
                os.devnull,
                DOWN_URL,
            ]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                with lock:
                    counters["errors"] += 1
                if stop_event.wait(0.1):
                    break
                continue
            with lock:
                active_procs.add(proc)
                counters["started"] += 1
                counters["active"] += 1
            while proc.poll() is None:
                if stop_event.wait(0.05):
                    proc.terminate()
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    break
            with lock:
                active_procs.discard(proc)
                counters["active"] = max(0, counters["active"] - 1)
                if proc.returncode == 0:
                    counters["completed"] += 1
                elif not stop_event.is_set():
                    counters["errors"] += 1
            if stop_event.is_set():
                break
            if proc.returncode != 0 and stop_event.wait(0.1):
                break

    workers = [
        threading.Thread(target=sat_worker, daemon=True)
        for _ in range(SATURATION_STREAMS)
    ]
    started_at = time.monotonic()
    for worker in workers:
        worker.start()

    # Wait for the four downloads to begin, then let queues fill briefly.
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        with lock:
            if counters["active"] >= SATURATION_STREAMS:
                break
        time.sleep(0.05)
    time.sleep(0.5)

    fresh = None
    reused = None
    try:
        fresh = measure_cold(TRACE_URL)
        reused = measure_warm(TRACE_URL)
    finally:
        stop_event.set()
        with lock:
            procs = list(active_procs)
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        for worker in workers:
            worker.join(timeout=3)
        with lock:
            procs = list(active_procs)
        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except (OSError, subprocess.TimeoutExpired):
                    pass
    duration_s = round(time.monotonic() - started_at, 3)
    if fresh is None:
        fresh = {
            "ok": 0,
            "failed": SAMPLES,
            "samples": [],
            "tls_appconnect_ms": stats_ms([]),
            "ttfb_ms": stats_ms([]),
        }
    if reused is None:
        reused = {
            "ok": 0,
            "failed": SAMPLES,
            "reused": 0,
            "samples": [],
            "tls_appconnect_ms": stats_ms([]),
            "ttfb_ms": stats_ms([]),
        }
    return {
        "saturation": {
            "streams": SATURATION_STREAMS,
            "url": DOWN_URL,
            "bytes_per_stream": DOWN_BYTES,
            "duration_s": duration_s,
            "requests_started": counters["started"],
            "requests_completed": counters["completed"],
            "errors": counters["errors"],
        },
        "fresh": {
            "ok": fresh["ok"],
            "failed": fresh["failed"],
            "samples": fresh["samples"],
            "tls_appconnect_ms": fresh["tls_appconnect_ms"],
            "ttfb_ms": fresh["ttfb_ms"],
        },
        "reused": {
            "ok": reused["ok"],
            "failed": reused["failed"],
            "reused": reused["reused"],
            "samples": reused["samples"],
            "tls_appconnect_ms": reused["tls_appconnect_ms"],
            "ttfb_ms": reused["ttfb_ms"],
        },
    }


# ---------------------------------------------------------------------------
# Metadata, reporting, and entry point
# ---------------------------------------------------------------------------


def git_commit():
    try:
        proc = subprocess.run(
            ["git", "-C", ROOT, "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0:
            value = proc.stdout.strip()
            return value or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def curl_version():
    try:
        proc = subprocess.run(
            [CURL, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout:
            return sanitize(proc.stdout.splitlines()[0])
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def fmt_pair(stats):
    if not stats or stats.get("median_ms") is None:
        return "n/a"
    return f"{stats['median_ms']:.2f} / {stats['p95_ms']:.2f}"


def fmt_triple(stats):
    if not stats or stats.get("median_ms") is None:
        return "n/a"
    return (
        f"{stats['median_ms']:.2f} / {stats['p95_ms']:.2f} / "
        f"{stats['max_ms']:.2f}"
    )


def fmt_num(value, digits=2):
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}"


def fmt_int(value):
    if value is None:
        return "n/a"
    return str(value)


def render_markdown(data):
    lines = ["# Live Tunnel Benchmark", ""]
    lines.append(f"- Timestamp: {data['timestamp_utc']}")
    lines.append(f"- Interface: `{data['interface']}`")
    if data.get("commit"):
        lines.append(f"- Commit: `{data['commit']}`")
    if data.get("kernel"):
        lines.append(f"- Kernel: `{data['kernel']}`")
    lines.append(
        f"- Samples: HTTP/2 n={data['samples']}; DNS 10 cold sequential + "
        "20 cold parallel + 10 warm cached"
    )
    lines.append("")

    lines.append("## HTTP/2 latency")
    lines.append("")
    lines.append(
        "| Target | Cold TLS appconnect median / p95 (ms) | "
        "Cold TTFB median / p95 (ms) | Warm TTFB median / p95 (ms) | "
        "Cold OK | Warm reused |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for url in HTTP_URLS:
        entry = data["http2"][url]
        cold = entry["cold"]
        warm = entry["warm"]
        lines.append(
            f"| `{url}` | {fmt_pair(cold['tls_appconnect_ms'])} | "
            f"{fmt_pair(cold['ttfb_ms'])} | {fmt_pair(warm['ttfb_ms'])} | "
            f"{cold['ok']}/{cold['ok'] + cold['failed']} | "
            f"{warm['reused']}/{warm['ok']} |"
        )
    lines.append("")
    lines.append(
        "Warm requests reuse a single persistent HTTP/2 connection, so no TLS "
        "handshake occurs (TLS appconnect is n/a for warm)."
    )
    lines.append("")

    lines.append("## Burst connection setup")
    lines.append("")
    lines.append(
        "| Target | Concurrency | OK | TLS median / p95 / max (ms) | "
        "TTFB median / p95 / max (ms) |"
    )
    lines.append("|---|---:|---:|---:|---:|")
    for url in BURST_URLS:
        burst = data["burst"][url]
        lines.append(
            f"| `{url}` | {burst['concurrency']} | "
            f"{burst['ok']}/{burst['ok'] + burst['failed']} | "
            f"{fmt_triple(burst['tls_appconnect_ms'])} | "
            f"{fmt_triple(burst['ttfb_ms'])} |"
        )
    lines.append("")

    lines.append("## DNS")
    lines.append("")
    lines.append(
        "| Resolver | Cold sequential 10 median / p95 (ms) | "
        "Cold parallel 20 median / p95 (ms) | Parallel wall (ms) | "
        "Warm cached 10 median / p95 (ms) | OK cold/warm |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for label, key in (("system", "system"), ("direct TUN", "direct_tun")):
        dns = data["dns"][key]
        if not dns.get("available"):
            reason = dns.get("reason") or "unavailable"
            lines.append(
                f"| {label} | unavailable ({reason}) | n/a | n/a | n/a | 0/0 |"
            )
            continue
        cold_seq = dns["cold_sequential"]
        cold_par = dns["cold_parallel"]
        warm = dns["warm_cached"]
        lines.append(
            f"| {label} | {fmt_pair(cold_seq['latency_ms'])} | "
            f"{fmt_pair(cold_par['latency_ms'])} | "
            f"{fmt_num(cold_par['wall_ms'], 2)} | "
            f"{fmt_pair(warm['latency_ms'])} | "
            f"{cold_seq['ok']}/{warm['ok']} |"
        )
    lines.append("")
    lines.append(
        "Cold names are fresh random subdomains per resolver and per batch; "
        "warm repeats the 10 cold sequential names from cache."
    )
    lines.append("")

    lines.append("## Throughput and resource deltas")
    lines.append("")
    lines.append(
        "| Scenario | Streams | OK | Bytes | Wall (s) | Throughput (Mbps) | "
        "beam-client CPU user / sys / total (%) | beamtun0 packets rx / tx Δ | "
        "drops rx / tx Δ | voluntary ctxt switches Δ |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    labels = (
        ("download_single", "Download (1 stream)"),
        ("download_4_stream", "Download (4 streams)"),
        ("upload_single", "Upload (1 stream)"),
        ("upload_4_stream", "Upload (4 streams)"),
    )
    for key, label in labels:
        scenario = data["throughput"][key]
        beam = scenario["beam_client"]
        iface = scenario["interface"]
        cpu = (
            f"{fmt_num(beam['cpu_user_pct'])} / "
            f"{fmt_num(beam['cpu_sys_pct'])} / "
            f"{fmt_num(beam['cpu_total_pct'])}"
        )
        packets = (
            f"{fmt_int(iface['rx_packets'])} / "
            f"{fmt_int(iface['tx_packets'])}"
        )
        drops = (
            f"{fmt_int(iface['rx_dropped'])} / "
            f"{fmt_int(iface['tx_dropped'])}"
        )
        lines.append(
            f"| {label} | {scenario['streams']} | "
            f"{scenario['successful_streams']}/{scenario['streams']} | "
            f"{scenario['bytes']} | {fmt_num(scenario['wall_s'], 3)} | "
            f"{fmt_num(scenario['mbps'])} | {cpu} | {packets} | {drops} | "
            f"{fmt_int(beam['voluntary_ctxt_switches'])} |"
        )
    lines.append("")
    lines.append(
        "Download target: `https://speed.cloudflare.com/__down?bytes=25000000` "
        "per stream. Upload target: `https://speed.cloudflare.com/__up` "
        "(10 MB per stream). CPU percentages are per-core process totals "
        "(multithreaded values can exceed 100%)."
    )
    lines.append("")

    lines.append("## Bufferbloat during 4-stream download saturation")
    lines.append("")
    lines.append(
        "| Condition | TTFB median / p95 / max (ms) | "
        "TLS appconnect median / p95 (ms) | Samples OK |"
    )
    lines.append("|---|---:|---:|---:|")
    bloat = data["bufferbloat"]
    for key, label in (("fresh", "Fresh connection"), ("reused", "Reused HTTP/2 connection")):
        entry = bloat[key]
        tls = (
            "n/a (reused)"
            if key == "reused"
            else fmt_pair(entry["tls_appconnect_ms"])
        )
        lines.append(
            f"| {label} | {fmt_triple(entry['ttfb_ms'])} | {tls} | "
            f"{entry['ok']}/{entry['ok'] + entry['failed']} |"
        )
    sat = bloat["saturation"]
    lines.append("")
    lines.append(
        f"Saturation: {sat['streams']} parallel download streams of "
        f"{sat['bytes_per_stream']} bytes; started {sat['requests_started']}, "
        f"completed {sat['requests_completed']}, errors {sat['errors']} over "
        f"{sat['duration_s']:.2f} s. Latency probes ran while those streams "
        "were active."
    )
    lines.append("")

    if data.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for warning in data["warnings"]:
            lines.append(f"- {sanitize(warning)}")
        lines.append("")
    if data.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for error in data["errors"]:
            lines.append(f"- {sanitize(error)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build_result():
    errors = []
    warnings = []
    timestamp = datetime.datetime.now(datetime.timezone.utc)
    result = {
        "schema": "beam.live_tunnel_bench.v1",
        "timestamp_utc": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "interface": IFACE,
        "samples": SAMPLES,
        "commit": git_commit(),
        "kernel": platform.release(),
        "curl_version": curl_version(),
        "http2": {},
        "burst": {},
        "dns": {},
        "throughput": {},
        "bufferbloat": {},
        "errors": errors,
        "warnings": warnings,
    }

    try:
        result["http2"] = measure_http2()
    except Exception as exc:
        errors.append(f"http2: {type(exc).__name__}: {sanitize(exc)}")
    for url, entry in result["http2"].items():
        if entry["cold"]["ok"] == 0:
            errors.append(f"http2 cold failed for {url}")
        elif entry["cold"]["failed"]:
            warnings.append(
                f"http2 cold {url}: {entry['cold']['failed']} failed samples"
            )
        if entry["warm"]["ok"] == 0:
            errors.append(f"http2 warm failed for {url}")
        elif entry["warm"]["failed"]:
            warnings.append(
                f"http2 warm {url}: {entry['warm']['failed']} failed samples"
            )

    try:
        result["burst"] = measure_bursts()
    except Exception as exc:
        errors.append(f"burst: {type(exc).__name__}: {sanitize(exc)}")
    for url, burst in result["burst"].items():
        if burst["ok"] == 0:
            errors.append(f"burst failed for {url}")
        elif burst["failed"]:
            warnings.append(
                f"burst {url}: {burst['failed']}/{burst['concurrency']} failed"
            )

    try:
        result["dns"] = measure_dns()
    except Exception as exc:
        errors.append(f"dns: {type(exc).__name__}: {sanitize(exc)}")
    if result["dns"]:
        if not result["dns"]["system"].get("available"):
            errors.append("dns: system resolver unavailable")
        if not result["dns"]["direct_tun"].get("available"):
            warnings.append("dns: direct TUN resolver not available")
        for key in ("system", "direct_tun"):
            entry = result["dns"].get(key)
            if entry and entry.get("available"):
                for block in ("cold_sequential", "cold_parallel", "warm_cached"):
                    if entry[block]["ok"] == 0:
                        errors.append(f"dns {key} {block} failed")
                    elif entry[block]["failed"]:
                        warnings.append(
                            f"dns {key} {block}: {entry[block]['failed']} failed"
                        )

    try:
        with tempfile.TemporaryDirectory(prefix="beam-live-bench-") as tmp_dir:
            upload_file = os.path.join(tmp_dir, "upload.bin")
            with open(upload_file, "wb") as handle:
                handle.truncate(UPLOAD_BYTES)
            result["throughput"] = measure_throughput(upload_file)
    except Exception as exc:
        errors.append(f"throughput: {type(exc).__name__}: {sanitize(exc)}")
    for key, scenario in result["throughput"].items():
        if not scenario["ok"]:
            errors.append(
                f"throughput {key}: {scenario['failed_streams']}/"
                f"{scenario['streams']} streams failed"
            )
    if result["throughput"] and not any(
        scenario["beam_client"]["found"]
        for scenario in result["throughput"].values()
    ):
        warnings.append(
            "throughput: beam-client process not found; CPU and context-switch "
            "metrics unavailable"
        )

    try:
        result["bufferbloat"] = measure_bufferbloat()
        sat = result["bufferbloat"]["saturation"]
        if sat["requests_completed"] == 0:
            errors.append("bufferbloat: saturation downloads did not complete")
        elif sat["errors"]:
            warnings.append(
                f"bufferbloat: {sat['errors']} saturation download errors"
            )
        if result["bufferbloat"]["fresh"]["ok"] == 0:
            errors.append("bufferbloat: fresh TTFB probes failed")
        if result["bufferbloat"]["reused"]["ok"] == 0:
            errors.append("bufferbloat: reused TTFB probes failed")
    except Exception as exc:
        errors.append(f"bufferbloat: {type(exc).__name__}: {sanitize(exc)}")

    return result, timestamp


def write_json(path, data):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=False)
            handle.write("\n")
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main():
    result, timestamp = build_result()
    if OUT_ARG:
        out_path = OUT_ARG
    else:
        stamp = timestamp.strftime("%Y%m%dT%H%M%SZ")
        out_path = os.path.join(ROOT, "bench", "results", f"live_tunnel_{stamp}.json")
    try:
        write_json(out_path, result)
    except OSError as exc:
        print(
            f"bench: could not write JSON output: {sanitize(type(exc).__name__)}",
            file=sys.stderr,
        )
        return 1
    sys.stdout.write(render_markdown(result))
    sys.stdout.flush()
    print(f"bench: JSON written to {out_path}", file=sys.stderr)
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(
            f"bench: internal error: {sanitize(type(exc).__name__ + ': ' + str(exc))}",
            file=sys.stderr,
        )
        sys.exit(1)
PY
