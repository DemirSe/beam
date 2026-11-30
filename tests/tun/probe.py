#!/usr/bin/env python3
"""Client-side probes for the full-TUN harness.

Every probe writes a small JSON object to ``--out`` and exits 0 on success,
1 on a probe failure. The harness treats exit 1 as a test result, not as a
harness error.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import time
from pathlib import Path

MARKER = b"beam-tun-ok"
# Largest UDP payload over IPv4; bigger sizes are not sendable at all.
MAX_UDP_PAYLOAD = 65507


def _family(host: str) -> int:
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def _http(host: str, port: int, use_tls: bool, timeout: float) -> dict:
    started = time.monotonic()
    sock = None
    version = None
    try:
        sock = socket.socket(_family(host), socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
            version = sock.version()
        request = (
            f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(request)
        chunks = []
        total = 0
        while total < 65536:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        raw = b"".join(chunks)
        status = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
        ok = status.startswith("HTTP/1.") and " 200 " in status and MARKER in raw
        detail = f"{status or 'empty response'}; body={body[:64]!r}"
        if version:
            detail += f"; tls={version}"
        return {
            "ok": ok,
            "detail": detail,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    except Exception as error:  # noqa: BLE001 - report the exact failure
        return {
            "ok": False,
            "detail": f"{type(error).__name__}: {error}",
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _udp(host: str, port: int, timeout: float) -> dict:
    started = time.monotonic()
    sock = None
    payload = b"beam-udp-probe-" + os.urandom(4).hex().encode("ascii")
    try:
        sock = socket.socket(_family(host), socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(payload)
        data = sock.recv(65535)
        ok = data == payload
        detail = f"sent={payload.decode()} received={data[:64]!r}"
        return {
            "ok": ok,
            "detail": detail,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    except Exception as error:  # noqa: BLE001 - report the exact failure
        return {
            "ok": False,
            "detail": f"{type(error).__name__}: {error}",
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _sizes(value: str) -> list[int]:
    try:
        sizes = [int(item) for item in value.split(",") if item]
    except ValueError as error:
        raise SystemExit(f"--sizes: {error}") from error
    if not sizes or any(not 1 <= size <= MAX_UDP_PAYLOAD for size in sizes):
        raise SystemExit(f"--sizes must be 1..{MAX_UDP_PAYLOAD}: {value}")
    return sizes


def _size_payload(size: int) -> bytes:
    """Deterministic, self-describing payload: the same bytes on every run."""
    head = f"beam-udp-size-{size}-".encode("ascii")
    return (head * (size // len(head) + 1))[:size]


def _udp_sizes(host: str, port: int, sizes: list[int], timeout: float) -> dict:
    """One datagram per size, each on its own socket, each echoed exactly.

    A size that is dropped, truncated or reassembled wrongly is reported by
    that size: an oversized inner datagram must never look like a pass. A
    fresh socket per size keeps a late reply out of the next size's verdict.
    """
    started = time.monotonic()
    results = []
    sent = 0
    received = 0
    for size in sizes:
        payload = _size_payload(size)
        sent += size
        sock = socket.socket(_family(host), socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.send(payload)
            data = sock.recv(MAX_UDP_PAYLOAD)
            received += len(data)
            if data == payload:
                entry = {"size": size, "ok": True, "detail": "ok"}
            elif len(data) < size:
                entry = {"size": size, "ok": False, "detail": f"short {len(data)}B"}
            else:
                entry = {"size": size, "ok": False, "detail": "echo differed"}
        except Exception as error:  # noqa: BLE001 - report the exact failure
            entry = {
                "size": size,
                "ok": False,
                "detail": f"{type(error).__name__}: {error}",
            }
        finally:
            sock.close()
        results.append(entry)
    detail = " ".join(f"{entry['size']}B={entry['detail']}" for entry in results)
    return {
        "ok": all(entry["ok"] for entry in results),
        "detail": detail or "no sizes requested",
        "sizes": results,
        "sent_bytes": sent,
        "received_bytes": received,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    http = sub.add_parser("http")
    http.add_argument("--host", required=True)
    http.add_argument("--port", required=True, type=int)
    http.add_argument("--tls", action="store_true")
    http.add_argument("--timeout", type=float, default=10.0)

    udp = sub.add_parser("udp")
    udp.add_argument("--host", required=True)
    udp.add_argument("--port", required=True, type=int)
    udp.add_argument("--timeout", type=float, default=5.0)

    sizes = sub.add_parser("udp-sizes")
    sizes.add_argument("--host", required=True)
    sizes.add_argument("--port", required=True, type=int)
    sizes.add_argument(
        "--sizes",
        default="1200,1472,1473,2000,3000",
        help="comma list of inner datagram sizes, one datagram each",
    )
    sizes.add_argument("--timeout", type=float, default=3.0)

    for item in (http, udp, sizes):
        item.add_argument("--out", required=True, type=Path)

    args = parser.parse_args()
    if args.mode == "http":
        result = _http(args.host, args.port, args.tls, args.timeout)
    elif args.mode == "udp":
        result = _udp(args.host, args.port, args.timeout)
    else:
        result = _udp_sizes(args.host, args.port, _sizes(args.sizes), args.timeout)

    args.out.write_text(json.dumps(result) + "\n", encoding="utf-8")
    print(json.dumps(result), flush=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
