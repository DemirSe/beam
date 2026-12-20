#!/usr/bin/env python3
"""Post-auth RST reclaim: an authenticated Vision bulk flow is killed with a
SO_LINGER(0) RST while data is in flight in both directions, and the server
must return its descriptor count and RSS to baseline and admit a new
authenticated connection immediately.

The pre-auth churn in loopback.py RSTs sockets that never authenticate. This
probe covers the missing case: the RST lands on a live authenticated relay,
so reclaim has to unwind the accepted socket, the target dial, and the relay
bookkeeping together. The RST is applied to the socks client socket;
sing-box then aborts the relay with bulk data in flight. Reclaim is asserted
on the server process through the loopback harness descriptors.

Usage:
    python3 tests/stress/vless_rst_reclaim.py target/release/beam /usr/local/bin/sing-box
"""
from __future__ import annotations

import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from loopback import Server, SilentCover  # noqa: E402
from vless_client import (  # noqa: E402
    Echo,
    free_port,
    reality_public_key,
    recv_exact,
    socks5_connect,
    wait_listen,
    write_client_config,
)

FAILURES = 0

PATTERN = bytes(range(256)) * 256  # 64 KiB bulk chunk
CLIENT_BULK = 1 << 20
FD_SLACK = 2  # loopback churn / cover-EOF release tolerance
RSS_SLACK_KIB = 24 * 1024  # vless_soak.py baseline-growth bound


def check(name: str, ok: bool, detail: str) -> None:
    global FAILURES
    FAILURES += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)


class BulkTarget:
    """Accepts one connection, streams PATTERN until it errors, counts input."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.received = 0
        self._stop = threading.Event()
        self._conn: socket.socket | None = None
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        self._conn = conn
        sender = threading.Thread(target=self._send, args=(conn,), daemon=True)
        sender.start()
        try:
            while not self._stop.is_set():
                data = conn.recv(65536)
                if not data:
                    break
                self.received += len(data)
        except OSError:
            pass

    def _send(self, conn: socket.socket) -> None:
        try:
            while not self._stop.is_set():
                conn.sendall(PATTERN)
        except OSError:
            pass

    def close(self) -> None:
        self._stop.set()
        if self._conn is not None:
            try:
                self._conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._conn.close()
        self.listener.close()


def wait_fds(server: Server, predicate, timeout_s: float) -> tuple[int, float]:
    deadline = time.monotonic() + timeout_s
    last = server.fds()
    while not predicate(last):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.05, remaining))
        last = server.fds()
    return last, round(timeout_s - max(0.0, deadline - time.monotonic()), 3)


def main() -> int:
    beam, sing_box = Path(sys.argv[1]), Path(sys.argv[2])
    repo = Path(__file__).resolve().parents[2]
    template = repo / "config.example.toml"
    priv = next(l.split('"')[1] for l in template.read_text().splitlines() if l.startswith("private_key"))
    pubkey = reality_public_key(priv)
    out = Path(tempfile.mkdtemp(prefix="rst-reclaim-"))
    cover = SilentCover()
    server = Server(beam, out, "rst-reclaim", f"127.0.0.1:{cover.port}")
    socks_port = free_port()
    write_client_config(out / "client.json", server.port, socks_port, pubkey)
    cl = (out / "client.log").open("wb")
    client = subprocess.Popen([str(sing_box), "run", "-c", str(out / "client.json")], stdout=cl, stderr=subprocess.STDOUT)
    target = BulkTarget()
    echo = Echo("tcp")
    try:
        wait_listen(socks_port, 15.0)
        time.sleep(0.5)
        # Warmup flow: absorb lazily created descriptors and allocator
        # growth so the baseline below is the settled post-first-flow state.
        pre_warm_fds = server.fds()
        warm = socks5_connect(("127.0.0.1", socks_port), "127.0.0.1", echo.port, timeout=10.0)
        warm.settimeout(10.0)
        warm.sendall(b"ping")
        recv_exact(warm, 4)
        warm.close()
        wait_fds(server, lambda n: n <= pre_warm_fds + FD_SLACK, 5.0)
        time.sleep(0.5)
        baseline_fds = server.fds()
        baseline_rss = server.rss()

        sock = socks5_connect(("127.0.0.1", socks_port), "127.0.0.1", target.port, timeout=10.0)
        sock.settimeout(10.0)
        sock.sendall(b"u" * CLIENT_BULK)
        got = recv_exact(sock, len(PATTERN))
        elevated, _ = wait_fds(server, lambda n: n > baseline_fds, 5.0)
        flow_ok = got == PATTERN and target.received > 0 and elevated > baseline_fds
        check(
            "bulk_flow_before_rst",
            flow_ok,
            f"pattern_ok={got == PATTERN} target_received={target.received} "
            f"fds {baseline_fds}->{elevated}",
        )

        # Kill the authenticated flow with an RST: no FIN handshake, data in
        # flight in both directions.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()

        settled, reclaim_s = wait_fds(
            server, lambda n: n <= baseline_fds + FD_SLACK and n < elevated, 10.0
        )
        check(
            "fd_reclaimed_after_rst",
            settled <= baseline_fds + FD_SLACK and settled < elevated,
            f"baseline={baseline_fds} elevated={elevated} settled={settled} "
            f"slack=+{FD_SLACK} in={reclaim_s}s",
        )

        rss_after = server.rss()
        check(
            "rss_bounded_after_rst",
            baseline_rss >= 0 and rss_after >= 0 and rss_after <= baseline_rss + RSS_SLACK_KIB,
            f"baseline_kib={baseline_rss} after_kib={rss_after} "
            f"growth_kib={rss_after - baseline_rss} slack_kib={RSS_SLACK_KIB}",
        )

        # Immediate health probe: a fresh authenticated flow must succeed at
        # once, proving the killed flow's admission slot was released.
        t0 = time.monotonic()
        health_ok = False
        try:
            probe = socks5_connect(("127.0.0.1", socks_port), "127.0.0.1", echo.port, timeout=5.0)
            probe.settimeout(5.0)
            probe.sendall(b"ping")
            health_ok = recv_exact(probe, 4) == b"ping"
            probe.close()
        except OSError:
            health_ok = False
        check(
            "new_connection_after_rst",
            health_ok,
            f"roundtrip_ok={health_ok} in={round(time.monotonic() - t0, 3)}s",
        )
        check("server_alive", server.proc.poll() is None, "running")
    finally:
        target.close()
        echo.close()
        if client.poll() is None:
            client.terminate()
            try:
                client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                client.kill()
        server.stop()
        cover.close()
        cl.close()
        if FAILURES:
            for name in ("rst-reclaim.log", "client.log"):
                path = out / name
                if path.exists():
                    print(f"--- {name} tail ---")
                    for line in path.read_text(errors="replace").splitlines()[-10:]:
                        print(f"  {line}")
    print("rst_reclaim:", "PASS" if FAILURES == 0 else "FAIL")
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
