#!/usr/bin/env python3
"""Render the configs used by the local full-TUN v2 harness.

This script is test-only. It writes a v2-only server config with a fresh DER
TLS certificate and key, and optionally a v2 client config with a pinned
``beam2://`` link:

* ``beam.toml``          -- beam server config for the lab topology
* ``beam-client.toml``   -- optional beam-client full-TUN client config

No value is printed; the caller only needs the file paths.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _run_openssl(args: list[str]) -> None:
    try:
        result = subprocess.run(
            ["openssl", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
    except OSError as error:
        raise SystemExit(
            f"openssl is required to generate the Beam v2 TLS files: {error}"
        ) from error
    if result.returncode != 0:
        lines = (result.stderr or "").strip().splitlines()
        detail = lines[-1][:200] if lines else "no error text"
        raise SystemExit(f"openssl failed to generate Beam v2 TLS files: {detail}")


def _generate_v2_tls(out: Path, sni: str) -> tuple[Path, Path, str]:
    cert_path = out / "v2-cert.der"
    key_path = out / "v2-key.der"
    cert_path.unlink(missing_ok=True)
    key_path.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix=".v2-tls-", dir=out) as temp:
        temp_dir = Path(temp)
        key_pem = temp_dir / "key.pem"
        cert_pem = temp_dir / "cert.pem"
        _run_openssl(
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_pem),
                "-out",
                str(cert_pem),
                "-days",
                "2",
                "-subj",
                f"/CN={sni}",
                "-addext",
                f"subjectAltName=DNS:{sni}",
            ]
        )
        _run_openssl(
            [
                "x509",
                "-in",
                str(cert_pem),
                "-outform",
                "DER",
                "-out",
                str(cert_path),
            ]
        )
        _run_openssl(
            [
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                str(key_pem),
                "-outform",
                "DER",
                "-out",
                str(key_path),
            ]
        )
    cert_path.chmod(0o600)
    key_path.chmod(0o600)
    pin = _b64url_nopad(hashlib.sha256(cert_path.read_bytes()).digest())
    return cert_path, key_path, pin


def _random_v2_key() -> bytes:
    key = os.urandom(32)
    while len(set(key)) == 1:
        key = os.urandom(32)
    return key


def _render_v2(out: Path, listen: str, log_level: str, beam_client: bool) -> None:
    host, separator, port = listen.rpartition(":")
    if not separator or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise SystemExit("Beam v2 listen must be an IPv4:port address")
    sni = "whatsapp.net"
    out.mkdir(parents=True, exist_ok=True)
    cert_path, key_path, pin = _generate_v2_tls(out, sni)
    key = _b64url_nopad(_random_v2_key())

    server_toml = (
        "[log]\n"
        f'level = "{log_level}"\n'
        "\n"
        "[limits]\n"
        "max_connections = 1024\n"
        "max_preauth_per_ip = 128\n"
        "listen_backlog = 1024\n"
        "shutdown_drain_ms = 2000\n"
        "handshake_timeout_ms = 15000\n"
        "idle_timeout_ms = 300000\n"
        "\n"
        "[v2]\n"
        f"listen = {json.dumps(listen)}\n"
        f'sni = "{sni}"\n'
        "allow_private_egress = true\n"
        f"cert_path = {json.dumps(str(cert_path))}\n"
        f"key_path = {json.dumps(str(key_path))}\n"
        "\n"
        "[[v2.users]]\n"
        'name = "tun"\n'
        f'key = "{key}"\n'
    )
    (out / "beam.toml").write_text(server_toml, encoding="utf-8")
    (out / "beam.toml").chmod(0o600)

    if not beam_client:
        return
    tun_mtu = int(os.environ.get("TUN_MTU", "1500"))
    link = f"beam2://{key}@{host}:{port}?sni={sni}&name=tun&pin={pin}"
    client_toml = (
        f"v2_link = {json.dumps(link)}\n"
        "\n"
        "[tun]\n"
        'name = "tun0"\n'
        'address = "198.18.0.1/15"\n'
        f"mtu = {tun_mtu}\n"
        "auto_route = false\n"
        "reject_quic = false\n"
        "drop_private_destinations = false\n"
        "\n"
        "[limits]\n"
        "max_tcp_connections = 512\n"
        "max_udp_sessions = 256\n"
        "handshake_timeout_ms = 15000\n"
        "idle_timeout_ms = 300000\n"
        "\n"
        "[log]\n"
        f'level = "{log_level}"\n'
    )
    (out / "beam-client.toml").write_text(client_toml, encoding="utf-8")
    (out / "beam-client.toml").chmod(0o600)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--listen", required=True, help="beam listen address, e.g. 10.10.1.1:443")
    parser.add_argument(
        "--beam-client",
        action="store_true",
        help="also render beam-client.toml (TUN client config for lab A/B)",
    )
    parser.add_argument(
        "--log-level",
        default="debug",
        choices=("error", "warn", "info", "debug", "trace"),
        help="log level for every rendered config (benchmark runs use warn)",
    )
    args = parser.parse_args()
    _render_v2(args.out_dir, args.listen, args.log_level, args.beam_client)
    return 0


if __name__ == "__main__":
    sys.exit(main())
