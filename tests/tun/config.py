#!/usr/bin/env python3
"""Render the configs used by the local full-TUN harness.

This script is test-only. It reads the throwaway REALITY fixture from
``TEST_CONFIG``, derives the matching X25519 public key, and writes:

* ``beam.toml``          -- beam server config for the lab topology
* ``beam-client.toml``   -- optional beam-client full-TUN client config

With ``--transport v2`` it instead writes a v2-only server config, a v2
client config with a pinned ``beam2://`` link, and fresh DER TLS files.

No value is printed; the caller only needs the file paths.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

# X25519 constants (RFC 7748).
_P = 2**255 - 19
_A24 = 121665


def _x25519(scalar: bytes, u: bytes = (9).to_bytes(32, "little")) -> bytes:
    """Return the X25519 public key for a 32-byte scalar."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k_int = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for bit in reversed(range(255)):
        kt = (k_int >> bit) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def _decode_key(value: str) -> bytes:
    raw = value.strip()
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except ValueError as error:
        raise SystemExit(f"invalid REALITY private key: {error}") from error
    if len(decoded) != 32:
        raise SystemExit("REALITY private key must decode to 32 bytes")
    return decoded


def _public_key(private_key: str) -> str:
    return base64.urlsafe_b64encode(_x25519(_decode_key(private_key))).decode().rstrip("=")


def _require(mapping: dict, *path: str):
    value = mapping
    for part in path:
        if not isinstance(value, dict) or part not in value:
            raise SystemExit(f"test config is missing {'.'.join(path)}")
        value = value[part]
    return value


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
        "max_udp_destinations = 2048\n"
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


def _render_beam(
    source: str, listen: str, cover: str, log_level: str, destination: Path
) -> None:
    text = source

    def replace(pattern: str, replacement: str) -> None:
        nonlocal text
        updated, count = re.subn(pattern, replacement, text, count=1, flags=re.M)
        if count != 1:
            raise SystemExit(f"could not rewrite {pattern!r} in the test config")
        text = updated

    replace(r"^listen = .*$", f'listen = "{listen}"\nallow_private_egress = true')
    text = re.sub(r"(?m)^allow_private_egress = false\n", "", text)
    replace(r"^dest = .*$", f'dest = "{cover}"')
    replace(r"^handshake_timeout_ms = .*$", "handshake_timeout_ms = 15000")
    replace(r"^idle_timeout_ms = .*$", "idle_timeout_ms = 300000")
    replace(r"^level = .*$", f'level = "{log_level}"')
    destination.write_text(text, encoding="utf-8")
    destination.chmod(0o600)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-config", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--listen", required=True, help="beam listen address, e.g. 10.10.1.1:443")
    parser.add_argument("--cover", required=True, help="REALITY cover address")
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
    parser.add_argument(
        "--transport",
        default="v1",
        choices=("v1", "v2"),
        help="Beam transport: v1 (REALITY) or v2 (TLS 1.3 pinned certificate)",
    )
    args = parser.parse_args()

    if args.transport == "v2":
        _render_v2(args.out_dir, args.listen, args.log_level, args.beam_client)
        return 0

    source = args.test_config.read_text(encoding="utf-8")
    source = (
        source.replace(
            'id = "00000000-0000-0000-0000-000000000000"',
            'id = "11111111-2222-3333-4444-555555555555"',
        )
        .replace(
            'private_key = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"',
            'private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"',
        )
        .replace('short_ids = ["0123456789abcdef"]', 'short_ids = ["fedcba9876543210"]')
    )
    try:
        config = tomllib.loads(source)
    except tomllib.TOMLDecodeError as error:
        raise SystemExit(f"invalid test config: {error}") from error

    user_id = _require(config, "user", "id")
    flow = _require(config, "user", "flow")
    private_key = _require(config, "reality", "private_key")
    short_ids = _require(config, "reality", "short_ids")
    server_names = _require(config, "reality", "server_names")
    if not isinstance(short_ids, list) or not short_ids:
        raise SystemExit("test config needs at least one REALITY short id")
    if not isinstance(server_names, list) or not server_names:
        raise SystemExit("test config needs at least one REALITY server name")

    public_key = _public_key(private_key)
    out = args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    _render_beam(source, args.listen, args.cover, args.log_level, out / "beam.toml")

    if args.beam_client:
        tun_mtu = int(os.environ.get("TUN_MTU", "1500"))
        beam_client_toml = (
            "[server]\n"
            f'address = "{args.listen}"\n'
            f'sni = "{server_names[0]}"\n'
            f'public_key = "{public_key}"\n'
            f'short_id = "{short_ids[0]}"\n'
            f'user_id = "{user_id}"\n'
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
            f'level = "{args.log_level}"\n'
        )
        (out / "beam-client.toml").write_text(beam_client_toml, encoding="utf-8")
        (out / "beam-client.toml").chmod(0o600)

    return 0


if __name__ == "__main__":
    sys.exit(main())
