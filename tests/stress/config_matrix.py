#!/usr/bin/env python3
"""Config-matrix gate: `beam --check` must always answer, never panic or hang.

For each numeric limit it tries boundary values (0, 1, max, max+1, huge) and for
each text field malformed values, then requires the expected exit status: 0
for accepted settings, 1 with a diagnostic for rejected settings. Exit 101 (panic), a signal, or a timeout is a
bug: `--check` is what a rollout runs before it touches a live server.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEMPLATE = REPO / "config.example.toml"

# Synthetic, non-sample v2 identity for the mutation template. It is a
# sequential 32-byte key encoded as canonical unpadded base64url.
TEST_KEY = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

# The example file is v2-only. The mutation template below mirrors its managed
# fields so boundary checks stay independent of commented optional defaults.
BASE_TEMPLATE = f"""\
[log]
level = "warn"

[limits]
max_connections = 1024
max_preauth_per_ip = 128
listen_backlog = 1024
shutdown_drain_ms = 2000
handshake_timeout_ms = 60000
idle_timeout_ms = 1800000

[v2]
listen = "0.0.0.0:443"
sni = "whatsapp.net"
replay_window_secs = 60
allow_private_egress = false
ktls = true

[[v2.users]]
name = "phone"
key = "{TEST_KEY}"
"""

# Each pair lists accepted then rejected values with the rest of the template
# configuration intact.
LIMITS = {
    "max_connections": ([1, 2], [0, 4294967295, 18446744073709551615]),
    "max_preauth_per_ip": ([1, 65536], [0, 65537, 4294967295]),
    "listen_backlog": ([1, 65535], [0, 65536]),
    "shutdown_drain_ms": ([1, 10000], [0, 10001]),
    "handshake_timeout_ms": ([100, 86400000], [0, 1, 99, 86400001]),
    "idle_timeout_ms": ([1000, 86400000], [0, 1, 999, 86400001]),
}

TEXT_CASES = [
    ("listen", 'listen = "not-an-address"'),
    ("listen", 'listen = "127.0.0.1:0"'),
    ("listen", 'listen = "127.0.0.1:70000"'),
    ("sni", 'sni = ""'),
    ("sni", 'sni = "bad_host"'),
    ("replay_window_secs", 'replay_window_secs = 0'),
    ("replay_window_secs", 'replay_window_secs = 301'),
    ("allow_private_egress", 'allow_private_egress = "yes"'),
    ("ktls", 'ktls = "yes"'),
    ("name", 'name = ""'),
    ("key", 'key = "AAAA"'),
    ("level", 'level = "verbose"'),
]

FAILURES = 0


def check(binary: Path, config: Path, label: str, *, accepted: bool = False) -> None:
    global FAILURES
    try:
        proc = subprocess.run(
            [str(binary), "--check", "-c", str(config)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        FAILURES += 1
        print(f"FAIL {label}: --check did not finish within 10s")
        return
    out = (proc.stdout or "") + (proc.stderr or "")
    panicked = "panicked" in out or proc.returncode == 101
    expected = 0 if accepted else 1
    ok = proc.returncode == expected and not panicked and (accepted or proc.stderr.strip())
    FAILURES += 0 if ok else 1
    if not ok:
        tail = [line for line in out.splitlines() if line.strip()][-2:]
        print(f"FAIL {label}: expected={expected} exit={proc.returncode} panicked={panicked} {' | '.join(tail)}")


def main() -> int:
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "target/release/beam"
    template = BASE_TEMPLATE
    out = Path(tempfile.mkdtemp(prefix="config-matrix-"))
    cases = 0

    check(binary, TEMPLATE, "example-sample-rejected", accepted=False)
    cases += 1
    base_path = out / "base-valid.toml"
    base_path.write_text(template, encoding="utf-8")
    check(binary, base_path, "template-valid", accepted=True)
    cases += 1
    for value in ("true", "false"):
        text, replacements = re.subn(
            r"^ktls\s*=.*$", f"ktls = {value}", template, count=1, flags=re.M
        )
        if replacements != 1:
            raise ValueError("missing config matrix setting: ktls")
        path = out / f"ktls-{value}.toml"
        path.write_text(text, encoding="utf-8")
        check(binary, path, f"ktls={value}", accepted=True)
        cases += 1

    for key, (valid, invalid) in LIMITS.items():
        for accepted, values in ((True, valid), (False, invalid)):
            for value in values:
                text, replacements = re.subn(
                    rf"^{key}\s*=.*$", f"{key} = {value}", template, count=1, flags=re.M
                )
                if replacements != 1:
                    raise ValueError(f"missing config matrix setting: {key}")
                path = out / f"{key}-{value}.toml"
                path.write_text(text, encoding="utf-8")
                check(binary, path, f"{key}={value}", accepted=accepted)
                cases += 1

    for index, (_key, line) in enumerate(TEXT_CASES):
        text, replacements = re.subn(
            rf"^{_key}\s*=.*$", line, template, count=1, flags=re.M
        )
        if replacements != 1:
            raise ValueError(f"missing config matrix setting: {_key}")
        path = out / f"text-{index}.toml"
        path.write_text(text, encoding="utf-8")
        check(binary, path, line)
        cases += 1

    # One truncated file and one with an unknown key.
    (out / "truncated.toml").write_text(template[: len(template) // 3], encoding="utf-8")
    check(binary, out / "truncated.toml", "truncated")
    cases += 1
    (out / "unknown.toml").write_text(template + "\n[unknown]\nkey = 1\n", encoding="utf-8")
    check(binary, out / "unknown.toml", "unknown-key")
    cases += 1

    print(f"config-matrix: {'PASS' if FAILURES == 0 else 'FAIL'} ({cases - FAILURES}/{cases})")
    return 0 if FAILURES == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
