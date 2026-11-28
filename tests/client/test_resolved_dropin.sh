#!/usr/bin/env bash
# End-to-end check: the compiled `beam-client --check` reports a global
# systemd-resolved drop-in that sets `DNS=` and `Domains=~.`, and stays quiet
# otherwise. The resolver directory is replaced inside a private mount
# namespace, so the host configuration is never touched. Skips when no mount
# namespace can be created (unprivileged or sudo without a password).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONFIG="${BEAM_CHECK_CONFIG:-$ROOT/config.client.example.toml}"
RESOLVED_DIR="${BEAM_RESOLVED_DIR:-/etc/systemd/resolved.conf.d}"
SYSTEMD_DIR="${BEAM_SYSTEMD_DIR:-/etc/systemd}"
WARNING="systemd-resolved global DNS drop-in"

# Always rebuild when the caller did not point at a binary, so `make verify`
# never exercises a stale client. Cargo reports the artifact path, which honors
# CARGO_TARGET_DIR, CARGO_BUILD_TARGET, and config files from any working
# directory.
if [ -n "${BEAM_CLIENT_BIN:-}" ]; then
    BIN="$BEAM_CLIENT_BIN"
else
    BIN="$(
        cd "$ROOT" && cargo build -q -p beam-client --message-format=json |
            python3 -c 'import json, sys
found = None
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    target = msg.get("target") or {}
    if (found is None
            and msg.get("reason") == "compiler-artifact"
            and msg.get("executable")
            and target.get("name") == "beam-client"):
        found = msg["executable"]
if found:
    print(found)'
    )"
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
    echo "resolved-dropin: cannot locate the built client (got '$BIN')" >&2
    exit 1
fi

# Mount the fixture's resolver directory over the host one. A CI runner without
# systemd-resolved configured has no such directory, so mount the whole fixture
# over /etc/systemd instead; the check reads nothing else from there.
if [ -d "$RESOLVED_DIR" ]; then
    MOUNT_BASE="$RESOLVED_DIR"
    MOUNT_SUFFIX="resolved.conf.d"
elif [ -d "$SYSTEMD_DIR" ]; then
    MOUNT_BASE="$SYSTEMD_DIR"
    MOUNT_SUFFIX=""
else
    echo "resolved-dropin: skip, neither $RESOLVED_DIR nor $SYSTEMD_DIR is present"
    exit 0
fi

if unshare -rm true 2>/dev/null; then
    NS=(unshare -rm)
elif sudo -n unshare -m true 2>/dev/null; then
    NS=(sudo -n unshare -m)
else
    echo "resolved-dropin: skip, no mount namespace available"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# $1 = case dir, $2 = file name, $3 = file body
write_case() {
    mkdir -p "$tmp/$1/resolved.conf.d"
    printf '%s' "$3" > "$tmp/$1/resolved.conf.d/$2"
}

mount_source() {
    if [ -n "$MOUNT_SUFFIX" ]; then
        printf '%s/%s/%s' "$tmp" "$1" "$MOUNT_SUFFIX"
    else
        printf '%s/%s' "$tmp" "$1"
    fi
}

run_case() {
    "${NS[@]}" bash -c \
        "mount --bind '$(mount_source "$1")' '$MOUNT_BASE' && '$BIN' --check -c '$CONFIG'"
}

expect() {
    local dir="$1" needle="$2" want="$3" out found
    out="$(run_case "$dir" 2>&1)" || true
    if ! printf '%s' "$out" | grep -q "OK: config valid"; then
        echo "resolved-dropin: $dir did not validate the config" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
    if printf '%s' "$out" | grep -q -- "$needle"; then found=1; else found=0; fi
    if [ "$found" -ne "$want" ]; then
        echo "resolved-dropin: $dir expected needle=$needle want=$want" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
}

write_case match 20-custom-dns.conf $'[Resolve]\nDNS=127.0.0.1\nDomains=~.\n'
write_case reset 10-a.conf $'[Resolve]\nDNS=127.0.0.1\nDomains=~.\n'
write_case reset 30-reset.conf $'[Resolve]\nDNS=\nDomains=\n'
write_case marker 99-beam.conf $'[Resolve]\nDNS=127.0.0.1\nDomains=~.\n'
write_case marker 99-beam.conf.beam-own ''
mkdir -p "$tmp/empty/resolved.conf.d"

expect match "$WARNING" 1
expect match "20-custom-dns.conf" 1
expect reset "$WARNING" 0
expect marker "$WARNING" 0
expect empty "$WARNING" 0

echo "resolved-dropin: OK"
