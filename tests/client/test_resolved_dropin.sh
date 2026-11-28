#!/usr/bin/env bash
# End-to-end check: the compiled `beam-client --check` reports a global
# systemd-resolved drop-in that sets `DNS=` and `Domains=~.`, and stays quiet
# otherwise. The resolver directory is replaced inside a private mount
# namespace, so the host configuration is never touched. Skips when no mount
# namespace can be created (unprivileged or sudo without a password).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="${BEAM_CLIENT_BIN:-$ROOT/target/debug/beam-client}"
CONFIG="${BEAM_CHECK_CONFIG:-$ROOT/config.client.example.toml}"
RESOLVED_DIR="/etc/systemd/resolved.conf.d"
WARNING="systemd-resolved global DNS drop-in"

if [ ! -x "$BIN" ]; then
    cargo build -q -p beam-client --manifest-path "$ROOT/Cargo.toml"
fi
if [ ! -x "$BIN" ]; then
    echo "resolved-dropin: missing $BIN" >&2
    exit 1
fi
if [ ! -d "$RESOLVED_DIR" ]; then
    echo "resolved-dropin: skip, $RESOLVED_DIR is absent"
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
    mkdir -p "$tmp/$1"
    printf '%s' "$3" > "$tmp/$1/$2"
}

run_case() {
    local dir="$1"
    "${NS[@]}" bash -c "mount --bind '$tmp/$dir' '$RESOLVED_DIR' && '$BIN' --check -c '$CONFIG'"
}

expect() {
    local dir="$1" needle="$2" want="$3" out
    out="$(run_case "$dir" 2>&1)"
    if printf '%s' "$out" | grep -q "OK: config valid"; then :; else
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
mkdir -p "$tmp/empty"

expect match "$WARNING" 1
expect match "20-custom-dns.conf" 1
expect reset "$WARNING" 0
expect marker "$WARNING" 0
expect empty "$WARNING" 0

echo "resolved-dropin: OK"
