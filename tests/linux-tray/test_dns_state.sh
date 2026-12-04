#!/usr/bin/env bash
# Isolated state and installer contract tests for clients/linux-tray.
# Needs only a C compiler: no root, no /etc writes, no TUN, no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/beam-dns-test.XXXXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

DNS_DIR="$TMP/etc/systemd/resolved.conf.d"
BIN_DIR="$TMP/bin"
mkdir -p "$DNS_DIR" "$BIN_DIR"

INSTALL="$HERE/../../clients/linux-tray/install.sh"

# 1. Syntax check and zero sing-box / legacy leftovers in install.sh.
bash -n "$INSTALL"
for forbidden in sing-box libcronet sbtun0 config-policy 99-beam.conf config.json; do
    if grep -qF "$forbidden" "$INSTALL"; then
        echo "install.sh: unexpected legacy reference: $forbidden" >&2
        exit 1
    fi
done

# 2. Boot reset unit must trigger on saved ctrld drop-in or pending reload and
#    order before beam-client.service.
for cond in 10-controld.conf.beam-off 10-controld.conf.beam-reload; do
    grep -qxF "ConditionPathExists=|/etc/systemd/resolved.conf.d/$cond" "$INSTALL" || {
        echo "install.sh: missing boot-reset condition for $cond" >&2
        exit 1
    }
done
grep -qxF 'Before=beam-client.service' "$INSTALL" || {
    echo "install.sh: boot reset is not ordered before beam-client.service" >&2
    exit 1
}

# 3. Installer must install the single deploy/beam-client.service unit and
#    validate CONFIG_SRC with beam-client --check before stopping the service.
check_line=$(grep -n '"$STAGE_DIR/beam-client" --check -c "$STAGE_DIR/client.toml"' "$INSTALL" | cut -d: -f1 || true)
stop_line=$(grep -n '^systemctl stop beam-client' "$INSTALL" | cut -d: -f1 || true)
guard_line=$(grep -n 'cannot stop beam-client; live files' "$INSTALL" | cut -d: -f1 || true)
config_line=$(grep -n '^install -m 0600 "$STAGE_DIR/client.toml" /etc/beam/client.toml' "$INSTALL" | cut -d: -f1 || true)
unit_line=$(grep -n '^install -m 0644 "$UNIT_SRC" /etc/systemd/system/beam-client.service' "$INSTALL" | cut -d: -f1 || true)

[ -n "$check_line" ] && [ -n "$stop_line" ] && [ -n "$guard_line" ] && [ -n "$config_line" ] && [ -n "$unit_line" ] || {
    echo "install.sh: missing check, stop guard, config install, or unit install" >&2
    exit 1
}
[ "$check_line" -lt "$stop_line" ] && [ "$stop_line" -lt "$guard_line" ] && [ "$guard_line" -lt "$config_line" ] || {
    echo "install.sh: invalid ordering between check, stop guard, and live config write" >&2
    exit 1
}

# 4. BBR/fq sysctl must be the last fallible live write before INSTALL_COMMITTED=1.
bbr_line=$(grep -n 'install -m 0644 "$HERE/99-beam-client-bbr.conf"' "$INSTALL" | cut -d: -f1 | head -1 || true)
committed_line=$(grep -n '^INSTALL_COMMITTED=1' "$INSTALL" | cut -d: -f1 || true)
desktop_line=$(grep -n '^chmod 0644 /usr/share/applications/beam-tray.desktop' "$INSTALL" | cut -d: -f1 || true)
sysctl_line=$(grep -n 'sysctl -p /etc/sysctl.d/99-beam-client-bbr.conf' "$INSTALL" | cut -d: -f1 || true)
rm_line=$(grep -n 'rm -f /etc/sysctl.d/99-beam-client-bbr.conf' "$INSTALL" | cut -d: -f1 || true)

[ -n "$bbr_line" ] && [ -n "$committed_line" ] && [ -n "$desktop_line" ] && [ -n "$sysctl_line" ] && [ -n "$rm_line" ] || {
    echo "install.sh: missing BBR apply, sysctl file removal, or commit marker" >&2
    exit 1
}
[ "$guard_line" -lt "$bbr_line" ] && [ "$desktop_line" -lt "$bbr_line" ] &&
    [ "$bbr_line" -lt "$committed_line" ] && [ "$sysctl_line" -lt "$committed_line" ] &&
    [ "$rm_line" -lt "$committed_line" ] || {
    echo "install.sh: invalid BBR ordering relative to stop guard, desktop file, or commit" >&2
    exit 1
}

late_writes=$(awk -v first="$sysctl_line" -v last="$committed_line" '
    NR > first && NR < last {
        if ($0 == "else") { in_else = 1; next }
        if (in_else) { if ($0 == "fi") in_else = 0; next }
        if ($0 ~ /(^|[[:space:]])(install|chmod|chown|mv|cp|rm|mkdir|modprobe|sysctl|systemctl|tee)[[:space:]]/ ||
            $0 ~ /[[:space:]]>[[:space:]]*\/etc\//)
            printf "%d: %s\n", NR, $0
    }' "$INSTALL")
[ -z "$late_writes" ] || {
    echo "install.sh: fallible live write after BBR sysctl apply:" >&2
    printf '%s\n' "$late_writes" >&2
    exit 1
}

# 5. --help works without root, and --purge without --uninstall fails.
bash "$INSTALL" --help >/dev/null
if bash "$INSTALL" --purge >/dev/null 2>&1; then
    echo "install.sh: --purge without --uninstall must fail" >&2
    exit 1
fi

# 6. Build and run isolated C state tests for helper.c.
FAKE_SYSTEMCTL="$BIN_DIR/systemctl"
RELOAD_LOG="$TMP/reload.log"
RELOAD_FAIL="$TMP/reload.fail"
cat > "$FAKE_SYSTEMCTL" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$RELOAD_LOG"
if [ -f "$RELOAD_FAIL" ]; then
    exit 1
fi
exit 0
EOF
chmod +x "$FAKE_SYSTEMCTL"

CC="${CC:-cc}"
"$CC" -std=c11 -Wall -Wextra -Werror -O2 \
    -DDNS_DIR="\"$DNS_DIR\"" \
    -DALLOWED_USER="\"$TMP/allowed-user\"" \
    -DLOCK_PATH="\"$TMP/beam-helper.lock\"" \
    -DSYSTEMCTL="\"$FAKE_SYSTEMCTL\"" \
    -DRELOAD_LOG="\"$RELOAD_LOG\"" \
    -DRELOAD_FAIL="\"$RELOAD_FAIL\"" \
    -DUNLINK=beam_test_unlink \
    -DRENAME=beam_test_rename \
    -o "$TMP/test_dns_state" "$HERE/test_dns_state.c"

"$TMP/test_dns_state"
