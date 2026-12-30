#!/usr/bin/env bash
# Rootless host tests for clients/linux-tray/tray_logic.h and tray.c.
# Compiles with only libc: no GTK, no systemd-devel, no root, no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_BIN="$(mktemp -t beam-linux-tray-test.XXXXXX)"
TMP_STICKY="$(mktemp -t beam-linux-tray-sticky.XXXXXX)"
trap 'rm -f "$TMP_BIN" "$TMP_STICKY"' EXIT

CC="${CC:-cc}"
"$CC" -std=c11 -Wall -Wextra -Werror -O2 \
    -o "$TMP_BIN" "$HERE/test_tray_logic.c"
"$TMP_BIN"

# Drives the real tray.c state/cooldown/error path with wrapped if_nametoindex,
# so the stale-error and timer scenarios are behavioural rather than a grep.
"$CC" -std=c11 -Wall -Wextra -Werror -O2 -ffunction-sections -fdata-sections \
    -o "$TMP_STICKY" "$HERE/test_tray_sticky.c" \
    -Wl,--gc-sections -Wl,--wrap=if_nametoindex
"$TMP_STICKY"

# Ensure the helper command intent flows through SIGCHLD -> helper_done.
TRAY="$HERE/../../clients/linux-tray/tray.c"
grep -qF 'helper_done(pid, status, g_helper_command);' "$TRAY" || {
    echo "tray.c: SIGCHLD reap does not pass g_helper_command to helper_done" >&2
    exit 1
}
grep -qF 'g_failed_intent = exit_ok ? TRAY_INTENT_NONE : tray_intent_for_command(intent);' \
    "$TRAY" || {
    echo "tray.c: helper_done does not record the failed intent" >&2
    exit 1
}
if grep -qF 'g_helper_failed' "$TRAY"; then
    echo "tray.c: the sticky error bit is still present" >&2
    exit 1
fi
