#!/usr/bin/env bash
# Rootless host tests for clients/linux-tray/tray_logic.h.
# Compiles the pure logic without glib/gtk: no GTK install, no root, no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_BIN="$(mktemp -t beam-linux-tray-test.XXXXXX)"
TMP_STICKY="$(mktemp -t beam-linux-tray-sticky.XXXXXX)"
trap 'rm -f "$TMP_BIN" "$TMP_STICKY"' EXIT

CC="${CC:-cc}"
"$CC" -std=c11 -Wall -Wextra -Werror -O2 \
    -o "$TMP_BIN" "$HERE/test_tray_logic.c"
"$TMP_BIN"

# Drives the real tray.c publish path with stubbed GTK/AppIndicator symbols and
# a faked tunnel, so the stale-error scenario is behavioural rather than a grep.
"$CC" -std=c11 -Wall -Wextra -Werror -O2 -ffunction-sections -fdata-sections \
    -o "$TMP_STICKY" "$HERE/test_tray_sticky.c" \
    -Wl,--gc-sections -Wl,--wrap=if_nametoindex
"$TMP_STICKY"

# The pure logic only helps when the tray uses it: the watched command carries
# the intent, and the poll clears the label once the tunnel reached that state.
TRAY="$HERE/../../clients/linux-tray/tray.c"
grep -qF 'g_child_watch_add(pid, helper_done, (gpointer)command);' "$TRAY" || {
    echo "tray.c: the child watch does not carry the helper command" >&2
    exit 1
}
grep -qF 'g_failed_intent = exit_ok ? TRAY_INTENT_NONE : tray_intent_for_command(intent);' \
    "$TRAY" || {
    echo "tray.c: helper_done does not record the failed intent" >&2
    exit 1
}
grep -qF 'tray_should_clear_helper_error(g_failed_intent, tunnel_present())' "$TRAY" || {
    echo "tray.c: the poll never clears a recovered helper error" >&2
    exit 1
}
if grep -qF 'g_helper_failed' "$TRAY"; then
    echo "tray.c: the sticky error bit is still present" >&2
    exit 1
fi
