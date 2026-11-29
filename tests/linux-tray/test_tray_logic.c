/*
 * Rootless host tests for clients/linux-tray/tray_logic.h: the failed helper
 * intent and the recovery rule that clears the stale error label.
 *
 * Needs only a C compiler: no GTK, no root, no network.
 */
#include <stddef.h>
#include <stdio.h>

#include "../../clients/linux-tray/tray_logic.h"

static int g_failures;

static void check_int(const char *what, int got, int want)
{
    if (got != want) {
        fprintf(stderr, "tray_logic: %s returned %d, expected %d\n", what, got,
                want);
        g_failures++;
    }
}

int main(void)
{
    /* The failed intent decodes from the helper command. */
    check_int("intent(up)", tray_intent_for_command("up"), TRAY_INTENT_UP);
    check_int("intent(down)", tray_intent_for_command("down"), TRAY_INTENT_DOWN);
    check_int("intent(restart)", tray_intent_for_command("restart"),
              TRAY_INTENT_NONE);
    check_int("intent(NULL)", tray_intent_for_command(NULL), TRAY_INTENT_NONE);

    /* A failed `up` is healthy once the tunnel appears, a failed `down` once it
     * disappears. No failure, or no matching state, keeps the label. */
    check_int("clear(none,up)", tray_should_clear_helper_error(TRAY_INTENT_NONE, 1), 0);
    check_int("clear(none,down)", tray_should_clear_helper_error(TRAY_INTENT_NONE, 0), 0);
    check_int("clear(up,up)", tray_should_clear_helper_error(TRAY_INTENT_UP, 1), 1);
    check_int("clear(up,down)", tray_should_clear_helper_error(TRAY_INTENT_UP, 0), 0);
    check_int("clear(down,down)", tray_should_clear_helper_error(TRAY_INTENT_DOWN, 0), 1);
    check_int("clear(down,up)", tray_should_clear_helper_error(TRAY_INTENT_DOWN, 1), 0);

    if (g_failures != 0)
        return 1;
    puts("linux-tray logic: all checks passed");
    return 0;
}
