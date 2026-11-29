/*
 * Platform-independent beam-tray (Linux) helper-state logic: which helper
 * command failed, and whether the tunnel reached the state that failure was
 * trying to reach.
 *
 * Kept free of glib/gtk headers so the same header compiles into beam-tray and
 * is unit-tested on any host by tests/linux-tray/test_tray_logic.c.
 *
 * The failed intent replaces a bare error bit: a failed `up` is healthy once
 * the tunnel appears, a failed `down` once it disappears, so a tunnel change
 * made outside the tray clears the stale `Beam: error` label.
 */

#ifndef BEAM_LINUX_TRAY_LOGIC_H
#define BEAM_LINUX_TRAY_LOGIC_H

#include <stddef.h>
#include <string.h>

#define TRAY_INTENT_NONE 0
#define TRAY_INTENT_UP 1
#define TRAY_INTENT_DOWN 2

/* Maps the fixed helper command to the intent it serves. */
static inline int tray_intent_for_command(const char *command)
{
    if (command == NULL)
        return TRAY_INTENT_NONE;
    if (strcmp(command, "up") == 0)
        return TRAY_INTENT_UP;
    if (strcmp(command, "down") == 0)
        return TRAY_INTENT_DOWN;
    return TRAY_INTENT_NONE;
}

/* True when the current tunnel state is what the failed command wanted. */
static inline int tray_should_clear_helper_error(int failed_intent,
                                                 int tunnel_up)
{
    if (failed_intent == TRAY_INTENT_UP)
        return tunnel_up != 0;
    if (failed_intent == TRAY_INTENT_DOWN)
        return tunnel_up == 0;
    return 0;
}

#endif
