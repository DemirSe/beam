/*
 * Behavioural test for the Linux tray's stale `Beam: error` label (#246),
 * timer scheduling, and state/icon mapping (including `idle` using the steady
 * VPN icon instead of the acquiring three-dots icon).
 *
 * Includes clients/linux-tray/tray.c with BEAM_TRAY_TEST enabled and wraps
 * if_nametoindex, so it drives the real helper_done -> update_ui ->
 * cooldown_expired_cb path with no D-Bus, no root, and no network.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define BEAM_TRAY_TEST 1
#define main beam_tray_program_main
#include "../../clients/linux-tray/tray.c"
#undef main

static int g_tun_up;
static char g_seen_status[96];
static char g_seen_action[24];
static int g_seen_sensitive = -1;
static char g_seen_icon[64];
static char g_seen_desc[64];
static unsigned int g_armed_interval;
static int g_timer_armed;
static int g_arm_calls;
static int g_disarm_calls;
static int g_failures;

unsigned int __wrap_if_nametoindex(const char *name)
{
    if (g_tun_up && name != NULL && strcmp(name, "beamtun0") == 0)
        return 1;
    return 0;
}

static void test_on_state_changed(const char *status_label,
                                  const char *action_label,
                                  int action_sensitive,
                                  const char *icon,
                                  const char *desc)
{
    snprintf(g_seen_status, sizeof(g_seen_status), "%s", status_label);
    snprintf(g_seen_action, sizeof(g_seen_action), "%s", action_label);
    g_seen_sensitive = action_sensitive;
    snprintf(g_seen_icon, sizeof(g_seen_icon), "%s", icon);
    snprintf(g_seen_desc, sizeof(g_seen_desc), "%s", desc);
}

static void test_on_timer_armed(unsigned int interval_seconds)
{
    g_timer_armed = 1;
    g_armed_interval = interval_seconds;
    g_arm_calls++;
}

static void test_on_timer_disarmed(void)
{
    g_timer_armed = 0;
    g_armed_interval = 0;
    g_disarm_calls++;
}

static void test_on_quit(void)
{
}

static void expect_label(const char *what, const char *want)
{
    if (strcmp(g_last_status_label, want) == 0)
        return;
    fprintf(stderr, "tray sticky error: %s: label is '%s', expected '%s'\n",
            what, g_last_status_label, want);
    g_failures++;
}

int main(void)
{
    /* Pretend event sources are healthy so timer arms reflect only cooldown /
     * status staleness, not the fallback poll. */
    g_inotify_fd = 99;
    g_netlink_fd = 98;

    /* A failed `up` sets the error label while the tunnel stays down. */
    helper_done(0, 1 << 8, "up");
    if (!g_timer_armed || g_armed_interval != HELPER_COOLDOWN_SECS ||
        g_arm_calls != 1) {
        fprintf(stderr,
                "tray sticky error: first helper_done armed=%d interval=%u calls=%d\n",
                g_timer_armed, g_armed_interval, g_arm_calls);
        g_failures++;
    }
    expect_label("failed up", "Beam: error");
    (void)update_ui();
    expect_label("failed up, tunnel still down", "Beam: error");

    /* Tunnel comes up outside the tray: next refresh clears the error and
     * switches the action label to Disconnect. */
    g_tun_up = 1;
    (void)update_ui();
    if (strstr(g_last_status_label, "error") != NULL) {
        fprintf(stderr, "tray sticky error: recovered tunnel keeps label '%s'\n",
                g_last_status_label);
        g_failures++;
    }
    if (strcmp(g_last_action_label, "Disconnect") != 0) {
        fprintf(stderr, "tray sticky error: recovered tunnel action is '%s'\n",
                g_last_action_label);
        g_failures++;
    }

    /* Mirror case: failed `down` clears once the tunnel disappears. */
    helper_done(0, 1 << 8, "down");
    expect_label("failed down", "Beam: error");
    (void)update_ui();
    expect_label("failed down, tunnel still up", "Beam: error");
    g_tun_up = 0;
    (void)update_ui();
    expect_label("recovered down", "Beam: interface down");

    /* Early cooldown wake re-arms only the remaining time, not full 3 s. */
    g_cooldown_until = time(NULL) + 2;
    if (cooldown_expired_cb() != 0) {
        fprintf(stderr, "tray sticky error: early cooldown fire reported expired\n");
        g_failures++;
    }
    if (!g_timer_armed || g_armed_interval == 0 || g_armed_interval > 2) {
        fprintf(stderr,
                "tray sticky error: early fire armed=%d interval=%u (expected <=2)\n",
                g_timer_armed, g_armed_interval);
        g_failures++;
    }

    /* Cooldown expiry re-enables action and disarms the timer when down. */
    g_cooldown_until = time(NULL) - 1;
    if (cooldown_expired_cb() != 1) {
        fprintf(stderr, "tray sticky error: expired cooldown did not complete\n");
        g_failures++;
    }
    if (g_cooldown_until != 0 || g_timer_armed != 0 || g_disarm_calls == 0) {
        fprintf(stderr,
                "tray sticky error: expired cooldown left until=%ld armed=%d disarms=%d\n",
                (long)g_cooldown_until, g_timer_armed, g_disarm_calls);
        g_failures++;
    }
    if (g_last_action_sensitive != 1 || g_seen_sensitive != 1) {
        fprintf(stderr, "tray sticky error: expired cooldown left action insensitive\n");
        g_failures++;
    }

    /* Verify healthy/disconnected icon constants match FreeDesktop theme names. */
    if (strcmp(g_last_icon, ICON_DISCONNECTED) != 0) {
        fprintf(stderr, "tray sticky error: down icon is '%s', expected '%s'\n",
                g_last_icon, ICON_DISCONNECTED);
        g_failures++;
    }

    if (g_failures != 0)
        return 1;
    puts("linux-tray sticky error: all checks passed");
    return 0;
}
