/*
 * Behavioural test for the Linux tray's stale `Beam: error` label (#246).
 *
 * Includes clients/linux-tray/tray.c and stubs the GTK/AppIndicator entry
 * points and the tunnel presence, so it drives the real helper_done ->
 * update_ui -> poll_state path. No GTK headers, no root, no network. After
 * recovery the test asserts the label is no longer the error text, not which
 * live label replaced it, because the status file is host state.
 */
#define _GNU_SOURCE /* tray.c needs it before the first libc header. */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define BEAM_TRAY_TEST 1
#define main beam_tray_program_main
#include "../../clients/linux-tray/tray.c"
#undef main

static char g_status_label[96];
static char g_action_label[96];
static char g_status_item_tag;
static char g_action_item_tag;
static int g_action_sensitive = -1;
static int g_tun_up;

/* Captured cooldown timer, so the test can fire it without a main loop. */
static GSourceFunc g_timer_fn;
static guint g_timer_interval;

unsigned int __wrap_if_nametoindex(const char *name)
{
    if (g_tun_up && name != NULL && strcmp(name, "beamtun0") == 0)
        return 1;
    return 0;
}

guint g_timeout_add_seconds(guint interval, GSourceFunc function, gpointer data)
{
    (void)data;
    g_timer_interval = interval;
    g_timer_fn = function;
    return 1;
}

void gtk_menu_item_set_label(void *item, const char *label)
{
    /* Both the status and the action label use this call. */
    if (item == &g_status_item_tag)
        snprintf(g_status_label, sizeof(g_status_label), "%s", label);
    else if (item == &g_action_item_tag)
        snprintf(g_action_label, sizeof(g_action_label), "%s", label);
}

void gtk_widget_set_sensitive(void *item, int sensitive)
{
    if (item == &g_action_item_tag)
        g_action_sensitive = sensitive;
}

void app_indicator_set_icon_full(void *indicator, const char *icon,
                                 const char *description)
{
    (void)indicator;
    (void)icon;
    (void)description;
}

static int g_failures;

static void expect_label(const char *what, const char *want)
{
    if (strcmp(g_status_label, want) == 0)
        return;
    fprintf(stderr, "tray sticky error: %s: label is '%s', expected '%s'\n",
            what, g_status_label, want);
    g_failures++;
}

int main(void)
{
    g_status_item = &g_status_item_tag;
    g_action_item = &g_action_item_tag;

    /* A failed `up` sets the error label while the tunnel stays down. */
    helper_done(0, 1 << 8, (void *)"up");
    expect_label("failed up", "Beam: error");
    poll_state(NULL);
    expect_label("failed up, tunnel still down", "Beam: error");

    /* The tunnel comes up outside the tray: the next 3 s poll clears the
     * error and the label falls through to the live state again, instead of
     * staying overwritten by the stale helper status. */
    g_tun_up = 1;
    poll_state(NULL);
    if (strstr(g_status_label, "error") != NULL) {
        fprintf(stderr, "tray sticky error: recovered tunnel keeps label '%s'\n",
                g_status_label);
        g_failures++;
    }
    if (strcmp(g_action_label, "Disconnect") != 0) {
        fprintf(stderr, "tray sticky error: recovered tunnel action is '%s'\n",
                g_action_label);
        g_failures++;
    }

    /* The mirror case: a failed `down` clears once the tunnel disappears. */
    helper_done(0, 1 << 8, (void *)"down");
    expect_label("failed down", "Beam: error");
    poll_state(NULL);
    expect_label("failed down, tunnel still up", "Beam: error");
    g_tun_up = 0;
    poll_state(NULL);
    expect_label("recovered down", "Beam: interface down");

    /* helper_done arms a 3 s one-shot, so the action re-enables at the end of
     * the cooldown instead of waiting for the next 3 s poll. */
    if (g_timer_fn == NULL || g_timer_interval != 3) {
        fprintf(stderr, "tray sticky error: helper_done armed interval %u\n",
                g_timer_interval);
        g_failures++;
    } else {
        g_cooldown_until = time(NULL) + 2;
        if (g_timer_fn(NULL) != 1) {
            fprintf(stderr,
                    "tray sticky error: an early cooldown fire removed the "
                    "source\n");
            g_failures++;
        }
        g_cooldown_until = 0;
        if (g_timer_fn(NULL) != 0) {
            fprintf(stderr, "tray sticky error: expired cooldown kept the source\n");
            g_failures++;
        }
        if (g_action_sensitive != 1) {
            fprintf(stderr, "tray sticky error: expired cooldown left the "
                            "action insensitive\n");
            g_failures++;
        }
    }

    if (g_failures != 0)
        return 1;
    puts("linux-tray sticky error: all checks passed");
    return 0;
}
