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

/*
 * Captured cooldown timer, so the test can fire it without a main loop.
 * Every arm gets a distinct source id (never 0, the "none armed" sentinel);
 * live ids are tracked so the test can assert that timers never pile up and
 * that firing semantics match GLib (returning G_SOURCE_REMOVE drops the
 * firing id from the live set, G_SOURCE_CONTINUE would keep it).
 */
static GSourceFunc g_timer_fn;
static guint g_timer_interval;
static guint g_timer_id;
static guint g_next_source_id = 1;
static guint g_last_removed_id;
static int g_arm_calls;
static int g_remove_calls;
#define MAX_LIVE_SOURCES 16
static guint g_live_source_ids[MAX_LIVE_SOURCES];
static int g_live_source_count;

static void live_add(guint id)
{
    if (g_live_source_count < MAX_LIVE_SOURCES)
        g_live_source_ids[g_live_source_count++] = id;
}

static void live_remove(guint id)
{
    int i;
    for (i = 0; i < g_live_source_count; i++) {
        if (g_live_source_ids[i] == id) {
            g_live_source_ids[i] = g_live_source_ids[g_live_source_count - 1];
            g_live_source_count--;
            return;
        }
    }
}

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
    g_timer_id = g_next_source_id++;
    g_arm_calls++;
    live_add(g_timer_id);
    return g_timer_id;
}

gboolean g_source_remove(guint tag)
{
    g_last_removed_id = tag;
    g_remove_calls++;
    live_remove(tag);
    return 1;
}

/*
 * Fires the most recently armed timer the way GLib would: capture the firing
 * source id first (the callback may arm a replacement, changing g_timer_id),
 * invoke it, and drop the firing id from the live set iff it returns
 * G_SOURCE_REMOVE.
 */
static gboolean fire_timer(void)
{
    guint firing_id = g_timer_id;
    gboolean keep = g_timer_fn(NULL);

    if (!keep)
        live_remove(firing_id);
    return keep;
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
    guint first_cooldown_id;

    g_status_item = &g_status_item_tag;
    g_action_item = &g_action_item_tag;

    /* A failed `up` sets the error label while the tunnel stays down. */
    helper_done(0, 1 << 8, (void *)"up");
    first_cooldown_id = g_cooldown_source;
    if (first_cooldown_id == 0 || first_cooldown_id != g_timer_id ||
        g_live_source_count != 1 || g_arm_calls != 1) {
        fprintf(stderr,
                "tray sticky error: first helper_done armed source %u "
                "(timer id %u, live %d, arms %d), expected one live "
                "tracked source\n",
                first_cooldown_id, g_timer_id, g_live_source_count,
                g_arm_calls);
        g_failures++;
    }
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
    /* Re-arming must remove the previous source first: no pile-up, and the
     * tracked id is the new, distinct one. */
    if (g_last_removed_id != first_cooldown_id || g_remove_calls != 1 ||
        g_arm_calls != 2 || g_live_source_count != 1 ||
        g_cooldown_source == 0 || g_cooldown_source == first_cooldown_id ||
        g_cooldown_source != g_timer_id) {
        fprintf(stderr,
                "tray sticky error: second helper_done piled up sources "
                "(removed %u of %u, tracked %u, timer %u, live %d, "
                "arms %d, removes %d)\n",
                g_last_removed_id, first_cooldown_id, g_cooldown_source,
                g_timer_id, g_live_source_count, g_arm_calls, g_remove_calls);
        g_failures++;
    }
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
        guint firing_id = g_timer_id;
        guint rearmed_id;

        /* Early fire (cooldown still has ~2 s left): the firing source is
         * removed (return 0, not G_SOURCE_CONTINUE) and a replacement is
         * armed for the remaining time, not a fresh full interval. */
        g_cooldown_until = time(NULL) + 2;
        if (fire_timer() != 0) {
            fprintf(stderr,
                    "tray sticky error: an early cooldown fire kept the "
                    "firing source (G_SOURCE_CONTINUE)\n");
            g_failures++;
        }
        rearmed_id = g_cooldown_source;
        if (rearmed_id == 0 || rearmed_id == firing_id ||
            rearmed_id != g_timer_id || g_live_source_count != 1 ||
            g_timer_interval == 0 || g_timer_interval > 2) {
            fprintf(stderr,
                    "tray sticky error: early fire re-armed interval %u "
                    "as source %u (firing %u, timer %u, live %d), expected "
                    "one live replacement for the remaining <=2 s\n",
                    g_timer_interval, rearmed_id, firing_id, g_timer_id,
                    g_live_source_count);
            g_failures++;
        }

        /* Expiry: the replacement fires, re-enables the action, untracks
         * itself, and leaves no live cooldown source behind. */
        g_cooldown_until = 0;
        if (fire_timer() != 0) {
            fprintf(stderr, "tray sticky error: expired cooldown kept the source\n");
            g_failures++;
        }
        if (g_cooldown_source != 0 || g_live_source_count != 0) {
            fprintf(stderr,
                    "tray sticky error: expired cooldown left tracked "
                    "source %u with %d live sources\n",
                    g_cooldown_source, g_live_source_count);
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
