/*
 * beam-tray: minimal Linux tray for the native beam-client service.
 *
 * The tray is deliberately small: it reports whether beamtun0 is present and
 * calls the fixed-command root helper to bring the tunnel up or down. It also
 * surfaces the beam-client status file (`/run/beam-client/status`), including
 * degraded states when bypass routes are missing or authenticated dials keep
 * failing.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tray_logic.h"

#define HELPER "/usr/local/libexec/beam-helper"
#define TUN_IFACE "beamtun0"
#define STATUS_FILE "/run/beam-client/status"
#define CATEGORY_SYSTEM_SERVICES 2
#define INDICATOR_STATUS_ACTIVE 1

typedef void GtkWidget;
typedef void GtkMenu;
typedef void GtkMenuItem;
typedef void AppIndicator;
typedef void GtkWindow;
typedef int gboolean;
typedef int gint;
typedef unsigned int guint;
typedef void *gpointer;
typedef char gchar;
typedef void (*GCallback)(void);
typedef gboolean (*GSourceFunc)(gpointer data);
typedef void (*GChildWatchFunc)(pid_t pid, gint status, gpointer data);

extern void gtk_init(int *argc, char ***argv);
extern GtkWidget *gtk_menu_new(void);
extern GtkWidget *gtk_menu_item_new_with_label(const gchar *label);
extern GtkWidget *gtk_separator_menu_item_new(void);
extern void gtk_menu_shell_append(GtkWidget *menu, GtkWidget *item);
extern void gtk_widget_show_all(GtkWidget *widget);
extern void gtk_widget_set_sensitive(GtkWidget *widget, gboolean sensitive);
extern void gtk_menu_item_set_label(GtkWidget *item, const gchar *label);
extern void gtk_main(void);
extern void gtk_main_quit(void);
extern unsigned long g_signal_connect_data(gpointer instance, const gchar *signal,
                                           GCallback handler, gpointer data,
                                           gpointer destroy, int flags);
extern guint g_timeout_add_seconds(guint interval, GSourceFunc function,
                                   gpointer data);
extern guint g_timeout_add(guint interval, GSourceFunc function,
                           gpointer data);
extern gboolean g_source_remove(guint tag);
extern guint g_child_watch_add(pid_t pid, GChildWatchFunc function,
                               gpointer data);
extern gboolean g_spawn_async(const gchar *working_directory, gchar **argv,
                              gchar **envp, int flags,
                              void (*child_setup)(gpointer), gpointer user_data,
                              pid_t *child_pid, void *error);
#ifdef BEAM_TRAY_TEST
extern AppIndicator *app_indicator_new(const gchar *id, const gchar *icon,
                                       int category);
extern void app_indicator_set_status(AppIndicator *indicator, int status);
extern void app_indicator_set_icon_full(AppIndicator *indicator,
                                        const gchar *icon,
                                        const gchar *description);
extern void app_indicator_set_title(AppIndicator *indicator,
                                    const gchar *title);
extern void app_indicator_set_menu(AppIndicator *indicator, GtkWidget *menu);
static int load_appindicator(void) { return 1; }
#else
typedef AppIndicator *(*fn_app_indicator_new)(const gchar *, const gchar *, int);
typedef void (*fn_app_indicator_set_status)(AppIndicator *, int);
typedef void (*fn_app_indicator_set_icon_full)(AppIndicator *, const gchar *, const gchar *);
typedef void (*fn_app_indicator_set_title)(AppIndicator *, const gchar *);
typedef void (*fn_app_indicator_set_menu)(AppIndicator *, GtkWidget *);

static fn_app_indicator_new app_indicator_new;
static fn_app_indicator_set_status app_indicator_set_status;
static fn_app_indicator_set_icon_full app_indicator_set_icon_full;
static fn_app_indicator_set_title app_indicator_set_title;
static fn_app_indicator_set_menu app_indicator_set_menu;

static int load_appindicator(void)
{
    static const char *const libs[] = {
        "libayatana-appindicator3.so.1",
        "libappindicator3.so.1",
        NULL
    };
    void *handle = NULL;
    for (int i = 0; libs[i] != NULL; i++) {
        handle = dlopen(libs[i], RTLD_LAZY | RTLD_LOCAL);
        if (handle)
            break;
    }
    if (!handle) {
        fprintf(stderr,
                "beam-tray: missing AppIndicator library "
                "(libayatana-appindicator3.so.1 or libappindicator3.so.1).\n"
                "Install libayatana-appindicator3-1 (Debian/Ubuntu) or "
                "libayatana-appindicator-gtk3 (Fedora).\n");
        return 0;
    }
    *(void **)(&app_indicator_new) = dlsym(handle, "app_indicator_new");
    *(void **)(&app_indicator_set_status) = dlsym(handle, "app_indicator_set_status");
    *(void **)(&app_indicator_set_icon_full) = dlsym(handle, "app_indicator_set_icon_full");
    *(void **)(&app_indicator_set_title) = dlsym(handle, "app_indicator_set_title");
    *(void **)(&app_indicator_set_menu) = dlsym(handle, "app_indicator_set_menu");
    if (!app_indicator_new || !app_indicator_set_status ||
        !app_indicator_set_icon_full || !app_indicator_set_title ||
        !app_indicator_set_menu) {
        fprintf(stderr, "beam-tray: incomplete AppIndicator library\n");
        dlclose(handle);
        return 0;
    }
    return 1;
}
#endif

static AppIndicator *g_indicator;
static GtkWidget *g_status_item;
static GtkWidget *g_action_item;
static int g_busy;
static int g_failed_intent;
static time_t g_cooldown_until;
/* Source id of the armed cooldown one-shot, or 0 when none is armed. Tracked
 * so arming a new cooldown removes the previous source instead of piling up
 * one-shots, and so an expired/re-armed source is never removed twice. */
static guint g_cooldown_source;

/*
 * Last values pushed to GTK/AppIndicator. The poll runs every three seconds
 * when steady, so repeating an unchanged label or icon would wake the toolkit
 * and the compositor for no visible change. Every comparison uses the same
 * truncated copy that is cached, so two long strings that differ only past
 * the truncation point are treated as equal instead of redrawing the menu.
 */
static char g_last_status_label[96];
static char g_last_action_label[24];
static int g_last_action_sensitive = -1;
static char g_last_icon[64];
static char g_last_desc[64];

static void set_status_label(const char *label)
{
    char buf[sizeof(g_last_status_label)];

    snprintf(buf, sizeof(buf), "%s", label);
    if (strcmp(g_last_status_label, buf) == 0)
        return;
    memcpy(g_last_status_label, buf, sizeof(buf));
    gtk_menu_item_set_label(g_status_item, buf);
}

static void set_action_label(const char *label)
{
    char buf[sizeof(g_last_action_label)];

    snprintf(buf, sizeof(buf), "%s", label);
    if (strcmp(g_last_action_label, buf) == 0)
        return;
    memcpy(g_last_action_label, buf, sizeof(buf));
    gtk_menu_item_set_label(g_action_item, buf);
}

static void set_action_sensitive(int sensitive)
{
    if (sensitive == g_last_action_sensitive)
        return;
    g_last_action_sensitive = sensitive;
    gtk_widget_set_sensitive(g_action_item, sensitive);
}

static void set_indicator_icon(const char *icon, const char *desc)
{
    char icon_buf[sizeof(g_last_icon)];
    char desc_buf[sizeof(g_last_desc)];

    snprintf(icon_buf, sizeof(icon_buf), "%s", icon);
    snprintf(desc_buf, sizeof(desc_buf), "%s", desc);
    if (strcmp(g_last_icon, icon_buf) == 0 && strcmp(g_last_desc, desc_buf) == 0)
        return;
    memcpy(g_last_icon, icon_buf, sizeof(icon_buf));
    memcpy(g_last_desc, desc_buf, sizeof(desc_buf));
    app_indicator_set_icon_full(g_indicator, icon_buf, desc_buf);
}

static int tunnel_present(void)
{
    return if_nametoindex(TUN_IFACE) != 0;
}

static int read_client_status(char *state_out, size_t state_cap, long *rtt_out,
                              int *bypass_ok_out, char *reason_out, size_t reason_cap)
{
    FILE *fp;
    /* Wide enough for the longest status line (`drops=...`) without splitting it
     * into two unparsable halves. */
    char line[512];
    int found_state = 0;
    long long ts = -1;
    pid_t pid = 0;

    state_out[0] = '\0';
    *rtt_out = -1;
    /* Unknown/absent keys mean healthy so older status files keep working. */
    *bypass_ok_out = 1;
    if (reason_cap > 0)
        reason_out[0] = '\0';

    fp = fopen(STATUS_FILE, "r");
    if (!fp)
        return 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (strncmp(line, "state=", 6) == 0) {
            size_t copy_len = strlen(line + 6);
            if (copy_len >= state_cap)
                copy_len = state_cap - 1;
            memcpy(state_out, line + 6, copy_len);
            state_out[copy_len] = '\0';
            found_state = 1;
        } else if (strncmp(line, "rtt_ms=", 7) == 0) {
            char *end = NULL;
            errno = 0;
            long val = strtol(line + 7, &end, 10);
            if (errno == 0 && end != line + 7 && *end == '\0' && val >= 0 && val <= 60000)
                *rtt_out = val;
        } else if (strncmp(line, "ts=", 3) == 0) {
            char *end = NULL;
            errno = 0;
            long long val = strtoll(line + 3, &end, 10);
            if (errno == 0 && end != line + 3 && *end == '\0' && val > 0)
                ts = val;
        } else if (strncmp(line, "pid=", 4) == 0) {
            char *end = NULL;
            errno = 0;
            long long val = strtoll(line + 4, &end, 10);
            if (errno == 0 && end != line + 4 && *end == '\0' && val > 0 &&
                (long long)(pid_t)val == val)
                pid = (pid_t)val;
        } else if (strncmp(line, "bypass_ok=", 10) == 0) {
            char *end = NULL;
            errno = 0;
            long val = strtol(line + 10, &end, 10);
            if (errno == 0 && end != line + 10 && *end == '\0' && (val == 0 || val == 1))
                *bypass_ok_out = (int)val;
        } else if (strncmp(line, "reason=", 7) == 0) {
            size_t copy_len = strlen(line + 7);
            if (reason_cap > 0) {
                if (copy_len >= reason_cap)
                    copy_len = reason_cap - 1;
                memcpy(reason_out, line + 7, copy_len);
                reason_out[copy_len] = '\0';
            }
        }
    }
    fclose(fp);
    if (!found_state)
        return 0;
    /* Reject stale status files from a crashed/SIGKILL'd daemon immediately. */
    if (pid > 0 && !(kill(pid, 0) == 0 || errno == EPERM))
        return 0;
    /* Ignore stale status files left behind by a crashed/hung daemon (> 90s). */
    if (ts > 0 && (long long)time(NULL) - ts > 90)
        return 0;
    return 1;
}

static void update_ui(void)
{
    int connected = tunnel_present();
    int cooling = time(NULL) < g_cooldown_until;
    char state[32];
    char reason[32];
    char label[96];
    long rtt_ms = -1;
    int bypass_ok = 1;
    const char *icon = connected ? "network-vpn-symbolic" : "network-vpn-disconnected-symbolic";
    const char *desc = connected ? "Interface up" : "Disconnected";

    if (g_busy) {
        set_status_label("Beam: working...");
        set_action_sensitive(0);
        return;
    }

    if (g_failed_intent &&
        tray_should_clear_helper_error(g_failed_intent, connected))
        g_failed_intent = TRAY_INTENT_NONE;

    if (g_failed_intent) {
        set_status_label("Beam: error");
    } else if (connected && read_client_status(state, sizeof(state), &rtt_ms,
                                               &bypass_ok, reason, sizeof(reason))) {
        if (strcmp(state, "connected") == 0 && bypass_ok) {
            if (rtt_ms >= 0)
                snprintf(label, sizeof(label), "Beam: connected (%ld ms)", rtt_ms);
            else
                snprintf(label, sizeof(label), "Beam: connected");
            icon = "network-vpn-symbolic";
            desc = "Connected";
        } else if (strcmp(state, "waiting_network") == 0) {
            snprintf(label, sizeof(label), "Beam: waiting for network...");
            icon = "network-vpn-acquiring-symbolic";
            desc = "Waiting for network";
        } else if (strcmp(state, "idle") == 0) {
            if (!bypass_ok) {
                snprintf(label, sizeof(label), "Beam: degraded (bypass missing)");
                desc = "Degraded";
            } else {
                snprintf(label, sizeof(label), "Beam: idle");
                desc = "Idle (unverified)";
            }
            icon = "network-vpn-acquiring-symbolic";
        } else if (strcmp(state, "connected") == 0 || strcmp(state, "reconnecting") == 0) {
            /*
             * Degraded takes precedence over plain reconnecting. `reason`
             * (not the lifetime `dial_failures` counter) decides the dial
             * branch: health.rs reports `reconnecting` with
             * `reason=dial_failures` while fresh dial failures degrade the
             * link, and the counter alone outlives the condition. health.rs
             * never emits `state=degraded`.
             */
            int dial_degraded = strcmp(reason, "dial_failures") == 0;
            if (!bypass_ok && dial_degraded)
                snprintf(label, sizeof(label), "Beam: degraded (bypass missing, dial failures)");
            else if (!bypass_ok)
                snprintf(label, sizeof(label), "Beam: degraded (bypass missing)");
            else if (dial_degraded)
                snprintf(label, sizeof(label), "Beam: degraded (dial failures)");
            else
                snprintf(label, sizeof(label), "Beam: reconnecting...");
            icon = "network-vpn-acquiring-symbolic";
            desc = (dial_degraded || !bypass_ok) ? "Degraded" : "Reconnecting";
        } else {
            snprintf(label, sizeof(label), "Beam: reconnecting...");
            icon = "network-vpn-acquiring-symbolic";
            desc = "Reconnecting";
        }
        set_status_label(label);
    } else {
        set_status_label(connected ? "Beam: interface up" : "Beam: interface down");
    }
    set_action_label(connected ? "Disconnect" : "Connect");
    set_action_sensitive(!cooling);
    set_indicator_icon(icon, desc);
}

static gboolean poll_state(gpointer data)
{
    (void)data;
    update_ui();
    return 1;
}

static gboolean cooldown_expired_cb(gpointer data);

/* Removes the armed cooldown source, if any, and zeroes its tracked id. */
static void remove_cooldown_timer(void)
{
    if (g_cooldown_source != 0) {
        g_source_remove(g_cooldown_source);
        g_cooldown_source = 0;
    }
}

/*
 * Arms the one-shot cooldown timer, removing any previously armed source
 * first so cooldown timers can never pile up. A failed arm reports id 0,
 * which is stored as "none armed".
 */
static void arm_cooldown_timer(guint interval_seconds)
{
    remove_cooldown_timer();
    if (interval_seconds == 0)
        interval_seconds = 1;
    g_cooldown_source =
        g_timeout_add_seconds(interval_seconds, cooldown_expired_cb, NULL);
}

/*
 * Re-enables the menu action the moment the helper cooldown ends. Without it
 * the action stays insensitive until the next 3 s poll, i.e. almost 6 s.
 */
static gboolean cooldown_expired_cb(gpointer data)
{
    time_t now;
    guint remaining;

    (void)data;
    now = time(NULL);
    /* Second-granularity timers coalesce and may fire up to 1 s early. An
     * early fire must not return G_SOURCE_CONTINUE: that would wait another
     * full interval (the armed 3 s) instead of the time actually remaining.
     * Zero the tracked id for this firing source, re-arm a replacement for
     * the remaining seconds, and remove this source by returning
     * G_SOURCE_REMOVE. */
    if (now < g_cooldown_until) {
        remaining = (guint)(g_cooldown_until - now);
        g_cooldown_source = 0;
        arm_cooldown_timer(remaining);
        return 0; /* G_SOURCE_REMOVE */
    }
    /* This source is finishing; GLib removes it on return, so untrack it. */
    g_cooldown_source = 0;
    update_ui();
    return 0; /* G_SOURCE_REMOVE */
}

static void helper_done(pid_t pid, gint status, gpointer data)
{
    const char *intent = data;
    int exit_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    (void)pid;
    g_busy = 0;
    g_failed_intent = exit_ok ? TRAY_INTENT_NONE : tray_intent_for_command(intent);
    g_cooldown_until = time(NULL) + 3;
    update_ui();
    /*
     * One-shot and self-removing. Its id is tracked in g_cooldown_source and
     * any previous cooldown source is removed before this one is armed, so
     * sources cannot pile up even if helper_done runs again before the prior
     * timer fired.
     */
    arm_cooldown_timer(3);
}

/*
 * Fallback reap poll for when g_child_watch_add fails (id 0): the child was
 * spawned with DO_NOT_REAP_CHILD, so poll it with WNOHANG until it exits
 * (reaping it), then run the shared helper_done completion.
 */
typedef struct {
    pid_t pid;
    const char *command;
} HelperPoll;

static gboolean helper_poll_cb(gpointer data)
{
    HelperPoll *poll = data;
    int status;
    pid_t done;
    pid_t pid = poll->pid;
    const char *command = poll->command;

    done = waitpid(pid, &status, WNOHANG);
    if (done == 0 || (done < 0 && errno == EINTR))
        return 1; /* G_SOURCE_CONTINUE: still running, poll again */
    free(poll);
    if (done < 0)
        status = 1 << 8; /* child vanished: report as exited 1 */
    helper_done(pid, status, (gpointer)command);
    return 0; /* G_SOURCE_REMOVE */
}

static void on_toggle(GtkWidget *item, gpointer data)
{
    pid_t pid = 0;
    const char *command;
    char *argv[3];
    char *envp[] = {
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        "HOME=/",
        NULL
    };
    const int flags = 2 | 8 | 16; /* DO_NOT_REAP_CHILD | stdout/stderr null */

    (void)item;
    (void)data;

    if (g_busy || time(NULL) < g_cooldown_until)
        return;

    command = tunnel_present() ? "down" : "up";
    g_failed_intent = TRAY_INTENT_NONE;
    g_busy = 1;
    update_ui();

    argv[0] = (char *)HELPER;
    argv[1] = (char *)command;
    argv[2] = NULL;
    if (!g_spawn_async(NULL, argv, envp, flags, NULL, NULL, &pid, NULL)) {
        g_busy = 0;
        g_failed_intent = tray_intent_for_command(command);
        update_ui();
        return;
    }
    /* `command` is a string literal with static storage duration. A failed
     * watch registration (id 0) would never call helper_done and would
     * wedge the tray in the busy state forever, leaving the
     * DO_NOT_REAP_CHILD child as a zombie; poll-reap it instead. Only if
     * the poll also fails to register, fail the intent at once. */
    if (g_child_watch_add(pid, helper_done, (gpointer)command) == 0) {
        HelperPoll *poll = malloc(sizeof(*poll));

        if (poll != NULL) {
            poll->pid = pid;
            poll->command = command;
            if (g_timeout_add(100, helper_poll_cb, poll) != 0)
                return;
            free(poll);
        }
        g_busy = 0;
        g_failed_intent = tray_intent_for_command(command);
        update_ui();
    }
}

static void on_quit(GtkWidget *item, gpointer data)
{
    (void)item;
    (void)data;
    gtk_main_quit();
}

int main(int argc, char **argv)
{
    GtkWidget *menu;
    GtkWidget *quit_item;
    char lock_path[128];
    int lock_fd;

    snprintf(lock_path, sizeof(lock_path), "/run/user/%u/beam-tray.lock",
             (unsigned)getuid());
    lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd < 0)
        return 1;
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        return 0;
    }

    if (!load_appindicator()) {
        close(lock_fd);
        return 1;
    }

    gtk_init(&argc, &argv);

    menu = gtk_menu_new();
    g_status_item = gtk_menu_item_new_with_label("Beam: checking...");
    gtk_widget_set_sensitive(g_status_item, 0);
    gtk_menu_shell_append(menu, g_status_item);

    g_action_item = gtk_menu_item_new_with_label("Connect");
    g_signal_connect_data(g_action_item, "activate", (GCallback)on_toggle,
                          NULL, NULL, 0);
    gtk_menu_shell_append(menu, g_action_item);

    gtk_menu_shell_append(menu, gtk_separator_menu_item_new());

    quit_item = gtk_menu_item_new_with_label("Quit");
    g_signal_connect_data(quit_item, "activate", (GCallback)on_quit,
                          NULL, NULL, 0);
    gtk_menu_shell_append(menu, quit_item);
    gtk_widget_show_all(menu);

    g_indicator = app_indicator_new("beam-tray", "network-vpn-disconnected-symbolic",
                                    CATEGORY_SYSTEM_SERVICES);
    if (!g_indicator)
        return 1;
    app_indicator_set_status(g_indicator, INDICATOR_STATUS_ACTIVE);
    app_indicator_set_title(g_indicator, "Beam");
    app_indicator_set_menu(g_indicator, menu);

    update_ui();
    /* Steady-state poll only; connect/disconnect/config actions refresh
     * immediately through on_toggle/helper_done. */
    g_timeout_add_seconds(3, poll_state, NULL);
    gtk_main();
    close(lock_fd);

    return 0;
}
