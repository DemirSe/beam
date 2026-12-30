/*
 * beam-tray: lightweight, event-driven Linux tray for beam-client.
 *
 * Implements org.kde.StatusNotifierItem and com.canonical.dbusmenu directly
 * over D-Bus via libsystemd's sd-bus (loaded dynamically with dlopen so no
 * build-time -dev headers are required). Works on GNOME (AppIndicator), KDE
 * Plasma, XFCE, Cinnamon, MATE, LXQt, Sway/Waybar, Hyprland, and any other
 * StatusNotifier-compatible panel without pulling in GTK, Qt, or GLib.
 *
 * State changes are driven by epoll over:
 *   - sd-bus fd (D-Bus requests, menu clicks, watcher re-registration)
 *   - inotify on /run/beam-client (or /run while absent) for status updates
 *   - AF_NETLINK (RTMGRP_LINK) for beamtun0 appearance/removal
 *   - signalfd (SIGCHLD for beam-helper reaping, SIGTERM/SIGINT for exit)
 *   - timerfd (armed only for helper cooldown expiry and status staleness)
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tray_logic.h"

#define HELPER "/usr/local/libexec/beam-helper"
#define TUN_IFACE "beamtun0"
#define STATUS_DIR "/run/beam-client"
#define STATUS_PARENT_DIR "/run"
#define STATUS_NAME "status"
#define STATUS_FILE "/run/beam-client/status"
#define STATUS_STALE_SECS 90
#define HELPER_COOLDOWN_SECS 3
#define FALLBACK_POLL_SECS 60

#define SNI_PATH "/StatusNotifierItem"
#define MENU_PATH "/MenuBar"
#define SNI_IFACE "org.kde.StatusNotifierItem"
#define MENU_IFACE "com.canonical.dbusmenu"
#define PROPS_IFACE "org.freedesktop.DBus.Properties"
#define INTROSPECT_IFACE "org.freedesktop.DBus.Introspectable"
#define WATCHER_BUS "org.kde.StatusNotifierWatcher"
#define WATCHER_PATH "/StatusNotifierWatcher"
#define WATCHER_IFACE "org.kde.StatusNotifierWatcher"

#define MENU_ID_ROOT 0
#define MENU_ID_STATUS 1
#define MENU_ID_ACTION 2
#define MENU_ID_SEP 3
#define MENU_ID_QUIT 4

#define ICON_CONNECTED "network-vpn-symbolic"
#define ICON_DISCONNECTED "network-vpn-disconnected-symbolic"
#define ICON_ACQUIRING "network-vpn-acquiring-symbolic"

#define EPOLL_TAG_BUS 1
#define EPOLL_TAG_INOTIFY 2
#define EPOLL_TAG_NETLINK 3
#define EPOLL_TAG_SIGNAL 4
#define EPOLL_TAG_TIMER 5

/*
 * Minimal ABI-stable declarations for libsystemd's sd-bus (all symbols present
 * since LIBSYSTEMD_221 / systemd 221). Avoids sd_bus_vtable struct layout
 * coupling by using sd_bus_add_object() with explicit dispatch handlers.
 */
typedef struct sd_bus sd_bus;
typedef struct sd_bus_message sd_bus_message;
typedef struct sd_bus_slot sd_bus_slot;

typedef struct {
    const char *name;
    const char *message;
    int _need_free;
} sd_bus_error;

typedef int (*sd_bus_message_handler_t)(sd_bus_message *m, void *userdata,
                                        sd_bus_error *ret_error);

typedef int (*fn_sd_bus_open_user)(sd_bus **ret);
typedef sd_bus *(*fn_sd_bus_flush_close_unref)(sd_bus *bus);
typedef sd_bus_slot *(*fn_sd_bus_slot_unref)(sd_bus_slot *slot);
typedef sd_bus_message *(*fn_sd_bus_message_unref)(sd_bus_message *m);
typedef int (*fn_sd_bus_request_name)(sd_bus *bus, const char *name, uint64_t flags);
typedef int (*fn_sd_bus_get_unique_name)(sd_bus *bus, const char **unique);
typedef int (*fn_sd_bus_get_fd)(sd_bus *bus);
typedef int (*fn_sd_bus_get_events)(sd_bus *bus);
typedef int (*fn_sd_bus_get_timeout)(sd_bus *bus, uint64_t *timeout_usec);
typedef int (*fn_sd_bus_process)(sd_bus *bus, sd_bus_message **r);
typedef int (*fn_sd_bus_flush)(sd_bus *bus);
typedef int (*fn_sd_bus_add_object)(sd_bus *bus, sd_bus_slot **slot,
                                    const char *path,
                                    sd_bus_message_handler_t callback,
                                    void *userdata);
typedef int (*fn_sd_bus_add_match)(sd_bus *bus, sd_bus_slot **slot,
                                   const char *match,
                                   sd_bus_message_handler_t callback,
                                   void *userdata);
typedef int (*fn_sd_bus_emit_signal)(sd_bus *bus, const char *path,
                                     const char *interface, const char *member,
                                     const char *types, ...);
typedef int (*fn_sd_bus_call_method_async)(sd_bus *bus, sd_bus_slot **slot,
                                           const char *destination,
                                           const char *path,
                                           const char *interface,
                                           const char *member,
                                           sd_bus_message_handler_t callback,
                                           void *userdata,
                                           const char *types, ...);
typedef int (*fn_sd_bus_message_is_method_call)(sd_bus_message *m,
                                                const char *interface,
                                                const char *member);
typedef int (*fn_sd_bus_message_is_signal)(sd_bus_message *m,
                                           const char *interface,
                                           const char *member);
typedef int (*fn_sd_bus_message_new_method_return)(sd_bus_message *call,
                                                   sd_bus_message **m);
typedef int (*fn_sd_bus_message_read_basic)(sd_bus_message *m, char type, void *p);
typedef int (*fn_sd_bus_message_append_basic)(sd_bus_message *m, char type,
                                              const void *p);
typedef int (*fn_sd_bus_message_open_container)(sd_bus_message *m, char type,
                                                const char *contents);
typedef int (*fn_sd_bus_message_close_container)(sd_bus_message *m);
typedef int (*fn_sd_bus_message_enter_container)(sd_bus_message *m, char type,
                                                 const char *contents);
typedef int (*fn_sd_bus_message_exit_container)(sd_bus_message *m);
typedef int (*fn_sd_bus_message_skip)(sd_bus_message *m, const char *types);
typedef int (*fn_sd_bus_send)(sd_bus *bus, sd_bus_message *m, uint64_t *cookie);
typedef int (*fn_sd_bus_error_set_const)(sd_bus_error *e, const char *name,
                                         const char *message);

static fn_sd_bus_open_user p_sd_bus_open_user;
static fn_sd_bus_flush_close_unref p_sd_bus_flush_close_unref;
static fn_sd_bus_slot_unref p_sd_bus_slot_unref;
static fn_sd_bus_message_unref p_sd_bus_message_unref;
static fn_sd_bus_request_name p_sd_bus_request_name;
static fn_sd_bus_get_unique_name p_sd_bus_get_unique_name;
static fn_sd_bus_get_fd p_sd_bus_get_fd;
static fn_sd_bus_get_events p_sd_bus_get_events;
static fn_sd_bus_get_timeout p_sd_bus_get_timeout;
static fn_sd_bus_process p_sd_bus_process;
static fn_sd_bus_flush p_sd_bus_flush;
static fn_sd_bus_add_object p_sd_bus_add_object;
static fn_sd_bus_add_match p_sd_bus_add_match;
#ifndef BEAM_TRAY_TEST
static fn_sd_bus_emit_signal p_sd_bus_emit_signal;
#endif
static fn_sd_bus_call_method_async p_sd_bus_call_method_async;
static fn_sd_bus_message_is_method_call p_sd_bus_message_is_method_call;
static fn_sd_bus_message_is_signal p_sd_bus_message_is_signal;
static fn_sd_bus_message_new_method_return p_sd_bus_message_new_method_return;
static fn_sd_bus_message_read_basic p_sd_bus_message_read_basic;
static fn_sd_bus_message_append_basic p_sd_bus_message_append_basic;
static fn_sd_bus_message_open_container p_sd_bus_message_open_container;
static fn_sd_bus_message_close_container p_sd_bus_message_close_container;
static fn_sd_bus_message_enter_container p_sd_bus_message_enter_container;
static fn_sd_bus_message_exit_container p_sd_bus_message_exit_container;
static fn_sd_bus_message_skip p_sd_bus_message_skip;
static fn_sd_bus_send p_sd_bus_send;
static fn_sd_bus_error_set_const p_sd_bus_error_set_const;

#ifdef BEAM_TRAY_TEST
static int load_libsystemd(void) { return 1; }
#else
static void *load_sym(void *handle, const char *name)
{
    void *sym = dlsym(handle, name);
    if (!sym)
        fprintf(stderr, "beam-tray: missing symbol %s in libsystemd.so.0\n", name);
    return sym;
}

static int load_libsystemd(void)
{
    void *handle = dlopen("libsystemd.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr,
                "beam-tray: missing libsystemd.so.0 (%s)\n",
                dlerror());
        return 0;
    }
    *(void **)(&p_sd_bus_open_user) = load_sym(handle, "sd_bus_open_user");
    *(void **)(&p_sd_bus_flush_close_unref) = load_sym(handle, "sd_bus_flush_close_unref");
    *(void **)(&p_sd_bus_slot_unref) = load_sym(handle, "sd_bus_slot_unref");
    *(void **)(&p_sd_bus_message_unref) = load_sym(handle, "sd_bus_message_unref");
    *(void **)(&p_sd_bus_request_name) = load_sym(handle, "sd_bus_request_name");
    *(void **)(&p_sd_bus_get_unique_name) = load_sym(handle, "sd_bus_get_unique_name");
    *(void **)(&p_sd_bus_get_fd) = load_sym(handle, "sd_bus_get_fd");
    *(void **)(&p_sd_bus_get_events) = load_sym(handle, "sd_bus_get_events");
    *(void **)(&p_sd_bus_get_timeout) = load_sym(handle, "sd_bus_get_timeout");
    *(void **)(&p_sd_bus_process) = load_sym(handle, "sd_bus_process");
    *(void **)(&p_sd_bus_flush) = load_sym(handle, "sd_bus_flush");
    *(void **)(&p_sd_bus_add_object) = load_sym(handle, "sd_bus_add_object");
    *(void **)(&p_sd_bus_add_match) = load_sym(handle, "sd_bus_add_match");
    *(void **)(&p_sd_bus_emit_signal) = load_sym(handle, "sd_bus_emit_signal");
    *(void **)(&p_sd_bus_call_method_async) = load_sym(handle, "sd_bus_call_method_async");
    *(void **)(&p_sd_bus_message_is_method_call) = load_sym(handle, "sd_bus_message_is_method_call");
    *(void **)(&p_sd_bus_message_is_signal) = load_sym(handle, "sd_bus_message_is_signal");
    *(void **)(&p_sd_bus_message_new_method_return) = load_sym(handle, "sd_bus_message_new_method_return");
    *(void **)(&p_sd_bus_message_read_basic) = load_sym(handle, "sd_bus_message_read_basic");
    *(void **)(&p_sd_bus_message_append_basic) = load_sym(handle, "sd_bus_message_append_basic");
    *(void **)(&p_sd_bus_message_open_container) = load_sym(handle, "sd_bus_message_open_container");
    *(void **)(&p_sd_bus_message_close_container) = load_sym(handle, "sd_bus_message_close_container");
    *(void **)(&p_sd_bus_message_enter_container) = load_sym(handle, "sd_bus_message_enter_container");
    *(void **)(&p_sd_bus_message_exit_container) = load_sym(handle, "sd_bus_message_exit_container");
    *(void **)(&p_sd_bus_message_skip) = load_sym(handle, "sd_bus_message_skip");
    *(void **)(&p_sd_bus_send) = load_sym(handle, "sd_bus_send");
    *(void **)(&p_sd_bus_error_set_const) = load_sym(handle, "sd_bus_error_set_const");

    if (!p_sd_bus_open_user || !p_sd_bus_flush_close_unref ||
        !p_sd_bus_slot_unref || !p_sd_bus_message_unref ||
        !p_sd_bus_request_name || !p_sd_bus_get_unique_name ||
        !p_sd_bus_get_fd || !p_sd_bus_get_events ||
        !p_sd_bus_get_timeout || !p_sd_bus_process || !p_sd_bus_flush ||
        !p_sd_bus_add_object || !p_sd_bus_add_match ||
        !p_sd_bus_emit_signal || !p_sd_bus_call_method_async ||
        !p_sd_bus_message_is_method_call || !p_sd_bus_message_is_signal ||
        !p_sd_bus_message_new_method_return ||
        !p_sd_bus_message_read_basic || !p_sd_bus_message_append_basic ||
        !p_sd_bus_message_open_container || !p_sd_bus_message_close_container ||
        !p_sd_bus_message_enter_container || !p_sd_bus_message_exit_container ||
        !p_sd_bus_message_skip ||
        !p_sd_bus_send || !p_sd_bus_error_set_const) {
        dlclose(handle);
        return 0;
    }
    return 1;
}
#endif

static sd_bus *g_bus;
static char g_service_name[96];
static int g_running = 1;
static int g_busy;
static pid_t g_helper_pid = -1;
static const char *g_helper_command;
static int g_failed_intent;
static time_t g_cooldown_until;
static time_t g_status_stale_at;
static uint32_t g_menu_revision = 1;

static int g_inotify_fd = -1;
static int g_inotify_wd = -1;
static int g_inotify_watching_dir; /* 1 = STATUS_DIR, 0 = STATUS_PARENT_DIR */
static int g_netlink_fd = -1;
static int g_timer_fd = -1;
static int g_signal_fd = -1;
static int g_epoll_fd = -1;

/* Cached UI state: emit D-Bus signals only when values actually change. */
static char g_last_status_label[96] = "Beam: checking...";
static char g_last_action_label[24] = "Connect";
static int g_last_action_sensitive = 1;
static char g_last_icon[64] = ICON_DISCONNECTED;
static char g_last_desc[64] = "Disconnected";

/* Test hooks for BEAM_TRAY_TEST. */
#ifdef BEAM_TRAY_TEST
static void test_on_state_changed(const char *status_label,
                                  const char *action_label,
                                  int action_sensitive,
                                  const char *icon,
                                  const char *desc);
static void test_on_timer_armed(unsigned int interval_seconds);
static void test_on_timer_disarmed(void);
static void test_on_quit(void);
#endif

static const char *const SNI_INTROSPECT_XML =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">"
    "<node>"
    "<interface name=\"org.kde.StatusNotifierItem\">"
    "<property name=\"Category\" type=\"s\" access=\"read\"/>"
    "<property name=\"Id\" type=\"s\" access=\"read\"/>"
    "<property name=\"Title\" type=\"s\" access=\"read\"/>"
    "<property name=\"Status\" type=\"s\" access=\"read\"/>"
    "<property name=\"WindowId\" type=\"i\" access=\"read\"/>"
    "<property name=\"IconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"IconAccessibleDesc\" type=\"s\" access=\"read\"/>"
    "<property name=\"IconThemePath\" type=\"s\" access=\"read\"/>"
    "<property name=\"AttentionIconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"AttentionAccessibleDesc\" type=\"s\" access=\"read\"/>"
    "<property name=\"OverlayIconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"OverlayIconAccessibleDesc\" type=\"s\" access=\"read\"/>"
    "<property name=\"ToolTip\" type=\"(sa(iiay)ss)\" access=\"read\"/>"
    "<property name=\"ItemIsMenu\" type=\"b\" access=\"read\"/>"
    "<property name=\"Menu\" type=\"o\" access=\"read\"/>"
    "<method name=\"ContextMenu\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"Activate\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"SecondaryActivate\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"Scroll\"><arg name=\"delta\" type=\"i\" direction=\"in\"/><arg name=\"orientation\" type=\"s\" direction=\"in\"/></method>"
    "<signal name=\"NewTitle\"/>"
    "<signal name=\"NewIcon\"/>"
    "<signal name=\"NewAttentionIcon\"/>"
    "<signal name=\"NewOverlayIcon\"/>"
    "<signal name=\"NewToolTip\"/>"
    "<signal name=\"NewStatus\"><arg name=\"status\" type=\"s\"/></signal>"
    "</interface>"
    "<interface name=\"org.freedesktop.DBus.Properties\">"
    "<method name=\"Get\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"property\" type=\"s\" direction=\"in\"/><arg name=\"value\" type=\"v\" direction=\"out\"/></method>"
    "<method name=\"GetAll\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"properties\" type=\"a{sv}\" direction=\"out\"/></method>"
    "<method name=\"Set\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"property\" type=\"s\" direction=\"in\"/><arg name=\"value\" type=\"v\" direction=\"in\"/></method>"
    "</interface>"
    "<interface name=\"org.freedesktop.DBus.Introspectable\">"
    "<method name=\"Introspect\"><arg name=\"xml\" type=\"s\" direction=\"out\"/></method>"
    "</interface>"
    "</node>";

static const char *const MENU_INTROSPECT_XML =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
    "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">"
    "<node>"
    "<interface name=\"com.canonical.dbusmenu\">"
    "<property name=\"Version\" type=\"u\" access=\"read\"/>"
    "<property name=\"TextDirection\" type=\"s\" access=\"read\"/>"
    "<property name=\"Status\" type=\"s\" access=\"read\"/>"
    "<property name=\"IconThemePath\" type=\"as\" access=\"read\"/>"
    "<method name=\"GetLayout\"><arg name=\"parentId\" type=\"i\" direction=\"in\"/><arg name=\"recursionDepth\" type=\"i\" direction=\"in\"/><arg name=\"propertyNames\" type=\"as\" direction=\"in\"/><arg name=\"revision\" type=\"u\" direction=\"out\"/><arg name=\"layout\" type=\"(ia{sv}av)\" direction=\"out\"/></method>"
    "<method name=\"GetGroupProperties\"><arg name=\"ids\" type=\"ai\" direction=\"in\"/><arg name=\"propertyNames\" type=\"as\" direction=\"in\"/><arg name=\"properties\" type=\"a(ia{sv})\" direction=\"out\"/></method>"
    "<method name=\"GetProperty\"><arg name=\"id\" type=\"i\" direction=\"in\"/><arg name=\"name\" type=\"s\" direction=\"in\"/><arg name=\"value\" type=\"v\" direction=\"out\"/></method>"
    "<method name=\"Event\"><arg name=\"id\" type=\"i\" direction=\"in\"/><arg name=\"eventId\" type=\"s\" direction=\"in\"/><arg name=\"data\" type=\"v\" direction=\"in\"/><arg name=\"timestamp\" type=\"u\" direction=\"in\"/></method>"
    "<method name=\"EventGroup\"><arg name=\"events\" type=\"a(isvu)\" direction=\"in\"/><arg name=\"idErrors\" type=\"ai\" direction=\"out\"/></method>"
    "<method name=\"AboutToShow\"><arg name=\"id\" type=\"i\" direction=\"in\"/><arg name=\"needUpdate\" type=\"b\" direction=\"out\"/></method>"
    "<method name=\"AboutToShowGroup\"><arg name=\"ids\" type=\"ai\" direction=\"in\"/><arg name=\"updatesNeeded\" type=\"ai\" direction=\"out\"/><arg name=\"idErrors\" type=\"ai\" direction=\"out\"/></method>"
    "<signal name=\"LayoutUpdated\"><arg name=\"revision\" type=\"u\"/><arg name=\"parent\" type=\"i\"/></signal>"
    "</interface>"
    "<interface name=\"org.freedesktop.DBus.Properties\">"
    "<method name=\"Get\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"property\" type=\"s\" direction=\"in\"/><arg name=\"value\" type=\"v\" direction=\"out\"/></method>"
    "<method name=\"GetAll\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"properties\" type=\"a{sv}\" direction=\"out\"/></method>"
    "<method name=\"Set\"><arg name=\"interface\" type=\"s\" direction=\"in\"/><arg name=\"property\" type=\"s\" direction=\"in\"/><arg name=\"value\" type=\"v\" direction=\"in\"/></method>"
    "</interface>"
    "<interface name=\"org.freedesktop.DBus.Introspectable\">"
    "<method name=\"Introspect\"><arg name=\"xml\" type=\"s\" direction=\"out\"/></method>"
    "</interface>"
    "</node>";

static int tunnel_present(void)
{
    return if_nametoindex(TUN_IFACE) != 0;
}

/*
 * Reads /run/beam-client/status and validates pid liveness and timestamp
 * freshness (> STATUS_STALE_SECS is rejected). If ts_out is non-NULL, stores
 * the parsed timestamp so the event loop can schedule a single staleness
 * wakeup instead of polling.
 */
static int read_client_status(char *state_out, size_t state_cap, long *rtt_out,
                              char *reason_out, size_t reason_cap,
                              long long *ts_out)
{
    FILE *fp;
    char line[512];
    int found_state = 0;
    long long ts = -1;
    pid_t pid = 0;

    state_out[0] = '\0';
    *rtt_out = -1;
    if (reason_cap > 0)
        reason_out[0] = '\0';
    if (ts_out != NULL)
        *ts_out = -1;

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
    if (pid > 0 && !(kill(pid, 0) == 0 || errno == EPERM))
        return 0;
    if (ts > 0 && (long long)time(NULL) - ts > STATUS_STALE_SECS)
        return 0;
    if (ts_out != NULL)
        *ts_out = ts;
    return 1;
}

static void schedule_next_timer(void)
{
    time_t now = time(NULL);
    time_t target = 0;

    if (g_cooldown_until > now && (target == 0 || g_cooldown_until < target))
        target = g_cooldown_until;
    if (g_status_stale_at > now && (target == 0 || g_status_stale_at < target))
        target = g_status_stale_at;
    if (g_inotify_fd < 0 || g_netlink_fd < 0) {
        time_t fallback = now + FALLBACK_POLL_SECS;
        if (target == 0 || fallback < target)
            target = fallback;
    }

#ifdef BEAM_TRAY_TEST
    if (target > 0)
        test_on_timer_armed((unsigned int)(target - now));
    else
        test_on_timer_disarmed();
    return;
#else
    if (g_timer_fd < 0)
        return;
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    if (target > 0) {
        time_t delta = target - now;
        if (delta < 1)
            delta = 1;
        its.it_value.tv_sec = delta;
    }
    (void)timerfd_settime(g_timer_fd, 0, &its, NULL);
#endif
}

static void emit_ui_changes(int menu_changed, int icon_changed, int tooltip_changed)
{
#ifdef BEAM_TRAY_TEST
    if (menu_changed || icon_changed || tooltip_changed) {
        test_on_state_changed(g_last_status_label, g_last_action_label,
                              g_last_action_sensitive, g_last_icon, g_last_desc);
    }
#else
    if (!g_bus)
        return;
    if (menu_changed) {
        g_menu_revision++;
        (void)p_sd_bus_emit_signal(g_bus, MENU_PATH, MENU_IFACE,
                                   "LayoutUpdated", "ui",
                                   g_menu_revision, (int32_t)MENU_ID_ROOT);
    }
    if (icon_changed) {
        (void)p_sd_bus_emit_signal(g_bus, SNI_PATH, SNI_IFACE,
                                   "NewIcon", NULL);
    }
    if (tooltip_changed) {
        (void)p_sd_bus_emit_signal(g_bus, SNI_PATH, SNI_IFACE,
                                   "NewToolTip", NULL);
    }
#endif
}

/*
 * Computes the tray status label, action label/sensitivity, icon name, and
 * accessible description. Returns non-zero if any visible value changed.
 */
static int update_ui(void)
{
    int connected = tunnel_present();
    time_t now = time(NULL);
    int cooling = now < g_cooldown_until;
    char state[32];
    char reason[32];
    char label[96];
    char action_label[24];
    int action_sensitive;
    long rtt_ms = -1;
    long long ts = -1;
    const char *icon = connected ? ICON_CONNECTED : ICON_DISCONNECTED;
    const char *desc = connected ? "Interface up" : "Disconnected";
    int menu_changed = 0;
    int icon_changed = 0;
    int tooltip_changed = 0;

    g_status_stale_at = 0;

    if (g_busy) {
        snprintf(label, sizeof(label), "Beam: working...");
        snprintf(action_label, sizeof(action_label), "%s", g_last_action_label);
        action_sensitive = 0;
        icon = g_last_icon;
        desc = g_last_desc;
    } else {
        if (g_failed_intent &&
            tray_should_clear_helper_error(g_failed_intent, connected))
            g_failed_intent = TRAY_INTENT_NONE;

        if (g_failed_intent) {
            snprintf(label, sizeof(label), "Beam: error");
        } else if (connected && read_client_status(state, sizeof(state), &rtt_ms,
                                                   reason, sizeof(reason), &ts)) {
            if (ts > 0)
                g_status_stale_at = (time_t)ts + STATUS_STALE_SECS + 1;

            if (strcmp(state, "connected") == 0) {
                if (rtt_ms >= 0)
                    snprintf(label, sizeof(label), "Beam: connected (%ld ms)", rtt_ms);
                else
                    snprintf(label, sizeof(label), "Beam: connected");
                icon = ICON_CONNECTED;
                desc = "Connected";
            } else if (strcmp(state, "idle") == 0) {
                /*
                 * Idle means the server answered reachability probes with no
                 * recent authenticated dial; use the steady VPN icon rather
                 * than the three-dots acquiring icon so a healthy idle link
                 * does not look stuck connecting.
                 */
                snprintf(label, sizeof(label), "Beam: idle");
                icon = ICON_CONNECTED;
                desc = "Idle";
            } else if (strcmp(state, "waiting_network") == 0) {
                snprintf(label, sizeof(label), "Beam: waiting for network...");
                icon = ICON_ACQUIRING;
                desc = "Waiting for network";
            } else if (strcmp(state, "reconnecting") == 0) {
                int dial_degraded = strcmp(reason, "dial_failures") == 0;
                if (dial_degraded)
                    snprintf(label, sizeof(label), "Beam: degraded (dial failures)");
                else
                    snprintf(label, sizeof(label), "Beam: reconnecting...");
                icon = ICON_ACQUIRING;
                desc = dial_degraded ? "Degraded" : "Reconnecting";
            } else {
                snprintf(label, sizeof(label), "Beam: reconnecting...");
                icon = ICON_ACQUIRING;
                desc = "Reconnecting";
            }
        } else {
            snprintf(label, sizeof(label), "%s",
                     connected ? "Beam: interface up" : "Beam: interface down");
        }

        snprintf(action_label, sizeof(action_label), "%s",
                 connected ? "Disconnect" : "Connect");
        action_sensitive = !cooling;
    }

    if (strcmp(g_last_status_label, label) != 0) {
        memcpy(g_last_status_label, label, sizeof(g_last_status_label));
        menu_changed = 1;
        tooltip_changed = 1;
    }
    if (strcmp(g_last_action_label, action_label) != 0) {
        memcpy(g_last_action_label, action_label, sizeof(g_last_action_label));
        menu_changed = 1;
    }
    if (g_last_action_sensitive != action_sensitive) {
        g_last_action_sensitive = action_sensitive;
        menu_changed = 1;
    }
    if (strcmp(g_last_icon, icon) != 0 || strcmp(g_last_desc, desc) != 0) {
        snprintf(g_last_icon, sizeof(g_last_icon), "%s", icon);
        snprintf(g_last_desc, sizeof(g_last_desc), "%s", desc);
        icon_changed = 1;
    }

    emit_ui_changes(menu_changed, icon_changed, tooltip_changed);
    schedule_next_timer();
    return menu_changed || icon_changed || tooltip_changed;
}

static void helper_done(pid_t pid, int status, const char *intent)
{
    int exit_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    (void)pid;
    g_helper_pid = -1;
    g_helper_command = NULL;
    g_busy = 0;
    g_failed_intent = exit_ok ? TRAY_INTENT_NONE : tray_intent_for_command(intent);
    g_cooldown_until = time(NULL) + HELPER_COOLDOWN_SECS;
    (void)update_ui();
}

static int cooldown_expired_cb(void)
{
    if (time(NULL) < g_cooldown_until) {
        schedule_next_timer();
        return 0;
    }
    g_cooldown_until = 0;
    (void)update_ui();
    return 1;
}

static void on_toggle(void)
{
    const char *command;
    pid_t pid;
    char *argv[3];
    char *envp[] = {
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        "HOME=/",
        NULL
    };

    if (g_busy || time(NULL) < g_cooldown_until)
        return;

    command = tunnel_present() ? "down" : "up";
    g_failed_intent = TRAY_INTENT_NONE;
    g_busy = 1;
    (void)update_ui();

    pid = fork();
    if (pid < 0) {
        g_busy = 0;
        g_failed_intent = tray_intent_for_command(command);
        (void)update_ui();
        return;
    }
    if (pid == 0) {
        int devnull;
        sigset_t empty;
        sigemptyset(&empty);
        (void)sigprocmask(SIG_SETMASK, &empty, NULL);

        devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        argv[0] = (char *)HELPER;
        argv[1] = (char *)command;
        argv[2] = NULL;
        execve(HELPER, argv, envp);
        _exit(127);
    }

    g_helper_pid = pid;
    g_helper_command = command;
}

static void on_quit(void)
{
#ifdef BEAM_TRAY_TEST
    test_on_quit();
#else
    g_running = 0;
#endif
}

/* ---------- D-Bus encoding helpers ---------- */

static int append_dict_sv_str(sd_bus_message *m, const char *key, const char *val)
{
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "s");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', val);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_dict_sv_bool(sd_bus_message *m, const char *key, int val)
{
    int b = val ? 1 : 0;
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "b");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 'b', &b);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_dict_sv_u32(sd_bus_message *m, const char *key, uint32_t val)
{
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "u");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 'u', &val);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_dict_sv_i32(sd_bus_message *m, const char *key, int32_t val)
{
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "i");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 'i', &val);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_dict_sv_obj(sd_bus_message *m, const char *key, const char *val)
{
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "o");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 'o', val);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_dict_sv_empty_as(sd_bus_message *m, const char *key)
{
    int r = p_sd_bus_message_open_container(m, 'e', "sv");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', key);
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'v', "as");
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'a', "s");
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_tooltip_struct(sd_bus_message *m)
{
    int r = p_sd_bus_message_open_container(m, 'r', "sa(iiay)ss");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', "");
    if (r < 0) return r;
    r = p_sd_bus_message_open_container(m, 'a', "(iiay)");
    if (r < 0) return r;
    r = p_sd_bus_message_close_container(m);
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', "Beam");
    if (r < 0) return r;
    r = p_sd_bus_message_append_basic(m, 's', g_last_status_label);
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_sni_property_value(sd_bus_message *m, const char *prop)
{
    int r;
    if (strcmp(prop, "Category") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', "SystemServices");
    } else if (strcmp(prop, "Id") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', "beam-tray");
    } else if (strcmp(prop, "Title") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', "Beam");
    } else if (strcmp(prop, "Status") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', "Active");
    } else if (strcmp(prop, "WindowId") == 0) {
        int32_t zero = 0;
        r = p_sd_bus_message_open_container(m, 'v', "i");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 'i', &zero);
    } else if (strcmp(prop, "IconName") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', g_last_icon);
    } else if (strcmp(prop, "IconAccessibleDesc") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', g_last_desc);
    } else if (strcmp(prop, "IconThemePath") == 0 ||
               strcmp(prop, "AttentionIconName") == 0 ||
               strcmp(prop, "AttentionAccessibleDesc") == 0 ||
               strcmp(prop, "OverlayIconName") == 0 ||
               strcmp(prop, "OverlayIconAccessibleDesc") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "s");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 's', "");
    } else if (strcmp(prop, "ToolTip") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "(sa(iiay)ss)");
        if (r < 0) return r;
        r = append_tooltip_struct(m);
    } else if (strcmp(prop, "ItemIsMenu") == 0) {
        int b = 1;
        r = p_sd_bus_message_open_container(m, 'v', "b");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 'b', &b);
    } else if (strcmp(prop, "Menu") == 0) {
        r = p_sd_bus_message_open_container(m, 'v', "o");
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(m, 'o', MENU_PATH);
    } else {
        return -ENOENT;
    }
    if (r < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_sni_all_properties(sd_bus_message *m)
{
    int r = p_sd_bus_message_open_container(m, 'a', "{sv}");
    if (r < 0) return r;
    if ((r = append_dict_sv_str(m, "Category", "SystemServices")) < 0) return r;
    if ((r = append_dict_sv_str(m, "Id", "beam-tray")) < 0) return r;
    if ((r = append_dict_sv_str(m, "Title", "Beam")) < 0) return r;
    if ((r = append_dict_sv_str(m, "Status", "Active")) < 0) return r;
    if ((r = append_dict_sv_i32(m, "WindowId", 0)) < 0) return r;
    if ((r = append_dict_sv_str(m, "IconName", g_last_icon)) < 0) return r;
    if ((r = append_dict_sv_str(m, "IconAccessibleDesc", g_last_desc)) < 0) return r;
    if ((r = append_dict_sv_str(m, "IconThemePath", "")) < 0) return r;
    if ((r = append_dict_sv_str(m, "AttentionIconName", "")) < 0) return r;
    if ((r = append_dict_sv_str(m, "AttentionAccessibleDesc", "")) < 0) return r;
    if ((r = append_dict_sv_str(m, "OverlayIconName", "")) < 0) return r;
    if ((r = append_dict_sv_str(m, "OverlayIconAccessibleDesc", "")) < 0) return r;
    if ((r = p_sd_bus_message_open_container(m, 'e', "sv")) < 0) return r;
    if ((r = p_sd_bus_message_append_basic(m, 's', "ToolTip")) < 0) return r;
    if ((r = p_sd_bus_message_open_container(m, 'v', "(sa(iiay)ss)")) < 0) return r;
    if ((r = append_tooltip_struct(m)) < 0) return r;
    if ((r = p_sd_bus_message_close_container(m)) < 0) return r;
    if ((r = p_sd_bus_message_close_container(m)) < 0) return r;
    if ((r = append_dict_sv_bool(m, "ItemIsMenu", 1)) < 0) return r;
    if ((r = append_dict_sv_obj(m, "Menu", MENU_PATH)) < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int append_menu_item_props(sd_bus_message *m, int32_t id)
{
    int r = p_sd_bus_message_open_container(m, 'a', "{sv}");
    if (r < 0) return r;
    switch (id) {
    case MENU_ID_ROOT:
        if ((r = append_dict_sv_str(m, "children-display", "submenu")) < 0) return r;
        if ((r = append_dict_sv_bool(m, "enabled", 1)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "visible", 1)) < 0) return r;
        break;
    case MENU_ID_STATUS:
        if ((r = append_dict_sv_str(m, "label", g_last_status_label)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "enabled", 0)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "visible", 1)) < 0) return r;
        break;
    case MENU_ID_ACTION:
        if ((r = append_dict_sv_str(m, "label", g_last_action_label)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "enabled", g_last_action_sensitive)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "visible", 1)) < 0) return r;
        break;
    case MENU_ID_SEP:
        if ((r = append_dict_sv_str(m, "type", "separator")) < 0) return r;
        if ((r = append_dict_sv_bool(m, "enabled", 1)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "visible", 1)) < 0) return r;
        break;
    case MENU_ID_QUIT:
        if ((r = append_dict_sv_str(m, "label", "Quit")) < 0) return r;
        if ((r = append_dict_sv_bool(m, "enabled", 1)) < 0) return r;
        if ((r = append_dict_sv_bool(m, "visible", 1)) < 0) return r;
        break;
    default:
        break;
    }
    return p_sd_bus_message_close_container(m);
}

static int append_menu_layout_node(sd_bus_message *m, int32_t id, int32_t depth)
{
    int r = p_sd_bus_message_open_container(m, 'r', "ia{sv}av");
    if (r < 0) return r;
    if ((r = p_sd_bus_message_append_basic(m, 'i', &id)) < 0) return r;
    if ((r = append_menu_item_props(m, id)) < 0) return r;
    if ((r = p_sd_bus_message_open_container(m, 'a', "v")) < 0) return r;
    if (id == MENU_ID_ROOT && depth != 0) {
        static const int32_t children[] = {
            MENU_ID_STATUS, MENU_ID_ACTION, MENU_ID_SEP, MENU_ID_QUIT
        };
        int32_t next_depth = (depth < 0) ? -1 : depth - 1;
        for (size_t i = 0; i < sizeof(children) / sizeof(children[0]); i++) {
            if ((r = p_sd_bus_message_open_container(m, 'v', "(ia{sv}av)")) < 0) return r;
            if ((r = append_menu_layout_node(m, children[i], next_depth)) < 0) return r;
            if ((r = p_sd_bus_message_close_container(m)) < 0) return r;
        }
    }
    if ((r = p_sd_bus_message_close_container(m)) < 0) return r;
    return p_sd_bus_message_close_container(m);
}

static int send_empty_return(sd_bus_message *m)
{
    sd_bus_message *reply = NULL;
    int r = p_sd_bus_message_new_method_return(m, &reply);
    if (r < 0) return r;
    r = p_sd_bus_send(g_bus, reply, NULL);
    p_sd_bus_message_unref(reply);
    return r;
}

static int sni_object_handler(sd_bus_message *m, void *userdata,
                              sd_bus_error *ret_error)
{
    sd_bus_message *reply = NULL;
    int r;
    (void)userdata;

    if (p_sd_bus_message_is_method_call(m, INTROSPECT_IFACE, "Introspect")) {
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(reply, 's', SNI_INTROSPECT_XML);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "Get")) {
        const char *iface = NULL;
        const char *prop = NULL;
        r = p_sd_bus_message_read_basic(m, 's', &iface);
        if (r < 0) return r;
        r = p_sd_bus_message_read_basic(m, 's', &prop);
        if (r < 0) return r;
        if (strcmp(iface, SNI_IFACE) != 0)
            return p_sd_bus_error_set_const(ret_error,
                "org.freedesktop.DBus.Error.UnknownInterface",
                "unknown interface");
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = append_sni_property_value(reply, prop);
        if (r == -ENOENT) {
            p_sd_bus_message_unref(reply);
            return p_sd_bus_error_set_const(ret_error,
                "org.freedesktop.DBus.Error.UnknownProperty",
                "unknown property");
        }
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "GetAll")) {
        const char *iface = NULL;
        r = p_sd_bus_message_read_basic(m, 's', &iface);
        if (r < 0) return r;
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        if (iface[0] == '\0' || strcmp(iface, SNI_IFACE) == 0) {
            r = append_sni_all_properties(reply);
        } else {
            r = p_sd_bus_message_open_container(reply, 'a', "{sv}");
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        }
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, SNI_IFACE, "Activate") ||
        p_sd_bus_message_is_method_call(m, SNI_IFACE, "SecondaryActivate") ||
        p_sd_bus_message_is_method_call(m, SNI_IFACE, "ContextMenu") ||
        p_sd_bus_message_is_method_call(m, SNI_IFACE, "Scroll")) {
        return send_empty_return(m) < 0 ? -EIO : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "Set")) {
        return p_sd_bus_error_set_const(ret_error,
            "org.freedesktop.DBus.Error.PropertyReadOnly",
            "properties are read-only");
    }
    return 0;
}

static int menu_object_handler(sd_bus_message *m, void *userdata,
                               sd_bus_error *ret_error)
{
    sd_bus_message *reply = NULL;
    int r;
    (void)userdata;

    if (p_sd_bus_message_is_method_call(m, INTROSPECT_IFACE, "Introspect")) {
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(reply, 's', MENU_INTROSPECT_XML);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "Get")) {
        const char *iface = NULL;
        const char *prop = NULL;
        r = p_sd_bus_message_read_basic(m, 's', &iface);
        if (r < 0) return r;
        r = p_sd_bus_message_read_basic(m, 's', &prop);
        if (r < 0) return r;
        if (strcmp(iface, MENU_IFACE) != 0)
            return p_sd_bus_error_set_const(ret_error,
                "org.freedesktop.DBus.Error.UnknownInterface",
                "unknown interface");
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        if (strcmp(prop, "Version") == 0) {
            uint32_t ver = 3;
            r = p_sd_bus_message_open_container(reply, 'v', "u");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 'u', &ver);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(prop, "TextDirection") == 0) {
            r = p_sd_bus_message_open_container(reply, 'v', "s");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 's', "ltr");
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(prop, "Status") == 0) {
            r = p_sd_bus_message_open_container(reply, 'v', "s");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 's', "normal");
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(prop, "IconThemePath") == 0) {
            r = p_sd_bus_message_open_container(reply, 'v', "as");
            if (r >= 0) r = p_sd_bus_message_open_container(reply, 'a', "s");
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else {
            p_sd_bus_message_unref(reply);
            return p_sd_bus_error_set_const(ret_error,
                "org.freedesktop.DBus.Error.UnknownProperty",
                "unknown property");
        }
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "GetAll")) {
        const char *iface = NULL;
        r = p_sd_bus_message_read_basic(m, 's', &iface);
        if (r < 0) return r;
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_open_container(reply, 'a', "{sv}");
        if (r >= 0 && (iface[0] == '\0' || strcmp(iface, MENU_IFACE) == 0)) {
            if ((r = append_dict_sv_u32(reply, "Version", 3)) >= 0)
                r = append_dict_sv_str(reply, "TextDirection", "ltr");
            if (r >= 0)
                r = append_dict_sv_str(reply, "Status", "normal");
            if (r >= 0)
                r = append_dict_sv_empty_as(reply, "IconThemePath");
        }
        if (r >= 0) r = p_sd_bus_message_close_container(reply);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "GetLayout")) {
        int32_t parent_id = 0;
        int32_t depth = -1;
        r = p_sd_bus_message_read_basic(m, 'i', &parent_id);
        if (r < 0) return r;
        r = p_sd_bus_message_read_basic(m, 'i', &depth);
        if (r < 0) return r;
        /* Ignore propertyNames filter: returning our 5 tiny items is cheapest. */
        (void)p_sd_bus_message_skip(m, "as");
        if (parent_id < MENU_ID_ROOT || parent_id > MENU_ID_QUIT)
            parent_id = MENU_ID_ROOT;
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(reply, 'u', &g_menu_revision);
        if (r >= 0) r = append_menu_layout_node(reply, parent_id, depth);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "GetGroupProperties")) {
        int32_t id;
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_open_container(reply, 'a', "(ia{sv})");
        if (r < 0) {
            p_sd_bus_message_unref(reply);
            return r;
        }
        if (p_sd_bus_message_enter_container(m, 'a', "i") >= 0) {
            while (p_sd_bus_message_read_basic(m, 'i', &id) > 0) {
                if (id < MENU_ID_ROOT || id > MENU_ID_QUIT)
                    continue;
                if ((r = p_sd_bus_message_open_container(reply, 'r', "ia{sv}")) < 0)
                    break;
                if ((r = p_sd_bus_message_append_basic(reply, 'i', &id)) < 0)
                    break;
                if ((r = append_menu_item_props(reply, id)) < 0)
                    break;
                if ((r = p_sd_bus_message_close_container(reply)) < 0)
                    break;
            }
            (void)p_sd_bus_message_exit_container(m);
        }
        if (r >= 0) r = p_sd_bus_message_close_container(reply);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "AboutToShow")) {
        int32_t id = 0;
        int need_update;
        (void)p_sd_bus_message_read_basic(m, 'i', &id);
        /* Refresh right before the panel opens the menu so status is exact. */
        need_update = update_ui();
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_append_basic(reply, 'b', &need_update);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "AboutToShowGroup")) {
        int32_t id = 0;
        int changed = update_ui();
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_open_container(reply, 'a', "i");
        if (r >= 0 && changed) {
            id = MENU_ID_ROOT;
            r = p_sd_bus_message_append_basic(reply, 'i', &id);
        }
        if (r >= 0) r = p_sd_bus_message_close_container(reply);
        if (r >= 0) r = p_sd_bus_message_open_container(reply, 'a', "i");
        if (r >= 0) r = p_sd_bus_message_close_container(reply);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "Event")) {
        int32_t id = 0;
        const char *event_id = NULL;
        r = p_sd_bus_message_read_basic(m, 'i', &id);
        if (r >= 0) r = p_sd_bus_message_read_basic(m, 's', &event_id);
        if (r >= 0 && event_id != NULL && strcmp(event_id, "clicked") == 0) {
            if (id == MENU_ID_ACTION)
                on_toggle();
            else if (id == MENU_ID_QUIT)
                on_quit();
        }
        return send_empty_return(m) < 0 ? -EIO : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "EventGroup")) {
        int32_t id = 0;
        const char *event_id = NULL;
        if (p_sd_bus_message_enter_container(m, 'a', "(isvu)") >= 0) {
            while (p_sd_bus_message_enter_container(m, 'r', "isvu") > 0) {
                id = 0;
                event_id = NULL;
                if (p_sd_bus_message_read_basic(m, 'i', &id) >= 0 &&
                    p_sd_bus_message_read_basic(m, 's', &event_id) >= 0 &&
                    event_id != NULL && strcmp(event_id, "clicked") == 0) {
                    if (id == MENU_ID_ACTION)
                        on_toggle();
                    else if (id == MENU_ID_QUIT)
                        on_quit();
                }
                (void)p_sd_bus_message_skip(m, "vu");
                (void)p_sd_bus_message_exit_container(m);
            }
            (void)p_sd_bus_message_exit_container(m);
        }
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        r = p_sd_bus_message_open_container(reply, 'a', "i");
        if (r >= 0) r = p_sd_bus_message_close_container(reply);
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, MENU_IFACE, "GetProperty")) {
        int32_t id = 0;
        const char *name = NULL;
        r = p_sd_bus_message_read_basic(m, 'i', &id);
        if (r < 0) return r;
        r = p_sd_bus_message_read_basic(m, 's', &name);
        if (r < 0) return r;
        r = p_sd_bus_message_new_method_return(m, &reply);
        if (r < 0) return r;
        if (strcmp(name, "label") == 0 && id == MENU_ID_STATUS) {
            r = p_sd_bus_message_open_container(reply, 'v', "s");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 's', g_last_status_label);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(name, "label") == 0 && id == MENU_ID_ACTION) {
            r = p_sd_bus_message_open_container(reply, 'v', "s");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 's', g_last_action_label);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(name, "label") == 0 && id == MENU_ID_QUIT) {
            r = p_sd_bus_message_open_container(reply, 'v', "s");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 's', "Quit");
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(name, "enabled") == 0 && id >= MENU_ID_ROOT && id <= MENU_ID_QUIT) {
            int b = (id == MENU_ID_STATUS) ? 0 : (id == MENU_ID_ACTION ? g_last_action_sensitive : 1);
            r = p_sd_bus_message_open_container(reply, 'v', "b");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 'b', &b);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else if (strcmp(name, "visible") == 0 && id >= MENU_ID_ROOT && id <= MENU_ID_QUIT) {
            int b = 1;
            r = p_sd_bus_message_open_container(reply, 'v', "b");
            if (r >= 0) r = p_sd_bus_message_append_basic(reply, 'b', &b);
            if (r >= 0) r = p_sd_bus_message_close_container(reply);
        } else {
            p_sd_bus_message_unref(reply);
            return p_sd_bus_error_set_const(ret_error,
                "org.freedesktop.DBus.Error.UnknownProperty",
                "unknown property");
        }
        if (r >= 0) r = p_sd_bus_send(g_bus, reply, NULL);
        p_sd_bus_message_unref(reply);
        return r < 0 ? r : 1;
    }
    if (p_sd_bus_message_is_method_call(m, PROPS_IFACE, "Set")) {
        return p_sd_bus_error_set_const(ret_error,
            "org.freedesktop.DBus.Error.PropertyReadOnly",
            "properties are read-only");
    }
    return 0;
}

static void register_with_watcher(void)
{
    if (!g_bus || g_service_name[0] == '\0')
        return;
    (void)p_sd_bus_call_method_async(g_bus, NULL,
                                     WATCHER_BUS, WATCHER_PATH, WATCHER_IFACE,
                                     "RegisterStatusNotifierItem",
                                     NULL, NULL, "s", g_service_name);
}

static int watcher_owner_changed_handler(sd_bus_message *m, void *userdata,
                                         sd_bus_error *ret_error)
{
    const char *name = NULL;
    const char *old_owner = NULL;
    const char *new_owner = NULL;
    (void)userdata;
    (void)ret_error;

    if (!p_sd_bus_message_is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged"))
        return 0;
    if (p_sd_bus_message_read_basic(m, 's', &name) < 0 ||
        p_sd_bus_message_read_basic(m, 's', &old_owner) < 0 ||
        p_sd_bus_message_read_basic(m, 's', &new_owner) < 0)
        return 0;
    if (name && strcmp(name, WATCHER_BUS) == 0 && new_owner && new_owner[0] != '\0')
        register_with_watcher();
    return 0;
}

/* ---------- Linux event sources (inotify, netlink, signalfd) ---------- */

static void update_inotify_watch(void)
{
    int wd;
    if (g_inotify_fd < 0)
        return;
    if (g_inotify_wd >= 0) {
        (void)inotify_rm_watch(g_inotify_fd, g_inotify_wd);
        g_inotify_wd = -1;
    }
    wd = inotify_add_watch(g_inotify_fd, STATUS_DIR,
                           IN_MOVED_TO | IN_CLOSE_WRITE | IN_CREATE |
                           IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF);
    if (wd >= 0) {
        g_inotify_wd = wd;
        g_inotify_watching_dir = 1;
        return;
    }
    wd = inotify_add_watch(g_inotify_fd, STATUS_PARENT_DIR,
                           IN_CREATE | IN_MOVED_TO);
    if (wd >= 0) {
        g_inotify_wd = wd;
        g_inotify_watching_dir = 0;
    }
}

static void drain_inotify(void)
{
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    int need_rewatch = 0;
    int need_refresh = 0;

    for (;;) {
        ssize_t n = read(g_inotify_fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        for (char *p = buf; p < buf + n;) {
            const struct inotify_event *ev = (const struct inotify_event *)p;
            if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) {
                need_rewatch = 1;
                need_refresh = 1;
            } else if (!g_inotify_watching_dir) {
                if (ev->len > 0 && strcmp(ev->name, "beam-client") == 0) {
                    need_rewatch = 1;
                    need_refresh = 1;
                }
            } else if (ev->len > 0 && strcmp(ev->name, STATUS_NAME) == 0) {
                need_refresh = 1;
            }
            p += sizeof(*ev) + ev->len;
        }
    }
    if (need_rewatch)
        update_inotify_watch();
    if (need_refresh)
        (void)update_ui();
}

static int open_netlink_link_watcher(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    NETLINK_ROUTE);
    struct sockaddr_nl sa;
    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void drain_netlink(void)
{
    char buf[8192];
    int saw_event = 0;

    for (;;) {
        ssize_t n = recv(g_netlink_fd, buf, sizeof(buf), 0);
        if (n <= 0)
            break;
        saw_event = 1;
    }
    if (saw_event)
        (void)update_ui();
}

static void drain_signals(void)
{
    struct signalfd_siginfo fdsi;
    for (;;) {
        ssize_t n = read(g_signal_fd, &fdsi, sizeof(fdsi));
        if (n != sizeof(fdsi))
            break;
        if (fdsi.ssi_signo == SIGTERM || fdsi.ssi_signo == SIGINT) {
            g_running = 0;
        } else if (fdsi.ssi_signo == SIGCHLD) {
            int status;
            pid_t pid;
            while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
                if (pid == g_helper_pid)
                    helper_done(pid, status, g_helper_command);
            }
        }
    }
}

static void drain_timer(void)
{
    uint64_t expirations;
    while (read(g_timer_fd, &expirations, sizeof(expirations)) == sizeof(expirations))
        ;
    if (g_cooldown_until > 0)
        (void)cooldown_expired_cb();
    else
        (void)update_ui();
}

static int epoll_add_fd(int epfd, int fd, uint32_t events, uint64_t tag)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.u64 = tag;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
}

static void update_bus_epoll(int epfd, int bus_fd)
{
    struct epoll_event ev;
    int bus_events = p_sd_bus_get_events(g_bus);
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    if (bus_events & POLLOUT)
        ev.events |= EPOLLOUT;
    ev.data.u64 = EPOLL_TAG_BUS;
    (void)epoll_ctl(epfd, EPOLL_CTL_MOD, bus_fd, &ev);
}

static int compute_bus_timeout_ms(void)
{
    uint64_t usec = UINT64_MAX;
    uint64_t now_usec;
    struct timespec ts;
    int r = p_sd_bus_get_timeout(g_bus, &usec);
    if (r < 0 || usec == UINT64_MAX)
        return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 1000;
    now_usec = (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
    if (usec <= now_usec)
        return 0;
    uint64_t diff_ms = (usec - now_usec + 999ULL) / 1000ULL;
    if (diff_ms > 60000ULL)
        return 60000;
    return (int)diff_ms;
}

static void process_bus(void)
{
    int r;
    do {
        r = p_sd_bus_process(g_bus, NULL);
    } while (r > 0);
    (void)p_sd_bus_flush(g_bus);
}

int main(int argc, char **argv)
{
    sd_bus_slot *sni_slot = NULL;
    sd_bus_slot *menu_slot = NULL;
    sd_bus_slot *match_slot = NULL;
    char lock_path[128];
    int lock_fd = -1;
    int bus_fd = -1;
    int rc = 1;
    sigset_t mask;
    (void)argc;
    (void)argv;

    snprintf(lock_path, sizeof(lock_path), "/run/user/%u/beam-tray.lock",
             (unsigned)getuid());
    lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd < 0)
        return 1;
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        return 0;
    }

    if (!load_libsystemd())
        goto out;

    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0)
        goto out;
    g_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (g_signal_fd < 0)
        goto out;

    g_inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (g_inotify_fd >= 0)
        update_inotify_watch();
    g_netlink_fd = open_netlink_link_watcher();
    g_timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);

    if (p_sd_bus_open_user(&g_bus) < 0) {
        fprintf(stderr, "beam-tray: cannot connect to user D-Bus session\n");
        goto out;
    }

    snprintf(g_service_name, sizeof(g_service_name),
             "org.kde.StatusNotifierItem-%d-1", (int)getpid());
    if (p_sd_bus_request_name(g_bus, g_service_name, 0) < 0) {
        const char *unique = NULL;
        if (p_sd_bus_get_unique_name(g_bus, &unique) < 0 || !unique)
            goto out;
        snprintf(g_service_name, sizeof(g_service_name), "%s", unique);
    }

    if (p_sd_bus_add_object(g_bus, &sni_slot, SNI_PATH, sni_object_handler, NULL) < 0)
        goto out;
    if (p_sd_bus_add_object(g_bus, &menu_slot, MENU_PATH, menu_object_handler, NULL) < 0)
        goto out;
    (void)p_sd_bus_add_match(g_bus, &match_slot,
        "type='signal',sender='org.freedesktop.DBus',"
        "interface='org.freedesktop.DBus',member='NameOwnerChanged',"
        "arg0='org.kde.StatusNotifierWatcher'",
        watcher_owner_changed_handler, NULL);

    (void)update_ui();
    register_with_watcher();
    process_bus();

    bus_fd = p_sd_bus_get_fd(g_bus);
    if (bus_fd < 0)
        goto out;
    g_epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (g_epoll_fd < 0)
        goto out;

    if (epoll_add_fd(g_epoll_fd, bus_fd, EPOLLIN, EPOLL_TAG_BUS) < 0)
        goto out;
    if (epoll_add_fd(g_epoll_fd, g_signal_fd, EPOLLIN, EPOLL_TAG_SIGNAL) < 0)
        goto out;
    if (g_inotify_fd >= 0)
        (void)epoll_add_fd(g_epoll_fd, g_inotify_fd, EPOLLIN, EPOLL_TAG_INOTIFY);
    if (g_netlink_fd >= 0)
        (void)epoll_add_fd(g_epoll_fd, g_netlink_fd, EPOLLIN, EPOLL_TAG_NETLINK);
    if (g_timer_fd >= 0)
        (void)epoll_add_fd(g_epoll_fd, g_timer_fd, EPOLLIN, EPOLL_TAG_TIMER);

    rc = 0;
    while (g_running) {
        struct epoll_event events[8];
        int timeout_ms;
        int n;

        update_bus_epoll(g_epoll_fd, bus_fd);
        timeout_ms = compute_bus_timeout_ms();
        n = epoll_wait(g_epoll_fd, events, 8, timeout_ms);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            rc = 1;
            break;
        }
        if (n == 0) {
            process_bus();
            continue;
        }
        for (int i = 0; i < n; i++) {
            switch (events[i].data.u64) {
            case EPOLL_TAG_BUS:
                process_bus();
                break;
            case EPOLL_TAG_INOTIFY:
                drain_inotify();
                break;
            case EPOLL_TAG_NETLINK:
                drain_netlink();
                break;
            case EPOLL_TAG_SIGNAL:
                drain_signals();
                break;
            case EPOLL_TAG_TIMER:
                drain_timer();
                break;
            default:
                break;
            }
        }
        /* Flush any signals queued by inotify/netlink/signal/timer handlers. */
        process_bus();
    }

out:
    if (g_epoll_fd >= 0) close(g_epoll_fd);
    if (g_timer_fd >= 0) close(g_timer_fd);
    if (g_netlink_fd >= 0) close(g_netlink_fd);
    if (g_inotify_fd >= 0) close(g_inotify_fd);
    if (g_signal_fd >= 0) close(g_signal_fd);
    if (match_slot) p_sd_bus_slot_unref(match_slot);
    if (menu_slot) p_sd_bus_slot_unref(menu_slot);
    if (sni_slot) p_sd_bus_slot_unref(sni_slot);
    if (g_bus) p_sd_bus_flush_close_unref(g_bus);
    if (lock_fd >= 0) close(lock_fd);
    return rc;
}
