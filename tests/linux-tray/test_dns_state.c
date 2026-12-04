/*
 * Isolated state test for clients/linux-tray/helper.c.
 *
 * Includes helper.c so it can exercise the static state functions and main()
 * reject paths without root, /etc writes, or a live systemd-resolved daemon.
 */

#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#define syslog beam_test_syslog
#define openlog beam_test_openlog
#define geteuid beam_test_geteuid

int beam_test_unlink(const char *path);
int beam_test_rename(const char *from, const char *to);
void beam_test_syslog(int priority, const char *fmt, ...);
void beam_test_openlog(const char *ident, int option, int facility);
uid_t beam_test_geteuid(void);

static int syslog_calls;
static char syslog_last[512];
static int openlog_calls;
static char openlog_ident[64];
static int openlog_option;
static int openlog_facility;
static int syslog_before_openlog;
static int fake_euid;

void beam_test_syslog(int priority, const char *fmt, ...)
{
    va_list ap;

    (void)priority;
    if (openlog_calls == 0)
        syslog_before_openlog++;
    syslog_calls++;
    va_start(ap, fmt);
    vsnprintf(syslog_last, sizeof(syslog_last), fmt, ap);
    va_end(ap);
}

void beam_test_openlog(const char *ident, int option, int facility)
{
    openlog_calls++;
    snprintf(openlog_ident, sizeof(openlog_ident), "%s", ident ? ident : "");
    openlog_option = option;
    openlog_facility = facility;
}

uid_t beam_test_geteuid(void)
{
    return fake_euid ? (uid_t)1 : (uid_t)0;
}

#ifndef RELOAD_LOG
#define RELOAD_LOG "/dev/null"
#endif
#ifndef RELOAD_FAIL
#define RELOAD_FAIL "/nonexistent"
#endif

#define main beam_helper_main
#include "../../clients/linux-tray/helper.c"
#undef main

static int rename_fail;
static int unlink_fail;

int beam_test_unlink(const char *path)
{
    if (unlink_fail && strcmp(path, CTRL_RELOAD_PENDING) == 0) {
        errno = EACCES;
        return -1;
    }
    return unlink(path);
}

int beam_test_rename(const char *from, const char *to)
{
    if (rename_fail && strcmp(from, CTRL_SAVED) == 0 && strcmp(to, CTRL_DROPIN) == 0) {
        errno = EACCES;
        return -1;
    }
    return rename(from, to);
}

static int failures;

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
        failures++; \
    } \
} while (0)

static void reset_dir(void)
{
    unlink(CTRL_DROPIN);
    unlink(CTRL_SAVED);
    unlink(CTRL_RELOAD_PENDING);
    unlink(RELOAD_FAIL);
    unlink(RELOAD_LOG);
    rename_fail = 0;
    unlink_fail = 0;
}

static int exists(const char *path)
{
    return access(path, F_OK) == 0;
}

static int text_equals(const char *path, const char *want)
{
    char buf[256];
    FILE *f = fopen(path, "r");
    size_t n;

    if (!f)
        return 0;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strcmp(buf, want) == 0;
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f)
        return;
    fputs(text, f);
    fclose(f);
}

static void test_reject_logging(void)
{
    char *up[] = { "beam-helper", "up", NULL };
    char *bad[] = { "beam-helper", "bad\nsecret", NULL };
    char *dns[] = { "beam-helper", "dns-off", NULL };
    char *legacy[] = { "beam-helper", "dns-on", NULL };

    openlog_calls = 0;
    syslog_calls = 0;
    syslog_before_openlog = 0;

    fake_euid = 1;
    CHECK(beam_helper_main(2, up) == 1);
    CHECK(openlog_calls == 1);
    CHECK(syslog_before_openlog == 0);
    CHECK(strcmp(openlog_ident, "beam-helper") == 0);
    CHECK(openlog_option == LOG_PID);
    CHECK(openlog_facility == LOG_AUTHPRIV);
    CHECK(syslog_calls == 1);
    CHECK(strstr(syslog_last, "effective uid is not root") != NULL);

    fake_euid = 0;
    CHECK(beam_helper_main(2, bad) == 1);
    CHECK(strstr(syslog_last, "user is not allowed") != NULL ||
          strstr(syslog_last, "unknown command") != NULL);
    CHECK(strchr(syslog_last, '\n') == NULL);

    /* Ensure legacy sing-box dns-on command is rejected. */
    write_file(ALLOWED_USER, "nobody\n");
    if (getuid() == 0) {
        CHECK(beam_helper_main(2, legacy) == 1);
        CHECK(strstr(syslog_last, "unknown command") != NULL);
    } else {
        CHECK(beam_helper_main(2, dns) == 1);
        CHECK(strstr(syslog_last, "user is not allowed") != NULL ||
              strstr(syslog_last, "dns command from non-root") != NULL);
    }
}

static void test_ctrld_cycle(void)
{
    const char *ctrld = "[Resolve]\nDNS=127.0.0.1:5300\nDomains=~.\n";

    reset_dir();
    write_file(CTRL_DROPIN, ctrld);

    CHECK(ctrld_off() == 0);
    CHECK(!exists(CTRL_DROPIN));
    CHECK(text_equals(CTRL_SAVED, ctrld));
    CHECK(!exists(CTRL_RELOAD_PENDING));

    /* Calling ctrld_off again while saved is a no-op. */
    CHECK(ctrld_off() == 0);
    CHECK(!exists(CTRL_DROPIN));
    CHECK(text_equals(CTRL_SAVED, ctrld));

    /* dns_off restores ctrld and clears state. */
    CHECK(dns_off() == 0);
    CHECK(text_equals(CTRL_DROPIN, ctrld));
    CHECK(!exists(CTRL_SAVED));
    CHECK(!exists(CTRL_RELOAD_PENDING));

    /* Second dns_off is idempotent and exits 0. */
    CHECK(dns_off() == 0);
    CHECK(text_equals(CTRL_DROPIN, ctrld));
}

static void test_no_ctrld_is_noop(void)
{
    reset_dir();
    CHECK(ctrld_off() == 0);
    CHECK(!exists(CTRL_DROPIN));
    CHECK(!exists(CTRL_SAVED));
    CHECK(dns_off() == 0);
    CHECK(!exists(CTRL_RELOAD_PENDING));
}

static void test_ctrld_conflict_keeps_both(void)
{
    const char *old_ctrld = "[Resolve]\nDNS=127.0.0.1:5300\n";
    const char *new_ctrld = "[Resolve]\nDNS=127.0.0.1:5353\n";

    reset_dir();
    write_file(CTRL_SAVED, old_ctrld);
    write_file(CTRL_DROPIN, new_ctrld);

    CHECK(dns_off() == 1);
    CHECK(text_equals(CTRL_SAVED, old_ctrld));
    CHECK(text_equals(CTRL_DROPIN, new_ctrld));
}

static void test_reload_failure_sets_and_clears_trigger(void)
{
    const char *ctrld = "[Resolve]\nDNS=127.0.0.1:5300\n";

    reset_dir();
    write_file(CTRL_DROPIN, ctrld);
    write_file(RELOAD_FAIL, "1\n");

    /* ctrld_off rolls back the move and leaves the reload trigger. */
    CHECK(ctrld_off() == 1);
    CHECK(text_equals(CTRL_DROPIN, ctrld));
    CHECK(!exists(CTRL_SAVED));
    CHECK(exists(CTRL_RELOAD_PENDING));

    /* Once reload succeeds, dns_off clears the trigger. */
    unlink(RELOAD_FAIL);
    CHECK(dns_off() == 0);
    CHECK(!exists(CTRL_RELOAD_PENDING));
}

static void test_restore_rename_failure_keeps_saved(void)
{
    const char *ctrld = "[Resolve]\nDNS=127.0.0.1:5300\n";

    reset_dir();
    write_file(CTRL_SAVED, ctrld);
    rename_fail = 1;

    CHECK(dns_off() == 1);
    CHECK(text_equals(CTRL_SAVED, ctrld));
    CHECK(!exists(CTRL_DROPIN));
}

int main(void)
{
    test_reject_logging();
    test_ctrld_cycle();
    test_no_ctrld_is_noop();
    test_ctrld_conflict_keeps_both();
    test_reload_failure_sets_and_clears_trigger();
    test_restore_rename_failure_keeps_saved();

    if (failures != 0) {
        fprintf(stderr, "dns state test: %d failure(s)\n", failures);
        return 1;
    }
    puts("linux-tray helper dns state: all checks passed");
    return 0;
}
