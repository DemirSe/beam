/*
 * beam-helper: tiny fixed-command root helper for the native Linux client.
 *
 * User commands: up/start, down/stop.
 * systemd-only commands: ctrld-off, dns-off, restore-dns.
 *
 * No shell, no user paths, no arbitrary arguments. The process clears its
 * environment, redirects stdio, closes inherited descriptors, and resets
 * dumpability before executing absolute systemctl paths.
 *
 * Native beam-client configures per-link DNS on beamtun0 via resolvectl, so
 * this helper never writes a global 99-beam.conf drop-in. Its optional DNS
 * commands only move a competing ctrld global drop-in (10-controld.conf) aside
 * on start and restore it on stop or boot recovery.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#define SERVICE "beam-client"
#ifndef DNS_DIR
#define DNS_DIR "/etc/systemd/resolved.conf.d"
#endif
#define CTRL_DROPIN DNS_DIR "/10-controld.conf"
#define CTRL_SAVED DNS_DIR "/10-controld.conf.beam-off"
/* A reload failure leaves this boot-reset trigger. Its suffix is not .conf,
 * so systemd-resolved ignores it. */
#define CTRL_RELOAD_PENDING DNS_DIR "/10-controld.conf.beam-reload"
#ifndef ALLOWED_USER
#define ALLOWED_USER "/etc/beam/allowed-user"
#endif
#ifndef LOCK_PATH
#define LOCK_PATH "/run/beam-helper.lock"
#endif
#ifndef SYSTEMCTL
#define SYSTEMCTL "/usr/bin/systemctl"
#endif
/* Isolated state tests override these to inject filesystem failures. */
#ifndef UNLINK
#define UNLINK unlink
#endif
#ifndef RENAME
#define RENAME rename
#endif

/* Bounded child wait: poll WNOHANG every 10 ms up to timeout_ms, then
 * SIGKILL and reap (bounded) and fail. A hung systemctl must never hang
 * the helper (or the beam-client start/stop job holding it) forever. */
#define RUN_POLL_MS 10
#define RUN_KILL_REAP_POLLS 100
static int run(char *const argv[], long timeout_ms)
{
    pid_t pid;
    int status;
    long waited_ms = 0;

    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    for (;;) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            if (!WIFEXITED(status))
                return -1;
            return WEXITSTATUS(status);
        }
        if (done < 0 && errno != EINTR) {
            kill(pid, SIGKILL);
            return -1;
        }
        if (waited_ms >= timeout_ms) {
            int reap_polls;
            kill(pid, SIGKILL);
            for (reap_polls = 0; reap_polls < RUN_KILL_REAP_POLLS; reap_polls++) {
                if (waitpid(pid, &status, WNOHANG) == pid ||
                    (errno == ECHILD && reap_polls > 0))
                    break;
                usleep(RUN_POLL_MS * 1000);
            }
            return -1;
        }
        usleep(RUN_POLL_MS * 1000);
        waited_ms += RUN_POLL_MS;
    }
}

static int allowed_user(void)
{
    FILE *f;
    char allowed[256];
    struct passwd *pw;
    size_t len;

    if (getuid() == 0)
        return 1;

    pw = getpwuid(getuid());
    if (!pw)
        return 0;

    f = fopen(ALLOWED_USER, "r");
    if (!f)
        return 0;
    if (!fgets(allowed, sizeof(allowed), f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    len = strlen(allowed);
    while (len && (allowed[len - 1] == '\n' || allowed[len - 1] == '\r'))
        allowed[--len] = '\0';
    return strcmp(allowed, pw->pw_name) == 0;
}

/* Reject paths run before sanitize(), so syslog is safe here. Show only a
 * bounded, printable form of the command: never file content or a secret. */
static void log_reject(const char *reason, const char *command)
{
    struct passwd *pw = getpwuid(getuid());
    char shown[32];
    size_t i, n = 0;

    for (i = 0; command && command[i] && n + 1 < sizeof(shown); i++) {
        unsigned char c = (unsigned char)command[i];
        shown[n++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    shown[n] = '\0';
    syslog(LOG_WARNING, "rejected %s: uid=%u user=%s command=%s", reason,
           (unsigned)getuid(), (pw && pw->pw_name) ? pw->pw_name : "unknown",
           shown);
    /* One-line stderr notice too: every reject path runs before sanitize(),
     * so stdio is still the caller's here. */
    fprintf(stderr,
            "beam-helper: %s: command=%s; usage: beam-helper up|start|down|stop|ctrld-off|dns-off|restore-dns\n",
            reason, shown);
}

static void close_extra_fds(void)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3, ~0U, 0) == 0)
        return;
#endif
    for (int fd = 3; fd < 1024; fd++)
        close(fd);
}

static void sanitize(void)
{
    int nullfd;

    clearenv();
    (void)setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);
    (void)setenv("HOME", "/", 1);
    (void)setenv("LC_ALL", "C", 1);
    if (chdir("/") != 0)
        _exit(127);
    umask(022);

    nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullfd >= 0) {
        (void)dup2(nullfd, STDIN_FILENO);
        (void)dup2(nullfd, STDOUT_FILENO);
        (void)dup2(nullfd, STDERR_FILENO);
        if (nullfd > STDERR_FILENO)
            close(nullfd);
    }

    close_extra_fds();
    (void)signal(SIGCHLD, SIG_DFL);
    (void)signal(SIGPIPE, SIG_DFL);
    (void)prctl(PR_SET_DUMPABLE, 0);
}

static void log_errno(const char *what, const char *path)
{
    syslog(LOG_ERR, "%s %s: %s", what, path, strerror(errno));
}

static int state_lock(void)
{
    int fd = open(LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        log_errno("could not open", LOCK_PATH);
        return -1;
    }
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int write_text(const char *path, const char *text, mode_t mode)
{
    char tmp[256];
    int fd;
    ssize_t n;
    size_t left = strlen(text);

    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;

    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0)
        return -1;
    while (left) {
        n = write(fd, text, left);
        if (n <= 0) {
            close(fd);
            unlink(tmp);
            return -1;
        }
        text += n;
        left -= (size_t)n;
    }
    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    close(fd);
    if (RENAME(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int reload_resolved(void)
{
    /* --no-block: this runs from beam-client's ExecStartPost/ExecStopPost
     * (ctrld-off/dns-off), i.e. inside beam-client's own start/stop job.
     * A blocking systemctl call there waits on the job queue and can
     * deadlock the restart until the ExecStopPost timeout kills it.
     * Queue the reload job and return; a queue failure still exits
     * nonzero and leaves the .beam-reload trigger for the boot reset. */
    char *const argv[] = {
        SYSTEMCTL, "--no-pager", "--no-ask-password", "--quiet", "--no-block",
        "reload", "systemd-resolved", NULL
    };
    /* --no-block queues the job; it should answer almost immediately. */
    return run(argv, 15000);
}

static void record_reload_result(int failed)
{
    if (failed) {
        if (write_text(CTRL_RELOAD_PENDING, "reload\n", 0600) != 0)
            log_errno("could not write", CTRL_RELOAD_PENDING);
    } else if (access(CTRL_RELOAD_PENDING, F_OK) == 0 &&
               UNLINK(CTRL_RELOAD_PENDING) != 0 && errno != ENOENT) {
        log_errno("could not remove", CTRL_RELOAD_PENDING);
    }
}

static int restore_ctrld(void)
{
    if (access(CTRL_SAVED, F_OK) != 0)
        return 0;

    if (access(CTRL_DROPIN, F_OK) == 0) {
        syslog(LOG_WARNING, "kept %s; %s exists again",
               CTRL_SAVED, CTRL_DROPIN);
        return -1;
    }
    if (RENAME(CTRL_SAVED, CTRL_DROPIN) != 0) {
        log_errno("could not restore", CTRL_DROPIN);
        return -1;
    }
    syslog(LOG_WARNING,
           "restored %s without verifying a resolver behind it; if ctrld was removed while connected, DNS stays pointed at a dead address until an operator moves the file out",
           CTRL_DROPIN);
    return 0;
}

/* Move ctrld's competing global drop-in aside while beam-client is active. */
static int ctrld_off(void)
{
    int lock = state_lock();
    int reload_failed = 0;
    int reload_ok = 0;
    int rc = 0;

    if (lock < 0)
        return 1;
    if (access(CTRL_DROPIN, F_OK) == 0 && access(CTRL_SAVED, F_OK) != 0) {
        if (RENAME(CTRL_DROPIN, CTRL_SAVED) != 0) {
            log_errno("could not move", CTRL_DROPIN);
            rc = -1;
        } else if (reload_resolved() != 0) {
            reload_failed = 1;
            syslog(LOG_ERR,
                   "could not reload systemd-resolved after moving ctrld drop-in");
            (void)restore_ctrld();
            (void)reload_resolved();
            rc = -1;
        } else {
            reload_ok = 1;
        }
    }
    if (reload_failed)
        record_reload_result(1);
    else if (reload_ok)
        record_reload_result(0);
    close(lock);
    return rc == 0 ? 0 : 1;
}

/* Idempotent: restores a saved ctrld drop-in (if present) and reloads
 * systemd-resolved. Keeps both files and returns nonzero on conflict. */
static int dns_off(void)
{
    int lock = state_lock();
    int rc;

    if (lock < 0)
        return 1;
    rc = restore_ctrld();
    if (reload_resolved() != 0) {
        syslog(LOG_ERR, "could not reload systemd-resolved");
        rc = -1;
        record_reload_result(1);
    } else {
        record_reload_result(0);
    }
    if (access(CTRL_SAVED, F_OK) == 0)
        rc = -1;
    close(lock);
    return rc == 0 ? 0 : 1;
}

static int do_up(void)
{
    char *const argv[] = {
        SYSTEMCTL, "--no-pager", "--no-ask-password", "--quiet",
        "start", SERVICE, NULL
    };
    int rc = run(argv, 40000);

    if (rc != 0) {
        syslog(LOG_ERR, "systemctl start %s failed: exit status %d", SERVICE, rc);
        return 1;
    }
    return 0;
}

static int do_down(void)
{
    char *const argv[] = {
        SYSTEMCTL, "--no-pager", "--no-ask-password", "--quiet",
        "stop", SERVICE, NULL
    };
    int rc = run(argv, 40000);

    if (rc != 0) {
        syslog(LOG_ERR, "systemctl stop %s failed: exit status %d", SERVICE, rc);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *command;

    /* Set a fixed tag before any reject log; argv[0] is caller-controlled. */
    openlog("beam-helper", LOG_PID, LOG_AUTHPRIV);
    if (geteuid() != 0) {
        log_reject("effective uid is not root", argc > 1 ? argv[1] : "");
        return 1;
    }
    if (!allowed_user()) {
        log_reject("user is not allowed", argc > 1 ? argv[1] : "");
        return 1;
    }
    if (argc != 2) {
        log_reject("bad argument count", argc > 1 ? argv[1] : "");
        return 1;
    }

    command = argv[1];
    if (strcmp(command, "ctrld-off") == 0 ||
        strcmp(command, "dns-off") == 0 ||
        strcmp(command, "restore-dns") == 0) {
        if (getuid() != 0) {
            log_reject("dns command from non-root", command);
            return 1;
        }
    } else if (strcmp(command, "up") != 0 && strcmp(command, "start") != 0 &&
               strcmp(command, "down") != 0 && strcmp(command, "stop") != 0) {
        log_reject("unknown command", command);
        return 1;
    }

    sanitize();

    if (strcmp(command, "up") == 0 || strcmp(command, "start") == 0)
        return do_up();
    if (strcmp(command, "down") == 0 || strcmp(command, "stop") == 0)
        return do_down();
    if (strcmp(command, "ctrld-off") == 0)
        return ctrld_off();
    if (strcmp(command, "dns-off") == 0 || strcmp(command, "restore-dns") == 0)
        return dns_off();
    return 1;
}
