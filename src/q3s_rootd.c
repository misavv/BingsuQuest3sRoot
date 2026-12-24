// q3s_rootd.c
//
// Small local root command agent for the Quest 3S session. The payload starts
// it after the credential chain releases as uid 0. It daemonizes itself, then
// listens on a root:shell 0660 Unix socket. Each request is run with
// /system/bin/sh -c, and stdout/stderr are sent back to the client followed
// by a [rc=N] line. This is only a fallback/debugging helper; the main goal is
// a root adbd.
#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

// Socket path shared with q3s_rootctl.c.
static const char *SOCK_PATH = "/data/local/tmp/q3s_rootd.sock";
// Simple append-only log for daemon lifecycle failures.
static const char *LOG_PATH  = "/data/local/tmp/q3s_rootd.log";

// Open the log and append one message. Failures are ignored on purpose; the
// daemon must keep running even if the log cannot be written.
static void rootd_log(const char *msg)
{
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t unused = write(fd, msg, strlen(msg));
        (void)unused;
        close(fd);
    }
}

// Handle one client connection: read a command line, fork /system/bin/sh -c,
// stream its combined stdout/stderr back, then append [rc=...] and close.
static void handle_client(int cfd)
{
    char cmd[8192];
    size_t n = 0;

    // Read until EOF or buffer full. The client sends one command then
    // half-closes its write side.
    while (n < sizeof(cmd) - 1) {
        ssize_t r = read(cfd, cmd + n, sizeof(cmd) - 1 - n);
        if (r <= 0)
            break;
        n += (size_t)r;
    }
    if (n == 0) {
        close(cfd);
        return;
    }
    cmd[n] = '\0';
    // Strip trailing CR/LF characters.
    while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r'))
        cmd[--n] = '\0';
    if (n == 0) {
        close(cfd);
        return;
    }
    // Special command to stop the daemon cleanly and remove its socket.
    if (strcmp(cmd, "__rootd_stop__") == 0) {
        unlink(SOCK_PATH);
        rootd_log("rootd stop requested\n");
        close(cfd);
        _exit(0);
    }

    // Pipe is used to capture both stdout and stderr from the child shell.
    int pfd[2];
    if (pipe(pfd) < 0) {
        dprintf(cfd, "pipe: %s\n", strerror(errno));
        close(cfd);
        return;
    }
    pid_t pid = fork();
    if (pid < 0) {
        dprintf(cfd, "fork: %s\n", strerror(errno));
        close(pfd[0]);
        close(pfd[1]);
        close(cfd);
        return;
    }
    if (pid == 0) {
        // Child: connect the pipe to stdout/stderr and run the shell.
        close(cfd);
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > STDERR_FILENO)
            close(pfd[1]);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    // Parent: read child output and forward it to the client socket.
    close(pfd[1]);
    char buf[4096];
    ssize_t r;
    while ((r = read(pfd[0], buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = send(cfd, buf + off, (size_t)(r - off), MSG_NOSIGNAL);
            if (w <= 0)
                break;
            off += w;
        }
        if (off < r)
            break;
    }
    close(pfd[0]);

    // Collect the child status and send a small exit-code trailer.
    int st = 0;
    if (waitpid(pid, &st, 0) < 0)
        st = 0;
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    dprintf(cfd, "\n[rc=%d]\n", rc);
    close(cfd);
}

int main(void)
{
    // Double-fork style daemonize: first fork returns to the caller, the
    // child detaches with setsid and keeps serving.
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid > 0)
        return 0;

    if (setsid() < 0)
        return 1;
    umask(0077);
    if (chdir("/") != 0)
        return 1;

    // Drop inherited stdio so the daemon does not hold any pipes open.
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO)
            close(devnull);
    }

    // Create, bind and listen on the Unix socket.
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        rootd_log("socket failed\n");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);
    unlink(SOCK_PATH);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        rootd_log("bind failed\n");
        return 1;
    }
    // Owner root, group shell (2000), mode 0660. The adb shell uid can
    // connect, other uids cannot.
    chmod(SOCK_PATH, 0660);
    chown(SOCK_PATH, 0, 2000);
    if (listen(s, 8) < 0) {
        rootd_log("listen failed\n");
        return 1;
    }
    rootd_log("rootd started\n");

    // Accept loop. Stay alive across temporary accept errors so a client
    // aborting mid-connect never costs the whole boot's root session.
    for (;;) {
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) {
            /* Transient errors (ECONNABORTED, EINTR, EMFILE, ENOMEM) happen
             * when a client aborts mid-connect; dying on them loses root for
             * the whole boot. Keep serving; bail only on a dead descriptor. */
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (errno == EMFILE || errno == ENFILE || errno == ENOMEM) {
                usleep(100000);
                continue;
            }
            if (errno == EBADF || errno == EINVAL)
                break;
            usleep(50000);
            continue;
        }
        handle_client(c);
    }
    unlink(SOCK_PATH);
    return 0;
}
