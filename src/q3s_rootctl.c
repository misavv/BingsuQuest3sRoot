// q3s_rootctl.c
//
// Tiny client for the q3s_rootd Unix socket. It joins argv into one command
// line (or reads a script from stdin), sends it to the daemon, and copies the
// daemon's output back to stdout. The daemon runs the command with /bin/sh
// as uid 0, so this is only useful while rootd is running (or as a recovery
// path when adbd itself is not root yet).
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

// Path of the root daemon's socket. Must match SOCK_PATH in q3s_rootd.c.
static const char *SOCK_PATH = "/data/local/tmp/q3s_rootd.sock";

int main(int argc, char **argv)
{
    // Command buffer. The daemon also has an 8 KiB limit.
    char cmd[8192];
    size_t n = 0;

    // Build the command from argv, putting single spaces between arguments.
    // If no arguments were passed, read the command from stdin instead.
    if (argc > 1) {
        for (int i = 1; i < argc; i++) {
            size_t l = strlen(argv[i]);
            if (n + l + 2 >= sizeof(cmd))
                break;
            if (i > 1)
                cmd[n++] = ' ';
            memcpy(cmd + n, argv[i], l);
            n += l;
        }
    } else {
        ssize_t r;
        while (n < sizeof(cmd) - 2 &&
               (r = read(STDIN_FILENO, cmd + n, sizeof(cmd) - 2 - n)) > 0)
            n += (size_t)r;
    }
    if (n == 0) {
        fprintf(stderr, "usage: q3s_rootctl CMD... | q3s_rootctl < script\n");
        return 2;
    }
    // Newline tells the daemon the command is complete.
    cmd[n++] = '\n';

    // Connect to the Unix socket that rootd listens on.
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        return 1;
    }

    // Send the command line. MSG_NOSIGNAL keeps a dead daemon from killing
    // this client with SIGPIPE.
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, cmd + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) {
            perror("send");
            close(fd);
            return 1;
        }
        off += (size_t)w;
    }
    // Half-close so the daemon sees EOF after the command.
    shutdown(fd, SHUT_WR);

    // Copy all output from the daemon until it closes the socket.
    char buf[4096];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1, (size_t)r, stdout) != (size_t)r)
            break;
    }
    fflush(stdout);
    close(fd);
    return 0;
}
