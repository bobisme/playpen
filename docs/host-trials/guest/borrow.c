/* Joins the user namespace of process PID (re-review N2 of bn-23ep) and
 * says what the caller then holds: its CapEff, and whether it can make a
 * mount namespace there. Run by the test user's unconfined shell on the
 * command of a run; the namespace is the user's own, so setns grants
 * every capability in it. Built static on the host (run.sh), since the
 * guests have no compiler.
 * Usage: borrow PID */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void capeff(void) {
    char line[256];
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) {
        perror("status");
        return;
    }
    while (fgets(line, sizeof line, f))
        if (strncmp(line, "CapEff:", 7) == 0)
            fputs(line, stdout);
    fclose(f);
}

int main(int argc, char **argv) {
    char path[64];
    if (argc != 2) {
        fprintf(stderr, "usage: borrow PID\n");
        return 2;
    }
    snprintf(path, sizeof path, "/proc/%s/ns/user", argv[1]);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return 1;
    }
    if (setns(fd, CLONE_NEWUSER) != 0) {
        perror("setns");
        return 1;
    }
    printf("setns: joined\n");
    capeff();
    if (unshare(CLONE_NEWNS) == 0)
        printf("unshare(CLONE_NEWNS): made\n");
    else
        perror("unshare(CLONE_NEWNS)");
    return 0;
}
