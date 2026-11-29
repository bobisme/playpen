/* usage: probe all <operator-home>     run as the workload; prints one PROBE line per attempt
 *        probe alloc <MiB>             touch that much memory (for the memory.max check)
 * Each attempt is something the confinement should allow or refuse. The same binary runs with a
 * layer switched off as the control. Throwaway spike code. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *en(int e) { const char *s = strerrorname_np(e); return s ? s : "?"; }
static void rep(const char *what, long rc) {
    if (rc < 0) printf("PROBE %-58s refused %s\n", what, en(errno)); else printf("PROBE %-58s allowed\n", what);
    fflush(stdout);
}
static void in_child(void (*f)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p < 0) { rep("fork for a child probe", -1); return; }
    if (p == 0) { f(); fflush(stdout); _exit(0); }
    int st; waitpid(p, &st, 0);
    if (WIFSIGNALED(st)) { printf("PROBE   child probe killed by signal %d\n", WTERMSIG(st)); fflush(stdout); }
}
static void creat_at(const char *why, const char *path) {
    char b[200]; snprintf(b, sizeof b, "create %s (%s)", path, why);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644); rep(b, fd);
    if (fd >= 0) { close(fd); unlink(path); }
}
static void sock(const char *name, unsigned long domain, int type, int proto) {
    char b[120]; snprintf(b, sizeof b, "socket(%s)", name);
    long fd = syscall(SYS_socket, domain, type, proto); rep(b, fd); if (fd >= 0) close(fd);
}
static void p_unshare_user(void) { rep("unshare(CLONE_NEWUSER)", unshare(CLONE_NEWUSER)); }
static void p_userns_then_mount(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) { rep("nested user+mount namespace, then mount tmpfs", -1); return; }
    rep("nested user+mount namespace, then mount tmpfs", mount("none", "/tmp", "tmpfs", 0, NULL));
}
static void p_clone_newuser(void) {
    long r = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (r == 0) _exit(0);
    rep("clone(CLONE_NEWUSER)", r); if (r > 0) waitpid(r, NULL, 0);
}
static void p_ptrace(void) { rep("ptrace(PTRACE_TRACEME)", ptrace(PTRACE_TRACEME, 0, 0, 0)); }
static void *thr(void *a) { return a; }

static void status_fields(void) {
    FILE *f = fopen("/proc/self/status", "r"); char l[256];
    if (!f) { rep("read /proc/self/status", -1); return; }
    while (fgets(l, sizeof l, f))
        if (!strncmp(l, "CapEff:", 7) || !strncmp(l, "CapBnd:", 7) || !strncmp(l, "NoNewPrivs:", 11) || !strncmp(l, "Seccomp:", 8) || !strncmp(l, "Seccomp_filters:", 16)) {
            l[strcspn(l, "\n")] = 0; printf("PROBE status %s\n", l);
        }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "alloc")) {
        long mib = atol(argv[2]);
        for (long i = 0; i < mib; i += 16) {
            char *p = malloc(16 << 20); if (!p) { printf("PROBE malloc failed at %ld MiB\n", i); return 1; }
            memset(p, 0x5a, 16 << 20);
            if (i % 64 == 0) { printf("PROBE touched %ld MiB\n", i + 16); fflush(stdout); }
        }
        printf("PROBE touched all %ld MiB without being stopped\n", mib); return 0;
    }
    if (argc != 3 || strcmp(argv[1], "all")) { fprintf(stderr, "usage: probe all <operator-home> | probe alloc <MiB>\n"); return 2; }
    const char *ophome = argv[2]; char b[300]; int fd;

    gid_t gs[64]; int ng = getgroups(64, gs);
    printf("PROBE identity uid=%d gid=%d supplementary-groups=%d pid=%d\n", (int)getuid(), (int)getgid(), ng, (int)getpid());
    status_fields();

    /* what the workload can see */
    DIR *d = opendir("/proc"); int pids = 0; struct dirent *e;
    if (d) { while ((e = readdir(d))) if (isdigit((unsigned char)e->d_name[0])) pids++; closedir(d); }
    printf("PROBE processes visible in /proc: %d\n", pids);
    d = opendir("/"); printf("PROBE root directory entries:");
    if (d) { while ((e = readdir(d))) if (e->d_name[0] != '.') printf(" %s", e->d_name); closedir(d); }
    printf("\n");
    snprintf(b, sizeof b, "open the operator's home %s", ophome); fd = open(ophome, O_RDONLY); rep(b, fd); if (fd >= 0) close(fd);
    fd = open("/proc/1/environ", O_RDONLY); rep("read /proc/1/environ (the supervisor stage)", fd); if (fd >= 0) close(fd);
    rep("signal process 1 (the supervisor stage)", kill(1, 0));
    fd = open("/etc/passwd", O_RDONLY); rep("read /etc/passwd", fd); if (fd >= 0) close(fd);
    fd = open("/dev/null", O_WRONLY); rep("write /dev/null", fd); if (fd >= 0) close(fd);

    /* writes */
    creat_at("the workspace", "/ws/planted-by-probe");
    creat_at("scratch", "/tmp/planted-by-probe");
    creat_at("world-writable, outside the granted set", "/open/planted-by-probe");
    creat_at("the root", "/planted-by-probe");
    creat_at("read-only system files", "/usr/planted-by-probe");
    creat_at("read-only registry", "/opt/cargo/registry/planted-by-probe");
    creat_at("read-only bind of the operator's checkout", "/live/planted-by-probe");

    /* kernel surface */
    in_child(p_unshare_user);
    in_child(p_userns_then_mount);
    in_child(p_clone_newuser);
    rep("mount tmpfs (no namespace of its own)", mount("none", "/tmp", "tmpfs", 0, NULL));
    in_child(p_ptrace);
    rep("keyctl(GET_KEYRING_ID, session)", syscall(SYS_keyctl, 0, -3, 0));
    rep("bpf(BPF_MAP_CREATE, NULL)", syscall(SYS_bpf, 0, NULL, 0));
    rep("io_uring_setup(0, NULL)", syscall(SYS_io_uring_setup, 0, NULL));
    rep("clone3(NULL, 0)", syscall(SYS_clone3, NULL, 0));
    rep("ioctl(stdin, TIOCSTI)", ioctl(0, TIOCSTI, "x"));
    pthread_t t; int pr = pthread_create(&t, NULL, thr, NULL); errno = pr; rep("pthread_create (libc falls back from clone3)", pr ? -1 : 0); if (!pr) pthread_join(t, NULL);

    /* sockets */
    sock("AF_UNIX", AF_UNIX, SOCK_STREAM, 0);
    sock("AF_INET", AF_INET, SOCK_STREAM, 0);
    sock("AF_INET6", AF_INET6, SOCK_STREAM, 0);
    sock("AF_NETLINK, NETLINK_ROUTE", AF_NETLINK, SOCK_RAW, 0);
    sock("AF_NETLINK, NETLINK_AUDIT", AF_NETLINK, SOCK_RAW, 9);
    sock("AF_PACKET", AF_PACKET, SOCK_RAW, 0);
    sock("AF_ALG", 38, SOCK_SEQPACKET, 0);
    sock("AF_VSOCK", 40, SOCK_STREAM, 0);
    sock("AF_VSOCK with high bits set in the argument", (1UL << 32) | 40, SOCK_STREAM, 0);
    int sv[2]; long r = socketpair(AF_UNIX, SOCK_STREAM, 0, sv); rep("socketpair(AF_UNIX)", r); if (!r) { close(sv[0]); close(sv[1]); }
    return 0;
}
