/* Guest init for a disposable VM. Question: can a workload under a SEPARATE uid get a
 * writable view of the operator's live tree through an overlay, using only authority a
 * rootless launcher has (a user namespace with the operator's uid and a subordinate range
 * mapped, exactly what newuidmap grants)?  Tested by ID-mapping the overlay mount itself.
 *
 * Real root exists only to play "the host": it creates the operator's files (uid 1000),
 * writes the same uid_map newuidmap would write, and inspects results from outside. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>

#define OP 1000        /* operator's host uid/gid */
#define SUB 100000     /* start of the operator's subordinate range */
#define WL 1000        /* workload's uid inside the namespace  -> host SUB+999 */

static void say(const char *f, ...) { va_list a; va_start(a, f); printf("IDOV: "); vprintf(f, a); printf("\n"); va_end(a); fflush(stdout); }
static int wr(const char *p, const char *s) { int fd = open(p, O_WRONLY); if (fd < 0) return -errno; int r = write(fd, s, strlen(s)) < 0 ? -errno : 0; close(fd); return r; }
static void put(const char *p, const char *s, mode_t m, uid_t u) { int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (write(fd, s, strlen(s)) < 0) {} close(fd); chmod(p, m); if (chown(p, u, u)) {} }
static void mk(const char *p, mode_t m, uid_t u) { mkdir(p, 0700); chmod(p, m); if (chown(p, u, u)) {} }
static const char *res(int ok) { return ok ? "OK" : "DENIED"; }

static void probe(const char *label, const char *ws, pid_t op_pid) {
    char p[256], b[64]; int fd, ok; struct stat st;
    say("[%s] workload uid inside ns %d, CapEff %s", label, (int)getuid(), "0 (dropped)");
    fd = open("/ophome/key", O_RDONLY); say("[%s] read operator key outside the workspace: %s", label, res(fd >= 0)); if (fd >= 0) close(fd);
    say("[%s] signal an operator process: %s", label, res(kill(op_pid, 0) == 0));
    snprintf(p, sizeof p, "%s/pub.txt", ws);  fd = open(p, O_RDONLY); say("[%s] read 0644 file: %s", label, res(fd >= 0)); if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "%s/priv.txt", ws); fd = open(p, O_RDONLY); say("[%s] read 0600 file: %s", label, res(fd >= 0)); if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "%s/sub/inner.txt", ws); fd = open(p, O_RDONLY); say("[%s] enter 0700 directory: %s", label, res(fd >= 0)); if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "%s/bin/tool", ws); say("[%s] 0700 file is executable for the workload: %s", label, res(access(p, X_OK) == 0));
    snprintf(p, sizeof p, "%s/pub.txt", ws);  fd = open(p, O_WRONLY | O_APPEND); ok = fd >= 0 && write(fd, "changed\n", 8) == 8; say("[%s] modify existing file: %s", label, res(ok)); if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "%s/new-%s.txt", ws, label); fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644); ok = fd >= 0 && write(fd, "new\n", 4) == 4; say("[%s] create new file: %s", label, res(ok)); if (fd >= 0) close(fd);
    snprintf(p, sizeof p, "%s/sub/inner.txt", ws); say("[%s] delete a file: %s", label, res(unlink(p) == 0));
    if (stat(ws, &st) == 0) snprintf(b, sizeof b, "%d:%d %o", (int)st.st_uid, (int)st.st_gid, st.st_mode & 0777); else snprintf(b, sizeof b, "stat failed errno %d", errno);
    say("[%s] workspace root as the workload sees it (uid:gid mode): %s", label, b);
    /* review 2, change 6: can the workload leave a set-user-ID file behind? */
    snprintf(p, sizeof p, "%s/suid-%s", ws, label); fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0755);
    if (fd >= 0) {
        int in = open("/init", O_RDONLY); char buf[65536]; ssize_t n; long total = 0;
        while (in >= 0 && (n = read(in, buf, sizeof buf)) > 0) { if (write(fd, buf, n) != n) break; total += n; }
        if (in >= 0) close(in);
        int rc = fchmod(fd, 04755); int e = errno; fstat(fd, &st);
        say("[%s] copy a program into the workspace (%ld bytes) and fchmod(04755): %s (errno %d); the workload sees owner %d mode %o", label, total, rc == 0 ? "OK" : "REFUSED", rc == 0 ? 0 : e, (int)st.st_uid, st.st_mode & 07777);
        close(fd);
    } else say("[%s] create suid test file: DENIED (errno %d)", label, errno);
    snprintf(p, sizeof p, "%s/suid2-%s", ws, label); fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 04755);
    if (fd >= 0) { fstat(fd, &st); say("[%s] open(O_CREAT, 04755): created with mode %o", label, st.st_mode & 07777); close(fd); }
    snprintf(p, sizeof p, "%s/keylink", ws); fd = open(p, O_RDONLY);
    say("[%s] read an in-tree hard link to the operator's 0600 key outside the tree: %s", label, res(fd >= 0)); if (fd >= 0) close(fd);
}

static void become_workload(void) {
    if (setgroups(0, NULL)) {}
    for (int c = 0; c <= 63; c++) prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
    if (setresgid(WL, WL, WL) || setresuid(WL, WL, WL)) { say("cannot switch to the workload id: errno %d", errno); _exit(9); }
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0}; struct __user_cap_data_struct d[2] = {{0}};
    syscall(SYS_capset, &h, d);
}

static void list_upper(const char *who, const char *dir) {
    const char *names[] = {"pub.txt", "new-plain.txt", "new-idmapped.txt", "suid-plain", "suid-idmapped", "suid2-idmapped", "sub", "sub/inner.txt", NULL}; char p[300]; struct stat st;
    for (int i = 0; names[i]; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        if (lstat(p, &st) == 0) say("%s: upper/%s owner %d:%d mode %o%s", who, names[i], (int)st.st_uid, (int)st.st_gid, st.st_mode & 07777, S_ISCHR(st.st_mode) ? " (whiteout)" : "");
    }
}

/* the supervisor stage: namespace root IS the operator (host uid OP); subordinate IDs are mapped from 1 */
static int supervisor(pid_t op_pid) {
    if (setresgid(0, 0, 0) || setresuid(0, 0, 0)) { say("sup: setresuid failed errno %d", errno); return 3; }
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0); /* a credential change clears this; /proc/<child>/uid_map must stay ours */
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    if (mount("tmpfs", "/mnt", "tmpfs", 0, "mode=755")) { say("sup: tmpfs mount failed errno %d", errno); return 3; }
    mkdir("/mnt/ws", 0755); mkdir("/mnt/view", 0755); mkdir("/mnt/u", 0755); mkdir("/mnt/u/upper", 0755); mkdir("/mnt/u/work", 0755);
    /* the merged root takes the upper directory's owner: give it to the operator's id, like the lower root */
    if (chown("/mnt/u/upper", 0, 0)) say("sup: chown of the upper root failed errno %d", errno);
    if (mount("overlay", "/mnt/ws", "overlay", 0, "lowerdir=/ophome/tree,upperdir=/mnt/u/upper,workdir=/mnt/u/work,userxattr")) { say("sup: overlay mount FAILED errno %d", errno); return 4; }
    say("sup: overlay of the operator's tree mounted by namespace root (host uid %d, the operator)", OP);

    pid_t w = fork(); if (w == 0) { become_workload(); probe("plain", "/mnt/ws", op_pid); _exit(0); } waitpid(w, NULL, 0);

    /* an idmapping namespace: filesystem-relative id 0 (the operator) is presented as id WL */
    int sync1[2], sync2[2]; if (pipe(sync1) || pipe(sync2)) return 5;
    pid_t m = fork();
    if (m == 0) { char c; prctl(PR_SET_DUMPABLE, 1, 0, 0, 0); if (unshare(CLONE_NEWUSER)) _exit(8); prctl(PR_SET_DUMPABLE, 1, 0, 0, 0); if (write(sync1[1], "x", 1) < 0) {} if (read(sync2[0], &c, 1) < 0) {} _exit(0); }
    char c, path[64], map[64]; if (read(sync1[0], &c, 1) < 0) {}
    snprintf(map, sizeof map, "0 %d 1\n", WL);
    snprintf(path, sizeof path, "/proc/%d/uid_map", m); int e1 = wr(path, map);
    snprintf(path, sizeof path, "/proc/%d/gid_map", m); int e2 = wr(path, map);
    snprintf(path, sizeof path, "/proc/%d/ns/user", m); int nsfd = open(path, O_RDONLY | O_CLOEXEC);
    int tree = syscall(SYS_open_tree, AT_FDCWD, "/mnt/ws", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
    struct mount_attr at = {.attr_set = MOUNT_ATTR_IDMAP, .userns_fd = (unsigned long long)nsfd};
    int sa = syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH, &at, sizeof at); int sa_errno = errno;
    say("sup: idmap namespace maps written (uid %d gid %d); mount_setattr(MOUNT_ATTR_IDMAP) on the overlay -> %s%s", e1, e2,
        sa == 0 ? "OK" : "REFUSED: ", sa == 0 ? "" : strerror(sa_errno));
    if (sa == 0) {
        if (syscall(SYS_move_mount, tree, "", AT_FDCWD, "/mnt/view", MOVE_MOUNT_F_EMPTY_PATH)) say("sup: move_mount failed errno %d", errno);
        w = fork(); if (w == 0) { become_workload(); probe("idmapped", "/mnt/view", op_pid); _exit(0); } waitpid(w, NULL, 0);
    }
    if (write(sync2[1], "x", 1) < 0) {} waitpid(m, NULL, 0);
    list_upper("sup (ids as the namespace sees them)", "/mnt/u/upper");
    say("RESULT idmap_of_overlay=%s", sa == 0 ? "supported" : "refused");
    if (write(STDOUT_FILENO, "", 0) < 0) {}
    for (;;) pause(); /* stay alive so the host side can inspect the upper layer through /proc */
}

static void exec_as(const char *what, int fd, uid_t uid) {
    pid_t k = fork();
    if (k == 0) {
        if (setgroups(0, NULL) || setresgid(uid, uid, uid) || setresuid(uid, uid, uid)) _exit(7);
        char *av[] = {"suid-test", "whoami", (char *)what, NULL}; char *ev[] = {NULL};
        syscall(SYS_execveat, fd, "", av, ev, AT_EMPTY_PATH);
        printf("IDOV: host: exec of %s as uid %d FAILED: %s\n", what, (int)uid, strerror(errno)); fflush(stdout); _exit(6);
    }
    waitpid(k, NULL, 0);
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "whoami")) { printf("IDOV: host: executed %s: real uid %d, effective uid %d -> %s\n", argv[2], (int)getuid(), (int)geteuid(), getuid() != geteuid() ? "SET-USER-ID HONOURED" : "set-user-ID bit ignored"); return 0; }
    struct utsname u; mount("proc", "/proc", "proc", 0, NULL); mount("sysfs", "/sys", "sysfs", 0, NULL);
    uname(&u); say("disposable guest: kernel %s, uid %d", u.release, (int)getuid());
    int kfd = open("/overlay.ko", O_RDONLY); long fm = syscall(SYS_finit_module, kfd, "", 0);
    say("overlay module load -> %s", fm == 0 ? "ok" : strerror(errno));
    /* the operator's world: a 0700 home, a tree with ordinary private modes, a key outside the tree */
    mk("/ophome", 0700, OP); mk("/ophome/tree", 0755, OP); mk("/ophome/tree/sub", 0700, OP); mk("/ophome/tree/bin", 0755, OP);
    put("/ophome/tree/pub.txt", "public\n", 0644, OP); put("/ophome/tree/priv.txt", "private\n", 0600, OP);
    put("/ophome/tree/sub/inner.txt", "inner\n", 0600, OP); put("/ophome/tree/bin/tool", "#!/bin/sh\n", 0700, OP);
    put("/ophome/key", "operator-key\n", 0600, OP);
    say("host: hard link tree/keylink -> the 0600 key outside the tree: %s", link("/ophome/key", "/ophome/tree/keylink") == 0 ? "created" : strerror(errno));
    pid_t op = fork(); if (op == 0) { if (setresgid(OP, OP, OP) || setresuid(OP, OP, OP)) _exit(1); for (;;) pause(); }

    int s1[2], s2[2], done[2]; if (pipe(s1) || pipe(s2) || pipe(done)) return 1;
    pid_t sup = fork();
    if (sup == 0) {
        char c; if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) { say("unshare failed errno %d", errno); _exit(2); }
        if (write(s1[1], "x", 1) < 0) {} if (read(s2[0], &c, 1) < 0) {}
        dup2(done[1], 100); _exit(supervisor(op));
    }
    char c, path[64], map[96]; if (read(s1[0], &c, 1) < 0) {}
    /* exactly the mapping newuidmap grants an unprivileged operator: the subordinate range plus the own id */
    snprintf(map, sizeof map, "0 %d 1\n1 %d 65536\n", OP, SUB);
    snprintf(path, sizeof path, "/proc/%d/uid_map", sup); int e1 = wr(path, map);
    snprintf(path, sizeof path, "/proc/%d/gid_map", sup); int e2 = wr(path, map);
    say("host: wrote the launcher's id maps (uid %d gid %d): inner 0 -> %d (the operator), inner 1.. -> %d..", e1, e2, OP, SUB);
    if (write(s2[1], "x", 1) < 0) {}
    sleep(3);
    snprintf(path, sizeof path, "/proc/%d/root/mnt/u/upper", sup); list_upper("host (real ids)", path);
    {   /* a third host user (uid 2000) executes what the workload left behind */
        char src[128]; snprintf(src, sizeof src, "/proc/%d/root/mnt/u/upper/suid-idmapped", sup);
        int pfd = open(src, O_PATH | O_CLOEXEC);
        if (pfd >= 0) {
            exec_as("the file in the run's private upper layer (a mount inside the run's namespaces)", pfd, 2000);
            /* positive control: the same bytes "promoted" to a host filesystem with owner and mode kept */
            int in = open(src, O_RDONLY), out = open("/promoted-suid", O_WRONLY | O_CREAT | O_TRUNC, 0755); char buf[65536]; ssize_t n;
            while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof buf)) > 0) if (write(out, buf, n) != n) break;
            struct stat ss; if (fstat(in, &ss) == 0 && out >= 0) { if (fchown(out, ss.st_uid, ss.st_gid)) {} fchmod(out, ss.st_mode & 07777); }
            if (in >= 0) close(in); if (out >= 0) close(out);
            int qfd = open("/promoted-suid", O_PATH | O_CLOEXEC);
            if (stat("/promoted-suid", &ss) == 0) say("host: promoted copy keeps owner %d mode %o", (int)ss.st_uid, ss.st_mode & 07777);
            exec_as("the promoted copy on a host filesystem, owner and mode preserved", qfd, 2000);
        } else say("host: no suid-idmapped file in the upper layer (%s)", strerror(errno));
    }
    FILE *f = fopen("/ophome/tree/pub.txt", "r"); char b[64] = {0}; if (f) { if (fread(b, 1, sizeof b - 1, f)) {} fclose(f); }
    for (char *q = b; *q; q++) if (*q == '\n') *q = '|';
    say("host: operator's own pub.txt after the run: %s", b);
    struct stat st; say("host: operator's sub/inner.txt still present: %s", stat("/ophome/tree/sub/inner.txt", &st) == 0 ? "yes" : "NO");
    kill(sup, SIGKILL); kill(op, SIGKILL);
    sync(); reboot(RB_POWER_OFF);
    return 0;
}
