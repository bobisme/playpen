/* S16 (bn-3ccv): the launcher-built jail for the VMM, in place of Firecracker's root jailer.
 *
 * Runs as root of a user namespace that maps 0 to the operator and 1.. onto the operator's subordinate range
 * (plan §7.4), inside the run's network namespace. In order:
 *   join the given cgroup (its cgroup.procs), new mount and PID namespaces, fork; the child is PID 1 there;
 *   a tmpfs root holding only the given binds (read-only, nosuid, nodev unless a device), pivot_root, the old
 *   root detached, the new root remounted read-only;
 *   the bounding set emptied, supplementary groups cleared, setresgid/setresuid to the VMM's ID, every
 *   capability set empty, no_new_privs;
 *   a Landlock domain granting only the given paths, no TCP or UDP, abstract sockets and signals scoped;
 *   a seccomp filter that refuses ioctl(TUNSETPERSIST) with EPERM (Firecracker then adds its own filters);
 *   the time just before execve is written to the timing file; then execve.
 * The parent waits and exits with the child's status (128+signal when killed).
 *
 * Options (each path inside the new root is absolute):
 *   --cgroup DIR           write 0 to DIR/cgroup.procs first
 *   --stage DIR            where the tmpfs root is built (default /mnt)
 *   --bind SRC:DST[:rw]    a file or directory
 *   --dev SRC:DST          a device node, read-write, devices allowed
 *   --uid N --gid N        the VMM's IDs in this user namespace
 *   --ll-rx P | --ll-ro P | --ll-dev P | --ll-sock P   Landlock rules (execute+read, read, read+write+ioctl,
 *                          make and resolve sockets, remove files, list)
 *   --tfile FILE           where to write "T_EXEC <ns since epoch>" (opened before pivot)
 *   --pidfile FILE         where the parent writes the child's PID
 *   --keep-groups          keep the supplementary groups (the caller-mapped candidate on a host where
 *                          /dev/kvm is group-restricted: nested/README)
 * Planted faults (plants.sh), each one control removed: --plant-as-root (no identity switch, capabilities kept),
 * --plant-keep-groups (no setgroups), --plant-no-landlock, --plant-no-tunfilter, --plant-no-cgroup,
 * --plant-extra-bind SRC:DST (one more read-only bind), --plant-no-pidns.
 * Throwaway spike code.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/if_tun.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAXN 32
struct bind { const char *src, *dst; int rw, dev; };
static struct bind binds[MAXN];
static int nbinds;
struct llrule { const char *path; uint64_t access; };
static struct llrule ll[MAXN];
static int nll;

static void die(const char *what) {
	fprintf(stderr, "vmmjail: %s: %s\n", what, strerror(errno));
	_exit(120);
}
static void dief(const char *what, const char *arg) {
	fprintf(stderr, "vmmjail: %s %s: %s\n", what, arg, strerror(errno));
	_exit(120);
}

static unsigned long locked_flags(const char *path) {
	/* A bind remount inside a user namespace must keep the flags the source mount has locked. */
	struct statvfs sv;
	unsigned long f = 0;
	if (statvfs(path, &sv)) dief("statvfs", path);
	if (sv.f_flag & ST_NOSUID) f |= MS_NOSUID;
	if (sv.f_flag & ST_NODEV) f |= MS_NODEV;
	if (sv.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
	if (sv.f_flag & ST_NOATIME) f |= MS_NOATIME;
	if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
	if (sv.f_flag & ST_RELATIME) f |= MS_RELATIME;
	return f;
}

static void mkparents(char *p) {
	for (char *s = p + 1; *s; s++) {
		if (*s != '/') continue;
		*s = 0;
		if (mkdir(p, 0755) && errno != EEXIST) dief("mkdir", p);
		*s = '/';
	}
}

static void do_bind(const char *root, const struct bind *b) {
	char dst[4096];
	struct stat st;
	snprintf(dst, sizeof dst, "%s%s", root, b->dst);
	mkparents(dst);
	if (stat(b->src, &st)) dief("stat", b->src);
	if (S_ISDIR(st.st_mode)) {
		if (mkdir(dst, 0755) && errno != EEXIST) dief("mkdir", dst);
	} else {
		int fd = open(dst, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
		if (fd < 0) dief("create", dst);
		close(fd);
	}
	if (mount(b->src, dst, NULL, MS_BIND, NULL)) dief("bind", b->src);
	unsigned long f = MS_REMOUNT | MS_BIND | MS_NOSUID | locked_flags(dst);
	if (!b->rw) f |= MS_RDONLY;
	if (!b->dev) f |= MS_NODEV;
	if (mount(NULL, dst, NULL, f, NULL)) dief("remount", dst);
}

static int ll_abi(void) {
	return (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
}

static void apply_landlock(void) {
	int abi = ll_abi();
	if (abi < 9) { fprintf(stderr, "vmmjail: Landlock ABI %d < 9\n", abi); _exit(120); }
	struct landlock_ruleset_attr attr = {
		.handled_access_fs = (LANDLOCK_ACCESS_FS_RESOLVE_UNIX << 1) - 1,
		.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP,
		.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
	};
	if (abi >= 10) attr.handled_access_net |= LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
	int rs = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0);
	if (rs < 0) die("landlock_create_ruleset");
	for (int i = 0; i < nll; i++) {
		int fd = open(ll[i].path, O_PATH | O_CLOEXEC);
		if (fd < 0) dief("open for Landlock", ll[i].path);
		struct stat st;
		fstat(fd, &st);
		uint64_t a = ll[i].access;
		if (!S_ISDIR(st.st_mode))
			a &= LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
			     LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_IOCTL_DEV;
		struct landlock_path_beneath_attr pb = { .allowed_access = a, .parent_fd = fd };
		if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &pb, 0)) dief("landlock_add_rule", ll[i].path);
		close(fd);
	}
	if (syscall(SYS_landlock_restrict_self, rs, 0)) die("landlock_restrict_self");
	close(rs);
	fprintf(stderr, "vmmjail: Landlock ABI %d applied, %d rules\n", abi, nll);
}

static void apply_tunfilter(void) {
	/* x86_64 only; anything else is killed. ioctl(fd, TUNSETPERSIST, ...) gets EPERM, compared on the low
	 * 32 bits of the request as the kernel reads it. Everything else is left to Firecracker's own filters. */
	struct sock_filter f[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TUNSETPERSIST, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog)) die("seccomp");
}

static void drop_identity(uid_t uid, gid_t gid, int keep_groups) {
	for (int c = 0; c <= CAP_LAST_CAP; c++)
		if (prctl(PR_CAPBSET_DROP, c, 0, 0, 0) && errno != EINVAL) die("PR_CAPBSET_DROP");
	if (!keep_groups && setgroups(0, NULL)) die("setgroups");
	if (setresgid(gid, gid, gid)) die("setresgid");
	if (setresuid(uid, uid, uid)) die("setresuid");
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)) die("ambient");
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct d[2] = { 0 };
	if (syscall(SYS_capset, &h, d)) die("capset");
	uid_t r, e, s;
	getresuid(&r, &e, &s);
	if (r != uid || e != uid || s != uid) { fprintf(stderr, "vmmjail: identity check failed\n"); _exit(120); }
}

int main(int argc, char **argv) {
	const char *cgroup = NULL, *stage = "/mnt", *tfile = NULL, *pidfile = NULL;
	long uid = -1, gid = -1;
	int as_root = 0, keep_groups = 0, no_landlock = 0, no_tunfilter = 0, no_cgroup = 0, no_pidns = 0, i;
	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (!strcmp(a, "--")) { i++; break; }
		else if (!strcmp(a, "--plant-as-root")) { as_root = 1; continue; }
		else if (!strcmp(a, "--plant-keep-groups") || !strcmp(a, "--keep-groups")) { keep_groups = 1; continue; }
		else if (!strcmp(a, "--plant-no-landlock")) { no_landlock = 1; continue; }
		else if (!strcmp(a, "--plant-no-tunfilter")) { no_tunfilter = 1; continue; }
		else if (!strcmp(a, "--plant-no-cgroup")) { no_cgroup = 1; continue; }
		else if (!strcmp(a, "--plant-no-pidns")) { no_pidns = 1; continue; }
		if (!v) { fprintf(stderr, "vmmjail: %s needs a value\n", a); return 2; }
		i++;
		if (nbinds >= MAXN || nll >= MAXN) { fprintf(stderr, "vmmjail: too many\n"); return 2; }
		if (!strcmp(a, "--cgroup")) cgroup = v;
		else if (!strcmp(a, "--stage")) stage = v;
		else if (!strcmp(a, "--tfile")) tfile = v;
		else if (!strcmp(a, "--pidfile")) pidfile = v;
		else if (!strcmp(a, "--uid")) uid = atol(v);
		else if (!strcmp(a, "--gid")) gid = atol(v);
		else if (!strcmp(a, "--bind") || !strcmp(a, "--dev") || !strcmp(a, "--plant-extra-bind")) {
			char *s = strdup(v), *c1 = strchr(s, ':');
			if (!c1) { fprintf(stderr, "vmmjail: %s SRC:DST\n", a); return 2; }
			*c1++ = 0;
			char *c2 = strchr(c1, ':');
			int rw = 0;
			if (c2) { *c2++ = 0; rw = !strcmp(c2, "rw"); }
			binds[nbinds++] = (struct bind){ s, c1, rw || !strcmp(a, "--dev"), !strcmp(a, "--dev") };
		} else if (!strcmp(a, "--ll-rx"))
			ll[nll++] = (struct llrule){ v, LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR };
		else if (!strcmp(a, "--ll-ro"))
			ll[nll++] = (struct llrule){ v, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR };
		else if (!strcmp(a, "--ll-dev"))
			ll[nll++] = (struct llrule){ v, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV };
		else if (!strcmp(a, "--ll-sock"))
			ll[nll++] = (struct llrule){ v, LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_REMOVE_FILE |
							     LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_RESOLVE_UNIX };
		else { fprintf(stderr, "vmmjail: unknown option %s\n", a); return 2; }
	}
	if (i >= argc || uid < 0 || gid < 0) { fprintf(stderr, "vmmjail: usage: vmmjail OPTIONS --uid N --gid N -- PROGRAM ARGS\n"); return 2; }
	char **prog = argv + i;
	int tfd = -1;
	if (tfile && (tfd = open(tfile, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)) < 0) dief("open", tfile);

	if (cgroup && !no_cgroup) {
		char p[4096];
		snprintf(p, sizeof p, "%s/cgroup.procs", cgroup);
		int fd = open(p, O_WRONLY | O_CLOEXEC);
		if (fd < 0 || write(fd, "0", 1) != 1) dief("join cgroup", p);
		close(fd);
	}
	if (unshare(CLONE_NEWNS | (no_pidns ? 0 : CLONE_NEWPID))) die("unshare");
	pid_t pid = fork();
	if (pid < 0) die("fork");
	if (pid > 0) {
		if (pidfile) {
			FILE *f = fopen(pidfile, "w");
			if (f) { fprintf(f, "%d\n", pid); fclose(f); }
		}
		/* Stay out of the VMM's way: no signal is forwarded; the supervisor ends the run with cgroup.kill. */
		int st;
		while (waitpid(pid, &st, 0) < 0)
			if (errno != EINTR) die("waitpid");
		if (WIFEXITED(st)) return WEXITSTATUS(st);
		return 128 + WTERMSIG(st);
	}
	/* PID 1 of the VMM's namespace. */
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) die("make / private");
	if (mount("s16root", stage, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=1m")) dief("tmpfs", stage);
	for (int b = 0; b < nbinds; b++) do_bind(stage, &binds[b]);
	char old[4096];
	snprintf(old, sizeof old, "%s/.old", stage);
	if (mkdir(old, 0700)) dief("mkdir", old);
	if (syscall(SYS_pivot_root, stage, old)) die("pivot_root");
	if (chdir("/")) die("chdir");
	if (umount2("/.old", MNT_DETACH)) die("detach old root");
	if (rmdir("/.old")) die("rmdir old root");
	if (mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL)) die("remount / ro");
	if (!as_root) drop_identity((uid_t)uid, (gid_t)gid, keep_groups);
	/* After the credential change, which clears it. */
	if (prctl(PR_SET_PDEATHSIG, SIGKILL)) die("PR_SET_PDEATHSIG");
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("no_new_privs");
	if (!no_landlock) apply_landlock();
	if (!no_tunfilter) apply_tunfilter();
	if (tfd >= 0) {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		dprintf(tfd, "T_EXEC %lld%09ld\n", (long long)ts.tv_sec, ts.tv_nsec);
		close(tfd);
	}
	execv(prog[0], prog);
	dief("execv", prog[0]);
}
