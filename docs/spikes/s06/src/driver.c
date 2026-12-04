// S06 spike driver (bn-229s). Throwaway. Creates tasks in the ways plan §15 S06 lists and logs each
// one's real lineage to /out/truth.log, one line per record, appended in one write:
//   T test= run= role= pidfs= creator= pid= tid= ppid= cg= uid= euid= nsid= ...   a task exists
//   M test= run= role= ino= pidfs= tgid= via=                                     a marker write
//   R test= kind= ...                                                              an identity sample
// run is the fixture's statement (S06_RUN from the loader), never read from the sensor. pidfs is the
// task's own pidfs inode from pidfd_open + fstat, creator that of the thread that created it.
// A marker write is one byte written to a new file on the /mark tmpfs; the sensor reports the writer
// of each such write, and the analyzer joins on the file's inode.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <linux/nsfs.h>
#include <linux/sched.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

static const char *TEST = "?";
static long RUN = -1;
static unsigned long long CREATOR; // pidfs inode of the thread that created this task (0: the loader)
static char SELF[256];

static void out(const char *fmt, ...)
{
	char b[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(b, sizeof b - 1, fmt, ap);
	va_end(ap);
	b[n++] = '\n';
	int fd = open("/out/truth.log", O_WRONLY | O_APPEND);
	if (fd < 0 || write(fd, b, n) != n) {
		fprintf(stderr, "truth write failed: %s\n", strerror(errno));
		_exit(99);
	}
	close(fd);
}

static unsigned long long fd_ino(int fd)
{
	struct stat s;
	return fstat(fd, &s) ? 0 : s.st_ino;
}

static unsigned long long thread_pidfs(void)
{
	int fd = syscall(SYS_pidfd_open, gettid(), PIDFD_THREAD);
	if (fd < 0)
		return 0;
	unsigned long long i = fd_ino(fd);
	close(fd);
	return i;
}

static unsigned long long my_cg(void)
{
	char b[512], p[600];
	int fd = open("/proc/self/cgroup", O_RDONLY);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	if (n <= 3)
		return 0;
	b[n] = 0;
	char *nl = strchr(b, '\n');
	if (nl)
		*nl = 0;
	snprintf(p, sizeof p, "/sys/fs/cgroup%s", b + 3);
	struct stat s;
	return stat(p, &s) ? 0 : s.st_ino;
}

static unsigned long long ns_id(const char *ns)
{
	char p[64];
	snprintf(p, sizeof p, "/proc/thread-self/ns/%s", ns);
	int fd = open(p, O_RDONLY);
	if (fd < 0)
		return 0;
	uint64_t id = 0;
	if (ioctl(fd, NS_GET_ID, &id))
		id = 0;
	close(fd);
	return id;
}

static unsigned long long ns_ino(const char *ns)
{
	char p[64];
	struct stat s;
	snprintf(p, sizeof p, "/proc/thread-self/ns/%s", ns);
	return stat(p, &s) ? 0 : s.st_ino;
}

// One record for the calling thread.
static void task(const char *role)
{
	uid_t r, e, sv;
	getresuid(&r, &e, &sv);
	out("T test=%s run=%ld role=%s pidfs=%llu creator=%llu pid=%d tid=%d ppid=%d cg=%llu uid=%u euid=%u "
	    "pidns=%llu netns=%llu", TEST, RUN, role, thread_pidfs(), CREATOR, getpid(), gettid(), getppid(), my_cg(),
	    r, e, ns_id("pid"), ns_id("net"));
}

static unsigned long seq;
// One marker write from the calling thread.
static void mark(const char *role)
{
	char p[256];
	// pidfs inode, a sequence number and the clock: unique across exec, PID reuse and PID namespaces
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	snprintf(p, sizeof p, "/mark/%s.%llu.%lu.%lld.%ld", TEST, thread_pidfs(), seq++, (long long)ts.tv_sec, ts.tv_nsec);
	int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0666);
	if (fd < 0) {
		out("E test=%s run=%ld role=%s what=mark-open errno=%d", TEST, RUN, role, errno);
		return;
	}
	unsigned long long ino = fd_ino(fd);
	int w = write(fd, "x", 1);
	int we = errno;
	close(fd);
	out("M test=%s run=%ld role=%s ino=%llu pidfs=%llu tgid=%d tid=%d cg=%llu uid=%u euid=%u w=%d errno=%d via=write",
	    TEST, RUN, role, ino, thread_pidfs(), getpid(), gettid(), my_cg(), getuid(), geteuid(), w, w == 1 ? 0 : we);
}

// fork with the creator recorded: returns like fork()
static pid_t xfork(void)
{
	unsigned long long me = thread_pidfs();
	pid_t c = fork();
	if (c == 0)
		CREATOR = me;
	return c;
}

// The parent's record of a child it has not reaped yet (alive or a zombie): its pidfs inode.
static void parent_view(const char *role, pid_t c)
{
	int fd = syscall(SYS_pidfd_open, c, 0);
	out("P test=%s run=%ld role=%s child_pidfs=%llu creator=%llu child_pid=%d", TEST, RUN, role,
	    fd >= 0 ? fd_ino(fd) : 0ULL, thread_pidfs(), c);
	if (fd >= 0)
		close(fd);
}

static void reap_all(void)
{
	while (wait(NULL) > 0 || errno == EINTR)
		;
}

static void write_file(const char *p, const char *s)
{
	int fd = open(p, O_WRONLY);
	if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s))
		out("E test=%s run=%ld what=write-%s errno=%d", TEST, RUN, p, errno);
	if (fd >= 0)
		close(fd);
}

static void move_cg(const char *cg)
{
	char p[256];
	snprintf(p, sizeof p, "/sys/fs/cgroup/s06/%s/cgroup.procs", cg);
	write_file(p, "0");
}

/* ---- leaf: an exec'd child ---- */
static int t_leaf(int argc, char **argv)
{
	// driver leaf CREATOR ROLE
	CREATOR = strtoull(argv[2], NULL, 10);
	task(argv[3]);
	mark(argv[3]);
	return 0;
}

static void exec_leaf(const char *role)
{
	char c[32];
	snprintf(c, sizeof c, "%llu", CREATOR);
	execl(SELF, "driver", "leaf", c, role, (char *)NULL);
	_exit(127);
}

/* ---- storm: WIDTH workers each fork COUNT children; most exec, every tenth only exits ---- */
static int t_storm(int argc, char **argv)
{
	int width = atoi(argv[2]), count = atoi(argv[3]);
	task("root");
	mark("root");
	for (int w = 0; w < width; w++) {
		if (xfork() == 0) {
			task("worker");
			for (int i = 0; i < count; i++) {
				pid_t c = xfork();
				if (c == 0) {
					if (i % 10 == 9) {
						task("quick");
						_exit(0);
					}
					exec_leaf("leaf");
				}
				if (c < 0)
					out("E test=%s run=%ld what=fork errno=%d", TEST, RUN, errno);
				waitpid(c, NULL, 0);
			}
			_exit(0);
		}
	}
	reap_all();
	return 0;
}

/* ---- threads: 8 threads, each makes 2 threads and one forks a process ---- */
struct targ {
	unsigned long long creator;
	int depth, idx;
};
static void *thr(void *a)
{
	struct targ *t = a;
	unsigned long long me = thread_pidfs();
	char role[32];
	snprintf(role, sizeof role, "thread%d", t->depth);
	uid_t r, e, sv;
	getresuid(&r, &e, &sv);
	out("T test=%s run=%ld role=%s pidfs=%llu creator=%llu pid=%d tid=%d ppid=%d cg=%llu uid=%u euid=%u pidns=%llu netns=%llu",
	    TEST, RUN, role, me, t->creator, getpid(), gettid(), getppid(), my_cg(), r, e, ns_id("pid"), ns_id("net"));
	mark(role);
	if (t->depth == 1) {
		pthread_t s[2];
		struct targ a2[2];
		for (int i = 0; i < 2; i++) {
			a2[i] = (struct targ){me, 2, i};
			pthread_create(&s[i], NULL, thr, &a2[i]);
		}
		for (int i = 0; i < 2; i++)
			pthread_join(s[i], NULL);
		if (t->idx == 0) {
			pid_t c = fork();
			if (c == 0) {
				CREATOR = me;
				task("thread-child");
				mark("thread-child");
				_exit(0);
			}
			waitpid(c, NULL, 0);
		}
	}
	return NULL;
}
static int t_threads(int argc, char **argv)
{
	task("root");
	mark("root");
	unsigned long long me = thread_pidfs();
	pthread_t t[8];
	struct targ a[8];
	for (int i = 0; i < 8; i++) {
		a[i] = (struct targ){me, 1, i};
		pthread_create(&t[i], NULL, thr, &a[i]);
	}
	for (int i = 0; i < 8; i++)
		pthread_join(t[i], NULL);
	return 0;
}

/* ---- iouring: 16 IOSQE_ASYNC writes run by io-wq workers ---- */
static int t_iouring(int argc, char **argv)
{
	task("root");
	struct io_uring ring;
	if (io_uring_queue_init(32, &ring, 0)) {
		out("E test=%s run=%ld what=io_uring_queue_init errno=%d", TEST, RUN, errno);
		return 1;
	}
	int fds[16];
	for (int i = 0; i < 16; i++) {
		char p[256];
		snprintf(p, sizeof p, "/mark/%s.iou.%d.%d", TEST, getpid(), i);
		fds[i] = open(p, O_WRONLY | O_CREAT | O_EXCL, 0666);
		out("M test=%s run=%ld role=iou ino=%llu pidfs=%llu tgid=%d tid=%d cg=%llu uid=%u euid=%u w=1 errno=0 via=iou",
		    TEST, RUN, fd_ino(fds[i]), thread_pidfs(), getpid(), gettid(), my_cg(), getuid(), geteuid());
		struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
		io_uring_prep_write(sqe, fds[i], "y", 1, 0);
		sqe->flags |= IOSQE_ASYNC;
		sqe->user_data = i;
	}
	io_uring_submit(&ring);
	int bad = 0;
	for (int i = 0; i < 16; i++) {
		struct io_uring_cqe *cqe;
		if (io_uring_wait_cqe(&ring, &cqe) || cqe->res != 1)
			bad++;
		else
			io_uring_cqe_seen(&ring, cqe);
	}
	// the workers, as /proc lists them while the ring is open
	DIR *d = opendir("/proc/self/task");
	struct dirent *de;
	int nw = 0;
	while (d && (de = readdir(d))) {
		char p[300], comm[32] = {0};
		snprintf(p, sizeof p, "/proc/self/task/%s/comm", de->d_name);
		int fd = open(p, O_RDONLY);
		if (fd < 0)
			continue;
		ssize_t n = read(fd, comm, sizeof comm - 1);
		close(fd);
		if (n > 0 && !strncmp(comm, "iou-wrk-", 8)) {
			int tid = atoi(de->d_name);
			int pfd = syscall(SYS_pidfd_open, tid, PIDFD_THREAD);
			out("W test=%s run=%ld role=iouworker tid=%d tgid=%d pidfs=%llu pidfd_errno=%d", TEST, RUN, tid, getpid(),
			    pfd >= 0 ? fd_ino(pfd) : 0ULL, pfd >= 0 ? 0 : errno);
			if (pfd >= 0)
				close(pfd);
			nw++;
		}
	}
	if (d)
		closedir(d);
	out("I test=%s run=%ld what=iouring bad=%d workers_listed=%d", TEST, RUN, bad, nw);
	io_uring_queue_exit(&ring);
	return 0;
}

/* ---- intocg: clone3(CLONE_INTO_CGROUP) children, and plain forks for comparison ---- */
static int t_intocg(int argc, char **argv)
{
	task("root");
	char p[256];
	snprintf(p, sizeof p, "/sys/fs/cgroup/s06/%s", argv[2]);
	int cgfd = open(p, O_RDONLY | O_DIRECTORY);
	struct stat cs;
	fstat(cgfd, &cs);
	out("I test=%s run=%ld what=target cg=%llu own_cg=%llu", TEST, RUN, (unsigned long long)cs.st_ino, my_cg());
	unsigned long long me = thread_pidfs();
	for (int i = 0; i < 40; i++) {
		int into = i % 2 == 0;
		int pidfd = -1;
		struct clone_args ca = {.flags = CLONE_PIDFD | (into ? CLONE_INTO_CGROUP : 0),
					.pidfd = (uint64_t)(uintptr_t)&pidfd,
					.exit_signal = SIGCHLD,
					.cgroup = into ? (uint64_t)cgfd : 0};
		long c = syscall(SYS_clone3, &ca, sizeof ca);
		if (c == 0) {
			CREATOR = me;
			task(into ? "intocg" : "plainfork");
			mark(into ? "intocg" : "plainfork");
			_exit(0);
		}
		if (c < 0) {
			out("E test=%s run=%ld what=clone3 errno=%d", TEST, RUN, errno);
			continue;
		}
		out("P test=%s run=%ld role=%s child_pidfs=%llu creator=%llu child_pid=%ld", TEST, RUN,
		    into ? "intocg" : "plainfork", fd_ino(pidfd), me, c);
		close(pidfd);
		waitpid(c, NULL, 0);
	}
	return 0;
}

/* ---- inject: every task creation by this process must fail; no child may appear ---- */
static void *nothing(void *a) { return a; }
static int t_inject(int argc, char **argv)
{
	task("root");
	for (int i = 0; i < 5; i++) {
		errno = 0;
		pid_t c = fork();
		if (c == 0) {
			task("SHOULD-NOT-EXIST");
			mark("SHOULD-NOT-EXIST");
			_exit(0);
		}
		out("A test=%s run=%ld what=fork ret=%d errno=%d", TEST, RUN, c, c < 0 ? errno : 0);
		if (c > 0)
			waitpid(c, NULL, 0);
	}
	for (int i = 0; i < 3; i++) {
		pthread_t t;
		int r = pthread_create(&t, NULL, nothing, NULL);
		out("A test=%s run=%ld what=thread ret=%d errno=%d", TEST, RUN, r == 0 ? 0 : -1, r);
		if (r == 0)
			pthread_join(t, NULL);
	}
	for (int i = 0; i < 2; i++) {
		struct clone_args ca = {.exit_signal = SIGCHLD};
		long c = syscall(SYS_clone3, &ca, sizeof ca);
		if (c == 0) {
			task("SHOULD-NOT-EXIST");
			_exit(0);
		}
		out("A test=%s run=%ld what=clone3 ret=%ld errno=%d", TEST, RUN, c, c < 0 ? errno : 0);
		if (c > 0)
			waitpid(c, NULL, 0);
	}
	errno = 0;
	int w = waitpid(-1, NULL, WNOHANG);
	out("I test=%s run=%ld what=children-after ret=%d errno=%d", TEST, RUN, w, errno);
	mark("root");
	return 0;
}

/* ---- nonleader: a second thread execs; it takes over the thread group ---- */
static void *nl_thread(void *a)
{
	unsigned long long creator = *(unsigned long long *)a;
	unsigned long long me = thread_pidfs();
	out("T test=%s run=%ld role=nl-thread pidfs=%llu creator=%llu pid=%d tid=%d ppid=%d cg=%llu uid=%u euid=%u pidns=0 netns=0",
	    TEST, RUN, me, creator, getpid(), gettid(), getppid(), my_cg(), getuid(), geteuid());
	mark("nl-thread");
	char m[32], t[32];
	snprintf(m, sizeof m, "%llu", me);
	snprintf(t, sizeof t, "%d", gettid());
	execl(SELF, "driver", "nlafter", m, t, (char *)NULL);
	out("E test=%s run=%ld what=nonleader-exec errno=%d", TEST, RUN, errno);
	return NULL;
}
static int t_nonleader(int argc, char **argv)
{
	task("root");
	mark("root");
	unsigned long long me = thread_pidfs();
	pthread_t t;
	pthread_create(&t, NULL, nl_thread, &me);
	pause(); // the exec in the thread replaces this image
	return 1;
}
static int t_nlafter(int argc, char **argv)
{
	// the exec'd image in the former non-leader thread
	out("X test=%s run=%ld role=nl-after pidfs_now=%llu pidfs_was=%s tid_was=%s pid=%d tid=%d", TEST, RUN,
	    thread_pidfs(), argv[2], argv[3], getpid(), gettid());
	mark("nl-after");
	pid_t c = xfork();
	if (c == 0) {
		task("nl-child");
		mark("nl-child");
		_exit(0);
	}
	waitpid(c, NULL, 0);
	return 0;
}

/* ---- reparent: double fork, the middle exits; to a subreaper, then to init ---- */
static void reparent_once(const char *tag, pid_t want_reaper)
{
	int p[2];
	if (pipe(p))
		return;
	pid_t mid = xfork();
	if (mid == 0) {
		task("middle");
		pid_t g = xfork();
		if (g == 0) {
			close(p[0]);
			pid_t old = getppid();
			for (int i = 0; i < 500 && getppid() == old; i++)
				usleep(2000);
			char role[48];
			snprintf(role, sizeof role, "orphan-%s", tag);
			task(role);
			out("I test=%s run=%ld what=reparented tag=%s ppid=%d want=%d", TEST, RUN, tag, getppid(), want_reaper);
			mark(role);
			pid_t gg = xfork();
			if (gg == 0) {
				snprintf(role, sizeof role, "orphan-child-%s", tag);
				task(role);
				mark(role);
				_exit(0);
			}
			waitpid(gg, NULL, 0);
			close(p[1]);
			_exit(0);
		}
		_exit(0);
	}
	close(p[1]);
	waitpid(mid, NULL, 0);
	char ch;
	while (read(p[0], &ch, 1) > 0)
		;
	close(p[0]);
	usleep(50000);
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
}
static int t_reparent(int argc, char **argv)
{
	task("root");
	prctl(PR_SET_CHILD_SUBREAPER, 1);
	reparent_once("subreaper", getpid());
	prctl(PR_SET_CHILD_SUBREAPER, 0);
	reparent_once("init", 1);
	return 0;
}

/* ---- creds: setuid to 1000 in a child, a set-user-ID exec back to root, a per-thread change ---- */
static void *cred_thread(void *a)
{
	unsigned long long creator = *(unsigned long long *)a;
	// raw syscall: changes this thread's credentials only
	long r = syscall(SYS_setresuid, 1000, 1000, 1000);
	out("T test=%s run=%ld role=cred-thread pidfs=%llu creator=%llu pid=%d tid=%d ppid=%d cg=%llu uid=%u euid=%u pidns=0 netns=0",
	    TEST, RUN, thread_pidfs(), creator, getpid(), gettid(), getppid(), my_cg(), (unsigned)syscall(SYS_getuid),
	    (unsigned)syscall(SYS_geteuid));
	out("I test=%s run=%ld what=thread-setresuid ret=%ld", TEST, RUN, r);
	mark("cred-thread");
	return NULL;
}
static int t_creds(int argc, char **argv)
{
	task("root");
	pid_t c = xfork();
	if (c == 0) {
		if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))
			out("E test=%s run=%ld what=setresuid errno=%d", TEST, RUN, errno);
		task("uid1000");
		mark("uid1000");
		char cr[32];
		snprintf(cr, sizeof cr, "%llu", CREATOR);
		execl("/tmp/sdriver", "driver", "suidleaf", cr, (char *)NULL);
		out("E test=%s run=%ld what=exec-suid errno=%d", TEST, RUN, errno);
		_exit(1);
	}
	waitpid(c, NULL, 0);
	unsigned long long me = thread_pidfs();
	pthread_t t;
	pthread_create(&t, NULL, cred_thread, &me);
	pthread_join(t, NULL);
	mark("root");
	return 0;
}
static int t_suidleaf(int argc, char **argv)
{
	CREATOR = strtoull(argv[2], NULL, 10);
	out("X test=%s run=%ld role=suid-after pidfs_now=%llu uid=%u euid=%u", TEST, RUN, thread_pidfs(), getuid(), geteuid());
	mark("suid-after");
	return 0;
}

/* ---- pidns: three nested PID namespaces, a process inside each, and a child of the innermost ---- */
static int pidns_level(int depth)
{
	char role[32];
	snprintf(role, sizeof role, depth ? "pidns%d" : "root", depth);
	task(role);
	mark(role);
	if (depth == 3) {
		pid_t c = xfork();
		if (c == 0) {
			task("pidns3-child");
			mark("pidns3-child");
			_exit(0);
		}
		waitpid(c, NULL, 0);
		return 0;
	}
	unsigned long long me = thread_pidfs();
	struct clone_args ca = {.flags = CLONE_NEWPID, .exit_signal = SIGCHLD};
	long c = syscall(SYS_clone3, &ca, sizeof ca);
	if (c == 0) {
		CREATOR = me;
		_exit(pidns_level(depth + 1));
	}
	if (c < 0)
		out("E test=%s run=%ld what=clone-newpid errno=%d", TEST, RUN, errno);
	else
		waitpid(c, NULL, 0);
	return 0;
}
static int t_pidns(int argc, char **argv)
{
	return pidns_level(0);
}

/* ---- cgmove: leave the run's cgroup for the control's, fork there, come back; a cgroup removed and
 * made again under the same name ---- */
static int t_cgmove(int argc, char **argv)
{
	task("root");
	mark("in-run-cg");
	move_cg("ctl");
	task("moved-to-ctl");
	mark("in-ctl-cg");
	pid_t c = xfork();
	if (c == 0) {
		task("child-in-ctl");
		mark("child-in-ctl");
		_exit(0);
	}
	waitpid(c, NULL, 0);
	move_cg(argv[2]);
	mark("back-in-run-cg");
	for (int i = 0; i < 3; i++) {
		mkdir("/sys/fs/cgroup/s06/tmpcg", 0755);
		struct stat s;
		stat("/sys/fs/cgroup/s06/tmpcg", &s);
		out("R test=%s kind=cgroup name=tmpcg id=%llu", TEST, (unsigned long long)s.st_ino);
		move_cg("tmpcg");
		mark("in-tmpcg");
		move_cg(argv[2]);
		if (rmdir("/sys/fs/cgroup/s06/tmpcg"))
			out("E test=%s run=%ld what=rmdir errno=%d", TEST, RUN, errno);
	}
	return 0;
}
// the control: marks from the control cgroup while the run passes through it
static int t_cgctl(int argc, char **argv)
{
	task("root");
	for (int i = 0; i < 100; i++) {
		mark("ctl");
		usleep(2000);
	}
	return 0;
}

/* ---- nstrans: unshare and setns back; a user namespace in a child ---- */
static int t_nstrans(int argc, char **argv)
{
	task("root");
	mark("before");
	if (unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWCGROUP))
		out("E test=%s run=%ld what=unshare errno=%d", TEST, RUN, errno);
	task("after-unshare");
	mark("after-unshare");
	pid_t c = xfork();
	if (c == 0) {
		task("child-in-new-ns");
		mark("child-in-new-ns");
		if (unshare(CLONE_NEWUSER))
			out("E test=%s run=%ld what=unshare-user errno=%d", TEST, RUN, errno);
		write_file("/proc/self/setgroups", "deny");
		write_file("/proc/self/uid_map", "0 0 1");
		write_file("/proc/self/gid_map", "0 0 1");
		task("in-userns");
		mark("in-userns");
		_exit(0);
	}
	waitpid(c, NULL, 0);
	const char *ns[] = {"net", "uts", "ipc", "cgroup", "mnt"};
	for (int i = 0; i < 5; i++) {
		char p[64];
		snprintf(p, sizeof p, "/proc/1/ns/%s", ns[i]);
		int fd = open(p, O_RDONLY);
		if (fd < 0 || setns(fd, 0))
			out("E test=%s run=%ld what=setns-%s errno=%d", TEST, RUN, ns[i], errno);
		if (fd >= 0)
			close(fd);
	}
	task("after-setns");
	mark("after-setns");
	return 0;
}

/* ---- short: children that exit at once; the parent records them through CLONE_PIDFD ---- */
static int t_short(int argc, char **argv)
{
	int n = atoi(argv[2]);
	task("root");
	unsigned long long me = thread_pidfs();
	for (int i = 0; i < n; i++) {
		int pidfd = -1;
		struct clone_args ca = {.flags = CLONE_PIDFD, .pidfd = (uint64_t)(uintptr_t)&pidfd, .exit_signal = SIGCHLD};
		if (i % 4 == 3)
			ca.flags |= CLONE_VFORK | CLONE_VM;
		long c;
		if (ca.flags & CLONE_VM) {
			// vfork-like: the child shares memory until it exits, so give it nothing to do but exit
			c = syscall(SYS_clone3, &ca, sizeof ca);
			if (c == 0)
				syscall(SYS_exit, 0);
		} else {
			c = syscall(SYS_clone3, &ca, sizeof ca);
			if (c == 0)
				_exit(0);
		}
		if (c < 0) {
			out("E test=%s run=%ld what=clone3 errno=%d", TEST, RUN, errno);
			continue;
		}
		out("P test=%s run=%ld role=%s child_pidfs=%llu creator=%llu child_pid=%ld", TEST, RUN,
		    (ca.flags & CLONE_VM) ? "short-vfork" : "short", fd_ino(pidfd), me, c);
		close(pidfd);
		waitpid(c, NULL, 0);
	}
	return 0;
}

/* ---- churn: short children that each record themselves and write a marker (PID reuse) ---- */
static int t_churn(int argc, char **argv)
{
	int n = atoi(argv[2]);
	task("root");
	for (int i = 0; i < n; i++) {
		pid_t c = xfork();
		if (c == 0) {
			task("churn");
			mark("churn");
			_exit(0);
		}
		if (c > 0)
			waitpid(c, NULL, 0);
		else
			out("E test=%s run=%ld what=fork errno=%d", TEST, RUN, errno);
	}
	return 0;
}

/* ---- idreuse: cgroup IDs and namespace IDs across create/destroy ---- */
static int t_idreuse(int argc, char **argv)
{
	int n = atoi(argv[2]);
	task("root");
	for (int i = 0; i < n; i++) {
		if (mkdir("/sys/fs/cgroup/s06/reuse", 0755)) {
			out("E test=%s run=%ld what=mkdir errno=%d", TEST, RUN, errno);
			break;
		}
		struct stat s;
		stat("/sys/fs/cgroup/s06/reuse", &s);
		out("R test=%s kind=cgroup id=%llu", TEST, (unsigned long long)s.st_ino);
		rmdir("/sys/fs/cgroup/s06/reuse");
	}
	for (int i = 0; i < n; i++) {
		int p[2];
		if (pipe(p))
			break;
		pid_t c = xfork();
		if (c == 0) {
			close(p[0]);
			if (unshare(CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET))
				_exit(1);
			char b[256];
			int k = snprintf(b, sizeof b, "%llu %llu %llu %llu %llu %llu", ns_ino("uts"), ns_id("uts"), ns_ino("ipc"),
					 ns_id("ipc"), ns_ino("net"), ns_id("net"));
			if (write(p[1], b, k) != k)
				_exit(1);
			_exit(0);
		}
		close(p[1]);
		char b[256] = {0};
		ssize_t k = read(p[0], b, sizeof b - 1);
		close(p[0]);
		parent_view("ns-child", c);
		waitpid(c, NULL, 0);
		unsigned long long v[6] = {0};
		if (k > 0 && sscanf(b, "%llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6) {
			out("R test=%s kind=uts ino=%llu id=%llu", TEST, v[0], v[1]);
			out("R test=%s kind=ipc ino=%llu id=%llu", TEST, v[2], v[3]);
			out("R test=%s kind=net ino=%llu id=%llu", TEST, v[4], v[5]);
		}
		// a PID namespace too: its first process reports
		struct clone_args ca = {.flags = CLONE_NEWPID, .exit_signal = SIGCHLD};
		long pc = syscall(SYS_clone3, &ca, sizeof ca);
		if (pc == 0) {
			out("R test=%s kind=pid ino=%llu id=%llu", TEST, ns_ino("pid"), ns_id("pid"));
			_exit(0);
		}
		if (pc > 0) {
			parent_view("pidns-child", pc);
			waitpid(pc, NULL, 0);
		}
	}
	return 0;
}

/* ---- live: N children alive at once ---- */
static int t_live(int argc, char **argv)
{
	int n = atoi(argv[2]);
	task("root");
	int p[2];
	if (pipe(p))
		return 1;
	int made = 0;
	for (int i = 0; i < n; i++) {
		pid_t c = xfork();
		if (c == 0) {
			close(p[1]);
			task("live");
			char ch;
			while (read(p[0], &ch, 1) > 0)
				;
			_exit(0);
		}
		if (c < 0) {
			out("E test=%s run=%ld what=fork errno=%d made=%d", TEST, RUN, errno, made);
			break;
		}
		made++;
	}
	close(p[0]);
	out("I test=%s run=%ld what=live made=%d", TEST, RUN, made);
	sleep(3); // the loader samples the live-lineage count meanwhile
	close(p[1]);
	reap_all();
	return 0;
}

/* ---- capfill: N children alive at once against a small live-lineage map ---- */
static int t_capfill(int argc, char **argv)
{
	int n = atoi(argv[2]);
	task("root");
	int p[2];
	if (pipe(p))
		return 1;
	for (int i = 0; i < n; i++) {
		pid_t c = xfork();
		if (c == 0) {
			close(p[1]);
			task("cap");
			mark("cap");
			char ch;
			while (read(p[0], &ch, 1) > 0)
				;
			_exit(0);
		}
		out("A test=%s run=%ld what=fork i=%d ret=%d errno=%d", TEST, RUN, i, c, c < 0 ? errno : 0);
	}
	close(p[0]);
	sleep(1);
	close(p[1]);
	reap_all();
	return 0;
}

/* ---- rate: P processes write one byte at a time to their own marker file for S seconds ---- */
static int t_rate(int argc, char **argv)
{
	int np = atoi(argv[2]), secs = atoi(argv[3]);
	task("root");
	for (int i = 0; i < np; i++) {
		if (xfork() == 0) {
			char path[256];
			task("rate");
			snprintf(path, sizeof path, "/mark/%s.rate.%d", TEST, getpid());
			int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0666);
			struct timespec a, b;
			clock_gettime(CLOCK_MONOTONIC, &a);
			unsigned long long n = 0;
			do {
				for (int j = 0; j < 1000; j++)
					if (pwrite(fd, "z", 1, 0) == 1)
						n++;
				clock_gettime(CLOCK_MONOTONIC, &b);
			} while (b.tv_sec - a.tv_sec < secs);
			long long ns = (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec);
			out("C test=%s run=%ld role=rate ino=%llu pidfs=%llu writes=%llu ns=%lld", TEST, RUN, fd_ino(fd),
			    thread_pidfs(), n, ns);
			_exit(0);
		}
	}
	reap_all();
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 2)
		return 2;
	TEST = getenv("S06_TEST") ? getenv("S06_TEST") : "?";
	RUN = getenv("S06_RUN") ? atol(getenv("S06_RUN")) : -1;
	ssize_t n = readlink("/proc/self/exe", SELF, sizeof SELF - 1);
	if (n > 0)
		SELF[n] = 0;
	if (!strcmp(SELF, "/tmp/sdriver"))
		strcpy(SELF, "/usr/bin/driver");
	const char *t = argv[1];
#define T(name, fn) if (!strcmp(t, name)) return fn(argc, argv);
	T("leaf", t_leaf) T("storm", t_storm) T("threads", t_threads) T("iouring", t_iouring) T("intocg", t_intocg)
	T("inject", t_inject) T("nonleader", t_nonleader) T("nlafter", t_nlafter) T("reparent", t_reparent)
	T("creds", t_creds) T("suidleaf", t_suidleaf) T("pidns", t_pidns) T("cgmove", t_cgmove) T("cgctl", t_cgctl)
	T("nstrans", t_nstrans) T("short", t_short) T("churn", t_churn) T("idreuse", t_idreuse) T("live", t_live)
	T("capfill", t_capfill) T("rate", t_rate)
	return 2;
}
