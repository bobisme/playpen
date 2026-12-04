// S08 spike workload (bn-253y). Throwaway. `work STEPS`, STEPS a comma list run in order:
//   w:NAME:N:US   N one-byte writes to /mark/NAME, US microseconds apart (the effects the sensor reports)
//   f:N           N children one after another; each writes /mark/ok once and exits
//   h:N:MS        N children alive at once for MS ms; each writes /mark/ok once
//   s:W:N         a fork/exec storm: W workers, each N children; nine in ten exec `work w:ok:1:0`
//   x:CG:MS:US    a child that moves itself to cgroup CG of this test and writes /mark/ok every US
//                 microseconds for MS ms; the step does not wait for it (it outlives the group root)
//   p:MS          sleep
// Ground truth, appended to $S08_TRUTH, one write(2) per line, independent of the sensor and collector:
//   T  a task of this workload began: its pidfs inode (pidfd_open + fstat), its creator's, its PID
//   W  a marker write is about to be made: writer's pidfs inode, file inode, time (CLOCK_MONOTONIC ns)
//   M  the task moved itself to another cgroup
//   E  a step failed
// test= and label= come from S08_TEST and S08_LABEL, which the harness sets: the harness's statement of
// which run this group is.
#include "util.h"
#include <sys/wait.h>

static int truth = -1;
static const char *test = "?", *label = "?";
static uint64_t self_pidfs, parent_pidfs;

#include <stdarg.h>
static void tline(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void tline(const char *fmt, ...)
{
	char b[512], body[384];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(body, sizeof body, fmt, ap);
	va_end(ap);
	// body starts with the record letter; put it first, then test and label
	int n = snprintf(b, sizeof b, "%c test=%s label=%s%s\n", body[0], test, label, body + 1);
	if (truth >= 0 && write(truth, b, n) != n)
		_exit(90);
}

static void begin_task(void)
{
	parent_pidfs = self_pidfs;
	self_pidfs = pidfs_of(getpid());
	tline("T pidfs=%llu ppidfs=%llu pid=%d t=%llu", (unsigned long long)self_pidfs,
	      (unsigned long long)parent_pidfs, getpid(), (unsigned long long)now_ns());
}

struct mf {
	char name[16];
	int fd;
	uint64_t ino;
} mfs[8];

static int mark(const char *name)
{
	struct mf *m = NULL;
	for (int i = 0; i < 8; i++)
		if (mfs[i].fd > 0 && !strcmp(mfs[i].name, name)) {
			m = &mfs[i];
			break;
		}
	if (!m) {
		for (int i = 0; i < 8; i++)
			if (mfs[i].fd <= 0) {
				m = &mfs[i];
				break;
			}
		if (!m)
			return -1;
		char p[64];
		snprintf(p, sizeof p, "/mark/%s", name);
		m->fd = open(p, O_WRONLY | O_CLOEXEC);
		struct stat s;
		if (m->fd < 0 || fstat(m->fd, &s)) {
			tline("E pidfs=%llu msg=open-%s-%d", (unsigned long long)self_pidfs, name, errno);
			m->fd = 0;
			return -1;
		}
		snprintf(m->name, sizeof m->name, "%s", name);
		m->ino = s.st_ino;
	}
	tline("W pidfs=%llu ino=%llu name=%s t=%llu", (unsigned long long)self_pidfs, (unsigned long long)m->ino, name,
	      (unsigned long long)now_ns());
	if (pwrite(m->fd, "x", 1, 0) != 1) {
		tline("E pidfs=%llu msg=write-%s-%d", (unsigned long long)self_pidfs, name, errno);
		return -1;
	}
	return 0;
}

static void child_reset(void)
{
	for (int i = 0; i < 8; i++)
		if (mfs[i].fd > 0) {
			close(mfs[i].fd);
			mfs[i].fd = 0;
		}
	begin_task();
}

static int waitall(void)
{
	int st, bad = 0;
	while (wait(&st) > 0)
		if (!WIFEXITED(st) || WEXITSTATUS(st))
			bad = 1;
	return bad;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	if (getenv("S08_TRUTH"))
		truth = open(getenv("S08_TRUTH"), O_WRONLY | O_APPEND | O_CLOEXEC);
	if (getenv("S08_TEST"))
		test = getenv("S08_TEST");
	if (getenv("S08_LABEL"))
		label = getenv("S08_LABEL");
	self_pidfs = getenv("S08_PPIDFS") ? strtoull(getenv("S08_PPIDFS"), NULL, 10) : 0;
	begin_task();
	char *steps = strdup(argv[1]), *save = NULL;
	int rc = 0;
	for (char *s = strtok_r(steps, ",", &save); s; s = strtok_r(NULL, ",", &save)) {
		char a[32] = "";
		long n = 0, m = 0;
		if (s[0] == 'w' && sscanf(s, "w:%31[^:]:%ld:%ld", a, &n, &m) == 3) {
			for (long i = 0; i < n; i++) {
				if (mark(a))
					rc = 1;
				if (m)
					usleep(m);
			}
		} else if (s[0] == 'f' && sscanf(s, "f:%ld", &n) == 1) {
			for (long i = 0; i < n; i++) {
				pid_t c = fork();
				if (c == 0) {
					child_reset();
					_exit(mark("ok") ? 1 : 0);
				}
				int st;
				if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st))
					rc = 1;
			}
		} else if (s[0] == 'h' && sscanf(s, "h:%ld:%ld", &n, &m) == 2) {
			for (long i = 0; i < n; i++) {
				pid_t c = fork();
				if (c == 0) {
					child_reset();
					int r = mark("ok");
					usleep(m * 1000);
					_exit(r ? 1 : 0);
				}
				if (c < 0)
					rc = 1;
			}
			rc |= waitall();
		} else if (s[0] == 's' && sscanf(s, "s:%ld:%ld", &n, &m) == 2) {
			for (long w = 0; w < n; w++) {
				if (fork() == 0) {
					child_reset();
					for (long i = 0; i < m; i++) {
						pid_t c = fork();
						if (c == 0) {
							if (i % 10 == 9)
								_exit(0); // exits at once: logs nothing, as in S06's storm
							char pp[32];
							snprintf(pp, sizeof pp, "%llu", (unsigned long long)self_pidfs);
							setenv("S08_PPIDFS", pp, 1);
							execl("/usr/bin/work", "work", "w:ok:1:0", (char *)NULL);
							_exit(127);
						}
					}
					_exit(waitall());
				}
			}
			rc |= waitall();
		} else if (s[0] == 'x' && sscanf(s, "x:%31[^:]:%ld:%ld", a, &n, &m) == 3) {
			pid_t c = fork();
			if (c == 0) {
				child_reset();
				char p[160], me[32];
				snprintf(p, sizeof p, CGROOT "/%s/%s/cgroup.procs", test, a);
				snprintf(me, sizeof me, "%d", getpid());
				if (write_str(p, me)) {
					tline("E pidfs=%llu msg=move-%d", (unsigned long long)self_pidfs, errno);
					_exit(1);
				}
				tline("M pidfs=%llu cg=%s t=%llu", (unsigned long long)self_pidfs, a, (unsigned long long)now_ns());
				uint64_t end = now_ns() + (uint64_t)n * 1000000ull;
				int r = 0;
				while (now_ns() < end) {
					r |= mark("ok");
					usleep(m);
				}
				_exit(r);
			}
			if (c < 0)
				rc = 1;
		} else if (s[0] == 'p' && sscanf(s, "p:%ld", &n) == 1) {
			usleep(n * 1000);
		} else {
			tline("E pidfs=%llu msg=bad-step-%s", (unsigned long long)self_pidfs, s);
			return 2;
		}
	}
	return rc;
}
