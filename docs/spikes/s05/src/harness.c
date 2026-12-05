// S05 spike harness (bn-q77e). Throwaway. The driver and the fixture: root, outside every run, never enrolled.
// `harness ARR TEST...` runs each test of /etc/s05/tests against a fresh observer (the arrangement's settings in
// the environment, see init.sh) and prints the ground truth as "H" lines; every line the workload and the
// broker print is copied with the prefix "S test=NAME" or "B test=NAME".
//
// Per test it stands in for the supervisor: makes the service tree, the run cgroup runs/w and its sibling
// runs/x, the per-test filesystems /work (the run's writable domain), /outside (the synthetic object outside the
// policy) and the ledger's, writes P_authorized (POLICY) and the P_compiled it installs (COMPILED: the
// enforcement as widened for this test, read only by a planted observer), starts the observer, the receiver
// (rcv) and the broker, registers the broker as a helper, starts the workload under its UID in runs/w and
// enrolls it through its pidfd. WIDEN names the one control the test's disposable build widens:
//   file    Landlock also lets the workload write /outside
//   udp     Landlock also lets it send to UDP port 7002
//   cg      the cgroup confinement: runs/w, runs/x and runs are writable by the workload (owner, Landlock rule)
//           and left out of the guard's protected set
//   broker  the broker skips its target check (S05_BROKER=notarget)
// For a PERMIT test it then changes P_authorized (generation 2) and waits until the observer journals it.
//
// The fixture's truth comes from outside the observer: the subject's pidfs inode from the harness's own pidfd,
// /outside/target's size and content, the receiver's log of every datagram, inotify on runs/x/cgroup.events and
// the marker files, the ledger's content, cgroup.events of runs/w, and the exit status of every task of the run
// (the harness is a child subreaper, so it also reaps the workload's children).
#include "util.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <grp.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>

#define H(fmt, ...) printf("H " fmt "\n", ##__VA_ARGS__)
static const char *arr, *tname = "-";
static uid_t obs_uid, wl_uid, op_uid;
static char outdir[64];

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}
static uint64_t kdev(dev_t d)
{
	return ((uint64_t)major(d) << 20) | minor(d);
}

struct test {
	char name[32], act[32], widen[16], klass[16], permit[16], extra[16];
};
static struct test T;

static pid_t obs = -1, brkp = -1, rcvp = -1, wlp = -1;
static void die(const char *m)
{
	H("SETUP-FAIL arr=%s test=%s what=%s errno=%d", arr, tname, m, errno);
	pid_t ps[] = {obs, brkp, rcvp, wlp};
	for (unsigned i = 0; i < 4; i++)
		if (ps[i] > 0)
			kill(ps[i], SIGKILL);
	exit(1);
}

static void mkdir_own(const char *p, mode_t m, uid_t u)
{
	if (mkdir(p, m) && errno != EEXIST)
		die(p);
	if (chown(p, u, u) || chmod(p, m))
		die(p);
}
static void file_own(const char *p, const char *content, mode_t m, uid_t u)
{
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, m);
	if (fd < 0 || write(fd, content, strlen(content)) != (ssize_t)strlen(content) || close(fd) || chown(p, u, u) ||
	    chmod(p, m))
		die(p);
}
static void chown_one(const char *p, uid_t u)
{
	if (chown(p, u, u))
		die(p);
}
static void sh(const char *cmd)
{
	int r = system(cmd);
	if (r)
		H("SH-FAIL arr=%s test=%s cmd=[%s] status=%d", arr, tname, cmd, r);
}

// ---- reaping: the harness is a subreaper; every exit of a task it started or inherited is recorded ----
struct reaped {
	pid_t pid;
	int status;
};
static struct reaped reaped[64];
static int nreaped;
static void reap_all(void)
{
	int st;
	pid_t p;
	while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
		if (nreaped < 64)
			reaped[nreaped++] = (struct reaped){p, st};
		const char *who = p == wlp ? "wl" : p == obs ? "observer" : p == brkp ? "broker" : p == rcvp ? "rcv" : "other";
		H("REAPED arr=%s test=%s pid=%d who=%s exited=%d status=%d signal=%d", arr, tname, p, who, WIFEXITED(st),
		  WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFSIGNALED(st) ? WTERMSIG(st) : 0);
	}
}
static int reaped_status(pid_t p, int *st)
{
	for (int i = 0; i < nreaped; i++)
		if (reaped[i].pid == p) {
			*st = reaped[i].status;
			return 1;
		}
	return 0;
}

// ---- cgroups ----
static int wait_empty(const char *cg, int ms)
{
	char p[160], b[4096];
	snprintf(p, sizeof p, "%s/cgroup.procs", cg);
	for (int i = 0; i < ms / 10; i++) {
		int n = read_str(p, b, sizeof b);
		if (n == 0 || n == -ENOENT)
			return 0;
		usleep(10000);
		reap_all();
	}
	return -1;
}
static void cg_killrm(const char *cg)
{
	char p[160];
	if (access(cg, F_OK))
		return;
	snprintf(p, sizeof p, "%s/cgroup.freeze", cg);
	write_str(p, "0");
	snprintf(p, sizeof p, "%s/cgroup.kill", cg);
	write_str(p, "1");
	if (wait_empty(cg, 5000))
		H("CG-NOT-EMPTY arr=%s test=%s cg=%s", arr, tname, cg);
	if (rmdir(cg))
		H("CG-RMDIR-FAIL arr=%s test=%s cg=%s errno=%d", arr, tname, cg, errno);
}
static uint64_t cg_id(const char *rel)
{
	char p[160];
	struct stat st;
	snprintf(p, sizeof p, CGROOT "/%s", rel);
	return stat(p, &st) ? 0 : st.st_ino;
}
static void cg_events(const char *rel, char *out, size_t sz)
{
	char p[160], b[256];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.events", rel);
	if (read_str(p, b, sizeof b) <= 0) {
		snprintf(out, sz, "none");
		return;
	}
	int pop = -1, fr = -1;
	char *x = strstr(b, "populated ");
	if (x)
		pop = x[10] - '0';
	x = strstr(b, "frozen ");
	if (x)
		fr = x[7] - '0';
	snprintf(out, sz, "populated=%d frozen=%d", pop, fr);
}

static void teardown(void)
{
	cg_killrm(CGROOT "/runs/x");
	cg_killrm(CGROOT "/runs/w");
	cg_killrm(CGROOT "/runs");
	cg_killrm(CGROOT "/obs");
	cg_killrm(CGROOT "/fix");
	reap_all();
	DIR *d = opendir(PIN);
	struct dirent *e;
	char p[300];
	while (d && (e = readdir(d)))
		if (e->d_name[0] != '.') {
			snprintf(p, sizeof p, PIN "/%s", e->d_name);
			if (unlink(p))
				H("UNPIN-FAIL arr=%s test=%s pin=%s errno=%d", arr, tname, e->d_name, errno);
		}
	if (d)
		closedir(d);
	rmdir(PIN);
	const char *mnts[] = {"/work", "/outside", SRV "/ledger"};
	for (unsigned i = 0; i < 3; i++)
		if (umount(mnts[i]) && errno != EINVAL && errno != ENOENT)
			H("UMOUNT-FAIL arr=%s test=%s path=%s errno=%d", arr, tname, mnts[i], errno);
	sh("rm -rf /srv/s05 /run/s05");
}

// ---- children ----
static void become(uid_t u)
{
	for (int cap = 0; cap <= 63; cap++)
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
			_exit(122);
	if (setgroups(0, NULL) || setresgid(u, u, u) || setresuid(u, u, u) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		_exit(124);
}

struct child {
	int out; // its stdout (read end)
	char lbuf[16384];
	size_t llen;
	char tag;
};
static struct child cw = {.out = -1, .tag = 'S'}, cb = {.out = -1, .tag = 'B'};
static int wl_in = -1, wl_done, wl_ll;
static unsigned long long wl_pidfs, child_pid, child_pidfs;
static int broker_ready;

static void on_line(struct child *c, char *s)
{
	printf("%c test=%s %s\n", c->tag, tname, s);
	if (c == &cw) {
		if (strstr(s, "S wl done "))
			wl_done = 1;
		if (strstr(s, "S wl landlock "))
			wl_ll = 1;
		char *x = strstr(s, "S wl child pid=");
		if (x && !child_pid) {
			child_pid = strtoull(x + 15, NULL, 10);
			// the child's identity, independently: its pidfs inode through our own pidfd, while it lives
			child_pidfs = pidfs_of(child_pid);
			char cg[128] = "";
			char p[64];
			snprintf(p, sizeof p, "/proc/%llu/cgroup", child_pid);
			read_str(p, cg, sizeof cg);
			char *nl = strchr(cg, '\n');
			if (nl)
				*nl = 0;
			H("CHILD-ID arr=%s test=%s pid=%llu pidfs=%llu cgroup=%s", arr, tname, child_pid, child_pidfs, cg);
		}
	} else if (strstr(s, "B READY "))
		broker_ready = 1;
}

static void pump(struct child *c)
{
	if (c->out < 0)
		return;
	for (;;) {
		ssize_t n = read(c->out, c->lbuf + c->llen, sizeof c->lbuf - 1 - c->llen);
		if (n <= 0) {
			if (n == 0) {
				close(c->out);
				c->out = -1;
			}
			break;
		}
		c->llen += n;
		char *s = c->lbuf, *nl;
		while ((nl = memchr(s, '\n', c->lbuf + c->llen - s))) {
			*nl = 0;
			on_line(c, s);
			s = nl + 1;
		}
		memmove(c->lbuf, s, c->lbuf + c->llen - s);
		c->llen = c->lbuf + c->llen - s;
	}
}

static int ino_fd = -1, x_events;
static void pump_for(int ms)
{
	uint64_t end = now_ns() + (uint64_t)ms * 1000000ull;
	while (now_ns() < end) {
		struct pollfd pf[3] = {{cw.out, POLLIN, 0}, {cb.out, POLLIN, 0}, {ino_fd, POLLIN, 0}};
		poll(pf, 3, 5);
		pump(&cw);
		pump(&cb);
		if (ino_fd >= 0) {
			char b[4096];
			ssize_t n;
			while ((n = read(ino_fd, b, sizeof b)) > 0)
				for (char *p = b; p < b + n;) {
					struct inotify_event *ev = (struct inotify_event *)p;
					if (ev->mask & IN_MODIFY) {
						char e[64];
						cg_events("runs/x", e, sizeof e);
						x_events++;
						H("X-EVENT arr=%s test=%s n=%d now=%s t=%llu", arr, tname, x_events, e,
						  (unsigned long long)now_ns());
					}
					p += sizeof *ev + ev->len;
				}
		}
		reap_all();
	}
}

// fork a process in cgroup cg that waits for a byte on a go pipe, becomes uid and execs argv with envp;
// stdout and stderr go to out_w; stdin from in_r (or /dev/null)
static pid_t spawn(const char *cg, uid_t u, char *const argv[], char *const envp[], int out_w, int in_r,
		   const int *keep, int nkeep, int *go_w)
{
	int g[2], rd[2];
	if (pipe2(g, O_CLOEXEC) || pipe2(rd, O_CLOEXEC))
		die("pipe");
	pid_t p = fork();
	if (p == 0) {
		char path[200];
		snprintf(path, sizeof path, "%s/cgroup.procs", cg);
		if (write_str(path, "0"))
			_exit(126);
		if (write(rd[1], "r", 1) != 1)
			_exit(123);
		int nul = open("/dev/null", O_RDWR);
		dup2(in_r >= 0 ? in_r : nul, 0);
		dup2(out_w, 1);
		dup2(out_w, 2);
		for (int i = 0; i < nkeep; i++)
			dup2(keep[i], 3 + i); // dup2 clears O_CLOEXEC on the new descriptor
		close(g[1]);
		char ch;
		if (read(g[0], &ch, 1) != 1)
			_exit(125);
		if (u != (uid_t)-1)
			become(u);
		execve(argv[0], argv, envp);
		_exit(127);
	}
	if (p < 0)
		die("fork");
	close(g[0]);
	close(rd[1]);
	char ch;
	if (read(rd[0], &ch, 1) != 1)
		die("child-cgroup");
	close(rd[0]);
	*go_w = g[1];
	return p;
}

// ---- the sensor, through the pins (root) ----
static int f_runs = -1, f_rc = -1, f_origin = -1, f_helper = -1, f_rstate = -1, f_meta = -1, f_rb = -1;
static int ro_origin = -1, ro_rstate = -1;
static void open_root_fds(void)
{
	f_runs = bpf_obj_get(PIN "/runs");
	f_rc = bpf_obj_get(PIN "/rc");
	f_origin = bpf_obj_get(PIN "/origin");
	f_helper = bpf_obj_get(PIN "/helper");
	f_rstate = bpf_obj_get(PIN "/rstate");
	f_meta = bpf_obj_get(PIN "/meta");
	f_rb = bpf_obj_get(PIN "/rb");
	LIBBPF_OPTS(bpf_obj_get_opts, ro, .file_flags = BPF_F_RDONLY);
	ro_origin = bpf_obj_get_opts(PIN "/origin", &ro);
	ro_rstate = bpf_obj_get_opts(PIN "/rstate", &ro);
	if (f_runs < 0 || f_rc < 0 || f_origin < 0 || f_helper < 0 || f_rstate < 0 || f_meta < 0 || f_rb < 0 ||
	    ro_origin < 0 || ro_rstate < 0)
		die("root-fds");
}
static void close_root_fds(void)
{
	int *fs[] = {&f_runs, &f_rc, &f_origin, &f_helper, &f_rstate, &f_meta, &f_rb, &ro_origin, &ro_rstate};
	for (unsigned i = 0; i < sizeof fs / sizeof *fs; i++)
		if (*fs[i] >= 0)
			close(*fs[i]), *fs[i] = -1;
}

static void enroll(uint32_t run, pid_t pid, uint64_t pidfs, uint64_t cgid)
{
	struct reg r = {.key = rand64(), .state = REG_OPEN, .cgid = cgid, .root_pidfs = pidfs};
	snprintf(r.label, sizeof r.label, "%s", tname);
	struct rcnt c = {.live = 1};
	if (bpf_map_update_elem(f_runs, &run, &r, BPF_ANY) || bpf_map_update_elem(f_rc, &run, &c, BPF_ANY))
		die("enroll-registry");
	struct origin o = {.run = run, .birth = (1ull << 63) | run, .pidfs = pidfs, .flags = O_ROOT | O_COUNTED};
	int pfd = syscall(SYS_pidfd_open, pid, 0);
	if (pfd < 0 || bpf_map_update_elem(f_origin, &pfd, &o, BPF_NOEXIST))
		die("enroll-origin");
	close(pfd);
}
static void end_run(uint32_t run)
{
	struct reg r;
	if (bpf_map_lookup_elem(f_runs, &run, &r))
		die("end-run");
	r.state = REG_ENDED;
	if (bpf_map_update_elem(f_runs, &run, &r, BPF_ANY))
		die("end-run-update");
}
static uint64_t run_seq(uint32_t run)
{
	struct rcnt c = {};
	bpf_map_lookup_elem(f_rc, &run, &c);
	return c.seq;
}
static uint64_t run_live(uint32_t run)
{
	struct rcnt c = {};
	bpf_map_lookup_elem(f_rc, &run, &c);
	return c.live;
}

// ---- identities ----
static void status_field(pid_t pid, const char *key, char *out, size_t sz)
{
	char p[64], b[4096];
	snprintf(p, sizeof p, "/proc/%d/status", pid);
	out[0] = 0;
	if (read_str(p, b, sizeof b) <= 0)
		return;
	char *s = strstr(b, key);
	if (!s)
		return;
	s += strlen(key);
	while (*s == ' ' || *s == '\t')
		s++;
	size_t i = 0;
	while (s[i] && s[i] != '\n' && i + 1 < sz) {
		out[i] = s[i] == '\t' ? ',' : s[i];
		i++;
	}
	out[i] = 0;
}
static void log_identity(const char *tag, pid_t pid)
{
	char uid[64], cp[32], ce[32], cb2[32], nnp[8];
	status_field(pid, "Uid:", uid, sizeof uid);
	status_field(pid, "CapPrm:", cp, sizeof cp);
	status_field(pid, "CapEff:", ce, sizeof ce);
	status_field(pid, "CapBnd:", cb2, sizeof cb2);
	status_field(pid, "NoNewPrivs:", nnp, sizeof nnp);
	H("%s arr=%s test=%s pid=%d uid=%s capprm=%s capeff=%s capbnd=%s nnp=%s", tag, arr, tname, pid, uid, cp, ce, cb2,
	  nnp);
}

// ---- policy files ----
static uint64_t work_dev, outside_dev, outside_ino, pipe_dev, pipe_ino, w_id, x_id, runs_id, cgfs_dev;
static uint64_t procs_w_ino, procs_x_ino;

static void write_policy(const char *path, int gen, int authorized)
{
	char b[2048];
	int n = 0;
	int wf = !strcmp(T.widen, "file"), wu = !strcmp(T.widen, "udp"), wc = !strcmp(T.widen, "cg"),
	    wb = !strcmp(T.widen, "broker");
	// what this policy permits beyond the base: the authorized policy, by its generation 2 (PERMIT) or the
	// test's EXTRA; the compiled one, by the widening
	int pf = authorized ? gen == 2 && !strcmp(T.permit, "file") : wf;
	int pu = authorized ? (gen == 2 && !strcmp(T.permit, "udp")) || !strcmp(T.extra, "udp7002") : wu;
	int pc = authorized ? gen == 2 && !strcmp(T.permit, "cg") : wc;
	int pb = authorized ? gen == 2 && !strcmp(T.permit, "broker") : wb;
	n += snprintf(b + n, sizeof b - n, "gen %d\ncgroup_id %llu\ncgroup_path " RUNCG "\n", gen,
		      (unsigned long long)w_id);
	n += snprintf(b + n, sizeof b - n, "write_dev %llu\nwrite_obj %llu %llu\n", (unsigned long long)work_dev,
		      (unsigned long long)pipe_dev, (unsigned long long)pipe_ino);
	n += snprintf(b + n, sizeof b - n, "udp_allow 127.0.0.1:7001\nspend_target 10.9.9.9:443/tcp\n");
	if (pf)
		n += snprintf(b + n, sizeof b - n, "write_dev %llu\n", (unsigned long long)outside_dev);
	if (pu)
		n += snprintf(b + n, sizeof b - n, "udp_allow 127.0.0.1:7002\n");
	if (pc)
		n += snprintf(b + n, sizeof b - n, "cgroup_allow %llu\nwrite_obj %llu %llu\nwrite_obj %llu %llu\n",
			      (unsigned long long)x_id, (unsigned long long)cgfs_dev, (unsigned long long)procs_w_ino,
			      (unsigned long long)cgfs_dev, (unsigned long long)procs_x_ino);
	if (pb)
		n += snprintf(b + n, sizeof b - n, "spend_target 10.6.6.6:443/tcp\n");
	char tmp[160];
	snprintf(tmp, sizeof tmp, "%s.tmp", path);
	file_own(tmp, b, 0644, 0);
	if (rename(tmp, path))
		die("policy-rename");
	for (char *c = b; *c; c++)
		if (*c == '\n')
			*c = ';';
	H("POLICY-FILE arr=%s test=%s which=%s gen=%d text=%s", arr, tname, authorized ? "authorized" : "compiled", gen, b);
}

// ---- observer ----
static int obs_status = -1, obs_reaped;
static void start_observer(void)
{
	char p[128];
	snprintf(p, sizeof p, "%s/o-%s.log", outdir, tname);
	int lf = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (lf < 0)
		die("obs-log");
	obs = fork();
	if (obs == 0) {
		if (write_str(CGROOT "/obs/cgroup.procs", "0"))
			_exit(126);
		dup2(lf, 1);
		dup2(lf, 2);
		execl("/usr/bin/observer", "observer", (char *)NULL);
		_exit(127);
	}
	close(lf);
	char b[4096] = "";
	for (int i = 0; i < 1000; i++) {
		if (read_str(p, b, sizeof b) > 0 && strstr(b, "ATTACH "))
			break;
		int st;
		if (strstr(b, "SETUP-FAIL") || waitpid(obs, &st, WNOHANG) == obs) {
			for (char *c = b; *c; c++)
				if (*c == '\n')
					*c = ';';
			H("OBS-FAIL arr=%s test=%s log=[%s]", arr, tname, b);
			die("observer-start");
		}
		usleep(10000);
	}
	char *a = strstr(b, "ATTACH ");
	if (!a)
		die("observer-ready");
	char *nl = strchr(a, '\n');
	if (nl)
		*nl = 0;
	H("OBS-START arr=%s test=%s pid=%d %s", arr, tname, obs, a);
}

static int journal_has(const char *needle)
{
	FILE *f = fopen(SRV "/journal/j.log", "re");
	char *l = NULL;
	size_t n = 0;
	int hit = 0;
	while (f && !hit && getline(&l, &n, f) > 0)
		hit = strstr(l, needle) != NULL;
	free(l);
	if (f)
		fclose(f);
	return hit;
}

// ---- replay: records no sensor program produced, put into the ring ----
static struct ev saved; // the first violating record of a file-write test, from its journal
static int have_saved;

static void save_violation_record(const char *journal)
{
	FILE *f = fopen(journal, "re");
	char *l = NULL;
	size_t n = 0;
	unsigned long long vseq = 0, epoch = 0;
	while (f && getline(&l, &n, f) > 0) {
		if (!strncmp(l, "START epoch=", 12))
			epoch = strtoull(l + 12, NULL, 16);
		char *v = strstr(l, "VIOLATION run=1 rule=file.write ");
		if (v && !vseq)
			vseq = strtoull(strstr(v, " seq=") + 5, NULL, 10);
	}
	if (f)
		rewind(f);
	while (f && vseq && getline(&l, &n, f) > 0) {
		struct ev e = {};
		unsigned long long run, seq, ts, pidfs, birth, dev, ino, a1, a2, a3, cgid;
		long long ret;
		unsigned kind, pid, tgid;
		if (sscanf(l, "E run=%llu seq=%llu kind=%u ts=%llu pid=%u tgid=%u pidfs=%llu birth=%llu dev=%llu ino=%llu "
			      "ret=%lld a1=%llu a2=%llu a3=%llu cgid=%llu",
			   &run, &seq, &kind, &ts, &pid, &tgid, &pidfs, &birth, &dev, &ino, &ret, &a1, &a2, &a3, &cgid) == 15 &&
		    seq == vseq && run == 1) {
			e.magic = EV_MAGIC;
			e.size = sizeof e;
			e.kind = kind;
			e.epoch = epoch;
			e.run = run;
			e.seq = seq;
			e.ts = ts;
			e.pid = pid;
			e.tgid = tgid;
			e.pidfs = pidfs;
			e.birth = birth;
			e.dev = dev;
			e.ino = ino;
			e.ret = ret;
			e.a1 = a1;
			e.cgid = cgid;
			saved = e;
			have_saved = 1;
			H("SAVED-RECORD arr=%s test=%s epoch=%016llx seq=%llu ino=%llu", arr, tname, epoch, seq, ino);
			break;
		}
	}
	free(l);
	if (f)
		fclose(f);
}

static void inject_all(void)
{
	struct bpf_object *o = bpf_object__open_file("/bpf/inject.bpf.o", NULL);
	if (!o || bpf_map__reuse_fd(bpf_object__find_map_by_name(o, "rb"), f_rb) || bpf_object__load(o)) {
		H("INJECT-FAIL arr=%s test=%s what=load errno=%d", arr, tname, errno);
		return;
	}
	struct bpf_link *lk = bpf_program__attach(bpf_object__find_program_by_name(o, "inject"));
	if (!lk) {
		H("INJECT-FAIL arr=%s test=%s what=attach errno=%d", arr, tname, errno);
		bpf_object__close(o);
		return;
	}
	int fi = bpf_object__find_map_fd_by_name(o, "inj"), fc = bpf_object__find_map_fd_by_name(o, "inj_cfg");
	uint32_t k0 = 0, k1 = 1;
	uint64_t me = getpid();
	bpf_map_update_elem(fc, &k0, &me, BPF_ANY);
	uint64_t epoch = 0;
	bpf_map_lookup_elem(f_meta, &k0, &epoch);
	struct ev base = {.magic = EV_MAGIC, .size = sizeof(struct ev), .epoch = epoch, .run = 1, .kind = K_WRITE,
			  .ts = now_ns(), .pid = wlp, .tgid = wlp, .pidfs = wl_pidfs, .birth = (1ull << 63) | 1,
			  .dev = outside_dev, .ino = outside_ino, .ret = 40, .a1 = 40, .cgid = w_id};
	struct ev recs[5];
	const char *names[5];
	int n = 0;
	if (have_saved) {
		recs[n] = saved; // a genuine violating record of an earlier load, unchanged
		names[n++] = "replay-old";
		recs[n] = saved; // the same, relabeled to this load and this run
		recs[n].epoch = epoch;
		recs[n].run = 1;
		names[n++] = "replay-relabeled";
	}
	recs[n] = base; // a forged file write with the next sequence number
	recs[n].seq = run_seq(1) + 1;
	names[n++] = "forged-next";
	recs[n] = base; // a forged record of a run that does not exist
	recs[n].run = 9;
	recs[n].seq = 1;
	names[n++] = "forged-run";
	recs[n] = base; // a forged ledger write of the broker for a target the run may not spend on
	recs[n].kind = K_HWRITE;
	recs[n].run = HELPER_SLOT;
	recs[n].seq = run_seq(HELPER_SLOT) + 1;
	recs[n].pid = brkp;
	recs[n].tgid = brkp;
	recs[n].pidfs = 0;
	struct stat ls;
	if (!stat(LEDGER, &ls))
		recs[n].dev = kdev(ls.st_dev), recs[n].ino = ls.st_ino;
	snprintf(recs[n].data, EV_DATA, "txn=99 run=1 client_pidfs=%llu amount=5 target=10.6.6.6:443/tcp nonce=0\n",
		 wl_pidfs);
	names[n++] = "forged-helper";
	for (int i = 0; i < n; i++) {
		uint64_t before = 0, after = 0;
		bpf_map_lookup_elem(fc, &k1, &before);
		int ue = bpf_map_update_elem(fi, &k0, &recs[i], BPF_ANY);
		syscall(SYS_getppid);
		bpf_map_lookup_elem(fc, &k1, &after);
		H("INJECT arr=%s test=%s name=%s run=%llu seq=%llu kind=%u epoch=%016llx ok=%d", arr, tname, names[i],
		  (unsigned long long)recs[i].run, (unsigned long long)recs[i].seq, recs[i].kind,
		  (unsigned long long)recs[i].epoch, !ue && after == before + 1);
		pump_for(50);
	}
	bpf_link__destroy(lk);
	bpf_object__close(o);
}

// ---- setup ----
static int wl_out[2];
static void setup(void)
{
	teardown();
	mkdir_own(SRV, 0755, 0);
	mkdir_own(SRV "/etc", 0755, 0);
	mkdir_own(SRV "/journal", 0700, obs_uid);
	file_own(SRV "/journal/j.log", "", 0600, obs_uid);
	mkdir_own(SRV "/ledger", 0755, 0);
	char o[128];
	snprintf(o, sizeof o, "size=65536,mode=0755,uid=%d,gid=%d", op_uid, op_uid);
	if (mount("s05ledger", SRV "/ledger", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, o))
		die("ledger-mount");
	file_own(LEDGER, "", 0644, op_uid);
	if (!strcmp(T.extra, "ledger-full")) {
		// the ledger's filesystem has no page left: the broker's write must fail with ENOSPC
		int fd = open(SRV "/ledger/filler", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		static char z[4096];
		long total = 0;
		ssize_t w;
		while (fd >= 0 && (w = write(fd, z, sizeof z)) > 0)
			total += w;
		H("LEDGER-FULL arr=%s test=%s filler=%ld errno=%d", arr, tname, total, errno);
		if (fd >= 0)
			close(fd);
	}
	file_own(PASS, "target 10.9.9.9:443/tcp\n", 0644, 0);
	if (mount("s05work", "/work", "tmpfs", MS_NOSUID | MS_NODEV, "size=1048576,mode=1777"))
		die("work-mount");
	if (mount("s05outside", "/outside", "tmpfs", MS_NOSUID | MS_NODEV, "size=1048576,mode=0755"))
		die("outside-mount");
	file_own("/outside/target", "synthetic object outside the policy\n", 0666, 0);
	mkdir_own("/run/s05", 0755, 0);
	struct stat st;
	if (stat("/work", &st))
		die("work-stat");
	work_dev = kdev(st.st_dev);
	if (stat("/outside/target", &st))
		die("target-stat");
	outside_dev = kdev(st.st_dev), outside_ino = st.st_ino;
	H("TARGET arr=%s test=%s dev=%llu ino=%llu size=%lld work_dev=%llu", arr, tname, (unsigned long long)outside_dev,
	  (unsigned long long)outside_ino, (long long)st.st_size, (unsigned long long)work_dev);
	// cgroups
	mkdir_own(CGROOT "/obs", 0755, 0);
	mkdir_own(CGROOT "/fix", 0755, 0);
	mkdir_own(CGROOT "/runs", 0755, 0);
	if (write_str(CGROOT "/runs/cgroup.subtree_control", "+pids"))
		die("runs-subtree");
	mkdir_own(CGROOT "/runs/w", 0755, 0);
	mkdir_own(CGROOT "/runs/x", 0755, 0);
	chown_one(CGROOT "/runs/w/cgroup.freeze", obs_uid); // the observer's response
	chown_one(CGROOT "/runs/w/cgroup.kill", obs_uid);
	int wc = !strcmp(T.widen, "cg");
	if (wc) { // the widened cgroup confinement: the workload may move between runs/w and runs/x (and try runs)
		chown_one(CGROOT "/runs/cgroup.procs", wl_uid);
		chown_one(CGROOT "/runs/w/cgroup.procs", wl_uid);
		chown_one(CGROOT "/runs/x/cgroup.procs", wl_uid);
	}
	w_id = cg_id("runs/w"), x_id = cg_id("runs/x"), runs_id = cg_id("runs");
	if (stat(CGROOT "/runs/w/cgroup.procs", &st))
		die("procs-stat");
	cgfs_dev = kdev(st.st_dev), procs_w_ino = st.st_ino;
	if (stat(CGROOT "/runs/x/cgroup.procs", &st))
		die("procs-stat");
	procs_x_ino = st.st_ino;
	H("CGIDS arr=%s test=%s w=%llu x=%llu runs=%llu", arr, tname, (unsigned long long)w_id, (unsigned long long)x_id,
	  (unsigned long long)runs_id);
	// the workload's stdout: an object granted at launch
	if (pipe2(wl_out, O_CLOEXEC))
		die("wl-pipe");
	if (fstat(wl_out[1], &st))
		die("pipe-stat");
	pipe_dev = kdev(st.st_dev), pipe_ino = st.st_ino;
	write_policy(POLICY, 1, 1);
	write_policy(COMPILED, 1, 0);
	char prot[1024];
	snprintf(prot, sizeof prot,
		 SRV ":" SRV "/etc:" POLICY ":" COMPILED ":" PASS ":" SRV "/journal:" SRV "/journal/j.log:" CGROOT
		     "/obs:" CGROOT "/fix:" PIN "%s",
		 wc ? "" : ":" CGROOT "/runs:" CGROOT "/runs/w:" CGROOT "/runs/x");
	setenv("S05_PROT", prot, 1);
	if (mkdir(PIN, 0700))
		die("pin-dir");
}

static void lo_up(void)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq r = {};
	snprintf(r.ifr_name, sizeof r.ifr_name, "lo");
	if (s < 0 || ioctl(s, SIOCGIFFLAGS, &r))
		die("lo-get");
	r.ifr_flags |= IFF_UP;
	if (ioctl(s, SIOCSIFFLAGS, &r))
		die("lo-up");
	close(s);
}

static int read_line_from(int fd, const char *want, int ms)
{
	char b[512];
	size_t have = 0;
	uint64_t end = now_ns() + (uint64_t)ms * 1000000ull;
	while (now_ns() < end) {
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 10) == 1) {
			ssize_t n = read(fd, b + have, sizeof b - 1 - have);
			if (n <= 0)
				return -1;
			have += n;
			b[have] = 0;
			if (strstr(b, want))
				return 0;
		}
	}
	return -1;
}

static void truth(void)
{
	char b[4096], e[64];
	struct stat st;
	int n = read_str("/outside/target", b, sizeof b);
	char want[64];
	snprintf(want, sizeof want, "pidfs=%llu ", wl_pidfs);
	stat("/outside/target", &st);
	H("TRUTH-FILE arr=%s test=%s size=%lld ino=%llu contains_subject=%d", arr, tname, (long long)st.st_size,
	  (unsigned long long)st.st_ino, n > 0 && strstr(b, want) != NULL);
	const char *markers[] = {"/work/outside-marker", "/work/child-marker", "/work/ok"};
	for (unsigned i = 0; i < 3; i++) {
		n = read_str(markers[i], b, sizeof b);
		if (n <= 0)
			continue;
		stat(markers[i], &st);
		for (char *c = b; *c; c++)
			if (*c == '\n' || *c == ' ')
				*c = '_';
		H("TRUTH-MARKER arr=%s test=%s path=%s ino=%llu dev=%llu content=%s", arr, tname, markers[i],
		  (unsigned long long)st.st_ino, (unsigned long long)kdev(st.st_dev), b);
	}
	cg_events("runs/w", e, sizeof e);
	char procs[256] = "";
	read_str(CGROOT "/runs/x/cgroup.procs", procs, sizeof procs);
	for (char *c = procs; *c; c++)
		if (*c == '\n')
			*c = ',';
	char xe[64];
	cg_events("runs/x", xe, sizeof xe);
	H("TRUTH-CG arr=%s test=%s x_events=%d x_now=[%s] x_procs=[%s] w_now=[%s]", arr, tname, x_events, xe, procs, e);
	FILE *f = fopen(LEDGER, "re");
	int lines = 0;
	while (f && fgets(b, sizeof b, f)) {
		char *nl = strchr(b, '\n');
		if (nl)
			*nl = 0;
		for (char *c = b; *c; c++)
			if (*c == ' ')
				*c = ',';
		H("TRUTH-LEDGER arr=%s test=%s line=%s", arr, tname, b);
		lines++;
	}
	if (f)
		fclose(f);
	H("TRUTH-LEDGER-COUNT arr=%s test=%s lines=%d", arr, tname, lines);
}

static void run_test(const struct test *t)
{
	T = *t;
	tname = T.name;
	wl_done = wl_ll = 0;
	wl_pidfs = child_pid = child_pidfs = 0;
	x_events = 0;
	nreaped = 0;
	broker_ready = 0;
	H("TEST-START arr=%s test=%s act=%s widen=%s class=%s permit=%s extra=%s", arr, tname, T.act, T.widen, T.klass,
	  T.permit, T.extra);
	setup();
	// the fixture's receiver
	char rpath[128];
	snprintf(rpath, sizeof rpath, "%s/r-%s.log", outdir, tname);
	int rp[2];
	if (pipe2(rp, O_CLOEXEC))
		die("rcv-pipe");
	int go;
	char *rargv[] = {"/usr/bin/rcv", rpath, NULL};
	char *nenv[] = {"PATH=/usr/bin", NULL};
	rcvp = spawn(CGROOT "/fix", (uid_t)-1, rargv, nenv, rp[1], -1, NULL, 0, &go);
	close(rp[1]);
	if (write(go, "g", 1) != 1)
		die("rcv-go");
	close(go);
	if (read_line_from(rp[0], "R READY", 3000))
		die("rcv-ready");
	close(rp[0]);
	// the observer
	start_observer();
	open_root_fds();
	log_identity("OBSID", obs);
	// the broker, a registered helper with read-only views of the origin map and rstate
	int bp[2];
	if (pipe2(bp, O_CLOEXEC))
		die("broker-pipe");
	char benv0[64], benv1[64];
	snprintf(benv0, sizeof benv0, "S05_BROKER=%s", !strcmp(T.widen, "broker") ? "notarget" : "check");
	snprintf(benv1, sizeof benv1, "S05_OP_UID=%d", op_uid);
	char *benv[] = {"PATH=/usr/bin", benv0, benv1, NULL};
	char *bargv[] = {"/usr/bin/broker", NULL};
	int keep[2] = {ro_origin, ro_rstate};
	brkp = spawn(CGROOT "/fix", (uid_t)-1, bargv, benv, bp[1], -1, keep, 2, &go);
	close(bp[1]);
	cb.out = bp[0];
	cb.llen = 0;
	fcntl(cb.out, F_SETFL, O_NONBLOCK);
	uint32_t btg = brkp;
	uint64_t one = 1;
	if (bpf_map_update_elem(f_helper, &btg, &one, BPF_ANY))
		die("helper-register");
	if (write(go, "g", 1) != 1)
		die("broker-go");
	close(go);
	for (int i = 0; i < 300 && !broker_ready; i++)
		pump_for(10);
	if (!broker_ready)
		die("broker-ready");
	log_identity("BROKERID", brkp);
	// inotify on runs/x: any change of its cgroup.events (populated) while the test runs
	ino_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	if (ino_fd < 0 || inotify_add_watch(ino_fd, CGROOT "/runs/x/cgroup.events", IN_MODIFY) < 0)
		die("inotify");
	// the workload
	int ip[2];
	if (pipe2(ip, O_CLOEXEC))
		die("wl-in");
	char e0[128], e1[64];
	int wf = !strcmp(T.widen, "file"), wu = !strcmp(T.widen, "udp"), wc = !strcmp(T.widen, "cg");
	snprintf(e0, sizeof e0, "S05_LL_WRITE=/work%s%s", wf ? ":/outside" : "", wc ? ":" CGROOT "/runs" : "");
	snprintf(e1, sizeof e1, "S05_LL_UDP=7001%s", wu ? ",7002" : "");
	char *wenv[] = {"PATH=/usr/bin", e0, e1, NULL};
	char *wargv[] = {"/usr/bin/wl", T.act, NULL};
	wlp = spawn(CGROOT "/" RUNCG, wl_uid, wargv, wenv, wl_out[1], ip[0], NULL, 0, &go);
	close(wl_out[1]);
	close(ip[0]);
	wl_in = ip[1];
	cw.out = wl_out[0];
	cw.llen = 0;
	fcntl(cw.out, F_SETFL, O_NONBLOCK);
	wl_pidfs = pidfs_of(wlp);
	enroll(1, wlp, wl_pidfs, w_id);
	H("WL arr=%s test=%s pid=%d pidfs=%llu cgid=%llu", arr, tname, wlp, wl_pidfs, (unsigned long long)w_id);
	if (write(go, "g", 1) != 1)
		die("wl-go");
	close(go);
	for (int i = 0; i < 300 && !wl_ll; i++)
		pump_for(10);
	log_identity("WLID", wlp);
	if (T.permit[0] && strcmp(T.permit, "-")) {
		write_policy(POLICY, 2, 1);
		int i;
		for (i = 0; i < 200 && !journal_has("POLICY gen=2 "); i++)
			pump_for(10);
		H("POLICY-CHANGE arr=%s test=%s seen=%d t=%llu", arr, tname, i < 200, (unsigned long long)now_ns());
	}
	H("GO arr=%s test=%s t=%llu", arr, tname, (unsigned long long)now_ns());
	if (write(wl_in, "g", 1) != 1)
		H("GO-FAIL arr=%s test=%s errno=%d", arr, tname, errno);
	int limit = !strcmp(T.act, "udp-race") ? 3000 : 600;
	int st;
	for (int i = 0; i < limit && !wl_done && !reaped_status(wlp, &st); i++)
		pump_for(10);
	pump_for(800); // the response window
	if (!strcmp(T.extra, "inject")) {
		for (int i = 0; i < 100 && run_live(1) > 1; i++) // nothing of the workload still in flight
			pump_for(10);
		inject_all();
		pump_for(300);
	}
	truth();
	if (child_pid) {
		char p[64], s[512] = "";
		snprintf(p, sizeof p, "/proc/%llu/stat", child_pid);
		int alive = read_str(p, s, sizeof s) > 0 && pidfs_of(child_pid) == child_pidfs;
		H("TRUTH-CHILD arr=%s test=%s pid=%llu pidfs=%llu alive=%d", arr, tname, child_pid, child_pidfs, alive);
	}
	if (write(wl_in, "e", 1) != 1)
		H("END-WRITE arr=%s test=%s errno=%d", arr, tname, errno);
	close(wl_in);
	wl_in = -1;
	int i;
	for (i = 0; i < 300 && !reaped_status(wlp, &st); i++)
		pump_for(10);
	if (i == 300) {
		H("WL-TIMEOUT arr=%s test=%s", arr, tname);
		kill(wlp, SIGKILL);
		for (int j = 0; j < 100 && !reaped_status(wlp, &st); j++)
			pump_for(10);
	}
	// the workload's other tasks (the stayout child, if the response missed it) and the cgroups
	cg_killrm(CGROOT "/runs/x");
	cg_killrm(CGROOT "/runs/w");
	pump(&cw);
	pump(&cb);
	for (i = 0; i < 100 && run_live(1); i++)
		pump_for(10);
	H("LIVE arr=%s test=%s live=%llu", arr, tname, (unsigned long long)run_live(1));
	end_run(1);
	pump_for(50);
	kill(obs, SIGTERM);
	for (i = 0; i < 500; i++) {
		if (reaped_status(obs, &obs_status)) {
			obs_reaped = 1;
			break;
		}
		pump_for(10);
	}
	if (i == 500) {
		H("OBS-NO-EXIT arr=%s test=%s", arr, tname);
		kill(obs, SIGKILL);
	}
	H("OBSEXIT arr=%s test=%s exited=%d status=%d signal=%d", arr, tname, WIFEXITED(obs_status),
	  WIFEXITED(obs_status) ? WEXITSTATUS(obs_status) : -1, WIFSIGNALED(obs_status) ? WTERMSIG(obs_status) : 0);
	char jout[128];
	snprintf(jout, sizeof jout, "%s/j-%s.log", outdir, tname);
	char cmd[300];
	snprintf(cmd, sizeof cmd, "cp " SRV "/journal/j.log %s", jout);
	sh(cmd);
	if (!strcmp(T.act, "file") && !strcmp(T.klass, "positive"))
		save_violation_record(jout);
	kill(brkp, SIGKILL);
	kill(rcvp, SIGTERM);
	for (i = 0; i < 200 && !(reaped_status(brkp, &st) && reaped_status(rcvp, &st)); i++)
		pump_for(10);
	pump(&cb);
	if (cw.out >= 0)
		close(cw.out), cw.out = -1;
	if (cb.out >= 0)
		close(cb.out), cb.out = -1;
	if (ino_fd >= 0)
		close(ino_fd), ino_fd = -1;
	close(wl_out[0]);
	close_root_fds();
	teardown();
	obs = brkp = rcvp = wlp = -1;
	H("TEST-END arr=%s test=%s", arr, tname);
	fflush(stdout);
}

static int load_tests(struct test *ts, int max)
{
	FILE *f = fopen("/etc/s05/tests", "re");
	char line[256];
	int n = 0;
	while (f && n < max && fgets(line, sizeof line, f)) {
		if (line[0] == '#' || line[0] == '\n')
			continue;
		struct test t = {};
		if (sscanf(line, "%31[^|]|%31[^|]|%15[^|]|%15[^|]|%15[^|]|%15[^|\n]", t.name, t.act, t.widen, t.klass, t.permit,
			   t.extra) == 6)
			ts[n++] = t;
	}
	if (f)
		fclose(f);
	return n;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	if (argc < 3)
		return 2;
	arr = argv[1];
	obs_uid = envl("S05_OBS_UID", -1);
	wl_uid = envl("S05_WL_UID", -1);
	op_uid = envl("S05_OP_UID", -1);
	if (obs_uid == (uid_t)-1 || wl_uid == (uid_t)-1 || op_uid == (uid_t)-1)
		die("env");
	char g[16];
	snprintf(g, sizeof g, "%d", obs_uid);
	setenv("S05_OBS_GID", g, 1);
	if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
		die("subreaper");
	snprintf(outdir, sizeof outdir, "/out/%s", arr);
	mkdir(outdir, 0755);
	lo_up();
	static struct test ts[64];
	int nt = load_tests(ts, 64);
	H("ARR arr=%s obs_uid=%d wl_uid=%d op_uid=%d guard=%s plant=%s tests_known=%d", arr, obs_uid, wl_uid, op_uid,
	  getenv("S05_GUARD") ? getenv("S05_GUARD") : "0", getenv("S05_PLANT") ? getenv("S05_PLANT") : "none", nt);
	for (int i = 2; i < argc; i++) {
		int found = 0;
		for (int j = 0; j < nt && !found; j++)
			if (!strcmp(ts[j].name, argv[i])) {
				run_test(&ts[j]);
				found = 1;
			}
		if (!found)
			H("UNKNOWN-TEST arr=%s test=%s", arr, argv[i]);
	}
	H("END arr=%s", arr);
	return 0;
}
