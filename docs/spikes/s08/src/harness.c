// S08 spike harness (bn-253y). Throwaway. `harness TEST` runs one scenario: it starts the loader and the
// collector, starts and enrolls each group (the supervisor's part: the run registry, the run's counters,
// the root's origin through its pidfd), ends each run in the registry when its root exits, and does to
// the collector and loader what the scenario says (SIGKILL, SIGSTOP, restart). It is also the ground
// truth for what it did and for the response: every line it prints that starts with "H " is its own
// record, from its own calls (waitpid, the kernel's cgroup.events and recursion-miss counter), never from
// the sensor's events or the collector.
// When a group's cgroup reports frozen (the collector's isolation), the harness records it and, 200 ms
// later, kills the group with cgroup.kill so the test can end.
#include "util.h"
#include "common.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <sys/wait.h>

struct gs {
	const char *label;
	int run, eidx, delay, enroll;
	const char *steps;
};
struct sc {
	const char *name;
	struct gs g[6];
	int kill_coll_ms, restart_coll, restart_loader, seqwrap, reset_ms;
};

#define RESTART_GROUPS                                                                                      \
	{{"A1", 1, 0, 0, 1, "x:away:5000:50000,w:ok:5:20000"},                                               \
	 {"A2", 2, 0, 0, 1, "w:ok:50:20000,w:bad:1:0,w:ok:200:20000"},                                       \
	 {"B1", 1, 1, 1400, 1, "w:ok:20:10000,f:3"},                                                         \
	 {"B3", 3, 1, 1400, 1, "w:ok:20:10000"}}

static const struct sc scens[] = {
	{"control", {{"A1", 1, 0, 0, 1, "f:5,w:ok:20:5000"}, {"A2", 2, 0, 0, 1, "w:ok:10:5000,w:bad:3:0,f:2"},
		     {"U0", 0, 0, 0, 0, "w:ok:5:0"}}},
	{"ringfull", {{"A1", 1, 0, 0, 1, "w:ok:20000:0,w:ok:50:20000"}, {"A2", 2, 0, 3000, 1, "w:ok:20:5000"}}},
	{"mapfull", {{"A1", 1, 0, 0, 1, "h:40:1500"}, {"A2", 2, 0, 0, 1, "w:ok:20:20000"}}},
	{"queue", {{"A1", 1, 0, 0, 1, "w:ok:5000:0,w:ok:50:20000"}, {"A2", 2, 0, 4000, 1, "w:ok:20:5000"}}},
	{"decoder",
	 {{"A1", 1, 0, 0, 1, "w:ok:10:20000,w:corrupt:1:0,w:ok:150:20000"},
	  {"A2", 2, 0, 0, 1, "w:bad:1:0,w:ok:160:20000"},
	  {"A3", 3, 0, 0, 1, "w:ok:160:20000"},
	  {"A4", 4, 0, 5000, 1, "w:ok:10:10000"}}},
	{"partial", {{"A1", 1, 0, 0, 1, "w:ok:10:20000,w:short:1:0,w:ok:100:20000"}, {"A2", 2, 0, 0, 1, "w:ok:110:20000"}}},
	{"recursion", {{"A1", 1, 0, 0, 1, "s:4:300"}, {"A2", 2, 0, 0, 1, "w:ok:100:20000"}, {"U0", 0, 0, 0, 0, "s:4:300"}}},
	{"counters",
	 {{"A1", 1, 0, 0, 1, "w:ok:20:20000"}, {"A2", 2, 0, 0, 1, "w:ok:40:20000"}, {"A3", 3, 0, 0, 1, "w:ok:20:20000"}},
	 .seqwrap = 1,
	 .reset_ms = 400},
	{"torn",
	 {{"A1", 1, 0, 0, 1, "w:ok:400:5000"}, {"A2", 2, 0, 0, 1, "w:ok:400:5000"}, {"A3", 3, 0, 3500, 1, "w:ok:20:5000"}},
	 .restart_coll = 1},
	{"collkill",
	 {{"A1", 1, 0, 0, 1, "w:ok:400:5000"}, {"A2", 2, 0, 0, 1, "w:ok:400:5000"}, {"A3", 3, 0, 3500, 1, "w:ok:20:5000"}},
	 .kill_coll_ms = 1000,
	 .restart_coll = 1},
	{"diskfull", {{"A1", 1, 0, 0, 1, "w:ok:40000:0,w:ok:100:20000"}, {"A2", 2, 0, 0, 1, "w:ok:150:20000"}}},
	{"fsynceio", {{"A1", 1, 0, 0, 1, "w:ok:2000:500,w:ok:100:20000"}, {"A2", 2, 0, 0, 1, "w:ok:100:20000"}}},
	{"restart", RESTART_GROUPS, .restart_loader = 1},
	{"relaunder", RESTART_GROUPS, .restart_loader = 1},
	{"stale", RESTART_GROUPS, .restart_loader = 1},
};

struct grp {
	const struct gs *s;
	char cg[48];
	pid_t pid;
	uint64_t pidfs, key, epoch;
	int started, done, frozen, killed, eidx;
	uint64_t frozen_t;
};

static const char *test;
static struct grp G[6];
static int ng, eidx;
static pid_t loader = -1, coll = -1;
static int f_runs = -1, f_rc = -1, f_origin = -1, f_prog = -1;
static uint64_t epoch, t0;

#define H(fmt, ...)                                                                                         \
	do {                                                                                                \
		uint64_t n_ = now_ns();                                                                     \
		printf("H " fmt " t=%llu mono=%llu\n", ##__VA_ARGS__, (unsigned long long)(n_ - t0),        \
		       (unsigned long long)n_);                                                             \
	} while (0)

static void die(const char *m)
{
	H("SETUP-FAIL test=%s what=%s err=%d", test, m, errno);
	exit(1);
}

static int wait_file(const char *p, int ms)
{
	for (int i = 0; i < ms / 10; i++) {
		if (!access(p, F_OK))
			return 0;
		usleep(10000);
	}
	return -1;
}

static void unpin(void)
{
	static const char *pins[] = {"rb", "rc", "runs", "origin", "gc", "cfg", "lineage", "meta"};
	char p[128];
	for (unsigned i = 0; i < sizeof pins / sizeof *pins; i++) {
		snprintf(p, sizeof p, PIN "/%s", pins[i]);
		if (unlink(p) && errno != ENOENT)
			die("unpin");
	}
}

static uint64_t rm_now(void)
{
	struct bpf_prog_info pi = {};
	__u32 len = sizeof pi;
	if (f_prog < 0 || bpf_prog_get_info_by_fd(f_prog, &pi, &len))
		return 0;
	return pi.recursion_misses;
}

static void open_pins(void)
{
	if (f_runs >= 0)
		close(f_runs), close(f_rc), close(f_origin), close(f_prog);
	f_runs = bpf_obj_get(PIN "/runs");
	f_rc = bpf_obj_get(PIN "/rc");
	f_origin = bpf_obj_get(PIN "/origin");
	int meta = bpf_obj_get(PIN "/meta");
	if (f_runs < 0 || f_rc < 0 || f_origin < 0 || meta < 0)
		die("open-pins");
	uint32_t k = M_TRACEID;
	uint64_t id = 0;
	bpf_map_lookup_elem(meta, &k, &id);
	close(meta);
	f_prog = bpf_prog_get_fd_by_id(id);
	if (f_prog < 0)
		die("prog-fd");
}

static void start_loader(void)
{
	unlink("/run/s08/loader.ready");
	loader = fork();
	if (loader == 0) {
		execl("/usr/bin/loader", "loader", (char *)NULL);
		_exit(127);
	}
	if (wait_file("/run/s08/loader.ready", 10000))
		die("loader-ready");
	char b[64];
	if (read_str("/run/s08/loader.ready", b, sizeof b) <= 0)
		die("loader-ready-read");
	epoch = strtoull(b, NULL, 16);
	open_pins();
	H("LOADER-START test=%s pid=%d eidx=%d epoch=%016llx rm=%llu", test, loader, eidx, (unsigned long long)epoch,
	  (unsigned long long)rm_now());
}

static void start_collector(void)
{
	unlink("/run/s08/collector.ready");
	coll = fork();
	if (coll == 0) {
		execl("/usr/bin/collector", "collector", (char *)NULL);
		_exit(127);
	}
	if (wait_file("/run/s08/collector.ready", 15000))
		die("collector-ready");
	H("COLLECTOR-START test=%s pid=%d", test, coll);
}

static void start_group(struct grp *g, int gi)
{
	const struct gs *s = g->s;
	int go[2];
	if (pipe2(go, O_CLOEXEC))
		die("pipe");
	snprintf(g->cg, sizeof g->cg, "%s/%s", test, s->label);
	g->pid = fork();
	if (g->pid == 0) {
		char p[160];
		snprintf(p, sizeof p, CGROOT "/%s/cgroup.procs", g->cg);
		if (write_str(p, "0"))
			_exit(126);
		setenv("S08_LABEL", s->label, 1);
		close(go[1]);
		char ch;
		if (read(go[0], &ch, 1) != 0)
			_exit(125);
		execl("/usr/bin/work", "work", s->steps, (char *)NULL);
		_exit(127);
	}
	close(go[0]);
	if (g->pid < 0)
		die("fork");
	g->pidfs = pidfs_of(g->pid);
	g->eidx = eidx;
	g->epoch = epoch;
	uint64_t seq0 = 0;
	if (s->enroll) {
		g->key = rand64();
		if (!strcmp(test, "counters") && !strcmp(s->label, "A1")) {
			seq0 = ~0ull - 4; // simulated wrap: the run's sequence counter starts 5 below 2^64
			H("FORCE test=%s label=%s what=seqwrap seq0=%llu", test, s->label, (unsigned long long)seq0);
		}
		struct reg r = {g->key, seq0, rm_now(), REG_OPEN, now_ns(), 0};
		snprintf(r.label, sizeof r.label, "%s", s->label);
		snprintf(r.cg, sizeof r.cg, "%s", g->cg);
		uint32_t k = s->run;
		if (bpf_map_update_elem(f_runs, &k, &r, BPF_ANY))
			die("registry");
		struct rcnt c = {.seq = seq0, .live = 1};
		if (bpf_map_update_elem(f_rc, &k, &c, BPF_ANY))
			die("rc");
		struct {
			uint64_t run, birth, parent_birth, cg_alloc;
			uint32_t flags, pad;
		} o = {s->run, (1ull << 63) | ((uint64_t)s->run << 32) | gi, 0, 0, 2 | 8 /* O_ROOT | O_COUNTED */, 0};
		int pfd = syscall(SYS_pidfd_open, g->pid, 0);
		if (pfd < 0 || bpf_map_update_elem(f_origin, &pfd, &o, BPF_NOEXIST))
			die("enroll");
		close(pfd);
		H("GROUP test=%s label=%s run=%d eidx=%d epoch=%016llx key=%016llx pidfs=%llu pid=%d cg=%s seq0=%llu rm0=%llu",
		  test, s->label, s->run, eidx, (unsigned long long)epoch, (unsigned long long)g->key,
		  (unsigned long long)g->pidfs, g->pid, g->cg, (unsigned long long)seq0, (unsigned long long)r.rm0);
	} else
		H("GROUP test=%s label=%s run=0 eidx=%d epoch=%016llx key=0 pidfs=%llu pid=%d cg=%s", test, s->label, eidx,
		  (unsigned long long)epoch, (unsigned long long)g->pidfs, g->pid, g->cg);
	close(go[1]);
	g->started = 1;
}

static void end_run(struct grp *g)
{
	if (!g->s->enroll)
		return;
	if (g->eidx != eidx) {
		H("END-SKIPPED test=%s label=%s reason=epoch-gone", test, g->s->label);
		return;
	}
	uint32_t k = g->s->run;
	struct reg r;
	if (bpf_map_lookup_elem(f_runs, &k, &r) || r.key != g->key)
		die("registry-end");
	r.state = REG_ENDED;
	r.end_ns = now_ns();
	if (bpf_map_update_elem(f_runs, &k, &r, BPF_ANY))
		die("registry-end-update");
}

static int cg_empty(const char *rel)
{
	char p[160], b[64];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.procs", rel);
	return read_str(p, b, sizeof b) == 0;
}

static int coll_restarts;
static uint64_t coll_restart_at;

static void reap(void)
{
	int st;
	pid_t p;
	while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
		int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1, sig = WIFSIGNALED(st) ? WTERMSIG(st) : 0;
		int found = 0;
		for (int i = 0; i < ng; i++)
			if (G[i].started && !G[i].done && G[i].pid == p) {
				G[i].done = 1;
				found = 1;
				H("EXIT test=%s label=%s status=%d signal=%d", test, G[i].s->label, code, sig);
				end_run(&G[i]);
			}
		if (found)
			continue;
		if (p == coll) {
			H("COLLECTOR-EXIT test=%s pid=%d status=%d signal=%d", test, p, code, sig);
			coll = -1;
			if (coll_restarts == 0)
				coll_restart_at = now_ns() + 200000000ull;
		} else if (p == loader) {
			H("LOADER-EXIT test=%s pid=%d status=%d signal=%d", test, p, code, sig);
			loader = -1;
		} else
			H("ORPHAN-EXIT test=%s pid=%d status=%d signal=%d", test, p, code, sig);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc != 2)
		return 2;
	test = argv[1];
	t0 = now_ns();
	const struct sc *S = NULL;
	for (unsigned i = 0; i < sizeof scens / sizeof *scens; i++)
		if (!strcmp(scens[i].name, test))
			S = &scens[i];
	if (!S)
		die("unknown-test");
	for (ng = 0; ng < 6 && S->g[ng].label; ng++)
		G[ng].s = &S->g[ng];
	prctl(PR_SET_CHILD_SUBREAPER, 1);
	char p[200];
	snprintf(p, sizeof p, CGROOT "/%s", test);
	if (mkdir(p, 0755))
		die("mkdir-test-cg");
	for (int i = 0; i < ng; i++) {
		snprintf(p, sizeof p, CGROOT "/%s/%s", test, G[i].s->label);
		if (mkdir(p, 0755))
			die("mkdir-cg");
	}
	snprintf(p, sizeof p, CGROOT "/%s/away", test);
	if (mkdir(p, 0755))
		die("mkdir-away");
	char truth[128], st[128];
	snprintf(truth, sizeof truth, "/out/truth-%s.log", test);
	snprintf(st, sizeof st, "/out/cstatus-%s.log", test);
	int tf = open(truth, O_WRONLY | O_CREAT | O_EXCL, 0666);
	if (tf < 0)
		die("truth");
	close(tf);
	setenv("S08_TRUTH", truth, 1);
	setenv("S08_TEST", test, 1);
	setenv("S08_STATUS", st, 1);
	H("BEGIN test=%s groups=%d", test, ng);
	unpin();
	start_loader();
	start_collector();
	t0 = now_ns();
	H("T0 test=%s", test);
	int stopped = 0, conted = 0, killed_coll = 0, reset_done = 0, loader_restarted = 0;
	uint64_t deadline = now_ns() + 120000000000ull;
	for (;;) {
		uint64_t ms = (now_ns() - t0) / 1000000;
		for (int i = 0; i < ng; i++)
			if (!G[i].started && G[i].s->eidx == eidx && ms >= (uint64_t)G[i].s->delay)
				start_group(&G[i], i);
		if (S->kill_coll_ms && !killed_coll && ms >= (uint64_t)S->kill_coll_ms && coll > 0) {
			killed_coll = 1;
			kill(coll, SIGKILL);
			H("KILL-COLLECTOR test=%s pid=%d", test, coll);
		}
		if (S->restart_coll && coll < 0 && coll_restarts == 0 && now_ns() >= coll_restart_at) {
			coll_restarts = 1;
			start_collector();
		}
		if (S->reset_ms && !reset_done && ms >= (uint64_t)S->reset_ms) {
			reset_done = 1;
			for (int i = 0; i < ng; i++)
				if (!strcmp(G[i].s->label, "A2")) {
					uint32_t k = G[i].s->run;
					struct rcnt c = {0};
					if (bpf_map_update_elem(f_rc, &k, &c, BPF_ANY))
						die("reset");
					H("FORCE test=%s label=A2 what=reset", test);
				}
		}
		if (S->restart_loader) {
			if (!stopped && ms >= 1000) {
				stopped = 1;
				kill(coll, SIGSTOP);
				H("STOP-COLLECTOR test=%s pid=%d", test, coll);
			}
			if (!loader_restarted && ms >= 1300) {
				loader_restarted = 1;
				H("RM test=%s eidx=%d when=end value=%llu", test, eidx, (unsigned long long)rm_now());
				pid_t l = loader;
				kill(l, SIGKILL);
				int s2;
				if (waitpid(l, &s2, 0) != l)
					die("wait-loader");
				H("LOADER-EXIT test=%s pid=%d status=%d signal=%d", test, l, WIFEXITED(s2) ? WEXITSTATUS(s2) : -1,
				  WIFSIGNALED(s2) ? WTERMSIG(s2) : 0);
				loader = -1;
				unpin();
				H("PINS-REMOVED test=%s", test);
				eidx = 1;
				start_loader();
			}
			if (loader_restarted && !conted && ms >= 1700) {
				conted = 1;
				kill(coll, SIGCONT);
				H("CONT-COLLECTOR test=%s pid=%d", test, coll);
			}
		}
		reap();
		for (int i = 0; i < ng; i++) {
			struct grp *g = &G[i];
			if (!g->started || g->done)
				continue;
			if (!g->frozen && cg_frozen(g->cg) == 1) {
				g->frozen = 1;
				g->frozen_t = now_ns();
				H("FROZEN test=%s label=%s", test, g->s->label);
			}
			if (g->frozen && !g->killed && now_ns() - g->frozen_t > 200000000ull) {
				char kp[160];
				snprintf(kp, sizeof kp, CGROOT "/%s/cgroup.kill", g->cg);
				g->killed = 1;
				int e = write_str(kp, "1");
				H("KILL test=%s label=%s err=%d", test, g->s->label, -e);
			}
		}
		int alldone = 1;
		for (int i = 0; i < ng; i++)
			if (!G[i].started || !G[i].done || !cg_empty(G[i].cg))
				alldone = 0;
		snprintf(p, sizeof p, "%s/away", test);
		if (!cg_empty(p))
			alldone = 0;
		if (S->restart_loader && !conted)
			alldone = 0;
		if (S->restart_coll && coll_restarts == 0)
			alldone = 0;
		if (alldone)
			break;
		if (now_ns() > deadline) {
			H("TIMEOUT test=%s", test);
			for (int i = 0; i < ng; i++)
				if (G[i].started) {
					char kp[160];
					snprintf(kp, sizeof kp, CGROOT "/%s/cgroup.kill", G[i].cg);
					write_str(kp, "1");
				}
			snprintf(p, sizeof p, CGROOT "/%s/away/cgroup.kill", test);
			write_str(p, "1");
			deadline = now_ns() + 30000000000ull;
		}
		usleep(5000);
	}
	usleep(700000); // let the collector close the runs
	reap();
	for (int i = 0; i < ng; i++)
		H("CGSTATE test=%s label=%s frozen=%d", test, G[i].s->label, cg_frozen(G[i].cg));
	H("RM test=%s eidx=%d when=end value=%llu", test, eidx, (unsigned long long)rm_now());
	const char *jd = getenv("S08_JDIR") ? getenv("S08_JDIR") : "/out";
	struct statvfs sv;
	if (!statvfs(jd, &sv))
		H("STATVFS test=%s path=%s free=%llu", test, jd, (unsigned long long)sv.f_bavail * sv.f_bsize);
	if (coll > 0) {
		kill(coll, SIGCONT);
		kill(coll, SIGTERM);
		int s2;
		pid_t c = coll;
		if (waitpid(c, &s2, 0) == c)
			H("COLLECTOR-EXIT test=%s pid=%d status=%d signal=%d", test, c, WIFEXITED(s2) ? WEXITSTATUS(s2) : -1,
			  WIFSIGNALED(s2) ? WTERMSIG(s2) : 0);
		coll = -1;
	}
	if (loader > 0) {
		kill(loader, SIGTERM);
		int s2;
		pid_t l = loader;
		if (waitpid(l, &s2, 0) == l)
			H("LOADER-EXIT test=%s pid=%d status=%d signal=%d", test, l, WIFEXITED(s2) ? WEXITSTATUS(s2) : -1,
			  WIFSIGNALED(s2) ? WTERMSIG(s2) : 0);
	}
	unpin();
	reap();
	H("END test=%s", test);
	return 0;
}
