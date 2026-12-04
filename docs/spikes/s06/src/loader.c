// S06 spike loader (bn-229s). Throwaway. One load per test:
//   loader TEST -- RUN CG CMD ARGS... [-- RUN CG CMD ARGS...]...
// Loads the sensor, attaches every program, starts each group's command at once (each child joins
// /sys/fs/cgroup/s06/CG unless CG is "-", and waits until all groups are ready), enrolls a group with
// RUN > 0 through its pidfd (task storage written from user space: trusted enrollment), and prints every
// event until all groups have exited. Each child gets S06_TEST and S06_RUN in its environment: the
// fixture's statement of which run the group belongs to, the ground truth the analyzer compares with.
// Environment: S06_OBJ (object), S06_LINEAGE (live-lineage capacity), S06_RB (ring bytes),
// S06_REFUSE (1: refuse a fork whose lineage entry cannot be stored; 0: record an incident),
// S06_INJECT=1 (fail task_alloc storage for the first group's tasks), S06_QUIET=1 (count marker
// events per file instead of printing them), S06_SAMPLE=1 (sample the live-lineage count).
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct origin {
	uint64_t run, birth, parent_birth, cg_alloc;
	uint32_t flags, pad;
};

struct ev {
	uint32_t kind, flags;
	uint64_t run, birth, pbirth, pidfs, cpidfs, cga, cgn, cgc, ino, a1, nsid;
	uint32_t pid, tgid, nspid, lvl, nsino, tflags;
	char comm[16];
};

static const char *kinds[] = {"?", "newtask", "forktp", "mark", "refuse", "incident", "exec"};
static const char *test;
static int quiet;

#define MAXAGG 65536
static struct agg {
	uint64_t ino, run, pidfs;
	uint32_t flags;
	uint64_t n;
} aggs[MAXAGG];
static int naggs;
static uint64_t n_events;

static int on_event(void *ctx, void *data, size_t sz)
{
	struct ev *e = data;
	n_events++;
	if (quiet && e->kind == 3) {
		for (int i = 0; i < naggs; i++)
			if (aggs[i].ino == e->ino && aggs[i].run == e->run && aggs[i].pidfs == e->pidfs &&
			    aggs[i].flags == e->flags) {
				aggs[i].n++;
				return 0;
			}
		if (naggs < MAXAGG)
			aggs[naggs++] = (struct agg){e->ino, e->run, e->pidfs, e->flags, 1};
		return 0;
	}
	printf("EV %s kind=%s run=%llu fl=%u birth=%llu pbirth=%llu pidfs=%llu cpidfs=%llu pid=%u tgid=%u nspid=%u "
	       "lvl=%u nsid=%llu nsino=%u cga=%llu cgn=%llu cgc=%llu ino=%llu a1=%llu tf=%u comm=%.16s\n",
	       test, e->kind < 7 ? kinds[e->kind] : "?", (unsigned long long)e->run, e->flags,
	       (unsigned long long)e->birth, (unsigned long long)e->pbirth, (unsigned long long)e->pidfs,
	       (unsigned long long)e->cpidfs, e->pid, e->tgid, e->nspid, e->lvl, (unsigned long long)e->nsid, e->nsino,
	       (unsigned long long)e->cga, (unsigned long long)e->cgn, (unsigned long long)e->cgc,
	       (unsigned long long)e->ino, (unsigned long long)e->a1, e->tflags, e->comm);
	return 0;
}

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static void fdinfo(const char *name, int fd)
{
	char p[64], line[256];
	snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
	FILE *f = fopen(p, "r");
	if (!f)
		return;
	while (fgets(line, sizeof line, f))
		if (!strncmp(line, "memlock:", 8) || !strncmp(line, "max_entries:", 12) || !strncmp(line, "value_size:", 11))
			printf("MAPINFO %s %s", name, line);
	fclose(f);
}

static void btfsize(struct btf *b, const char *name)
{
	int id = btf__find_by_name_kind(b, name, BTF_KIND_STRUCT);
	printf("BTFSIZE %s %lld\n", name, id > 0 ? (long long)btf__resolve_size(b, id) : -1LL);
}

static int count_keys(int fd)
{
	uint64_t k, next;
	int n = 0;
	void *prev = NULL;
	while (bpf_map_get_next_key(fd, prev, &next) == 0) {
		k = next;
		prev = &k;
		n++;
	}
	return n;
}

#define MAXG 8
int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 4 || strcmp(argv[2], "--"))
		return 2;
	test = argv[1];
	quiet = envl("S06_QUIET", 0);
	const char *objpath = getenv("S06_OBJ") ? getenv("S06_OBJ") : "/bpf/sensor.bpf.o";
	struct bpf_object *obj = bpf_object__open_file(objpath, NULL);
	if (!obj) {
		printf("LOAD-FAIL open %s\n", strerror(errno));
		return 1;
	}
	struct bpf_map *lin = bpf_object__find_map_by_name(obj, "lineage");
	struct bpf_map *rbm = bpf_object__find_map_by_name(obj, "rb");
	bpf_map__set_max_entries(lin, envl("S06_LINEAGE", 65536));
	bpf_map__set_max_entries(rbm, envl("S06_RB", 1 << 24));
	if (bpf_object__load(obj)) {
		printf("LOAD-FAIL load %s\n", strerror(errno));
		return 1;
	}
	int origin_fd = bpf_object__find_map_fd_by_name(obj, "origin");
	int lin_fd = bpf_map__fd(lin);
	int cfg_fd = bpf_object__find_map_fd_by_name(obj, "cfg");
	int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
	struct stat ms;
	if (stat("/mark", &ms)) {
		printf("SETUP-FAIL /mark\n");
		return 1;
	}
	uint32_t k = 0;
	uint64_t v = ((uint64_t)major(ms.st_dev) << 20) | minor(ms.st_dev);
	bpf_map_update_elem(cfg_fd, &k, &v, BPF_ANY);
	k = 2;
	v = envl("S06_REFUSE", 1);
	bpf_map_update_elem(cfg_fd, &k, &v, BPF_ANY);
	printf("CONFIG obj=%s lineage=%u rb=%u refuse=%llu inject=%ld quiet=%d\n", objpath, bpf_map__max_entries(lin),
	       bpf_map__max_entries(rbm), (unsigned long long)v, envl("S06_INJECT", 0), quiet);

	struct bpf_program *p;
	int na = 0, total = 0;
	bpf_object__for_each_program(p, obj) {
		total++;
		if (bpf_program__attach(p))
			na++;
		else
			printf("ATTACH-FAIL %s: %s\n", bpf_program__name(p), strerror(errno));
	}
	printf("ATTACH %d of %d programs\n", na, total);
	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(rbm), on_event, NULL, NULL);

	// groups
	pid_t pids[MAXG];
	int go[2], ng = 0, done[MAXG] = {0}, status[MAXG] = {0};
	if (pipe(go))
		return 1;
	int gs[MAXG], nspec = 0;
	for (int i = 2; i < argc; i++)
		if (!strcmp(argv[i], "--")) {
			if (nspec == MAXG)
				return 2;
			gs[nspec++] = i + 1;
			argv[i] = NULL; // ends the previous group's argv
		}
	for (int gi = 0; gi < nspec; gi++) {
		int s = gs[gi], e = s;
		while (e < argc && argv[e])
			e++;
		if (e - s < 3)
			return 2;
		long run = strtol(argv[s], NULL, 10);
		const char *cg = argv[s + 1];
		pid_t c = fork();
		if (c == 0) {
			char rs[32];
			snprintf(rs, sizeof rs, "%ld", run);
			setenv("S06_TEST", test, 1);
			setenv("S06_RUN", rs, 1);
			if (strcmp(cg, "-")) {
				char path[256];
				snprintf(path, sizeof path, "/sys/fs/cgroup/s06/%s/cgroup.procs", cg);
				int fd = open(path, O_WRONLY);
				if (fd < 0 || write(fd, "0", 1) != 1)
					_exit(126);
				close(fd);
			}
			close(go[1]);
			char ch;
			if (read(go[0], &ch, 1) != 0)
				_exit(127);
			execv(argv[s + 2], argv + s + 2);
			_exit(127);
		}
		int pfd = syscall(SYS_pidfd_open, c, 0);
		struct stat ps;
		fstat(pfd, &ps);
		if (run > 0) {
			struct origin o = {.run = run, .birth = (1ULL << 63) | ((uint64_t)run << 32) | ng, .flags = 2};
			if (bpf_map_update_elem(origin_fd, &pfd, &o, BPF_NOEXIST)) {
				printf("ENROLL-FAIL %s\n", strerror(errno));
				return 1;
			}
			if (ng == 0 && envl("S06_INJECT", 0)) {
				uint32_t ik = 1;
				uint64_t iv = c;
				bpf_map_update_elem(cfg_fd, &ik, &iv, BPF_ANY);
			}
		}
		printf("GROUP %s g=%d run=%ld cg=%s pid=%d pidfs=%llu cmd=%s\n", test, ng, run, cg, c,
		       (unsigned long long)ps.st_ino, argv[s + 2]);
		close(pfd);
		pids[ng++] = c;
	}
	close(go[0]);
	struct timespec t0, t1, ts;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	close(go[1]); // release every group at once
	int left = ng, sample = envl("S06_SAMPLE", 0), maxlive = 0;
	long long last = 0;
	time_t deadline = time(NULL) + envl("S06_TIMEOUT", 600);
	while (left) {
		ring_buffer__poll(rb, 20);
		for (int g = 0; g < ng; g++) {
			int st;
			if (!done[g] && waitpid(pids[g], &st, WNOHANG) == pids[g]) {
				done[g] = 1;
				status[g] = st;
				left--;
			}
		}
		clock_gettime(CLOCK_MONOTONIC, &ts);
		long long now = ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
		if (sample && now - last >= 100) {
			int n = count_keys(lin_fd);
			if (n > maxlive)
				maxlive = n;
			last = now;
		}
		if (time(NULL) > deadline) {
			printf("TIMEOUT %s\n", test);
			for (int g = 0; g < ng; g++)
				if (!done[g])
					kill(pids[g], SIGKILL);
			deadline = time(NULL) + 30;
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	for (int quiet_polls = 0; quiet_polls < 5;)
		quiet_polls = ring_buffer__poll(rb, 50) > 0 ? 0 : quiet_polls + 1;
	for (int g = 0; g < ng; g++)
		printf("EXIT %s g=%d status=%d signal=%d\n", test, g, WIFEXITED(status[g]) ? WEXITSTATUS(status[g]) : -1,
		       WIFSIGNALED(status[g]) ? WTERMSIG(status[g]) : 0);
	for (int i = 0; i < naggs; i++)
		printf("MARKAGG %s ino=%llu run=%llu pidfs=%llu fl=%u n=%llu\n", test, (unsigned long long)aggs[i].ino,
		       (unsigned long long)aggs[i].run, (unsigned long long)aggs[i].pidfs, aggs[i].flags,
		       (unsigned long long)aggs[i].n);
	static const char *sn[] = {"emitted", "reserve_fail", "refuse_storage", "refuse_capacity", "incident",
				   "alloc_enrolled", "newtask_enrolled", "newtask_missing", "lineage_del", "births",
				   "stage2_missed", "fexit_mark_writes"};
	printf("STATS %s", test);
	for (uint32_t i = 0; i < 12; i++) {
		uint64_t c = 0;
		bpf_map_lookup_elem(stats_fd, &i, &c);
		printf(" %s=%llu", sn[i], (unsigned long long)c);
	}
	printf(" received=%llu\n", (unsigned long long)n_events);
	// per program: the runs the kernel's BPF recursion guard skipped (it guards tracing programs, not LSM)
	bpf_object__for_each_program(p, obj) {
		struct bpf_prog_info pi = {};
		__u32 len = sizeof(pi);
		if (!bpf_prog_get_info_by_fd(bpf_program__fd(p), &pi, &len))
			printf("PROGSTAT %s %s recursion_misses=%llu\n", test, bpf_program__name(p),
			       (unsigned long long)pi.recursion_misses);
	}
	printf("WALL %s ms=%lld\n", test, (t1.tv_sec - t0.tv_sec) * 1000LL + (t1.tv_nsec - t0.tv_nsec) / 1000000);
	printf("LINEAGE %s live_at_end=%d max_sampled=%d\n", test, count_keys(lin_fd), maxlive);
	fdinfo("lineage", lin_fd);
	fdinfo("origin", origin_fd);
	struct btf *vb = btf__load_vmlinux_btf();
	if (vb) {
		btfsize(vb, "bpf_local_storage_elem");
		btfsize(vb, "bpf_local_storage");
		btfsize(vb, "htab_elem");
	}
	printf("SIZEOF origin=%zu lin=%d ev=%zu\n", sizeof(struct origin), 24, sizeof(struct ev));
	return 0;
}
