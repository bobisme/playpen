// S08 spike loader (bn-253y). Throwaway. Loads the sensor as a new epoch (a random 64-bit number),
// pins its maps under /sys/fs/bpf/s08 (meta last, so a reader that finds meta finds the rest), attaches
// every program, writes /run/s08/loader.ready and waits. The links are not pinned: when the loader dies
// the programs detach. SIGTERM prints each program's recursion misses and exits.
// Environment: S08_OBJ (object), S08_RB (ring bytes), S08_LINEAGE (live-lineage entries),
// S08_SLOWTRACE (fault injection: an empty bpf_loop of that many iterations in the second stage).
#include "util.h"
#include "common.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <sys/sysmacros.h>

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static uint64_t ino_of(const char *p)
{
	struct stat s;
	return stat(p, &s) ? 0 : s.st_ino;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	const char *objpath = getenv("S08_OBJ") ? getenv("S08_OBJ") : "/bpf/sensor.bpf.o";
	struct bpf_object *obj = bpf_object__open_file(objpath, NULL);
	if (!obj) {
		printf("LOAD-FAIL open %s\n", strerror(errno));
		return 1;
	}
	bpf_map__set_max_entries(bpf_object__find_map_by_name(obj, "rb"), envl("S08_RB", 1 << 24));
	bpf_map__set_max_entries(bpf_object__find_map_by_name(obj, "lineage"), envl("S08_LINEAGE", 65536));
	if (bpf_object__load(obj)) {
		printf("LOAD-FAIL load %s\n", strerror(errno));
		return 1;
	}
	uint64_t epoch = rand64();
	struct stat ms;
	if (stat("/mark", &ms)) {
		printf("SETUP-FAIL /mark\n");
		return 1;
	}
	int cfg = bpf_object__find_map_fd_by_name(obj, "cfg");
	uint64_t cv[C_N] = {0};
	cv[C_MARKDEV] = ((uint64_t)major(ms.st_dev) << 20) | minor(ms.st_dev);
	cv[C_CORRUPT_INO] = ino_of("/mark/corrupt");
	cv[C_SHORT_INO] = ino_of("/mark/short");
	cv[C_EPOCH] = epoch;
	cv[C_SLOWTRACE] = envl("S08_SLOWTRACE", 0);
	for (uint32_t k = 0; k < C_N; k++)
		if (bpf_map_update_elem(cfg, &k, &cv[k], BPF_ANY)) {
			printf("SETUP-FAIL cfg %s\n", strerror(errno));
			return 1;
		}
	struct bpf_program *p;
	int na = 0, total = 0;
	uint64_t traceid = 0;
	bpf_object__for_each_program(p, obj) {
		total++;
		if (bpf_program__attach(p))
			na++;
		else
			printf("ATTACH-FAIL %s: %s\n", bpf_program__name(p), strerror(errno));
		if (!strcmp(bpf_program__name(p), "task_newtask")) {
			struct bpf_prog_info pi = {};
			__u32 len = sizeof pi;
			if (!bpf_prog_get_info_by_fd(bpf_program__fd(p), &pi, &len))
				traceid = pi.id;
		}
	}
	int meta = bpf_object__find_map_fd_by_name(obj, "meta");
	uint64_t mv[M_N] = {epoch, traceid, (uint64_t)na, (uint64_t)total};
	for (uint32_t k = 0; k < M_N; k++)
		bpf_map_update_elem(meta, &k, &mv[k], BPF_ANY);
	mkdir(PIN, 0700);
	static const char *pins[] = {"rb", "rc", "runs", "origin", "gc", "cfg", "lineage", "meta"};
	for (unsigned i = 0; i < sizeof pins / sizeof *pins; i++) {
		char path[128];
		snprintf(path, sizeof path, PIN "/%s", pins[i]);
		if (bpf_map__pin(bpf_object__find_map_by_name(obj, pins[i]), path)) {
			printf("SETUP-FAIL pin %s: %s\n", pins[i], strerror(errno));
			return 1;
		}
	}
	printf("LOADER pid=%d epoch=%016llx obj=%s rb=%ld lineage=%ld slowtrace=%ld traceid=%llu\n", getpid(),
	       (unsigned long long)epoch, objpath, envl("S08_RB", 1 << 24), envl("S08_LINEAGE", 65536),
	       envl("S08_SLOWTRACE", 0), (unsigned long long)traceid);
	printf("ATTACH %d of %d programs\n", na, total);
	char ready[64];
	snprintf(ready, sizeof ready, "%016llx\n", (unsigned long long)epoch);
	int fd = open("/run/s08/loader.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, ready, strlen(ready)) < 0 || close(fd) || rename("/run/s08/loader.tmp", "/run/s08/loader.ready")) {
		printf("SETUP-FAIL ready %s\n", strerror(errno));
		return 1;
	}
	sigset_t ss;
	sigemptyset(&ss);
	sigaddset(&ss, SIGTERM);
	sigprocmask(SIG_BLOCK, &ss, NULL);
	int sig;
	sigwait(&ss, &sig);
	bpf_object__for_each_program(p, obj) {
		struct bpf_prog_info pi = {};
		__u32 len = sizeof pi;
		if (!bpf_prog_get_info_by_fd(bpf_program__fd(p), &pi, &len))
			printf("PROGSTAT epoch=%016llx %s recursion_misses=%llu\n", (unsigned long long)epoch,
			       bpf_program__name(p), (unsigned long long)pi.recursion_misses);
	}
	return 0;
}
