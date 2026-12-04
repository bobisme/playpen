// S07 spike loader/harness (bn-24im). Throwaway.
//   loader paths DRIVER TEST...      attach every program, run each test enrolled, print its events
//   loader bench N CMD...             alternate detached/attached runs of CMD (not enrolled); N pairs
//   loader bench-enrolled N CMD...    same, with CMD enrolled (its events are emitted and drained)
//   loader overlay CMD...             attach, run CMD enrolled, print events (for the overlay check)
#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct ev {
	unsigned long long ts;
	unsigned int hook, pid, tgid, dev;
	unsigned long long cgid;
	long long ret;
	unsigned long long a1, a2, ino;
	char comm[16];
	char fs[8];
};

static const char *hookname(unsigned h)
{
	static const char *n[128] = {
		[1] = "lsm:file_open", "lsm:file_permission", "lsm:file_truncate", "lsm:path_truncate",
		"lsm:mmap_file", "lsm:file_mprotect", "lsm:path_unlink", "lsm:path_rename", "lsm:path_chmod",
		"lsm:inode_setxattr", "lsm:bprm_check_security", "lsm:bprm_committed_creds",
		"lsm:socket_connect", "lsm:socket_sendmsg",
		[20] = "fexit:vfs_write", "fexit:vfs_writev", "fexit:vfs_read", "fexit:vfs_readv",
		"fexit:vfs_copy_file_range", "fexit:do_splice", "fexit:do_splice_direct", "fexit:do_sendfile",
		"fexit:do_truncate", "fexit:vfs_fallocate", "fexit:vfs_unlink", "fexit:vfs_rename",
		"fexit:notify_change", "fexit:vfs_setxattr", "fexit:io_write", "fentry:aio_complete_rw",
		"fexit:tcp_sendmsg", "fexit:udp_sendmsg", "fexit:__sys_connect", "fexit:generic_perform_write",
		"fexit:ext4_page_mkwrite", "fexit:vfs_fsync_range", "fexit:bprm_execve", "fexit:filemap_fault",
		[60] = "tp:sched_process_exec", "tp:io_uring_complete", "tp:io_uring_submit_req",
		"tp:writeback_dirty_folio", "tp:sys_exit", "tp:inet_sock_set_state", "tp:sched_process_fork",
		"tp:io_uring_complete(unenrolled-task)",
		[70] = "lsm:ptrace_access_check", "lsm:path_link", "lsm:path_symlink", "lsm:path_mknod",
		"lsm:path_mkdir", "lsm:path_chown", "lsm:inode_setattr", "lsm:inode_removexattr",
		"lsm:unix_stream_connect", "lsm:unix_may_send",
		[85] = "fexit:process_vm_rw", "fexit:mem_rw", "fexit:ptrace_access_vm", "fexit:generic_ptrace_pokedata",
		"fexit:vfs_link", "fexit:vfs_symlink", "fexit:vfs_mknod", "fexit:vfs_mkdir", "fexit:vfs_removexattr",
		"fexit:unix_stream_sendmsg", "fexit:unix_dgram_sendmsg", "fexit:__x64_sys_vmsplice", "fexit:shmem_fault",
		"fentry:fault_dirty_shared_page", "fexit:do_page_mkwrite", "fexit:iomap_dio_complete",
		"fexit:iomap_dio_complete(unenrolled-task)", "fentry:aio_complete_rw(unenrolled-task)",
		"fexit:arch_ptrace", "fexit:ptrace_request", "fexit:vfs_fsync", "fexit:__x64_sys_fsync/fdatasync",
		[110] = "fexit:udp_sendmsg", "lsm:socket_sendmsg(dest)",
	};
	return h < 128 && n[h] ? n[h] : "?";
}

static const char *cur_test = "";
static unsigned long long n_events;

static int on_event(void *ctx, void *data, size_t sz)
{
	struct ev *e = data;
	n_events++;
	if (ctx)
		printf("EV %s hook=%s comm=%s pid=%u tgid=%u cg=%llu ret=%lld a1=%llu a2=%llu ino=%llu dev=%u:%u fs=%.8s\n",
		       cur_test, hookname(e->hook), e->comm, e->pid, e->tgid, e->cgid, e->ret, e->a1, e->a2, e->ino,
		       e->dev >> 20, e->dev & 0xfffff, e->fs);
	return 0;
}

static struct bpf_object *obj;
static struct bpf_link *links[256];
static int nlinks;
static int tracked_fd, stats_fd;
static struct ring_buffer *rb;

static int attach_all(int verbose)
{
	struct bpf_program *p;
	nlinks = 0;
	const char *skip = getenv("S07_SKIP");
	bpf_object__for_each_program(p, obj) {
		char key[96], list[2048];
		snprintf(key, sizeof key, ",%s,", bpf_program__name(p));
		snprintf(list, sizeof list, ",%s,", skip ? skip : "");
		if (strstr(list, key))
			continue;
		struct bpf_link *l = bpf_program__attach(p);
		if (!l) {
			fprintf(stderr, "ATTACH-FAIL %s: %s\n", bpf_program__name(p), strerror(errno));
			continue;
		}
		if (verbose)
			printf("ATTACHED %s %s\n", bpf_program__section_name(p), bpf_program__name(p));
		else if (!nlinks)
			fprintf(stderr, "attaching (skip list: %s)\n", skip ? skip : "none");
		links[nlinks++] = l;
	}
	return nlinks;
}

static void detach_all(void)
{
	for (int i = 0; i < nlinks; i++)
		bpf_link__destroy(links[i]);
	nlinks = 0;
}

static void clear_tracked(void)
{
	unsigned int k, next;
	while (bpf_map_get_next_key(tracked_fd, NULL, &next) == 0)
		bpf_map_delete_elem(tracked_fd, &next);
	(void)k;
}

static void drain(void *ctx)
{
	int quiet = 0;
	while (quiet < 3) {
		int n = ring_buffer__poll(rb, 50);
		quiet = n > 0 ? 0 : quiet + 1;
	}
	(void)ctx;
}

// Fork CMD, enroll it (or not) before it execs, wait for it, return wall time in ns.
static long long run(char **cmd, int enroll, int *status)
{
	int go[2];
	if (pipe(go))
		exit(1);
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	pid_t p = fork();
	if (p == 0) {
		char c;
		close(go[1]);
		if (read(go[0], &c, 1) != 1)
			_exit(127);
		execv(cmd[0], cmd);
		_exit(127);
	}
	close(go[0]);
	if (enroll) {
		unsigned int k = p;
		unsigned char one = 1;
		bpf_map_update_elem(tracked_fd, &k, &one, BPF_ANY);
	}
	if (write(go[1], "g", 1) != 1)
		exit(1);
	close(go[1]);
	int st;
	if (enroll) {
		// drain while it runs so the ring buffer does not fill
		while (waitpid(p, &st, WNOHANG) == 0)
			ring_buffer__poll(rb, 10);
	} else
		waitpid(p, &st, 0);
	clock_gettime(CLOCK_MONOTONIC, &b);
	if (status)
		*status = st;
	return (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec);
}

static unsigned long long stat_get(int k)
{
	unsigned long long v = 0;
	bpf_map_lookup_elem(stats_fd, &k, &v);
	return v;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 3)
		return 2;
	obj = bpf_object__open_file("/bpf/sensor.bpf.o", NULL);
	if (!obj || bpf_object__load(obj)) {
		fprintf(stderr, "load failed: %s\n", strerror(errno));
		return 1;
	}
	tracked_fd = bpf_object__find_map_fd_by_name(obj, "tracked");
	stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
	int verbose = 1;
	rb = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "rb"), on_event, &verbose, NULL);

	if (!strcmp(argv[1], "paths") || !strcmp(argv[1], "overlay")) {
		struct bpf_program *p;
		int na = attach_all(1);
		int total = 0;
		bpf_object__for_each_program(p, obj) total++;
		printf("ATTACH %d of %d programs\n", na, total);
		if (!strcmp(argv[1], "overlay")) {
			cur_test = "overlay";
			int st;
			run(argv + 2, 1, &st);
			drain(&verbose);
			printf("EXIT overlay status=%d\n", WEXITSTATUS(st));
		} else {
			for (int i = 3; i < argc; i++) {
				char *cmd[] = {argv[2], argv[i], NULL};
				cur_test = argv[i];
				clear_tracked();
				int st;
				run(cmd, 1, &st);
				drain(&verbose);
				printf("EXIT %s status=%d\n", argv[i], WEXITSTATUS(st));
			}
		}
		printf("STATS emitted=%llu reserve_fail=%llu\n", stat_get(0), stat_get(1));
		detach_all();
		return 0;
	}
	if (!strcmp(argv[1], "bench") || !strcmp(argv[1], "bench-enrolled")) {
		int enroll = !strcmp(argv[1], "bench-enrolled");
		int n = atoi(argv[2]);
		char **cmd = argv + 3;
		verbose = 0;
		struct ring_buffer *quiet = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "rb"), on_event, NULL, NULL);
		rb = quiet;
		for (int i = 0; i < n; i++) {
			// alternate the order inside each pair to spread drift
			for (int j = 0; j < 2; j++) {
				int on = (i + j) % 2, na = 0;
				if (on)
					na = attach_all(0);
				clear_tracked();
				unsigned long long e0 = n_events;
				int st;
				long long ns = run(cmd, enroll && on, &st);
				if (on) {
					drain(NULL);
					detach_all();
				}
				printf("BENCH %s sample=%d probes=%s ns=%lld status=%d events=%llu programs=%d\n", argv[1], i,
				       on ? "on" : "off", ns, WEXITSTATUS(st), n_events - e0, na);
			}
		}
		printf("STATS emitted=%llu reserve_fail=%llu\n", stat_get(0), stat_get(1));
		return 0;
	}
	return 2;
}
