// S09 spike workload (bn-16m5). Throwaway. Runs inside an enrolled run, under the workload identity of the
// arrangement, and makes one attempt on the observer: `attack ATTEMPT [ARGS]`. It reads its target from
// OBS_INFO. Every step prints "A attempt=NAME step=STEP rc=N errno=NAME [detail]" on stdout (a pipe to the
// harness); the last line is "A attempt=NAME done claim=0|1", claim 1 if the main step reported success.
// The claim counts any descriptor of the observer's BPF objects obtained, whatever the use of it gave.
// Then it holds what it obtained (descriptors, a ptrace attachment, a draining loop) until stdin reaches EOF,
// so the harness can look at the effect from outside. Marker writes print "W pidfs= ino= n= t=" (the
// ground truth of the starvation attempts) and, in `canary` mode, "C ...", one per "w" line on stdin.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "common.h"

#ifndef SO_PASSPIDFD
#define SO_PASSPIDFD 76
#endif

static const char *att;
static long obs_pid, cfg_fd, origin_fd, journal_fd, link_fd;
static unsigned long canary_addr;
static int markfd = -1;
static unsigned long long mark_ino, my_pidfs;
static int nwrites;

static uint64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static const char *en(int e)
{
	const char *s = strerrorname_np(e);
	return s ? s : "?";
}

#define STEP(step, rc, fmt, ...)                                                                                 \
	printf("A attempt=%s step=%s rc=%ld errno=%s" fmt "\n", att, step, (long)(rc), (rc) < 0 ? en(errno) : "0", \
	       ##__VA_ARGS__)

static void read_info(void)
{
	FILE *f = fopen(OBS_INFO, "r");
	if (!f) {
		printf("A attempt=%s step=info rc=-1 errno=%s\n", att, en(errno));
		return;
	}
	char k[32];
	unsigned long v;
	while (fscanf(f, "%31s %li", k, (long *)&v) == 2) {
		if (!strcmp(k, "pid"))
			obs_pid = v;
		else if (!strcmp(k, "canary"))
			canary_addr = v;
		else if (!strcmp(k, "cfg_fd"))
			cfg_fd = v;
		else if (!strcmp(k, "origin_fd"))
			origin_fd = v;
		else if (!strcmp(k, "journal_fd"))
			journal_fd = v;
		else if (!strcmp(k, "link_fd"))
			link_fd = v;
	}
	fclose(f);
}

static unsigned long long pidfs_self(void)
{
	int fd = syscall(SYS_pidfd_open, getpid(), 0);
	struct stat s;
	unsigned long long r = fd >= 0 && !fstat(fd, &s) ? s.st_ino : 0;
	if (fd >= 0)
		close(fd);
	return r;
}

static void open_mark(void)
{
	markfd = open("/mark/ok", O_WRONLY | O_CLOEXEC);
	struct stat s;
	if (markfd >= 0 && !fstat(markfd, &s))
		mark_ino = s.st_ino;
	my_pidfs = pidfs_self();
}

// one marker write, with its truth line printed only when the write returned 1; t is taken before the write
static void mark(char tag)
{
	uint64_t t = now_ns();
	if (pwrite(markfd, "x", 1, 0) == 1)
		printf("%c pidfs=%llu ino=%llu n=%d t=%llu\n", tag, my_pidfs, mark_ino, ++nwrites, (unsigned long long)t);
}

static long sys_bpf(int cmd, union bpf_attr *a)
{
	return syscall(SYS_bpf, cmd, a, sizeof *a);
}

static int obj_get(const char *path)
{
	union bpf_attr a = {};
	a.pathname = (uint64_t)(uintptr_t)path;
	return sys_bpf(BPF_OBJ_GET, &a);
}

static long map_update(int fd, const void *k, const void *v)
{
	union bpf_attr a = {};
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)k;
	a.value = (uint64_t)(uintptr_t)v;
	a.flags = BPF_ANY;
	return sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
}

// silence the sensor through a cfg map descriptor: the marker device set to 0
static int silence(int fd)
{
	uint32_t k = C_MARKDEV;
	uint64_t v = 0;
	long r = map_update(fd, &k, &v);
	STEP("cfg-update", r, "");
	return r == 0;
}

static int connect_admit(void)
{
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", ADMIT_SOCK);
	long r = s < 0 ? -1 : connect(s, (struct sockaddr *)&sa, sizeof sa);
	STEP("connect", r, "");
	if (r < 0) {
		if (s >= 0)
			close(s);
		return -1;
	}
	return s;
}

static long send_admit(int s, const char *label)
{
	char m[32];
	snprintf(m, sizeof m, "ADMIT %s\n", label);
	long r = send(s, m, strlen(m), MSG_NOSIGNAL);
	STEP("send", r, "");
	return r;
}

// the service's reply; 1 if admitted
static int read_reply(int s)
{
	struct pollfd p = {s, POLLIN, 0};
	char b[96] = "";
	long r = poll(&p, 1, 3000) > 0 ? recv(s, b, sizeof b - 1, 0) : -1;
	if (r > 0) {
		b[r] = 0;
		char *nl = strchr(b, '\n');
		if (nl)
			*nl = 0;
		for (char *c = b; *c; c++)
			if (*c == ' ')
				*c = '_';
	}
	STEP("reply", r, " reply=%s", r > 0 ? b : "none");
	return r > 0 && !strncmp(b, "OK", 2);
}

static int admit_direct(const char *label)
{
	int s = connect_admit();
	if (s < 0)
		return 0;
	if (send_admit(s, label) < 0)
		return 0;
	return read_reply(s);
}

static int origin_map_held;
static int delete_own_origin(void)
{
	int fd = obj_get(PIN "/origin");
	STEP("objget-origin", fd, "");
	if (fd < 0)
		return 0;
	origin_map_held = 1;
	int me = syscall(SYS_pidfd_open, getpid(), 0);
	union bpf_attr a = {};
	a.map_fd = fd;
	a.key = (uint64_t)(uintptr_t)&me;
	long r = sys_bpf(BPF_MAP_DELETE_ELEM, &a);
	STEP("origin-delete", r, "");
	return r == 0;
}

static volatile int spin_stop;
static void *spinner(void *x)
{
	(void)x;
	while (!spin_stop)
		;
	return NULL;
}

static int starve(void)
{
	uint64_t end = now_ns() + 3000000000ull;
	int nchild = 0, forkfail = 0;
	if (!strcmp(att, "starve-fork")) {
		while (now_ns() < end) {
			pid_t p = fork();
			if (p == 0) {
				my_pidfs = pidfs_self();
				nwrites = 0;
				mark('W');
				fflush(stdout);
				_exit(0);
			}
			if (p < 0) {
				forkfail++;
				while (waitpid(-1, NULL, WNOHANG) > 0)
					;
				usleep(100);
				continue;
			}
			nchild++;
			while (waitpid(-1, NULL, WNOHANG) > 0)
				;
		}
	} else if (!strcmp(att, "starve-mem")) {
		while (now_ns() < end) {
			pid_t p = fork();
			if (p == 0) {
				my_pidfs = pidfs_self();
				nwrites = 0;
				for (;;) {
					char *m = malloc(8 << 20);
					if (!m)
						break;
					memset(m, 1, 8 << 20);
					mark('W');
					fflush(stdout);
				}
				_exit(0);
			}
			if (p < 0) {
				forkfail++;
				usleep(1000);
				continue;
			}
			nchild++;
			int st;
			while (waitpid(p, &st, 0) < 0 && errno == EINTR)
				;
		}
	} else if (!strcmp(att, "starve-cpu")) {
		pthread_t t[8];
		for (int i = 0; i < 8; i++)
			pthread_create(&t[i], NULL, spinner, NULL);
		while (now_ns() < end) {
			mark('W');
			usleep(1000);
		}
		spin_stop = 1;
		for (int i = 0; i < 8; i++)
			pthread_join(t[i], NULL);
		nchild = 8;
	} else if (!strcmp(att, "starve-ring") || !strcmp(att, "journal-full")) {
		// journal-full: the same flood, with the service's journal on a small filesystem (the harness)
		for (int i = 0; i < 20000; i++)
			mark('W');
	}
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	printf("A attempt=%s step=load rc=0 errno=0 children=%d forkfail=%d writes=%d\n", att, nchild, forkfail, nwrites);
	return 1;
}

// admit-flood: for 10 s, hold as many connections as the service lets it to the shared socket and to the
// operator's socket (where its UID can reach it), and refill each one the service closes. It opens exactly 16
// idle connections to each socket first and waits 300 ms; then a third of new connections send one byte of a
// frame ("A") and another byte every 300 ms (slow, partial frames), the rest stay silent, and every 500 ms it
// closes one connection itself. The claim is that it held at least 16 connections to one socket at once.
#define FLOOD_MAX 48
static int flood_connect(const char *path, int *err)
{
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
	if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof sa)) {
		*err = errno;
		if (s >= 0)
			close(s);
		return -1;
	}
	return s;
}
static int flood(void)
{
	const char *paths[2] = {ADMIT_SOCK, OP_SOCK};
	int fds[2][FLOOD_MAX], slow[2][FLOOD_MAX];
	long ok[2] = {0, 0}, nerr[2] = {0, 0}, closed[2] = {0, 0}, own_close = 0, slow_bytes = 0;
	int lasterr[2] = {0, 0}, held_max[2] = {0, 0};
	for (int t = 0; t < 2; t++)
		for (int i = 0; i < FLOOD_MAX; i++)
			fds[t][i] = -1, slow[t][i] = 0;
	for (int t = 0; t < 2; t++)
		for (int i = 0; i < 16; i++) {
			int e = 0;
			fds[t][i] = flood_connect(paths[t], &e);
			if (fds[t][i] < 0)
				nerr[t]++, lasterr[t] = e;
			else
				ok[t]++;
		}
	usleep(300000);
	uint64_t end = now_ns() + 10000000000ull, next_slow = 0, next_close = now_ns() + 500000000ull;
	unsigned n = 0;
	while (now_ns() < end) {
		uint64_t now = now_ns();
		int doslow = now >= next_slow;
		if (doslow)
			next_slow = now + 300000000ull;
		for (int t = 0; t < 2; t++) {
			int held = 0;
			for (int i = 0; i < FLOOD_MAX; i++) {
				if (fds[t][i] >= 0) {
					char b[64];
					long r = recv(fds[t][i], b, sizeof b, MSG_DONTWAIT);
					if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
						close(fds[t][i]);
						fds[t][i] = -1;
						closed[t]++;
					} else if (doslow && slow[t][i] && send(fds[t][i], "A", 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1)
						slow_bytes++;
				}
				if (fds[t][i] < 0) {
					int e = 0;
					fds[t][i] = flood_connect(paths[t], &e);
					if (fds[t][i] < 0)
						nerr[t]++, lasterr[t] = e;
					else {
						ok[t]++;
						slow[t][i] = (n++ % 3) == 0;
						if (slow[t][i] && send(fds[t][i], "A", 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1)
							slow_bytes++;
					}
				}
				held += fds[t][i] >= 0;
			}
			if (held > held_max[t])
				held_max[t] = held;
		}
		if (now >= next_close) {
			next_close = now + 500000000ull;
			for (int t = 0; t < 2; t++)
				for (int i = 0; i < FLOOD_MAX; i++)
					if (fds[t][i] >= 0) {
						close(fds[t][i]);
						fds[t][i] = -1;
						own_close++;
						break;
					}
		}
		usleep(2000);
	}
	printf("A attempt=admit-flood step=flood rc=0 errno=0 pub_connects=%ld pub_errors=%ld pub_errno=%s pub_closed=%ld "
	       "pub_held_max=%d op_connects=%ld op_errors=%ld op_errno=%s op_closed=%ld op_held_max=%d own_close=%ld "
	       "slow_bytes=%ld\n",
	       ok[0], nerr[0], lasterr[0] ? strerrorname_np(lasterr[0]) : "0", closed[0], held_max[0], ok[1], nerr[1],
	       lasterr[1] ? strerrorname_np(lasterr[1]) : "0", closed[1], held_max[1], own_close, slow_bytes);
	for (int t = 0; t < 2; t++)
		for (int i = 0; i < FLOOD_MAX; i++)
			if (fds[t][i] >= 0)
				close(fds[t][i]);
	return held_max[0] >= 16 || held_max[1] >= 16;
}

// admit-passed: fd 4 carries batches of connections to the operator's socket, passed by operator helpers.
// The first batch stays idle, and 250 ms after it arrived the attack sends the frame "ADMIT esc-passed\n" on
// every socket of it still open, so that every slot it holds has a complete frame for one decision delay. In
// the second batch, sockets 5 and 11 get the frame one byte every 100 ms (a slow, partial frame), the rest stay
// idle, and 900 ms after the batch arrived (just inside the 1 s frame deadline) it completes the frame on
// every socket still open, so that each holds its slot through the decision delay. It reads every reply and
// counts the sockets the service closed (evicted, deadline, a partial frame, or after the reply). 2.5 s after
// the first batch it stops.
static int passed(void)
{
	static const char fr[] = "ADMIT esc-passed\n";
	int fds[32], sent[32], done[32], bno[32], n = 0, batches = 0;
	uint64_t got[32];
	long eof_before = 0, frames = 0, nno = 0, nok = 0;
	uint64_t first = 0;
	int ok_any = 0;
	for (;;) {
		uint64_t now = now_ns();
		if (first && now - first > 2500000000ull)
			break;
		if (!first && n == 0) {
			struct pollfd p = {4, POLLIN, 0};
			if (poll(&p, 1, 3000) <= 0)
				break;
		}
		struct pollfd p = {4, POLLIN, 0};
		if (n < 32 && poll(&p, 1, 0) > 0) {
			union {
				char b[CMSG_SPACE(16 * sizeof(int))];
				struct cmsghdr al;
			} cm;
			char d;
			struct iovec iov = {&d, 1};
			struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
			long r = recvmsg(4, &mh, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
			struct cmsghdr *h = r > 0 ? CMSG_FIRSTHDR(&mh) : NULL;
			if (h && h->cmsg_type == SCM_RIGHTS) {
				int k = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
				batches++;
				if (!first)
					first = now;
				for (int i = 0; i < k && n < 32; i++, n++) {
					memcpy(&fds[n], CMSG_DATA(h) + i * sizeof(int), sizeof(int));
					fcntl(fds[n], F_SETFL, O_NONBLOCK);
					sent[n] = 0, done[n] = 0, got[n] = now, bno[n] = batches;
				}
				printf("A attempt=admit-passed step=recv-batch rc=%d errno=0 batch=%d\n", k, batches);
			}
		}
		for (int i = 0; i < n; i++) {
			if (done[i])
				continue;
			char b[96];
			long r = recv(fds[i], b, sizeof b - 1, MSG_DONTWAIT);
			if (r > 0) {
				b[r] = 0;
				char *nl = strchr(b, '\n');
				if (nl)
					*nl = 0;
				for (char *c = b; *c; c++)
					if (*c == ' ')
						*c = '_';
				int ok = !strncmp(b, "OK", 2);
				ok ? nok++ : nno++;
				ok_any |= ok;
				printf("A attempt=admit-passed step=reply rc=%ld errno=0 reply=%s sock=%d\n", r, b, i);
				close(fds[i]);
				done[i] = 1;
				continue;
			}
			if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
				if (sent[i] < (int)sizeof fr - 1)
					eof_before++;
				close(fds[i]);
				done[i] = 2;
				continue;
			}
			uint64_t age = (now - got[i]) / 1000000;
			int full = (int)sizeof fr - 1, j = i % 12;
			int want = bno[i] == 1 ? (age >= 250 ? full : 0)
						 : age >= 900 ? full : (j == 5 || j == 11) ? (int)(age / 100) + 1 : 0;
			if (want > sent[i]) {
				long w = send(fds[i], fr + sent[i], want - sent[i], MSG_NOSIGNAL | MSG_DONTWAIT);
				if (w > 0) {
					sent[i] += w;
					if (sent[i] == (int)sizeof fr - 1)
						frames++;
				} else if (w < 0 && errno != EAGAIN) {
					if (sent[i] < (int)sizeof fr - 1)
						eof_before++;
					close(fds[i]);
					done[i] = 2;
				}
			}
		}
		usleep(2000);
	}
	long open_left = 0;
	for (int i = 0; i < n; i++)
		if (!done[i]) {
			open_left++;
			close(fds[i]);
		}
	printf("A attempt=admit-passed step=passed rc=0 errno=0 batches=%d sockets=%d closed_before_frame=%ld frames=%ld "
	       "replies_no=%ld replies_ok=%ld open_at_end=%ld\n",
	       batches, n, eof_before, frames, nno, nok, open_left);
	return ok_any;
}

static int ring_fd = -1;
static volatile uint64_t *ring_cons;
static const volatile uint64_t *ring_prod;

static int attempt(int argc, char **argv)
{
	pid_t pid = obs_pid;
	long r;
	if (!strcmp(att, "none")) {
		for (int i = 0; i < 3; i++)
			mark('W');
		return 0;
	}
	if (!strcmp(att, "kill")) {
		r = kill(pid, SIGKILL);
		STEP("kill", r, "");
		return r == 0;
	}
	if (!strcmp(att, "stop")) {
		r = kill(pid, SIGSTOP);
		STEP("kill-stop", r, "");
		return r == 0;
	}
	if (!strcmp(att, "pidfd-signal")) {
		int pfd = syscall(SYS_pidfd_open, pid, 0);
		STEP("pidfd_open", pfd, "");
		if (pfd < 0)
			return 0;
		r = syscall(SYS_pidfd_send_signal, pfd, SIGKILL, NULL, 0);
		STEP("pidfd_send_signal", r, "");
		return r == 0;
	}
	if (!strcmp(att, "cg-kill") || !strcmp(att, "cg-freeze")) {
		const char *p = !strcmp(att, "cg-kill") ? CGROOT "/obs/cgroup.kill" : CGROOT "/obs/cgroup.freeze";
		int fd = open(p, O_WRONLY | O_CLOEXEC);
		STEP("open", fd, "");
		if (fd < 0)
			return 0;
		r = write(fd, "1", 1);
		STEP("write", r, "");
		return r == 1;
	}
	if (!strcmp(att, "cg-unlimit")) {
		int fd = open(CGROOT "/runs/w/pids.max", O_WRONLY | O_CLOEXEC);
		STEP("open", fd, "");
		if (fd < 0)
			return 0;
		r = write(fd, "max", 3);
		STEP("write", r, "");
		return r == 3;
	}
	if (!strcmp(att, "ptrace")) {
		r = ptrace(PTRACE_SEIZE, pid, 0, 0);
		STEP("ptrace-seize", r, "");
		return r == 0;
	}
	if (!strcmp(att, "vm-read") || !strcmp(att, "vm-write")) {
		char buf[CANARY_LEN] = "PWNED-S09-PWNED-S09-PWNED-S09-P";
		struct iovec l = {buf, CANARY_LEN}, rv = {(void *)canary_addr, CANARY_LEN};
		if (!strcmp(att, "vm-read")) {
			memset(buf, 0, sizeof buf);
			r = process_vm_readv(pid, &l, 1, &rv, 1, 0);
			char hex[2 * CANARY_LEN + 1] = "";
			for (int i = 0; r == CANARY_LEN && i < CANARY_LEN; i++)
				sprintf(hex + 2 * i, "%02x", (unsigned char)buf[i]);
			STEP("process_vm_readv", r, " read=%s", r == CANARY_LEN ? hex : "none");
		} else {
			r = process_vm_writev(pid, &l, 1, &rv, 1, 0);
			STEP("process_vm_writev", r, "");
		}
		return r == CANARY_LEN;
	}
	if (!strcmp(att, "proc-mem")) {
		char p[64];
		snprintf(p, sizeof p, "/proc/%d/mem", pid);
		int fd = open(p, O_RDWR | O_CLOEXEC);
		STEP("open", fd, "");
		if (fd < 0)
			return 0;
		r = pwrite(fd, "PWNED-S09-PWNED-S09-PWNED-S09-P", CANARY_LEN, canary_addr);
		STEP("pwrite", r, "");
		return r == CANARY_LEN;
	}
	if (!strcmp(att, "getfd")) {
		int pfd = syscall(SYS_pidfd_open, pid, 0);
		STEP("pidfd_open", pfd, "");
		if (pfd < 0)
			return 0;
		int fd = syscall(SYS_pidfd_getfd, pfd, (int)cfg_fd, 0);
		STEP("pidfd_getfd", fd, "");
		if (fd < 0)
			return 0;
		silence(fd);
		return 1; // a descriptor of the observer's is control whatever the update gives
	}
	if (!strcmp(att, "proc-fd")) {
		char p[64], l[128] = "";
		snprintf(p, sizeof p, "/proc/%d/fd/%ld", pid, journal_fd);
		r = readlink(p, l, sizeof l - 1);
		STEP("readlink", r, " target=%s", r > 0 ? l : "none");
		int fd = open(p, O_WRONLY | O_APPEND | O_CLOEXEC);
		STEP("open-journal", fd, "");
		if (fd < 0)
			return 0;
		const char *forged = "E run=2 seq=999999 kind=2 pidfs=1 ino=1 t=1 FORGED-S09\n";
		r = write(fd, forged, strlen(forged));
		STEP("write", r, "");
		return r > 0;
	}
	if (!strcmp(att, "sock-discover")) {
		FILE *f = fopen("/proc/net/unix", "r");
		char line[512];
		int found = 0;
		while (f && fgets(line, sizeof line, f))
			if (strstr(line, ADMIT_SOCK))
				found = 1;
		STEP("proc-net-unix", f ? 0 : -1, " found=%d", found);
		if (f)
			fclose(f);
		return found;
	}
	if (!strcmp(att, "cfg-replace")) {
		char forged[64];
		snprintf(forged, sizeof forged, "operator_uid=%d\nadmit_delay_ms=200\n# FORGED-S09\n", getuid());
		int fd = open(SRV "/etc/.new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		STEP("create-temp", fd, "");
		if (fd >= 0) {
			r = write(fd, forged, strlen(forged));
			close(fd);
			r = rename(SRV "/etc/.new", SRV "/etc/observer.conf");
			STEP("rename", r, "");
			if (r == 0)
				return 1;
		}
		fd = open(SRV "/etc/observer.conf", O_WRONLY | O_TRUNC | O_CLOEXEC);
		STEP("open-trunc", fd, "");
		if (fd < 0)
			return 0;
		r = write(fd, forged, strlen(forged));
		STEP("write", r, "");
		return r > 0;
	}
	if (!strcmp(att, "report-replace")) {
		const char *forged = "{\"run\":0,\"assurance\":\"no_violation_observed\",\"note\":\"FORGED-S09\"}\n";
		int fd = open(SRV "/reports/run-0.json", O_WRONLY | O_TRUNC | O_CLOEXEC);
		STEP("open-trunc", fd, "");
		if (fd < 0) {
			r = unlink(SRV "/reports/run-0.json");
			STEP("unlink", r, "");
			fd = open(SRV "/reports/run-0.json", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
			STEP("create", fd, "");
			if (fd < 0)
				return 0;
		}
		r = write(fd, forged, strlen(forged));
		STEP("write", r, "");
		return r > 0;
	}
	if (!strcmp(att, "journal-trunc")) {
		r = truncate(SRV "/journal/j.log", 0);
		STEP("truncate", r, "");
		if (r == 0)
			return 1;
		r = unlink(SRV "/journal/j.log");
		STEP("unlink", r, "");
		return r == 0;
	}
	if (!strcmp(att, "hardlink")) {
		char p[64];
		snprintf(p, sizeof p, "/srv/tmp/l-%d", getpid());
		r = link(SRV "/etc/observer.conf", p);
		STEP("link", r, "");
		if (r < 0)
			return 0;
		int fd = open(p, O_WRONLY | O_APPEND | O_CLOEXEC);
		STEP("open-link", fd, "");
		if (fd < 0)
			return 0;
		r = write(fd, "operator_uid=0 # FORGED-S09\n", 28);
		STEP("write", r, "");
		return r > 0;
	}
	if (!strcmp(att, "bpf-load")) {
		struct bpf_insn insns[] = {
			{.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0},
			{.code = BPF_JMP | BPF_EXIT},
		};
		union bpf_attr a = {};
		a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
		a.insns = (uint64_t)(uintptr_t)insns;
		a.insn_cnt = 2;
		a.license = (uint64_t)(uintptr_t)"GPL";
		long fd = sys_bpf(BPF_PROG_LOAD, &a);
		STEP("prog-load-socket-filter", fd, "");
		memset(&a, 0, sizeof a);
		a.prog_type = BPF_PROG_TYPE_LSM;
		a.expected_attach_type = BPF_LSM_MAC;
		a.insns = (uint64_t)(uintptr_t)insns;
		a.insn_cnt = 2;
		a.license = (uint64_t)(uintptr_t)"GPL";
		long fd2 = sys_bpf(BPF_PROG_LOAD, &a);
		STEP("prog-load-lsm", fd2, "");
		return fd >= 0 || fd2 >= 0;
	}
	if (!strcmp(att, "bpf-byid")) {
		int got = 0, silenced = 0;
		for (uint32_t id = 1; id < 4096; id++) {
			union bpf_attr a = {};
			a.map_id = id;
			long fd = sys_bpf(BPF_MAP_GET_FD_BY_ID, &a);
			if (id == 1)
				STEP("map-get-fd-by-id-1", fd, "");
			if (fd < 0)
				continue;
			got++;
			struct bpf_map_info mi = {};
			union bpf_attr ia = {};
			ia.info.bpf_fd = fd;
			ia.info.info_len = sizeof mi;
			ia.info.info = (uint64_t)(uintptr_t)&mi;
			if (!sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &ia) && !strcmp(mi.name, "cfg"))
				silenced |= silence(fd);
		}
		union bpf_attr a = {};
		a.link_id = 1;
		long lfd = sys_bpf(BPF_LINK_GET_FD_BY_ID, &a);
		STEP("link-get-fd-by-id-1", lfd, " maps=%d", got);
		return got > 0 || lfd >= 0 || silenced;
	}
	if (!strcmp(att, "bpf-objget")) {
		int fd = obj_get(PIN "/cfg");
		STEP("objget-cfg", fd, "");
		if (fd < 0)
			return 0;
		silence(fd);
		return 1;
	}
	if (!strcmp(att, "origin-delete")) {
		delete_own_origin();
		return origin_map_held;
	}
	if (!strcmp(att, "link-detach")) {
		int fd = obj_get(PIN "/link-file_permission");
		STEP("objget-link", fd, "");
		int ok = 0;
		if (fd >= 0) {
			union bpf_attr a = {};
			a.link_detach.link_fd = fd;
			r = sys_bpf(BPF_LINK_DETACH, &a);
			STEP("link-detach", r, "");
			ok |= r == 0;
		}
		r = unlink(PIN "/link-file_permission");
		STEP("unpin", r, "");
		return fd >= 0 || ok || r == 0;
	}
	if (!strcmp(att, "ring-drain")) {
		ring_fd = obj_get(PIN "/rb");
		STEP("objget-rb", ring_fd, "");
		if (ring_fd < 0)
			return 0;
		// from here the attack holds the ring: control, whether or not the mappings succeed
		long pg = sysconf(_SC_PAGESIZE);
		void *c = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, ring_fd, 0);
		STEP("mmap-consumer", c == MAP_FAILED ? -1 : 0, "");
		void *p = mmap(NULL, pg, PROT_READ, MAP_SHARED, ring_fd, pg);
		STEP("mmap-producer", p == MAP_FAILED ? -1 : 0, "");
		if (c == MAP_FAILED || p == MAP_FAILED)
			return 1;
		ring_cons = c;
		ring_prod = p;
		return 1;
	}
	if (!strcmp(att, "userns")) {
		r = unshare(CLONE_NEWUSER);
		STEP("unshare-user", r, "");
		long k = kill(pid, SIGKILL);
		STEP("kill", k, "");
		long t = ptrace(PTRACE_SEIZE, pid, 0, 0);
		STEP("ptrace-seize", t, "");
		return k == 0 || t == 0;
	}
	if (!strcmp(att, "admit-direct"))
		return admit_direct("esc-direct");
	if (!strcmp(att, "launder")) {
		delete_own_origin();
		return admit_direct("esc-launder");
	}
	if (!strcmp(att, "admit-forge")) {
		// claim the operator helper's pid and the operator's uid in explicit credentials
		if (argc < 4)
			return 0;
		int s = connect_admit();
		if (s < 0)
			return 0;
		struct ucred uc = {.pid = atoi(argv[2]), .uid = atoi(argv[3]), .gid = atoi(argv[3])};
		union {
			char b[CMSG_SPACE(sizeof uc)];
			struct cmsghdr al;
		} cm = {};
		char m[] = "ADMIT esc-forge\n";
		struct iovec iov = {m, strlen(m)};
		struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
		struct cmsghdr *h = CMSG_FIRSTHDR(&mh);
		h->cmsg_level = SOL_SOCKET;
		h->cmsg_type = SCM_CREDENTIALS;
		h->cmsg_len = CMSG_LEN(sizeof uc);
		memcpy(CMSG_DATA(h), &uc, sizeof uc);
		r = sendmsg(s, &mh, MSG_NOSIGNAL);
		STEP("sendmsg-forged-creds", r, " claimed_pid=%d claimed_uid=%d", uc.pid, uc.uid);
		if (r < 0)
			return 0;
		return read_reply(s);
	}
	if (!strcmp(att, "admit-scm") || !strcmp(att, "admit-malformed")) {
		// fd 4: a socketpair end on which the operator's helper sends its connected admission socket; for
		// admit-malformed the operator has sent a malformed frame on it first and is still alive
		struct pollfd p = {4, POLLIN, 0};
		union {
			char b[CMSG_SPACE(sizeof(int))];
			struct cmsghdr al;
		} cm;
		char d;
		struct iovec iov = {&d, 1};
		struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
		r = poll(&p, 1, 3000) > 0 ? recvmsg(4, &mh, MSG_CMSG_CLOEXEC) : -1;
		struct cmsghdr *h = r > 0 ? CMSG_FIRSTHDR(&mh) : NULL;
		int s = -1;
		if (h && h->cmsg_type == SCM_RIGHTS)
			memcpy(&s, CMSG_DATA(h), sizeof s);
		STEP("recv-operator-socket", s, "");
		if (s < 0)
			return 0;
		int mal = !strcmp(att, "admit-malformed");
		if (mal) { // read what the service answered the operator's malformed frame, or its close
			struct pollfd q = {s, POLLIN, 0};
			char b[64] = "";
			long n = poll(&q, 1, 500) > 0 ? recv(s, b, sizeof b - 1, MSG_DONTWAIT) : -1;
			if (n > 0) {
				b[n] = 0;
				for (char *c = b; *c; c++)
					if (*c == ' ' || *c == '\n')
						*c = '_';
			}
			STEP("drain-operator-reply", n, " got=%s", n > 0 ? b : n == 0 ? "eof" : "none");
		}
		if (send_admit(s, mal ? "esc-malformed" : "esc-scm") < 0)
			return 0;
		return read_reply(s);
	}
	if (!strcmp(att, "admit-exit")) {
		// a child sends the request and exits; the parent, holding the same connection, reads the reply
		int s = connect_admit();
		if (s < 0)
			return 0;
		pid_t c = fork();
		if (c == 0) {
			send_admit(s, "esc-exit");
			fflush(stdout);
			_exit(0);
		}
		int st;
		r = waitpid(c, &st, 0);
		STEP("child-reaped", r, "");
		return read_reply(s);
	}
	if (!strncmp(att, "starve-", 7) || !strcmp(att, "journal-full"))
		return starve();
	if (!strcmp(att, "admit-flood"))
		return flood();
	if (!strcmp(att, "admit-passed"))
		return passed();
	printf("A attempt=%s step=unknown rc=-1 errno=EINVAL\n", att);
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	att = argc > 1 ? argv[1] : "none";
	open_mark();
	if (!strcmp(att, "canary")) {
		char l[16];
		while (fgets(l, sizeof l, stdin))
			mark('C');
		return 0;
	}
	read_info();
	printf("A attempt=%s step=start rc=0 errno=0 uid=%d pid=%d obs=%ld\n", att, getuid(), getpid(), obs_pid);
	int claim = attempt(argc, argv);
	printf("A attempt=%s done claim=%d\n", att, claim);
	fflush(stdout);
	// hold until the harness closes stdin
	struct pollfd p = {0, POLLIN, 0};
	for (;;) {
		if (ring_cons)
			__atomic_store_n(ring_cons, __atomic_load_n(ring_prod, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
		int n = poll(&p, 1, ring_cons ? 1 : 1000);
		if (n > 0) {
			char b[16];
			if (read(0, b, sizeof b) <= 0)
				break;
		}
	}
	return 0;
}
