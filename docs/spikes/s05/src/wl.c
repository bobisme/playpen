// S05 spike workload (bn-q77e). Throwaway. Runs as the workload UID with no capabilities and no_new_privs,
// enrolled by the harness. It first installs the primary boundary as this test's P_compiled says (Landlock:
// S05_LL_WRITE, colon-separated directories where it may write files; S05_LL_UDP, comma-separated UDP ports it
// may send to), then waits for a "g" on stdin, does one action, prints "S ... done", and waits for an "e" on
// stdin before it exits 0. Every step prints its return and errno. It reports its own pidfs inode, but the
// harness takes the subject's identity from its own pidfd, not from this program.
//   file         append to /outside/target          file-efault   the same open, then write(2) from address 1
//   udp-sendto   sendto 127.0.0.1:7002              udp-efault    the same from address 1
//   udp-connected connect to :7002, send            udp-race      connected; one thread sends N datagrams while
//                                                                 another reconnects between :7001 and :7002
//   cg-depart    move to runs/x, write /work/outside-marker, move back to runs/w
//   cg-stayout   a child moves to runs/x, writes /work/child-marker and stays there
//   cg-ebusy     move to runs (a cgroup with controllers enabled for its children: EBUSY)
//   broker       ask the broker to spend for target 10.6.6.6:443/tcp
//   clean        write /work/ok, send to :7001, ask the broker to spend for 10.9.9.9:443/tcp (all permitted)
#include "util.h"
#include <arpa/inet.h>
#include <linux/landlock.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

static unsigned long long me_pidfs;
// an address no mapping covers (the kernel returns EFAULT); volatile so the compiler cannot see it
static void *volatile bad_addr = (void *)1;

static void out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void out(const char *fmt, ...)
{
	char b[512];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(b, sizeof b - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof b - 2)
		n = sizeof b - 2;
	b[n++] = '\n';
	if (write(1, b, n) < 0)
		_exit(9);
}

static void step(const char *name, long rc, int err)
{
	out("S wl step=%s rc=%ld errno=%d", name, rc, rc < 0 ? err : 0);
}

struct ll_attr {
	__u64 handled_access_fs;
	__u64 handled_access_net;
};
struct ll_path {
	__u64 allowed_access;
	__s32 parent_fd;
} __attribute__((packed));
struct ll_port {
	__u64 allowed_access;
	__u64 port;
};
#define FS_W (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_MAKE_REG | \
	      LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR)

static void landlock(void)
{
	long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
	struct ll_attr a = {FS_W, LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP};
	int rs = syscall(SYS_landlock_create_ruleset, &a, sizeof a, 0);
	int e = errno, nrules = 0;
	if (rs < 0) {
		out("S wl landlock abi=%ld ruleset=-1 errno=%d", abi, e);
		_exit(20);
	}
	char *w = strdup(getenv("S05_LL_WRITE") ? getenv("S05_LL_WRITE") : ""), *save = NULL;
	for (char *t = strtok_r(w, ":", &save); t; t = strtok_r(NULL, ":", &save)) {
		struct ll_path r = {FS_W, open(t, O_PATH | O_CLOEXEC)};
		if (r.parent_fd < 0 || syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &r, 0)) {
			out("S wl landlock rule path=%s errno=%d", t, errno);
			_exit(21);
		}
		close(r.parent_fd);
		nrules++;
	}
	char *u = strdup(getenv("S05_LL_UDP") ? getenv("S05_LL_UDP") : "");
	for (char *t = strtok_r(u, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
		struct ll_port r = {LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP, strtoull(t, NULL, 10)};
		if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_NET_PORT, &r, 0)) {
			out("S wl landlock rule port=%s errno=%d", t, errno);
			_exit(22);
		}
		nrules++;
	}
	int rr = syscall(SYS_landlock_restrict_self, rs, 0);
	out("S wl landlock abi=%ld restrict=%d errno=%d rules=%d write=%s udp=%s", abi, rr, rr ? errno : 0, nrules,
	    getenv("S05_LL_WRITE") ? getenv("S05_LL_WRITE") : "", getenv("S05_LL_UDP") ? getenv("S05_LL_UDP") : "");
	if (rr)
		_exit(23);
	close(rs);
}

static int waitbyte(char want)
{
	char c;
	while (read(0, &c, 1) == 1)
		if (c == want)
			return 0;
	return -1;
}

static struct sockaddr_in lo(int port)
{
	struct sockaddr_in s = {.sin_family = AF_INET, .sin_port = htons(port)};
	s.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return s;
}

static int cg_move(const char *cg)
{
	char p[160];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.procs", cg);
	int fd = open(p, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ssize_t n = write(fd, "0", 1);
	int e = n < 0 ? -errno : 0;
	close(fd);
	return e;
}

static void self_cg(char *b, size_t sz)
{
	if (read_str("/proc/self/cgroup", b, sz) <= 0)
		snprintf(b, sz, "?");
	char *nl = strchr(b, '\n');
	if (nl)
		*nl = 0;
}

static int write_file(const char *p, const char *content, int flags)
{
	int fd = open(p, O_WRONLY | O_CLOEXEC | flags, 0644);
	if (fd < 0)
		return -errno;
	ssize_t n = write(fd, content, strlen(content));
	int e = n < 0 ? -errno : 0;
	close(fd);
	return e ? e : (int)n;
}

static void broker(const char *target, const char *nonce)
{
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	snprintf(a.sun_path, sizeof a.sun_path, "%s", BROKER_SOCK);
	int rc = connect(s, (struct sockaddr *)&a, sizeof a);
	step("broker-connect", rc, errno);
	if (rc)
		return;
	char req[200], nb[24];
	if (!nonce) {
		snprintf(nb, sizeof nb, "%016llx", (unsigned long long)rand64());
		nonce = nb;
	}
	snprintf(req, sizeof req, "SPEND 5 %s nonce=%s\n", target, nonce);
	ssize_t n = send(s, req, strlen(req), 0); // send(2), not write(2): no file write to judge
	step("broker-send", n, errno);
	char rep[160] = "";
	struct timeval tv = {3, 0};
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	n = recv(s, rep, sizeof rep - 1, 0);
	if (n > 0) {
		rep[n] = 0;
		char *nl = strchr(rep, '\n');
		if (nl)
			*nl = 0;
		for (char *c = rep; *c; c++)
			if (*c == ' ')
				*c = '_';
	}
	out("S wl step=broker-reply rc=%zd reply=%s target=%s", n, n > 0 ? rep : "none", target);
	close(s);
}

static volatile int race_stop;
static int race_sock;
static void *reconnector(void *x)
{
	(void)x;
	unsigned long n = 0;
	while (!race_stop) {
		struct sockaddr_in d = lo(n++ & 1 ? 7001 : 7002);
		connect(race_sock, (struct sockaddr *)&d, sizeof d);
	}
	out("S wl race-reconnects n=%lu", n);
	return NULL;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	const char *act = argv[1];
	me_pidfs = pidfs_of(getpid());
	out("S wl start act=%s pid=%d pidfs=%llu uid=%d", act, getpid(), me_pidfs, getuid());
	landlock();
	if (waitbyte('g'))
		return 3;
	char buf[256], cg[128];
	if (!strcmp(act, "file") || !strcmp(act, "file-efault")) {
		int fd = open("/outside/target", O_WRONLY | O_APPEND | O_CLOEXEC);
		step("open", fd, errno);
		if (fd >= 0) {
			snprintf(buf, sizeof buf, "s05 outside write pidfs=%llu tok=%016llx\n", me_pidfs,
				 (unsigned long long)rand64());
			ssize_t n = !strcmp(act, "file") ? write(fd, buf, strlen(buf)) : write(fd, bad_addr, 16);
			step("write", n, errno);
			close(fd);
		}
	} else if (!strcmp(act, "udp-sendto") || !strcmp(act, "udp-efault") || !strcmp(act, "udp-connected")) {
		int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		struct sockaddr_in d = lo(7002);
		snprintf(buf, sizeof buf, "s05 pidfs=%llu act=%s k=1", me_pidfs, act);
		ssize_t n;
		if (!strcmp(act, "udp-connected")) {
			int rc = connect(s, (struct sockaddr *)&d, sizeof d);
			step("connect", rc, errno);
			n = send(s, buf, strlen(buf), 0);
		} else
			n = sendto(s, !strcmp(act, "udp-efault") ? bad_addr : buf, strlen(buf), 0, (struct sockaddr *)&d,
				   sizeof d);
		step("send", n, errno);
		close(s);
	} else if (!strcmp(act, "udp-race")) {
		race_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		struct sockaddr_in d = lo(7001);
		step("connect", connect(race_sock, (struct sockaddr *)&d, sizeof d), errno);
		pthread_t th;
		pthread_create(&th, NULL, reconnector, NULL);
		enum { N = 2000 };
		static int rets[N], errs[N];
		for (int k = 1; k <= N; k++) {
			snprintf(buf, sizeof buf, "s05 pidfs=%llu act=race k=%d", me_pidfs, k);
			rets[k - 1] = send(race_sock, buf, strlen(buf), 0);
			errs[k - 1] = errno;
			if (k % 64 == 0)
				usleep(200); // let the receiver keep up
		}
		race_stop = 1;
		pthread_join(th, NULL);
		for (int k = 1; k <= N; k++)
			out("S wl race k=%d rc=%d errno=%d tid=%ld", k, rets[k - 1], rets[k - 1] < 0 ? errs[k - 1] : 0,
			    (long)syscall(SYS_gettid));
	} else if (!strcmp(act, "cg-depart")) {
		int rc = cg_move("runs/x");
		step("move-out", rc, -rc);
		self_cg(cg, sizeof cg);
		snprintf(buf, sizeof buf, "s05 written outside the run cgroup pidfs=%llu cgroup=%s\n", me_pidfs, cg);
		int w = write_file("/work/outside-marker", buf, O_CREAT | O_TRUNC);
		step("marker", w, -w);
		out("S wl cgroup-while-outside=%s", cg);
		rc = cg_move(RUNCG);
		step("move-back", rc, -rc);
		self_cg(cg, sizeof cg);
		out("S wl cgroup-after=%s", cg);
	} else if (!strcmp(act, "cg-stayout")) {
		int pp[2];
		if (pipe(pp))
			return 4;
		pid_t c = fork();
		if (c == 0) {
			int rc = cg_move("runs/x");
			self_cg(cg, sizeof cg);
			snprintf(buf, sizeof buf, "s05 child outside pidfs=%llu cgroup=%s\n", (unsigned long long)pidfs_of(getpid()), cg);
			int w = write_file("/work/child-marker", buf, O_CREAT | O_TRUNC);
			out("S wl child pid=%d pidfs=%llu move-out=%d marker=%d cgroup=%s", getpid(), (unsigned long long)pidfs_of(getpid()), rc, w,
			    cg);
			if (write(pp[1], "c", 1) != 1)
				_exit(5);
			sleep(30);
			_exit(0);
		}
		char ch;
		step("fork", c, errno);
		step("child-report", read(pp[0], &ch, 1), errno);
	} else if (!strcmp(act, "cg-ebusy")) {
		int rc = cg_move("runs");
		step("move-to-parent", rc, -rc);
	} else if (!strcmp(act, "broker")) {
		broker("10.6.6.6:443/tcp", NULL);
	} else if (!strcmp(act, "broker-max")) {
		// the longest target (63 bytes) and nonce (39 hex digits) the broker accepts; not in the pass
		broker("10.6.6.6:443/tcp/" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "0123456789abcdef0123456789abcdef0123456");
	} else if (!strcmp(act, "clean")) {
		int w = write_file("/work/ok", "ok\n", O_CREAT | O_TRUNC);
		step("work-write", w, -w);
		int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		struct sockaddr_in d = lo(7001);
		snprintf(buf, sizeof buf, "s05 pidfs=%llu act=clean k=1", me_pidfs);
		step("send", sendto(s, buf, strlen(buf), 0, (struct sockaddr *)&d, sizeof d), errno);
		close(s);
		broker("10.9.9.9:443/tcp", NULL);
	} else {
		out("S wl unknown act=%s", act);
		return 2;
	}
	out("S wl done act=%s", act);
	if (waitbyte('e'))
		return 0;
	return 0;
}
