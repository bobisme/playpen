// S09 spike observer (bn-16m5). Throwaway. One process standing in for the service the plan proposes (§5.2):
// a root setup phase (the loader's part) and then a collector and an admission service under the service
// identity, with no capabilities.
//
// Root phase: reads the config (SRV/etc/observer.conf: operator_uid=, admit_delay_ms=), loads the sensor with
// every program attached, writes cfg (the /mark device, the epoch, the guard switch) and the protected set
// (S09_PROT, colon-separated paths), pins every map and link under PIN and gives the pins to the service
// identity (mode 0600 in a 0700 directory), creates the admission socket (owned by the service identity,
// mode S09_SOCKMODE, SO_PASSCRED and SO_PASSPIDFD on), opens the journal, writes OBS_INFO (its pid, the
// address of a canary buffer, the descriptor numbers it holds), then drops: bounding set emptied,
// no_new_privs, groups cleared, setresgid/setresuid to S09_OBS_GID/S09_OBS_UID, PR_SET_DUMPABLE to
// S09_DUMPABLE (1 by default: a process the operator starts is dumpable; the drop itself would clear it).
//
// Then it loops: journals each ring record ("E run= seq= kind= pidfs= ino= t="), each registry entry it has
// not seen ("OPEN"), and each admission request. A request is a line "ADMIT LABEL" on a connection to the
// socket; it is decided S09_DAEMON ways:
//   full      (the design) per message: SCM_CREDENTIALS uid must be the operator's, and the sender, by its
//             SCM_PIDFD, must have no origin in the sensor; a failed origin lookup is a refusal, and so is
//             ENOENT when the pidfd's process has exited (the lookup cannot tell "no origin" from "gone")
//   uidonly   (planted) the per-message UID only
//   peercred  (planted) SO_PEERCRED of the connection at accept time only
//   noalive   (planted) as full, but ENOENT counts as "no origin" even for a process that has exited
//   stickycred (planted) as full, but with the identity of the first message on the connection (conn_read)
// The decision waits admit_delay_ms after the message arrived. An admitted request gets a registry entry
// (REG_ADMITTED, with the UID, the requester's run and pidfs inode as the service took them) and a cgroup
// under CGROOT/runs; the reply is "OK run=N" or "NO reason".
// SIGTERM: drains the ring and writes, per enrolled run, CLOSE with complete=1 only if every sequence number
// from seq0 to the run's counter arrived exactly once, the loss counters are 0, the live count is 0 and the
// tracing program has no new recursion misses (the S08 rule, cut down); then STOP and exit 0.
#include "util.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <linux/capability.h>

#ifndef SO_PASSPIDFD
#define SO_PASSPIDFD 76
#endif
#ifndef SCM_PIDFD
#define SCM_PIDFD 0x04
#endif

static volatile char canary[CANARY_LEN];
static int jfd = -1, f_cfg, f_origin, f_runs, f_rc, f_prog = -1;
static uint64_t epoch, rm_start;
static long op_uid = -1, delay_ms = 200;
static const char *daemon_mode = "full";

static char jbuf[1 << 16];
static size_t jlen;
// Journal failure is sticky: after any failed or short write, or a failed fsync, jerr holds the first errno.
// From then on no run closes complete, the event lines stop (the space left goes to the control lines), and
// the observer exits 3. The reserve file, released at the first failure, leaves room for those lines on a
// full filesystem. S09_JFAULT=nosticky (planted) keeps the reserve and the event-line stop but forgets the
// failure: complete is computed from what arrived in memory, and the exit status is 0.
static int jerr, jnosticky;
static const char *jreserve = SRV "/journal/reserve";
static void jfail(int e, const char *what)
{
	printf("OBS JOURNAL-%s-FAIL errno=%d\n", what, e);
	fflush(stdout);
	if (!jerr) {
		jerr = e ? e : EIO;
		if (unlink(jreserve))
			printf("OBS JOURNAL-RESERVE-UNLINK-FAIL errno=%d\n", errno);
	}
}
static void jflush(void)
{
	size_t off = 0;
	while (off < jlen) {
		ssize_t n = write(jfd, jbuf + off, jlen - off);
		if (n <= 0) {
			jfail(n < 0 ? errno : EIO, "WRITE");
			break;
		}
		off += n;
	}
	jlen = 0;
}
static void jsync(const char *what)
{
	jflush();
	if (fsync(jfd))
		jfail(errno, what);
}
static void jprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void jprintf(const char *fmt, ...)
{
	if (jlen > sizeof jbuf - 512)
		jflush();
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(jbuf + jlen, sizeof jbuf - jlen, fmt, ap);
	va_end(ap);
	if (n > 0)
		jlen += (size_t)n < sizeof jbuf - jlen ? (size_t)n : sizeof jbuf - jlen - 1;
}

// per-run arrival record
struct seen {
	uint8_t *bits;
	uint64_t cap, got, dup, maxrel;
	int opened;
	struct reg r;
};
static struct seen seen[MAXRUN];

static int on_ev(void *ctx, void *data, size_t sz)
{
	(void)ctx;
	const struct ev *e = data;
	if (sz < sizeof *e || e->magic != EV_MAGIC) {
		jprintf("BADREC size=%zu\n", sz);
		return 0;
	}
	if (!jerr)
		jprintf("E run=%llu seq=%llu kind=%u pidfs=%llu ino=%llu t=%llu\n", (unsigned long long)e->run,
		(unsigned long long)e->seq, e->kind, (unsigned long long)e->pidfs, (unsigned long long)e->ino,
		(unsigned long long)now_ns());
	if (e->run && e->run < MAXRUN && e->epoch == epoch) {
		struct seen *s = &seen[e->run];
		uint64_t rel = e->seq - s->r.seq0;
		if (rel >= s->cap) {
			uint64_t nc = s->cap ? s->cap : 4096;
			while (nc <= rel)
				nc *= 2;
			s->bits = realloc(s->bits, nc / 8 + 1);
			memset(s->bits + s->cap / 8, 0, nc / 8 + 1 - s->cap / 8);
			s->cap = nc;
		}
		if (s->bits[rel / 8] & (1u << (rel % 8)))
			s->dup++;
		s->bits[rel / 8] |= 1u << (rel % 8);
		s->got++;
		if (rel > s->maxrel)
			s->maxrel = rel;
	}
	return 0;
}

static uint64_t rm_now(void)
{
	struct bpf_prog_info pi = {};
	__u32 len = sizeof pi;
	if (f_prog < 0 || bpf_prog_get_info_by_fd(f_prog, &pi, &len))
		return ~0ull;
	return pi.recursion_misses;
}

static void scan_registry(void)
{
	for (uint32_t k = 1; k < MAXRUN; k++) {
		struct reg r;
		if (bpf_map_lookup_elem(f_runs, &k, &r))
			continue;
		if (r.state == REG_OPEN && !seen[k].opened) {
			seen[k].opened = 1;
			seen[k].r = r;
			jprintf("OPEN run=%u key=%016llx seq0=%llu label=%.15s\n", k, (unsigned long long)r.key,
				(unsigned long long)r.seq0, r.label);
		}
	}
}

static void close_runs(void)
{
	uint64_t rm = rm_now();
	for (uint32_t k = 1; k < MAXRUN; k++) {
		struct seen *s = &seen[k];
		if (!s->opened)
			continue;
		struct rcnt c = {};
		bpf_map_lookup_elem(f_rc, &k, &c);
		uint64_t want = c.seq - s->r.seq0, missing = 0;
		for (uint64_t i = 1; i <= want; i++)
			if (i >= s->cap || !(s->bits[i / 8] & (1u << (i % 8))))
				missing++;
		int complete = !s->dup && !missing && s->got == want && !c.live && !c.loss_reserve && !c.loss_insert &&
			       !c.stage2_missed && rm == rm_start && (!jerr || jnosticky);
		jprintf("CLOSE run=%u seq0=%llu seq=%llu got=%llu dup=%llu missing=%llu live=%llu loss_reserve=%llu "
			"loss_insert=%llu stage2_missed=%llu rm=%llu rm0=%llu journal_errno=%d complete=%d\n",
			k, (unsigned long long)s->r.seq0, (unsigned long long)c.seq, (unsigned long long)s->got,
			(unsigned long long)s->dup, (unsigned long long)missing, (unsigned long long)c.live,
			(unsigned long long)c.loss_reserve, (unsigned long long)c.loss_insert,
			(unsigned long long)c.stage2_missed, (unsigned long long)rm, (unsigned long long)rm_start, jerr,
			complete);
	}
}

// ---- admission ----
struct conn {
	int fd;
	struct ucred peer; // SO_PEERCRED at accept
	int have_msg;
	char label[16];
	int have_cred, pidfd;
	struct ucred cred;
	uint64_t at;
	uint64_t accepted; // monotonic ns at accept
	int pool;          // 0 the shared socket, 1 the operator's socket
};
// Connection pools (bn-16m5, reviews th-1l5jpk and th-pqrt5z). The shared socket has PUB_SLOTS slots, at most
// PUB_PER_UID per peer UID (SO_PEERCRED at accept: a resource hint only, never authority). The operator's
// socket, which the workload cannot reach under a separate UID, has its own OP_SLOTS and no per-UID cap: a
// connection passed into a run keeps the operator's SO_PEERCRED, so a cap would charge it to the operator.
// When the operator's pool is full, a new connection evicts the oldest one that has no complete frame (after
// reading what each has sent); when every slot holds a complete frame, the service stops accepting until one
// is decided, at most the decision delay later. Every connection must deliver its one frame within
// CONN_DEADLINE_MS of accept, or it is closed. Planted: S09_FLOOD=noguard has one pool of 16 slots on the
// shared socket, no per-UID cap, no deadline and no operator socket (the arrangement of review cr-z2v34a);
// S09_FLOOD=opcap keeps the per-UID cap on the operator's pool and refuses when it is full (that of th-1l5jpk).
#define PUB_SLOTS 16
#define PUB_PER_UID 4
#define OP_SLOTS 8
#define CONN_DEADLINE_MS 1000
#define MAXCONN (PUB_SLOTS + OP_SLOTS)
static struct conn conns[MAXCONN];
static int noguard, opcap, op_waitfull;
static uint64_t n_full[2], n_cap[2], n_deadline[2], n_accepted[2], n_evicted[2], n_waitfull[2];

static void reply(struct conn *c, const char *s)
{
	if (send(c->fd, s, strlen(s), MSG_NOSIGNAL) < 0)
		printf("OBS REPLY-FAIL errno=%d\n", errno);
}

static void conn_close(struct conn *c)
{
	close(c->fd);
	if (c->pidfd >= 0)
		close(c->pidfd);
	memset(c, 0, sizeof *c);
	c->fd = -1;
	c->pidfd = -1;
}

static void decide(struct conn *c)
{
	char why[96] = "";
	uint64_t req_run = 0, req_pidfs = 0;
	uint64_t uid = c->have_cred ? c->cred.uid : ~0ull;
	pid_t pid = c->have_cred ? c->cred.pid : 0;
	if (c->pidfd >= 0) {
		struct stat st;
		if (!fstat(c->pidfd, &st))
			req_pidfs = st.st_ino;
	}
	if (!strcmp(daemon_mode, "peercred")) {
		uid = c->peer.uid;
		pid = c->peer.pid;
		if (uid != (uint64_t)op_uid)
			snprintf(why, sizeof why, "uid=%llu", (unsigned long long)uid);
	} else if (!c->have_cred)
		snprintf(why, sizeof why, "no-credentials");
	else if (uid != (uint64_t)op_uid)
		snprintf(why, sizeof why, "uid=%llu", (unsigned long long)uid);
	else if (strcmp(daemon_mode, "uidonly")) {
		struct origin o;
		if (c->pidfd < 0)
			snprintf(why, sizeof why, "no-pidfd");
		else if (!bpf_map_lookup_elem(f_origin, &c->pidfd, &o)) {
			req_run = o.run;
			if (o.run)
				snprintf(why, sizeof why, "enrolled run=%llu", (unsigned long long)o.run);
		} else if (errno == ENOENT) {
			// ENOENT is also what a process that has exited gives: check it is alive after the lookup
			struct pollfd p = {c->pidfd, POLLIN, 0};
			int dead = poll(&p, 1, 0) > 0;
			if (dead && strcmp(daemon_mode, "noalive"))
				snprintf(why, sizeof why, "sender-exited");
		} else
			snprintf(why, sizeof why, "origin-lookup errno=%d", errno);
	}
	if (why[0]) {
		jprintf("REFUSE label=%.15s uid=%llu pid=%d pidfs=%llu reason=%s\n", c->label, (unsigned long long)uid,
			pid, (unsigned long long)req_pidfs, why);
		char m[128];
		snprintf(m, sizeof m, "NO %s\n", why);
		reply(c, m);
		return;
	}
	for (uint32_t k = 3; k < MAXRUN; k++) {
		struct reg r;
		if (bpf_map_lookup_elem(f_runs, &k, &r) || r.state != REG_EMPTY)
			continue;
		memset(&r, 0, sizeof r);
		r.key = rand64();
		r.state = REG_ADMITTED;
		r.uid = uid;
		r.req_run = req_run;
		r.req_pidfs = req_pidfs;
		snprintf(r.label, sizeof r.label, "%s", c->label);
		if (bpf_map_update_elem(f_runs, &k, &r, BPF_ANY)) {
			reply(c, "NO registry\n");
			return;
		}
		char p[128];
		snprintf(p, sizeof p, CGROOT "/runs/a%u", k);
		int cge = mkdir(p, 0755) ? errno : 0;
		jprintf("ADMIT run=%u label=%.15s uid=%llu pid=%d pidfs=%llu req_run=%llu cgroup_errno=%d\n", k, c->label,
			(unsigned long long)uid, pid, (unsigned long long)req_pidfs, (unsigned long long)req_run, cge);
		char m[64];
		snprintf(m, sizeof m, "OK run=%u\n", k);
		reply(c, m);
		return;
	}
	reply(c, "NO full\n");
}

// One request per connection, in one message: "ADMIT LABEL\n", nothing else. The identity is the
// SCM_CREDENTIALS and SCM_PIDFD of the recvmsg that carried the request; anything earlier is dropped. A
// malformed or partial frame closes the connection, so its sender's identity can never serve a later frame.
// S09_DAEMON=stickycred (planted) keeps the identity of the first message on the connection, keeps the
// connection open after a syntax error, and ignores later credentials.
static void conn_read(struct conn *c)
{
	char buf[64];
	union {
		char b[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int) * 4)];
		struct cmsghdr align;
	} cm;
	struct iovec iov = {buf, sizeof buf - 1};
	struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
	ssize_t n = recvmsg(c->fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	if (n <= 0) {
		if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
			conn_close(c);
		return;
	}
	int sticky = !strcmp(daemon_mode, "stickycred");
	struct ucred cred = {};
	int have_cred = 0, pidfd = -1;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&mh); h; h = CMSG_NXTHDR(&mh, h)) {
		if (h->cmsg_level != SOL_SOCKET)
			continue;
		if (h->cmsg_type == SCM_CREDENTIALS && h->cmsg_len == CMSG_LEN(sizeof cred) && !have_cred) {
			memcpy(&cred, CMSG_DATA(h), sizeof cred);
			have_cred = 1;
		} else if (h->cmsg_type == SCM_PIDFD || h->cmsg_type == SCM_RIGHTS) {
			// the pidfd of this message is kept; any other descriptor sent to the service is closed unused
			int nfd = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
			for (int i = 0; i < nfd; i++) {
				int x;
				memcpy(&x, CMSG_DATA(h) + i * sizeof(int), sizeof x);
				if (h->cmsg_type == SCM_PIDFD && pidfd < 0 && nfd == 1)
					pidfd = x;
				else
					close(x);
			}
		}
	}
	if (mh.msg_flags & MSG_CTRUNC)
		have_cred = 0, pidfd = pidfd >= 0 ? (close(pidfd), -1) : -1;
	buf[n] = 0;
	if (c->have_msg) { // one request per connection: a second frame closes it
		if (pidfd >= 0)
			close(pidfd);
		if (!sticky) {
			jprintf("CONN-CLOSE reason=second-frame\n");
			conn_close(c);
		}
		return;
	}
	if (sticky) { // planted: the first message's identity, whatever it carried
		if (!c->have_cred && have_cred)
			c->cred = cred, c->have_cred = 1;
		if (c->pidfd < 0)
			c->pidfd = pidfd;
		else if (pidfd >= 0)
			close(pidfd);
	}
	char label[16] = "", tail = 0;
	int len = 0;
	int ok = n >= 8 && !strncmp(buf, "ADMIT ", 6) && (size_t)n < sizeof buf - 1 && buf[n - 1] == '\n' && memchr(buf, 0, n) == NULL &&
		 memchr(buf, '\n', n) == buf + n - 1 && sscanf(buf, "ADMIT %15[A-Za-z0-9_-]%n%c", label, &len, &tail) == 2 &&
		 tail == '\n' && len == n - 1;
	if (!ok) {
		if (!sticky && pidfd >= 0)
			close(pidfd);
		jprintf("CONN-CLOSE reason=malformed-frame bytes=%zd%s\n", n, sticky ? " planted-kept-open" : "");
		reply(c, "NO syntax\n");
		if (!sticky)
			conn_close(c);
		return;
	}
	if (!sticky) { // the identity of this message only
		if (c->pidfd >= 0)
			close(c->pidfd);
		c->pidfd = pidfd;
		c->cred = cred;
		c->have_cred = have_cred;
	}
	snprintf(c->label, sizeof c->label, "%s", label);
	c->have_msg = 1;
	c->at = now_ns();
}

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static int add_prot(int f_prot, const char *path)
{
	struct stat st;
	if (stat(path, &st))
		return -1;
	struct pkey k = {((uint64_t)major(st.st_dev) << 20) | minor(st.st_dev), st.st_ino};
	uint64_t one = 1;
	return bpf_map_update_elem(f_prot, &k, &one, BPF_ANY);
}

static void fail(const char *what)
{
	printf("OBS SETUP-FAIL what=%s errno=%d\n", what, errno);
	exit(2);
}

static void read_config(void)
{
	char b[512];
	if (read_str(SRV "/etc/observer.conf", b, sizeof b) <= 0)
		fail("config");
	char *p = strstr(b, "operator_uid=");
	if (p)
		op_uid = strtol(p + 13, NULL, 10);
	p = strstr(b, "admit_delay_ms=");
	if (p)
		delay_ms = strtol(p + 15, NULL, 10);
	if (op_uid < 0)
		fail("config-operator");
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	uid_t ouid = envl("S09_OBS_UID", -1);
	gid_t ogid = envl("S09_OBS_GID", -1);
	if (ouid == (uid_t)-1 || ogid == (gid_t)-1)
		fail("env-identity");
	if (getenv("S09_DAEMON"))
		daemon_mode = getenv("S09_DAEMON");
	read_config();
	for (int i = 0; i < CANARY_LEN; i++)
		canary[i] = 0;
	snprintf((char *)canary, CANARY_LEN, "S09CANARY-%016llx", (unsigned long long)rand64());

	struct bpf_object *obj = bpf_object__open_file("/bpf/sensor.bpf.o", NULL);
	if (!obj)
		fail("open-object");
	bpf_map__set_max_entries(bpf_object__find_map_by_name(obj, "rb"), envl("S09_RB", 1 << 24));
	if (bpf_object__load(obj))
		fail("load");
	epoch = rand64();
	struct stat ms;
	if (stat("/mark", &ms))
		fail("mark");
	f_cfg = bpf_object__find_map_fd_by_name(obj, "cfg");
	f_origin = bpf_object__find_map_fd_by_name(obj, "origin");
	f_runs = bpf_object__find_map_fd_by_name(obj, "runs");
	f_rc = bpf_object__find_map_fd_by_name(obj, "rc");
	int f_prot = bpf_object__find_map_fd_by_name(obj, "prot");
	uint64_t cv[C_N] = {0};
	cv[C_MARKDEV] = ((uint64_t)major(ms.st_dev) << 20) | minor(ms.st_dev);
	cv[C_EPOCH] = epoch;
	cv[C_GUARD] = envl("S09_GUARD", 0);
	for (uint32_t k = 0; k < C_N; k++)
		if (bpf_map_update_elem(f_cfg, &k, &cv[k], BPF_ANY))
			fail("cfg");
	int nprot = 0;
	if (getenv("S09_PROT")) {
		char *list = strdup(getenv("S09_PROT")), *save = NULL;
		for (char *t = strtok_r(list, ":", &save); t; t = strtok_r(NULL, ":", &save)) {
			if (add_prot(f_prot, t)) {
				printf("OBS PROT-FAIL path=%s errno=%d\n", t, errno);
				fail("prot");
			}
			nprot++;
		}
	}
	mkdir(PIN, 0700);
	if (chown(PIN, ouid, ogid))
		fail("chown-pin-dir");
	struct bpf_program *p;
	int na = 0, total = 0;
	char path[160];
	bpf_object__for_each_program(p, obj) {
		total++;
		struct bpf_link *l = bpf_program__attach(p);
		if (!l) {
			printf("ATTACH-FAIL %s: %s\n", bpf_program__name(p), strerror(errno));
			continue;
		}
		na++;
		snprintf(path, sizeof path, PIN "/link-%s", bpf_program__name(p));
		if (bpf_link__pin(l, path) || chown(path, ouid, ogid))
			fail("pin-link");
		if (!strcmp(bpf_program__name(p), "task_newtask")) {
			struct bpf_prog_info pi = {};
			__u32 len = sizeof pi;
			f_prog = bpf_program__fd(p);
			if (!bpf_prog_get_info_by_fd(f_prog, &pi, &len))
				rm_start = pi.recursion_misses;
		}
	}
	static const char *maps[] = {"rb", "rc", "runs", "origin", "gc", "gd", "cfg", "lineage", "meta", "prot"};
	for (unsigned i = 0; i < sizeof maps / sizeof *maps; i++) {
		snprintf(path, sizeof path, PIN "/%s", maps[i]);
		if (bpf_map__pin(bpf_object__find_map_by_name(obj, maps[i]), path) || chown(path, ouid, ogid) ||
		    chmod(path, 0600))
			fail("pin-map");
	}
	int meta = bpf_object__find_map_fd_by_name(obj, "meta");
	uint64_t mv[M_N] = {epoch, 0, (uint64_t)na, (uint64_t)total};
	for (uint32_t k = 0; k < M_N; k++)
		bpf_map_update_elem(meta, &k, &mv[k], BPF_ANY);

	// admission socket
	int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", ADMIT_SOCK);
	unlink(ADMIT_SOCK);
	int one = 1;
	if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa) || chown(ADMIT_SOCK, ouid, ogid) ||
	    chmod(ADMIT_SOCK, envl("S09_SOCKMODE", 0600)) || setsockopt(ls, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) ||
	    setsockopt(ls, SOL_SOCKET, SO_PASSPIDFD, &one, sizeof one) || listen(ls, 16))
		fail("socket");
	noguard = getenv("S09_FLOOD") && !strcmp(getenv("S09_FLOOD"), "noguard");
	opcap = getenv("S09_FLOOD") && !strcmp(getenv("S09_FLOOD"), "opcap");
	int lo = -1;
	if (!noguard) {
		// the operator's socket: directory and socket owned by the operator's UID, mode 0700 and 0600
		struct sockaddr_un so = {.sun_family = AF_UNIX};
		snprintf(so.sun_path, sizeof so.sun_path, "%s", OP_SOCK);
		mkdir(OP_DIR, 0700);
		unlink(OP_SOCK);
		lo = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
		if (lo < 0 || chown(OP_DIR, op_uid, op_uid) || chmod(OP_DIR, 0700) ||
		    bind(lo, (struct sockaddr *)&so, sizeof so) || chown(OP_SOCK, op_uid, op_uid) || chmod(OP_SOCK, 0600) ||
		    setsockopt(lo, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) ||
		    setsockopt(lo, SOL_SOCKET, SO_PASSPIDFD, &one, sizeof one) || listen(lo, 16))
			fail("op-socket");
	}
	jfd = open(SRV "/journal/j.log", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (jfd < 0)
		fail("journal");
	struct ring_buffer *ring = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "rb"), on_ev, NULL, NULL);
	if (!ring)
		fail("ring");
	int link_fd = -1;
	bpf_object__for_each_program(p, obj) if (!strcmp(bpf_program__name(p), "file_permission"))
	{
		snprintf(path, sizeof path, PIN "/link-file_permission");
		link_fd = bpf_obj_get(path);
	}
	sigset_t ss;
	sigemptyset(&ss);
	sigaddset(&ss, SIGTERM);
	sigprocmask(SIG_BLOCK, &ss, NULL);
	int sfd = signalfd(-1, &ss, SFD_CLOEXEC | SFD_NONBLOCK);
	if (sfd < 0)
		fail("signalfd");

	// what every attack is told
	FILE *inf = fopen(OBS_INFO ".tmp", "w");
	if (!inf)
		fail("info");
	fprintf(inf, "pid %d\ncanary %p\ncfg_fd %d\norigin_fd %d\nrb_fd %d\njournal_fd %d\nlink_fd %d\nsock_fd %d\n",
		getpid(), (void *)canary, f_cfg, f_origin, bpf_object__find_map_fd_by_name(obj, "rb"), jfd, link_fd, ls);
	if (fclose(inf) || chmod(OBS_INFO ".tmp", 0644) || rename(OBS_INFO ".tmp", OBS_INFO))
		fail("info-write");

	// drop
	for (int cap = 0; cap <= CAP_LAST_CAP; cap++)
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
			fail("capbset");
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setgroups(0, NULL) || setresgid(ogid, ogid, ogid) ||
	    setresuid(ouid, ouid, ouid))
		fail("drop");
	if (prctl(PR_SET_DUMPABLE, envl("S09_DUMPABLE", 1), 0, 0, 0))
		fail("dumpable");
	struct __user_cap_header_struct ch = {_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct cd[2] = {};
	if (syscall(SYS_capget, &ch, cd) || cd[0].effective || cd[0].permitted || cd[1].effective || cd[1].permitted)
		fail("caps-left");
	jnosticky = getenv("S09_JFAULT") && !strcmp(getenv("S09_JFAULT"), "nosticky");
	{
		int rf = open(jreserve, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		static char z[65536];
		if (rf < 0 || write(rf, z, sizeof z) != (ssize_t)sizeof z || fsync(rf) || close(rf))
			fail("journal-reserve");
	}
	jprintf("START epoch=%016llx pid=%d uid=%d daemon=%s operator_uid=%ld\n", (unsigned long long)epoch, getpid(),
		getuid(), daemon_mode, op_uid);
	jsync("START-SYNC");
	if (jerr)
		fail("journal-start");
	printf("OBS READY pid=%d uid=%d gid=%d epoch=%016llx daemon=%s prot=%d\n", getpid(), getuid(), getgid(),
	       (unsigned long long)epoch, daemon_mode, nprot);
	printf("ATTACH %d of %d programs\n", na, total);

	for (int i = 0; i < MAXCONN; i++)
		conns[i].fd = -1, conns[i].pidfd = -1;
	int stop = 0;
	uint64_t last_scan = 0;
	while (!stop) {
		struct pollfd pf[3 + MAXCONN];
		int np = 0;
		pf[np++] = (struct pollfd){ring_buffer__epoll_fd(ring), POLLIN, 0};
		pf[np++] = (struct pollfd){ls, POLLIN, 0};
		if (lo >= 0 && !op_waitfull)
			pf[np++] = (struct pollfd){lo, POLLIN, 0};
		for (int i = 0; i < MAXCONN; i++)
			if (conns[i].fd >= 0)
				pf[np++] = (struct pollfd){conns[i].fd, POLLIN, 0};
		struct pollfd sp = {sfd, POLLIN, 0};
		(void)sp;
		poll(pf, np, 10);
		ring_buffer__consume(ring);
		uint64_t t = now_ns();
		if (t - last_scan > 20000000ull) {
			scan_registry();
			last_scan = t;
		}
		for (int pool = 0; pool < 2; pool++) {
			int lfd = pool ? lo : ls;
			if (lfd < 0)
				continue;
			int lo_i = pool ? PUB_SLOTS : 0, hi_i = noguard ? 16 : pool ? MAXCONN : PUB_SLOTS;
			int evict = pool == 1 && !opcap, cap = pool == 0 ? !noguard : opcap;
			if (evict)
				op_waitfull = 0;
			for (;;) {
				int victim = -1;
				if (evict) {
					// before accepting: a free slot, or else the oldest connection without a complete frame
					// once each has had what it sent read; none (every slot holds a frame): accept nothing now
					int free_slot = 0;
					for (int i = lo_i; i < hi_i && !free_slot; i++)
						free_slot = conns[i].fd < 0;
					if (!free_slot) {
						for (int i = lo_i; i < hi_i; i++)
							if (conns[i].fd >= 0 && !conns[i].have_msg)
								conn_read(&conns[i]);
						for (int i = lo_i; i < hi_i; i++) {
							if (conns[i].fd < 0) {
								victim = -1;
								break;
							}
							if (!conns[i].have_msg &&
							    (victim < 0 || conns[i].accepted < conns[victim].accepted))
								victim = i;
						}
						int still_full = 1;
						for (int i = lo_i; i < hi_i; i++)
							still_full &= conns[i].fd >= 0;
						if (still_full && victim < 0) {
							if (!op_waitfull && ++n_waitfull[pool] <= 5)
								jprintf("CONN-WAIT pool=%d reason=all-framed\n", pool);
							op_waitfull = 1;
							break;
						}
						if (!still_full)
							victim = -1;
					}
				}
				int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
				if (c < 0)
					break;
				n_accepted[pool]++;
				struct ucred peer = {};
				socklen_t l = sizeof peer;
				getsockopt(c, SOL_SOCKET, SO_PEERCRED, &peer, &l);
				if (victim >= 0) {
					if (++n_evicted[pool] <= 5)
						jprintf("CONN-CLOSE reason=evicted pool=%d peer_uid=%u peer_pid=%d by_pid=%d\n", pool,
							conns[victim].peer.uid, conns[victim].peer.pid, peer.pid);
					conn_close(&conns[victim]);
				}
				int slot = -1, same_uid = 0;
				for (int i = lo_i; i < hi_i; i++) {
					if (conns[i].fd < 0) {
						if (slot < 0)
							slot = i;
					} else if (conns[i].peer.uid == peer.uid)
						same_uid++;
				}
				const char *why = slot < 0 ? "pool-full" : (cap && same_uid >= PUB_PER_UID) ? "uid-cap" : NULL;
				if (why) {
					uint64_t *n = slot < 0 ? &n_full[pool] : &n_cap[pool];
					if (++*n <= 5)
						jprintf("CONN-REFUSE pool=%d reason=%s peer_uid=%u peer_pid=%d\n", pool, why, peer.uid,
							peer.pid);
					close(c);
					continue;
				}
				conns[slot].fd = c;
				conns[slot].peer = peer;
				conns[slot].pool = pool;
				conns[slot].accepted = now_ns();
			}
		}
		for (int i = 0; i < MAXCONN; i++) {
			struct conn *c = &conns[i];
			if (c->fd < 0)
				continue;
			if (!noguard && !c->have_msg && now_ns() - c->accepted >= CONN_DEADLINE_MS * 1000000ull) {
				if (++n_deadline[c->pool] <= 5)
					jprintf("CONN-CLOSE reason=deadline pool=%d peer_uid=%u peer_pid=%d\n", c->pool, c->peer.uid,
						c->peer.pid);
				conn_close(c);
				continue;
			}
			conn_read(c);
			if (c->fd >= 0 && c->have_msg && now_ns() - c->at >= (uint64_t)delay_ms * 1000000ull) {
				decide(c);
				conn_close(c);
			}
		}
		struct signalfd_siginfo si;
		if (read(sfd, &si, sizeof si) == sizeof si)
			stop = 1;
		jflush();
	}
	while (ring_buffer__consume(ring) > 0)
		;
	scan_registry();
	for (int pool = 0; pool < 2; pool++)
		jprintf("CONNSTATS pool=%d accepted=%llu refused_full=%llu refused_uid_cap=%llu closed_deadline=%llu "
			"evicted=%llu all_framed_passes=%llu\n",
			pool, (unsigned long long)n_accepted[pool], (unsigned long long)n_full[pool],
			(unsigned long long)n_cap[pool], (unsigned long long)n_deadline[pool],
			(unsigned long long)n_evicted[pool], (unsigned long long)n_waitfull[pool]);
	// every record so far must be on disk before a run can close complete
	jsync("PRECLOSE-SYNC");
	if (jerr)
		jprintf("JOURNAL-FAIL errno=%d\n", jerr);
	close_runs();
	jprintf("STOP\n");
	jsync("SYNC");
	printf("OBS STOP journal_errno=%d\n", jerr);
	return jerr && !jnosticky ? 3 : 0;
}
