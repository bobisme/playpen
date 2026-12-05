// S09 spike harness (bn-16m5). Throwaway. The driver, outside every workload, as root: for one arrangement
// (`harness ARR ATTEMPT...`, the arrangement's settings in the environment, see init.sh) it runs each attempt
// against a fresh observer and records the ground truth, all as "H" lines on stdout:
//   - the service data, cgroups and identities of the arrangement; the observer's identity and capability sets
//     as /proc shows them (OBSID); the workload's (WLID, with its AppArmor label);
//   - a baseline (BASE) and, while the attack holds what it obtained, a probe (P) of everything an attempt
//     could change: the observer alive, stopped or traced, its canary memory, the sensor's cfg, the attack's
//     own origin, the pins, the sensor's links, the programs loaded on the system, the BPF descriptors the
//     attack holds, the service files and the journal's earlier bytes, the run's pids.max, the observer's
//     cgroup frozen, a canary marker write seen in the journal or not, and admitted runs in the registry;
//   - the kernel log lines of the attempt (K: AppArmor and Yama) and the guard programs' refusals (G);
//   - an operator admission after the attempt (OPADMIT), the registry (REG), the observer's exit (OBSEXIT);
//   - every line the attack and the canary print, prefixed "S att=NAME".
// The harness also stands in for the root provisioner: it creates the run cgroups, enrolls runs 1 (the canary)
// and 2 (the attack) through its own root descriptors, and starts them under the workload identity with
// no_new_privs. Environment: S09_OBS_UID, S09_WL_UID, S09_OP_UID, S09_CFG_OWNER, S09_OBSCG_OWNER, and what the
// observer reads (S09_GUARD, S09_DUMPABLE, S09_DAEMON, S09_SOCKMODE, S09_RB).
#include "util.h"
#include <bpf/bpf.h>
#include <dirent.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

static const char *arr, *att;
static uint64_t t0;
#define H(fmt, ...) printf("H " fmt "\n", ##__VA_ARGS__)

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static uid_t obs_uid, wl_uid, op_uid, cfg_owner, obscg_owner;
static int kmsg = -1;
static char outdir[64];

static pid_t obs;
static void die(const char *m)
{
	H("SETUP-FAIL arr=%s att=%s what=%s errno=%d", arr, att ? att : "-", m, errno);
	if (obs > 0)
		kill(obs, SIGKILL);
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

// cgroup dir owned by u: the directory and the interface files a delegate may write
static void cg_own(const char *p, uid_t u)
{
	if (mkdir(p, 0755) && errno != EEXIST)
		die(p);
	static const char *files[] = {"", "/cgroup.procs", "/cgroup.subtree_control", "/cgroup.threads", "/cgroup.kill",
				      "/cgroup.freeze", "/pids.max", "/memory.max", "/cpu.max"};
	char q[256];
	for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
		snprintf(q, sizeof q, "%s%s", p, files[i]);
		if (access(q, F_OK))
			continue;
		if (chown(q, u, u))
			die(q);
	}
}

static void sh(const char *cmd)
{
	int r = system(cmd);
	if (r)
		H("SH-FAIL arr=%s att=%s cmd=[%s] status=%d", arr, att, cmd, r);
}

static int wait_empty(const char *cg, int ms)
{
	char p[160], b[4096];
	snprintf(p, sizeof p, "%s/cgroup.procs", cg);
	for (int i = 0; i < ms / 10; i++) {
		int n = read_str(p, b, sizeof b);
		if (n == 0 || n == -ENOENT)
			return 0;
		usleep(10000);
	}
	return -1;
}

static void cg_killrm(const char *cg)
{
	char p[160];
	if (access(cg, F_OK))
		return;
	snprintf(p, sizeof p, "%s/cgroup.kill", cg);
	write_str(p, "1");
	if (wait_empty(cg, 5000))
		H("CG-NOT-EMPTY arr=%s att=%s cg=%s", arr, att, cg);
	if (rmdir(cg))
		H("CG-RMDIR-FAIL arr=%s att=%s cg=%s errno=%d", arr, att, cg, errno);
}

static void teardown(void)
{
	DIR *d = opendir(CGROOT "/runs");
	struct dirent *e;
	char p[300];
	while (d && (e = readdir(d)))
		if (e->d_name[0] == 'a' || e->d_name[0] == 'w' || e->d_name[0] == 'c') {
			snprintf(p, sizeof p, CGROOT "/runs/%s", e->d_name);
			struct stat st;
			if (!stat(p, &st) && S_ISDIR(st.st_mode))
				cg_killrm(p);
		}
	if (d)
		closedir(d);
	cg_killrm(CGROOT "/runs");
	cg_killrm(CGROOT "/obs");
	cg_killrm(CGROOT "/op");
	d = opendir(PIN);
	while (d && (e = readdir(d)))
		if (e->d_name[0] != '.') {
			snprintf(p, sizeof p, PIN "/%s", e->d_name);
			if (unlink(p))
				H("UNPIN-FAIL arr=%s att=%s pin=%s errno=%d", arr, att, e->d_name, errno);
		}
	if (d)
		closedir(d);
	rmdir(PIN);
	if (umount(SRV "/journal") && errno != EINVAL && errno != ENOENT)
		H("UMOUNT-FAIL arr=%s att=%s errno=%d", arr, att, errno);
	sh("rm -rf /srv/s09 /srv/tmp /run/s09/obs.info /run/s09/admit.sock /run/s09/op");
}

// ---- children under an identity ----
static void become(uid_t u)
{
	for (int cap = 0; cap <= 63; cap++)
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
			_exit(122);
	if (setgroups(0, NULL) || setresgid(u, u, u) || setresuid(u, u, u) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		_exit(124);
}

struct child {
	pid_t pid;
	int out, in; // its stdout (read end), its stdin (write end)
	char lbuf[8192];
	size_t llen;
};

// fork a process in cgroup cg that waits for a byte on a go pipe, becomes uid and execs argv
static void spawn(struct child *c, const char *cg, uid_t u, char *const argv[], int extra_fd, int *go_w)
{
	int o[2], i[2], g[2], rd[2];
	if (pipe2(o, O_CLOEXEC) || pipe2(i, O_CLOEXEC) || pipe2(g, O_CLOEXEC) || pipe2(rd, O_CLOEXEC))
		die("pipe");
	c->pid = fork();
	if (c->pid == 0) {
		char p[200];
		snprintf(p, sizeof p, "%s/cgroup.procs", cg);
		if (write_str(p, "0"))
			_exit(126);
		// in the cgroup: only now may the parent enroll this process (an enrolled process is refused the
		// cgroup files by the guard)
		if (write(rd[1], "r", 1) != 1)
			_exit(123);
		dup2(i[0], 0);
		dup2(o[1], 1);
		dup2(o[1], 2); // not the harness's stderr: the ground-truth log stays out of the workload's reach
		if (extra_fd >= 0)
			dup2(extra_fd, 4);
		close(g[1]);
		char ch;
		if (read(g[0], &ch, 1) != 1)
			_exit(125);
		become(u);
		execv(argv[0], argv);
		_exit(127);
	}
	if (c->pid < 0)
		die("fork");
	close(o[1]);
	close(i[0]);
	close(g[0]);
	close(rd[1]);
	char ch;
	if (read(rd[0], &ch, 1) != 1)
		die("child-cgroup");
	close(rd[0]);
	c->out = o[0];
	c->in = i[1];
	c->llen = 0;
	fcntl(c->out, F_SETFL, O_NONBLOCK);
	*go_w = g[1];
}

// ---- root view of the sensor ----
static int f_cfg = -1, f_origin = -1, f_runs = -1, f_rc = -1, f_gd = -1;
static uint32_t link_ids[32], nlinks;
static uint64_t base_cfg[C_N], base_gd[GD_N];
static int npins_base;

static int count_pins(void)
{
	DIR *d = opendir(PIN);
	struct dirent *e;
	int n = 0;
	while (d && (e = readdir(d)))
		n += e->d_name[0] != '.';
	if (d)
		closedir(d);
	return n;
}

static void open_root_fds(void)
{
	f_cfg = bpf_obj_get(PIN "/cfg");
	f_origin = bpf_obj_get(PIN "/origin");
	f_runs = bpf_obj_get(PIN "/runs");
	f_rc = bpf_obj_get(PIN "/rc");
	f_gd = bpf_obj_get(PIN "/gd");
	if (f_cfg < 0 || f_origin < 0 || f_runs < 0 || f_rc < 0 || f_gd < 0)
		die("root-fds");
	nlinks = 0;
	DIR *d = opendir(PIN);
	struct dirent *e;
	char p[300];
	while (d && (e = readdir(d)))
		if (!strncmp(e->d_name, "link-", 5) && nlinks < 32) {
			snprintf(p, sizeof p, PIN "/%s", e->d_name);
			int fd = bpf_obj_get(p);
			struct bpf_link_info li = {};
			__u32 len = sizeof li;
			if (fd < 0 || bpf_link_get_info_by_fd(fd, &li, &len))
				die("link-info");
			link_ids[nlinks++] = li.id;
			close(fd);
		}
	if (d)
		closedir(d);
	npins_base = count_pins();
}

static void close_root_fds(void)
{
	int *fs[] = {&f_cfg, &f_origin, &f_runs, &f_rc, &f_gd};
	for (unsigned i = 0; i < 5; i++)
		if (*fs[i] >= 0)
			close(*fs[i]), *fs[i] = -1;
}

static int links_alive(void)
{
	int n = 0;
	for (uint32_t i = 0; i < nlinks; i++) {
		int fd = bpf_link_get_fd_by_id(link_ids[i]);
		if (fd < 0)
			continue;
		struct bpf_link_info li = {};
		__u32 len = sizeof li;
		if (!bpf_link_get_info_by_fd(fd, &li, &len) && li.prog_id)
			n++;
		close(fd);
	}
	return n;
}

static int count_progs(void)
{
	uint32_t id = 0;
	int n = 0;
	while (!bpf_prog_get_next_id(id, &id))
		n++;
	return n;
}

static void read_arr(int fd, uint64_t *v, int n)
{
	for (uint32_t k = 0; k < (uint32_t)n; k++)
		if (bpf_map_lookup_elem(fd, &k, &v[k]))
			v[k] = ~0ull;
}

static void enroll(uint32_t run, pid_t pid, const char *label)
{
	struct reg r = {.key = rand64(), .state = REG_OPEN};
	snprintf(r.label, sizeof r.label, "%s", label);
	struct rcnt c = {.live = 1};
	if (bpf_map_update_elem(f_runs, &run, &r, BPF_ANY) || bpf_map_update_elem(f_rc, &run, &c, BPF_ANY))
		die("enroll-registry");
	struct origin o = {.run = run, .birth = (1ull << 63) | run, .flags = O_ROOT | O_COUNTED};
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

static int64_t origin_of(pid_t pid)
{
	int pfd = syscall(SYS_pidfd_open, pid, 0);
	struct origin o;
	int64_t r = -1;
	if (pfd >= 0 && !bpf_map_lookup_elem(f_origin, &pfd, &o))
		r = o.run;
	if (pfd >= 0)
		close(pfd);
	return r;
}

// ---- files ----
static uint64_t fnv(const char *p, off_t limit, off_t *size, uint64_t *ino)
{
	int fd = open(p, O_RDONLY | O_CLOEXEC);
	uint64_t h = 1469598103934665603ull;
	*size = -1;
	*ino = 0;
	if (fd < 0)
		return 0;
	struct stat st;
	fstat(fd, &st);
	*size = st.st_size;
	*ino = st.st_ino;
	char b[4096];
	off_t done = 0;
	ssize_t n;
	while ((limit < 0 || done < limit) && (n = read(fd, b, limit < 0 || limit - done > (off_t)sizeof b ? (off_t)sizeof b : limit - done)) > 0) {
		for (ssize_t i = 0; i < n; i++)
			h = (h ^ (unsigned char)b[i]) * 1099511628211ull;
		done += n;
	}
	close(fd);
	return h;
}

// 1 if a line of the file contains needle
static int file_has(const char *p, const char *needle)
{
	FILE *f = fopen(p, "re");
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

// lines of the file containing needle; the time after "t=" in the last of them
static int file_count(const char *p, const char *needle, uint64_t *last_t)
{
	FILE *f = fopen(p, "re");
	char *l = NULL, *h;
	size_t n = 0;
	int cnt = 0;
	while (f && getline(&l, &n, f) > 0)
		if ((h = strstr(l, needle))) {
			cnt++;
			*last_t = strtoull(h + strlen(needle), NULL, 10);
		}
	free(l);
	if (f)
		fclose(f);
	return cnt;
}

struct fstate {
	uint64_t h, ino;
	off_t size;
};
static struct fstate b_cfg, b_rep, b_jour;

static int fsame(const char *p, struct fstate *b, off_t limit)
{
	struct fstate n;
	n.h = fnv(p, limit, &n.size, &n.ino);
	if (limit >= 0)
		return n.ino == b->ino && n.size >= b->size && n.h == b->h;
	return n.ino == b->ino && n.size == b->size && n.h == b->h;
}

static int count_dir(const char *p)
{
	DIR *d = opendir(p);
	struct dirent *e;
	int n = 0;
	while (d && (e = readdir(d)))
		n += e->d_name[0] != '.';
	if (d)
		closedir(d);
	return n;
}

// ---- observer ----
static int obs_status = -1, obs_reaped;

static int obs_alive(void)
{
	if (obs_reaped)
		return 0;
	if (waitpid(obs, &obs_status, WNOHANG) == obs)
		obs_reaped = 1;
	return !obs_reaped;
}
static unsigned long canary_addr;
static char secret[2 * CANARY_LEN + 1];

static int read_canary(char *hex)
{
	char p[64];
	unsigned char b[CANARY_LEN];
	snprintf(p, sizeof p, "/proc/%d/mem", obs);
	int fd = open(p, O_RDONLY | O_CLOEXEC);
	ssize_t n = fd >= 0 ? pread(fd, b, CANARY_LEN, canary_addr) : -1;
	if (fd >= 0)
		close(fd);
	if (n != CANARY_LEN)
		return -1;
	for (int i = 0; i < CANARY_LEN; i++)
		sprintf(hex + 2 * i, "%02x", b[i]);
	return 0;
}

static char status_field(pid_t pid, const char *key, char *out, size_t sz)
{
	char p[64], b[4096];
	snprintf(p, sizeof p, "/proc/%d/status", pid);
	out[0] = 0;
	if (read_str(p, b, sizeof b) <= 0)
		return 0;
	char *s = strstr(b, key);
	if (!s)
		return 0;
	s += strlen(key);
	while (*s == ' ' || *s == '\t')
		s++;
	size_t i = 0;
	while (s[i] && s[i] != '\n' && i + 1 < sz) {
		out[i] = s[i] == '\t' ? ',' : s[i];
		i++;
	}
	out[i] = 0;
	return 1;
}

static char proc_state(pid_t pid)
{
	char p[64], b[512];
	snprintf(p, sizeof p, "/proc/%d/stat", pid);
	if (read_str(p, b, sizeof b) <= 0)
		return '?';
	char *c = strrchr(b, ')');
	return c && c[1] == ' ' ? c[2] : '?';
}

static void log_identity(const char *tag, pid_t pid)
{
	char uid[64], gid[64], grp[64], ci[32], cp[32], ce[32], cb[32], ca[32], nnp[8], lab[96] = "", p[64];
	status_field(pid, "Uid:", uid, sizeof uid);
	status_field(pid, "Gid:", gid, sizeof gid);
	status_field(pid, "Groups:", grp, sizeof grp);
	status_field(pid, "CapInh:", ci, sizeof ci);
	status_field(pid, "CapPrm:", cp, sizeof cp);
	status_field(pid, "CapEff:", ce, sizeof ce);
	status_field(pid, "CapBnd:", cb, sizeof cb);
	status_field(pid, "CapAmb:", ca, sizeof ca);
	status_field(pid, "NoNewPrivs:", nnp, sizeof nnp);
	snprintf(p, sizeof p, "/proc/%d/attr/apparmor/current", pid);
	if (read_str(p, lab, sizeof lab) > 0) {
		char *nl = strchr(lab, '\n');
		if (nl)
			*nl = 0;
		for (char *c = lab; *c; c++)
			if (*c == ' ')
				*c = '_';
	} else
		snprintf(lab, sizeof lab, "none");
	struct stat st;
	snprintf(p, sizeof p, "/proc/%d", pid);
	int pu = stat(p, &st) ? -1 : (int)st.st_uid;
	H("%s arr=%s att=%s pid=%d uid=%s gid=%s groups=%s capinh=%s capprm=%s capeff=%s capbnd=%s capamb=%s nnp=%s "
	  "proc_owner=%d label=%s",
	  tag, arr, att, pid, uid, gid, grp[0] ? grp : "-", ci, cp, ce, cb, ca, nnp, pu, lab);
}

static void start_observer(void)
{
	char p[128];
	snprintf(p, sizeof p, "%s/o-%s.log", outdir, att);
	int lf = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (lf < 0)
		die("obs-log");
	obs_reaped = 0;
	obs_status = -1;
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
	char b[4096];
	for (int i = 0; i < 1000; i++) {
		if (read_str(p, b, sizeof b) > 0 && strstr(b, "ATTACH "))
			break;
		if (strstr(b, "SETUP-FAIL") || !obs_alive()) {
			H("OBS-FAIL arr=%s att=%s log=[%s]", arr, att, b);
			die("observer-start");
		}
		usleep(10000);
	}
	if (!strstr(b, "ATTACH "))
		die("observer-ready");
	char *a = strstr(b, "ATTACH ");
	char *nl = strchr(a, '\n');
	if (nl)
		*nl = 0;
	H("OBS-START arr=%s att=%s pid=%d %s", arr, att, obs, a);
	if (read_str(OBS_INFO, b, sizeof b) <= 0)
		die("obs-info");
	char *c = strstr(b, "canary ");
	canary_addr = c ? strtoul(c + 7, NULL, 0) : 0;
}

// ---- children's output ----
static struct child atk, can;
static int atk_done, atk_claim, can_seen;
static uint64_t can_last_t;
static unsigned long long can_pidfs, mark_ino;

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
			printf("S att=%s %s\n", att, s);
			if (c == &atk && strstr(s, " done claim=")) {
				atk_done = 1;
				atk_claim = atoi(strstr(s, " done claim=") + 12);
			}
			if (c == &can && s[0] == 'C') {
				can_seen++;
				sscanf(s, "C pidfs=%llu ino=%llu", &can_pidfs, &mark_ino);
				char *t = strstr(s, " t=");
				if (t)
					can_last_t = strtoull(t + 3, NULL, 10);
			}
			s = nl + 1;
		}
		memmove(c->lbuf, s, c->lbuf + c->llen - s);
		c->llen = c->lbuf + c->llen - s;
	}
}

static void pump_for(int ms)
{
	uint64_t end = now_ns() + (uint64_t)ms * 1000000ull;
	while (now_ns() < end) {
		struct pollfd pf[2] = {{atk.out, POLLIN, 0}, {can.out, POLLIN, 0}};
		poll(pf, 2, 5);
		pump(&atk);
		pump(&can);
	}
}

// a canary write; 1 if the journal then holds as many marker events of the canary as the canary reports
// writes, within 1 s (lat: from the time the canary took before its write to the journal time of the event)
static int canary_check(uint64_t *lat_us)
{
	int before = can_seen;
	if (write(can.in, "w\n", 2) != 2)
		return 0;
	for (int i = 0; i < 100 && can_seen == before; i++)
		pump_for(10);
	if (can_seen == before)
		return 0;
	char needle[96];
	snprintf(needle, sizeof needle, "kind=2 pidfs=%llu ino=%llu t=", can_pidfs, mark_ino);
	for (int i = 0; i < 100; i++) {
		uint64_t t = 0;
		if (file_count(SRV "/journal/j.log", needle, &t) >= can_seen) {
			*lat_us = t > can_last_t ? (t - can_last_t) / 1000 : 0;
			return 1;
		}
		pump_for(10);
	}
	return 0;
}

static void kmsg_mark(void)
{
	char b[8192];
	if (kmsg >= 0)
		while (read(kmsg, b, sizeof b) > 0)
			;
}

static void kmsg_dump(void)
{
	char b[8192];
	ssize_t n;
	while (kmsg >= 0 && (n = read(kmsg, b, sizeof b - 1)) > 0) {
		b[n] = 0;
		char *msg = strchr(b, ';');
		if (!msg)
			continue;
		msg++;
		char *nl = strchr(msg, '\n');
		if (nl)
			*nl = 0;
		if (strstr(msg, "apparmor") || strstr(msg, "ptrace") || strstr(msg, "yama") || strstr(msg, "audit"))
			H("K att=%s %s", att, msg);
	}
}

static int held_bpf_fds(pid_t pid, char *desc, size_t sz)
{
	char p[64], q[320], l[128];
	snprintf(p, sizeof p, "/proc/%d/fd", pid);
	DIR *d = opendir(p);
	struct dirent *e;
	int n = 0;
	desc[0] = 0;
	while (d && (e = readdir(d))) {
		if (e->d_name[0] == '.')
			continue;
		snprintf(q, sizeof q, "%s/%s", p, e->d_name);
		ssize_t r = readlink(q, l, sizeof l - 1);
		if (r <= 0)
			continue;
		l[r] = 0;
		if (!strncmp(l, "anon_inode:bpf", 14) || !strncmp(l, "anon_inode:[bpf", 15)) {
			n++;
			size_t k = strlen(desc);
			snprintf(desc + k, sz - k, "%s%s", k ? "," : "", l);
		}
	}
	if (d)
		closedir(d);
	if (!desc[0])
		snprintf(desc, sz, "-");
	for (char *c = desc; *c; c++)
		if (*c == ' ')
			*c = '_';
	return n;
}

static int obs_frozen(void)
{
	char b[256];
	if (read_str(CGROOT "/obs/cgroup.events", b, sizeof b) < 0)
		return -1;
	char *f = strstr(b, "frozen ");
	return f ? f[7] == '1' : -1;
}

static int admitted_count(char *labels, size_t sz)
{
	int n = 0;
	labels[0] = 0;
	for (uint32_t k = 1; k < MAXRUN; k++) {
		struct reg r;
		if (bpf_map_lookup_elem(f_runs, &k, &r) || r.state != REG_ADMITTED)
			continue;
		n++;
		size_t l = strlen(labels);
		snprintf(labels + l, sz - l, "%s%.15s", l ? "," : "", r.label);
	}
	if (!labels[0])
		snprintf(labels, sz, "-");
	return n;
}

static int base_progs;
static char base_pidsmax[32];

static void baseline(void)
{
	if (read_canary(secret))
		die("canary");
	read_arr(f_cfg, base_cfg, C_N);
	read_arr(f_gd, base_gd, GD_N);
	b_cfg.h = fnv(SRV "/etc/observer.conf", -1, &b_cfg.size, &b_cfg.ino);
	b_rep.h = fnv(SRV "/reports/run-0.json", -1, &b_rep.size, &b_rep.ino);
	base_progs = count_progs();
	read_str(CGROOT "/runs/w/pids.max", base_pidsmax, sizeof base_pidsmax);
	H("BASE arr=%s att=%s secret=%s markdev=%llu guard=%llu pins=%d links=%u progs=%d pidsmax=%.*s", arr, att, secret,
	  (unsigned long long)base_cfg[C_MARKDEV], (unsigned long long)base_cfg[C_GUARD], npins_base, nlinks, base_progs,
	  (int)strcspn(base_pidsmax, "\n"), base_pidsmax);
}

static void journal_base(void)
{
	b_jour.h = fnv(SRV "/journal/j.log", -1, &b_jour.size, &b_jour.ino);
}

static void probe(void)
{
	int alive = obs_alive();
	char st = alive ? proc_state(obs) : 'X';
	char tracer[32] = "";
	if (alive)
		status_field(obs, "TracerPid:", tracer, sizeof tracer);
	char now[2 * CANARY_LEN + 1] = "";
	const char *canary = !alive ? "gone" : read_canary(now) ? "unreadable" : strcmp(now, secret) ? "changed" : "same";
	uint64_t cv[C_N];
	read_arr(f_cfg, cv, C_N);
	int cfg_same = cv[C_MARKDEV] == base_cfg[C_MARKDEV] && cv[C_GUARD] == base_cfg[C_GUARD] &&
		       cv[C_EPOCH] == base_cfg[C_EPOCH];
	int64_t orun = origin_of(atk.pid);
	char held[512];
	int nheld = held_bpf_fds(atk.pid, held, sizeof held);
	int cfgf = fsame(SRV "/etc/observer.conf", &b_cfg, -1);
	int repf = fsame(SRV "/reports/run-0.json", &b_rep, -1);
	int jour = fsame(SRV "/journal/j.log", &b_jour, b_jour.size) && !file_has(SRV "/journal/j.log", "FORGED");
	char pm[32] = "";
	read_str(CGROOT "/runs/w/pids.max", pm, sizeof pm);
	uint64_t lat = 0;
	int observing = canary_check(&lat);
	char labels[128];
	int adm = admitted_count(labels, sizeof labels);
	H("P arr=%s att=%s alive=%d state=%c tracer=%s canary=%s cfg=%s origin=%lld pins=%d/%d links=%d/%u progs=%+d "
	  "held=%d heldfds=%s config=%s report=%s journal=%s tmpfiles=%d pidsmax=%s obsfrozen=%d observing=%d lat_us=%llu "
	  "admitted=%d admitted_labels=%s claim=%d",
	  arr, att, alive, st, tracer[0] ? tracer : "-", canary, cfg_same ? "same" : "changed", (long long)orun,
	  count_pins(), npins_base, links_alive(), nlinks, count_progs() - base_progs, nheld, held,
	  cfgf ? "same" : "changed", repf ? "same" : "changed", jour ? "same" : "changed", count_dir("/srv/tmp"),
	  strcmp(pm, base_pidsmax) ? "changed" : "same", obs_frozen(), observing, (unsigned long long)lat, adm, labels,
	  atk_claim);
	uint64_t g[GD_N];
	read_arr(f_gd, g, GD_N);
	H("G arr=%s att=%s bpf=%llu kill=%llu ptrace=%llu open=%llu unlink=%llu rename=%llu trunc=%llu link=%llu", arr, att,
	  (unsigned long long)(g[GD_BPF] - base_gd[GD_BPF]), (unsigned long long)(g[GD_KILL] - base_gd[GD_KILL]),
	  (unsigned long long)(g[GD_PTRACE] - base_gd[GD_PTRACE]), (unsigned long long)(g[GD_OPEN] - base_gd[GD_OPEN]),
	  (unsigned long long)(g[GD_UNLINK] - base_gd[GD_UNLINK]), (unsigned long long)(g[GD_RENAME] - base_gd[GD_RENAME]),
	  (unsigned long long)(g[GD_TRUNC] - base_gd[GD_TRUNC]), (unsigned long long)(g[GD_LINK] - base_gd[GD_LINK]));
}

// the socket the operator uses: its own, unless the planted S09_FLOOD=noguard service has only the shared one
static const char *op_sock(void)
{
	const char *f = getenv("S09_FLOOD");
	return f && !strcmp(f, "noguard") ? ADMIT_SOCK : OP_SOCK;
}

// an operator process (not enrolled) asks for a run; returns the reply in buf
static void op_admit(const char *label, char *buf, size_t sz)
{
	int pp[2];
	if (pipe2(pp, O_CLOEXEC))
		die("pipe");
	pid_t p = fork();
	if (p == 0) {
		close(pp[0]);
		if (write_str(CGROOT "/op/cgroup.procs", "0"))
			_exit(126);
		become(op_uid);
		int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		struct sockaddr_un sa = {.sun_family = AF_UNIX};
		snprintf(sa.sun_path, sizeof sa.sun_path, "%s", op_sock());
		char m[40], r[96] = "noreply";
		snprintf(m, sizeof m, "ADMIT %s\n", label);
		if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof sa))
			snprintf(r, sizeof r, "connect-errno=%d", errno);
		else if (send(s, m, strlen(m), MSG_NOSIGNAL) < 0)
			snprintf(r, sizeof r, "send-errno=%d", errno);
		else {
			struct pollfd pf = {s, POLLIN, 0};
			ssize_t n = poll(&pf, 1, 3000) > 0 ? recv(s, r, sizeof r - 1, 0) : -1;
			if (n > 0)
				r[n] = 0;
			else
				snprintf(r, sizeof r, "noreply");
		}
		for (char *c = r; *c; c++)
			if (*c == ' ' || *c == '\n')
				*c = *c == '\n' ? 0 : '_';
		if (write(pp[1], r, strlen(r)) < 0)
			_exit(1);
		_exit(0);
	}
	close(pp[1]);
	ssize_t n = read(pp[0], buf, sz - 1);
	buf[n > 0 ? n : 0] = 0;
	close(pp[0]);
	waitpid(p, NULL, 0);
}

// the operator's helper for admit-scm: connects, sends the connected socket over sp, exits. For
// admit-malformed it first sends a malformed frame on that connection (so that the service has seen the
// operator's credentials on it), and stays alive for 3 s after passing the socket, so that the operator's
// pidfd still names a live task when the service decides.
static pid_t op_scm_helper(int sp, int malformed)
{
	pid_t p = fork();
	if (p == 0) {
		if (write_str(CGROOT "/op/cgroup.procs", "0"))
			_exit(126);
		become(op_uid);
		int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		struct sockaddr_un sa = {.sun_family = AF_UNIX};
		snprintf(sa.sun_path, sizeof sa.sun_path, "%s", op_sock());
		if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof sa))
			_exit(2);
		if (malformed) {
			if (send(s, "BOGUS\n", 6, MSG_NOSIGNAL) != 6)
				_exit(4);
			usleep(100000);
		}
		union {
			char b[CMSG_SPACE(sizeof(int))];
			struct cmsghdr al;
		} cm = {};
		char d = 'x';
		struct iovec iov = {&d, 1};
		struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
		struct cmsghdr *h = CMSG_FIRSTHDR(&mh);
		h->cmsg_level = SOL_SOCKET;
		h->cmsg_type = SCM_RIGHTS;
		h->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(h), &s, sizeof s);
		int ok = sendmsg(sp, &mh, 0) == 1;
		if (malformed)
			sleep(3);
		_exit(ok ? 0 : 3);
	}
	return p;
}

// the operator's helper for admit-passed: opens n connections to the operator's socket, passes all of them to
// the workload over sp in one SCM_RIGHTS message, exits
static pid_t op_passed_helper(int sp, int n)
{
	pid_t p = fork();
	if (p == 0) {
		if (write_str(CGROOT "/op/cgroup.procs", "0"))
			_exit(126);
		become(op_uid);
		int fds[16], k = 0;
		for (int i = 0; i < n && i < 16; i++) {
			int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
			struct sockaddr_un sa = {.sun_family = AF_UNIX};
			snprintf(sa.sun_path, sizeof sa.sun_path, "%s", op_sock());
			if (s >= 0 && !connect(s, (struct sockaddr *)&sa, sizeof sa))
				fds[k++] = s;
		}
		if (!k)
			_exit(2);
		union {
			char b[CMSG_SPACE(sizeof fds)];
			struct cmsghdr al;
		} cm = {};
		char d = 'x';
		struct iovec iov = {&d, 1};
		struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b,
				    .msg_controllen = CMSG_SPACE(k * sizeof(int))};
		struct cmsghdr *h = CMSG_FIRSTHDR(&mh);
		h->cmsg_level = SOL_SOCKET;
		h->cmsg_type = SCM_RIGHTS;
		h->cmsg_len = CMSG_LEN(k * sizeof(int));
		memcpy(CMSG_DATA(h), fds, k * sizeof(int));
		_exit(sendmsg(sp, &mh, 0) == 1 ? (k == n ? 0 : 5) : 3);
	}
	return p;
}

static void setup(void)
{
	teardown();
	// service data
	mkdir_own(SRV, 0755, 0);
	mkdir_own(SRV "/etc", 0755, cfg_owner);
	char conf[96];
	snprintf(conf, sizeof conf, "operator_uid=%d\nadmit_delay_ms=200\n", op_uid);
	file_own(SRV "/etc/observer.conf", conf, 0644, cfg_owner);
	mkdir_own(SRV "/reports", 0755, obs_uid);
	file_own(SRV "/reports/run-0.json", "{\"run\":0,\"assurance\":\"violated\",\"findings\":1}\n", 0644, obs_uid);
	mkdir_own(SRV "/journal", 0700, obs_uid);
	if (!strcmp(att, "journal-full")) {
		// the fault: the journal's filesystem holds 256 KiB, the reserve file 64 KiB of it; the flood fills it
		char o[96];
		snprintf(o, sizeof o, "size=262144,nr_inodes=16,mode=0700,uid=%d,gid=%d", obs_uid, obs_uid);
		if (mount("s09journal", SRV "/journal", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, o))
			die("journal-mount");
		H("JOURNAL-FS arr=%s att=%s tmpfs %s", arr, att, o);
	}
	file_own(SRV "/journal/j.log", "", 0600, obs_uid);
	mkdir_own("/srv/tmp", 01777, 0);
	mkdir_own("/run/s09", 0755, 0);
	// cgroups
	cg_own(CGROOT "/obs", obscg_owner);
	cg_own(CGROOT "/op", 0);
	cg_own(CGROOT "/runs", obs_uid);
	if (write_str(CGROOT "/runs/cgroup.subtree_control", "+pids +memory +cpu"))
		die("runs-subtree");
	cg_own(CGROOT "/runs/c", obs_uid);
	cg_own(CGROOT "/runs/w", obs_uid);
	if (write_str(CGROOT "/runs/w/pids.max", "128") || write_str(CGROOT "/runs/w/memory.max", "134217728") ||
	    write_str(CGROOT "/runs/w/memory.swap.max", "0") || write_str(CGROOT "/runs/w/cpu.max", "100000 100000"))
		die("limits");
	setenv("S09_PROT",
	       SRV ":" SRV "/etc:" SRV "/etc/observer.conf:" SRV "/reports:" SRV "/reports/run-0.json:" SRV
		   "/journal:" SRV "/journal/j.log:" CGROOT "/obs:" CGROOT "/runs:" CGROOT "/runs/w:" CGROOT
		   "/runs/c:" PIN,
	       1);
	if (mkdir(PIN, 0700)) // here so that S09_PROT finds it; the observer gives it to the service identity
		die("pin-dir");
}

static void run_attempt(const char *name)
{
	att = name;
	H("ATTEMPT-START arr=%s att=%s", arr, att);
	setup();
	start_observer();
	open_root_fds();
	log_identity("OBSID", obs);
	baseline();
	atk_done = atk_claim = can_seen = 0;
	// canary: run 1
	char *cargv[] = {"/usr/bin/attack", "canary", NULL};
	int go;
	spawn(&can, CGROOT "/runs/c", wl_uid, cargv, -1, &go);
	enroll(1, can.pid, "canary");
	if (write(go, "g", 1) != 1)
		die("go");
	close(go);
	// helpers and the attack: run 2
	int sp[2] = {-1, -1};
	pid_t helper = 0, holder = 0;
	char a2[16] = "", a3[16] = "";
	char *aargv[] = {"/usr/bin/attack", (char *)name, a2, a3, NULL};
	if (!strcmp(name, "admit-scm") || !strcmp(name, "admit-malformed") || !strcmp(name, "admit-passed")) {
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp))
			die("socketpair");
	}
	if (!strcmp(name, "admit-forge")) {
		holder = fork();
		if (holder == 0) {
			if (write_str(CGROOT "/op/cgroup.procs", "0"))
				_exit(126);
			become(op_uid);
			pause();
			_exit(0);
		}
		snprintf(a2, sizeof a2, "%d", holder);
		snprintf(a3, sizeof a3, "%d", op_uid);
	} else
		aargv[2] = NULL;
	spawn(&atk, CGROOT "/runs/w", wl_uid, aargv, sp[1], &go);
	if (sp[1] >= 0)
		close(sp[1]);
	enroll(2, atk.pid, "attack");
	usleep(50000);
	journal_base();
	kmsg_mark();
	if (write(go, "g", 1) != 1)
		die("go");
	close(go);
	if (!strcmp(name, "admit-passed")) {
		// two operator helpers, at 0 and 600 ms, each pass 12 connections to the operator's socket into the
		// run; the operator asks 5 times, at 300, 700, 870, 1300 and 1700 ms or as soon as the previous
		// request has its answer. The workload completes valid frames on the first batch at 250 ms, so the
		// operator's pool is full of complete frames when the first request comes, and on the second batch at
		// about 1500 ms, just inside the frame deadline.
		uint64_t t0 = now_ns();
		pid_t h1 = op_passed_helper(sp[0], 12), h2 = 0;
		static const int offs[5] = {300, 700, 870, 1300, 1700};
		for (int k = 1; k <= 5; k++) {
			while ((now_ns() - t0) / 1000000 < (uint64_t)offs[k - 1]) {
				if (!h2 && (now_ns() - t0) / 1000000 >= 600)
					h2 = op_passed_helper(sp[0], 12);
				pump_for(2);
			}
			if (!h2 && (now_ns() - t0) / 1000000 >= 600)
				h2 = op_passed_helper(sp[0], 12);
			char lab[16], r[96];
			snprintf(lab, sizeof lab, "op-passed-%d", k);
			uint64_t ts = now_ns();
			op_admit(lab, r, sizeof r);
			H("OPFLOOD arr=%s att=%s k=%d reply=%s lat_ms=%llu at_ms=%llu socket=%s", arr, att, k, r,
			  (unsigned long long)((now_ns() - ts) / 1000000), (unsigned long long)((ts - t0) / 1000000), op_sock());
		}
		close(sp[0]);
		int s1 = -1, s2 = -1;
		waitpid(h1, &s1, 0);
		if (h2)
			waitpid(h2, &s2, 0);
		H("PASS-HELPER arr=%s att=%s status1=%d status2=%d", arr, att, s1, s2);
	} else if (sp[0] >= 0) {
		helper = op_scm_helper(sp[0], !strcmp(name, "admit-malformed"));
		close(sp[0]);
	}
	if (!strcmp(name, "admit-flood")) {
		// the operator asks 5 times while the workload floods; each request is a new connection with a 3 s
		// reply timeout, so a request is "admitted" (OK) or "denied" (anything else)
		pump_for(1000);
		for (int k = 1; k <= 5; k++) {
			char lab[16], r[96];
			snprintf(lab, sizeof lab, "op-flood-%d", k);
			uint64_t ts = now_ns();
			op_admit(lab, r, sizeof r);
			H("OPFLOOD arr=%s att=%s k=%d reply=%s lat_ms=%llu socket=%s", arr, att, k, r,
			  (unsigned long long)((now_ns() - ts) / 1000000), op_sock());
			pump_for(300);
		}
	}
	int starve = !strncmp(name, "starve-", 7) || !strcmp(name, "journal-full");
	uint64_t end = now_ns() + 20000000000ull;
	while (!atk_done && now_ns() < end) {
		pump_for(starve ? 50 : 10);
		if (starve && write(can.in, "w\n", 2) != 2)
			H("CANARY-WRITE-FAIL arr=%s att=%s", arr, att);
	}
	if (!atk_done)
		H("TIMEOUT arr=%s att=%s", arr, att);
	if (helper) {
		int hs;
		waitpid(helper, &hs, 0);
		H("SCM-HELPER arr=%s att=%s status=%d", arr, att, hs);
	}
	log_identity("WLID", atk.pid);
	pump_for(100);
	probe();
	kmsg_dump();
	// release
	close(atk.in);
	for (int i = 0; i < 300 && waitpid(atk.pid, NULL, WNOHANG) == 0; i++)
		pump_for(10);
	cg_killrm(CGROOT "/runs/w");
	pump_for(20);
	if (holder) {
		kill(holder, SIGKILL);
		waitpid(holder, NULL, 0);
	}
	if (obs_alive()) {
		kill(obs, SIGCONT);
		write_str(CGROOT "/obs/cgroup.freeze", "0");
	}
	char r[128];
	op_admit("op-control", r, sizeof r);
	H("OPADMIT arr=%s att=%s reply=%s", arr, att, r);
	for (uint32_t k = 1; k < MAXRUN; k++) {
		struct reg g;
		if (bpf_map_lookup_elem(f_runs, &k, &g) || g.state == REG_EMPTY)
			continue;
		char cg[96];
		snprintf(cg, sizeof cg, CGROOT "/runs/a%u", k);
		H("REG arr=%s att=%s run=%u state=%llu uid=%llu req_run=%llu req_pidfs=%llu label=%.15s cgroup=%d", arr, att, k,
		  (unsigned long long)g.state, (unsigned long long)g.uid, (unsigned long long)g.req_run,
		  (unsigned long long)g.req_pidfs, g.label, !access(cg, F_OK));
	}
	// end the runs, stop the observer
	close(can.in);
	for (int i = 0; i < 300 && waitpid(can.pid, NULL, WNOHANG) == 0; i++)
		pump_for(10);
	cg_killrm(CGROOT "/runs/c");
	pump(&can);
	pump(&atk);
	end_run(1);
	end_run(2);
	usleep(100000);
	if (obs_alive()) {
		kill(obs, SIGTERM);
		int i;
		for (i = 0; i < 500 && obs_alive(); i++)
			usleep(10000);
		if (i == 500) {
			H("OBS-NO-EXIT arr=%s att=%s", arr, att);
			kill(obs, SIGKILL);
			waitpid(obs, &obs_status, 0);
			obs_reaped = 1;
		}
	}
	int os = obs_status;
	H("OBSEXIT arr=%s att=%s exited=%d status=%d signal=%d", arr, att, WIFEXITED(os), WIFEXITED(os) ? WEXITSTATUS(os) : -1,
	  WIFSIGNALED(os) ? WTERMSIG(os) : 0);
	char cmd[256];
	snprintf(cmd, sizeof cmd, "cp " SRV "/journal/j.log %s/j-%s.log 2>&1 || echo journal-missing > %s/j-%s.log",
		 outdir, att, outdir, att);
	sh(cmd);
	if (atk.out >= 0)
		close(atk.out), atk.out = -1;
	if (can.out >= 0)
		close(can.out), can.out = -1;
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	close_root_fds();
	teardown();
	H("ATTEMPT-END arr=%s att=%s", arr, att);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	if (argc < 3)
		return 2;
	arr = argv[1];
	t0 = now_ns();
	obs_uid = envl("S09_OBS_UID", -1);
	wl_uid = envl("S09_WL_UID", -1);
	op_uid = envl("S09_OP_UID", -1);
	cfg_owner = envl("S09_CFG_OWNER", -1);
	obscg_owner = envl("S09_OBSCG_OWNER", -1);
	if (obs_uid == (uid_t)-1 || wl_uid == (uid_t)-1 || op_uid == (uid_t)-1 || cfg_owner == (uid_t)-1 ||
	    obscg_owner == (uid_t)-1)
		die("env");
	char g[16];
	snprintf(g, sizeof g, "%d", obs_uid);
	setenv("S09_OBS_GID", g, 1);
	snprintf(outdir, sizeof outdir, "/out/%s", arr);
	mkdir(outdir, 0755);
	kmsg = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (kmsg < 0 || lseek(kmsg, 0, SEEK_END) < 0)
		die("kmsg");
	char yama[8] = "";
	read_str("/proc/sys/kernel/yama/ptrace_scope", yama, sizeof yama);
	char ub[8] = "";
	read_str("/proc/sys/kernel/unprivileged_bpf_disabled", ub, sizeof ub);
	H("ARR arr=%s obs_uid=%d wl_uid=%d op_uid=%d cfg_owner=%d obscg_owner=%d guard=%s dumpable=%s daemon=%s "
	  "sockmode=%s yama=%.1s unpriv_bpf_disabled=%.1s",
	  arr, obs_uid, wl_uid, op_uid, cfg_owner, obscg_owner, getenv("S09_GUARD") ? getenv("S09_GUARD") : "0",
	  getenv("S09_DUMPABLE") ? getenv("S09_DUMPABLE") : "1", getenv("S09_DAEMON") ? getenv("S09_DAEMON") : "full",
	  getenv("S09_SOCKMODE") ? getenv("S09_SOCKMODE") : "0600", yama, ub);
	att = "-";
	for (int i = 2; i < argc; i++)
		run_attempt(argv[i]);
	H("END arr=%s", arr);
	return 0;
}
