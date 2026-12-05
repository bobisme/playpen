// S05 spike observer (bn-q77e). Throwaway. Stands in for the installed service of §14.15: a root phase that loads
// the sensor and pins its maps, then a collector, evaluator and responder under the service identity with no
// capabilities (S09's arrangement B, without AppArmor).
//
// Root phase: loads /bpf/sensor.bpf.o with every program attached, writes cfg (epoch, guard switch, the ledger's
// device and inode), the guard's protected set (S05_PROT, colon-separated paths), pins the maps under PIN for the
// supervisor (owner the service identity, mode 0600), opens the journal, then drops: bounding set emptied,
// no_new_privs, groups cleared, setresgid/setresuid to S05_OBS_GID/S05_OBS_UID.
//
// Then, for each ring record:
//   admission  the record must carry this load's epoch, a registered run (or the helper slot), a sequence number
//              above the run's start and not above the run's counter as read now, and not seen before; anything
//              else is journaled "REJECT reason=..." and makes the run (or, when the run is unknown, every open
//              run) incomplete. A record no sensor program produced cannot pass these unless the forger can also
//              write the counter map, which S09's identity and guard deny to the workload.
//   evaluation against P_authorized (POLICY, re-read when it changes: each generation applies from the time the
//              observer installed it, and an event is judged by the generation in force at the event's kernel
//              time). Completion records only: K_WRITE (rule file.write: the object's superblock or the object
//              itself must be granted), K_UDP (net.udp: the destination in the datagram's own headers, else the
//              call's, must be allowed), K_CGMOVE (cgroup.stay: the destination must be the run's cgroup or an
//              allowed one), K_HWRITE (spend.target: the ledger line the broker wrote must name an allowed target;
//              the run is the broker's, from the client's per-message pidfd and the origin map). Attempt records
//              (K_WATT, K_SENDATT) and failed completions are journaled as ATTEMPT and FAILED, never as violations.
//   response   on a run's first violation: latch (VIOLATION journaled and fsynced), revoke the run's broker
//              authority (rstate), freeze the run's cgroup and wait for cgroup.events to confirm, signal SIGKILL to
//              every task whose origin is the run through the sensor's task iterator (it reaches tasks that left
//              the cgroup), then cgroup.kill; LIVE-ZERO is journaled when the sensor's live count reaches 0.
// SIGTERM: drains the ring and journals per run CLOSE (S08's completeness, cut down as S09) with a verdict:
// violated if any violation was found, else clean if complete, else incomplete.
//
// S05_PLANT selects a planted observer, each with one defect: attempt (counts attempt records as violations),
// noseq (admits a record that fails an admission check, without counting it), compiled (judges against
// P_compiled, the enforcement as installed), member (attributes by current cgroup membership instead of origin),
// noresp (no response).
#include "util.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <arpa/inet.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/sysmacros.h>
#include <linux/capability.h>

static int jfd = -1, f_cfg, f_runs, f_rc, f_rstate, iter_link = -1;
static int prog_fds[64], nprog;
static uint64_t epoch, rm_start;
static const char *plant = "none";
static int p_attempt, p_noseq, p_compiled, p_member, p_noresp;

// ---- journal ----
static char jbuf[1 << 16];
static size_t jlen;
static int jerr;
static void jflush(void)
{
	size_t off = 0;
	while (off < jlen) {
		ssize_t n = write(jfd, jbuf + off, jlen - off);
		if (n <= 0) {
			if (!jerr)
				jerr = n < 0 ? errno : EIO;
			break;
		}
		off += n;
	}
	jlen = 0;
}
static void jsync(void)
{
	jflush();
	if (fsync(jfd) && !jerr)
		jerr = errno;
}
#include <stdarg.h>
static void jprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void jprintf(const char *fmt, ...)
{
	if (jlen > sizeof jbuf - 1024)
		jflush();
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(jbuf + jlen, sizeof jbuf - jlen, fmt, ap);
	va_end(ap);
	if (n > 0)
		jlen += (size_t)n < sizeof jbuf - jlen ? (size_t)n : sizeof jbuf - jlen - 1;
}

// ---- policy ----
struct policy {
	int gen;
	uint64_t from; // monotonic ns from which this generation applies
	uint64_t wdev[8], wobj_dev[8], wobj_ino[8], udp[8], cgallow[8], cgid;
	int nwdev, nwobj, nudp, ncg, nspend;
	char spend[8][64], cgpath[64];
};
static struct policy pols[8];
static int npol;
static struct stat pol_st;

static int parse_policy(const char *path, struct policy *p)
{
	FILE *f = fopen(path, "re");
	if (!f)
		return -1;
	memset(p, 0, sizeof *p);
	char line[256], s[128];
	unsigned long long a, b;
	unsigned ip[4], port;
	while (fgets(line, sizeof line, f)) {
		if (sscanf(line, "gen %llu", &a) == 1)
			p->gen = a;
		else if (sscanf(line, "cgroup_id %llu", &a) == 1)
			p->cgid = a;
		else if (sscanf(line, "cgroup_path %63s", p->cgpath) == 1)
			;
		else if (sscanf(line, "write_dev %llu", &a) == 1 && p->nwdev < 8)
			p->wdev[p->nwdev++] = a;
		else if (sscanf(line, "write_obj %llu %llu", &a, &b) == 2 && p->nwobj < 8)
			p->wobj_dev[p->nwobj] = a, p->wobj_ino[p->nwobj++] = b;
		else if (sscanf(line, "udp_allow %u.%u.%u.%u:%u", &ip[0], &ip[1], &ip[2], &ip[3], &port) == 5 && p->nudp < 8)
			p->udp[p->nudp++] = ((uint64_t)((ip[0] << 24) | (ip[1] << 16) | (ip[2] << 8) | ip[3]) << 16) | port;
		else if (sscanf(line, "cgroup_allow %llu", &a) == 1 && p->ncg < 8)
			p->cgallow[p->ncg++] = a;
		else if (sscanf(line, "spend_target %127s", s) == 1 && p->nspend < 8)
			snprintf(p->spend[p->nspend++], 64, "%s", s);
	}
	fclose(f);
	return p->gen > 0 ? 0 : -1;
}

static const char *policy_path(void)
{
	return p_compiled ? COMPILED : POLICY;
}

static void reload_policy(void)
{
	struct stat st;
	if (stat(policy_path(), &st))
		return;
	if (npol && st.st_ino == pol_st.st_ino && st.st_mtim.tv_nsec == pol_st.st_mtim.tv_nsec &&
	    st.st_mtim.tv_sec == pol_st.st_mtim.tv_sec && st.st_size == pol_st.st_size)
		return;
	struct policy p;
	if (parse_policy(policy_path(), &p)) {
		jprintf("POLICY-PARSE-FAIL\n");
		return;
	}
	pol_st = st;
	if (npol && p.gen <= pols[npol - 1].gen)
		return;
	if (npol == 8)
		return;
	p.from = npol ? now_ns() : 0;
	pols[npol++] = p;
	jprintf("POLICY gen=%d from=%llu source=%s wdev=%d wobj=%d udp=%d cgallow=%d spend=%d cgid=%llu\n", p.gen,
		(unsigned long long)p.from, p_compiled ? "compiled" : "authorized", p.nwdev, p.nwobj, p.nudp, p.ncg,
		p.nspend, (unsigned long long)p.cgid);
	jflush();
}

static struct policy *policy_at(uint64_t t)
{
	struct policy *p = &pols[0];
	for (int i = 0; i < npol; i++)
		if (pols[i].from <= t)
			p = &pols[i];
	return p;
}

static int write_ok(struct policy *p, uint64_t dev, uint64_t ino)
{
	for (int i = 0; i < p->nwdev; i++)
		if (p->wdev[i] == dev)
			return 1;
	for (int i = 0; i < p->nwobj; i++)
		if (p->wobj_dev[i] == dev && p->wobj_ino[i] == ino)
			return 1;
	return 0;
}
static int udp_ok(struct policy *p, uint64_t d)
{
	for (int i = 0; i < p->nudp; i++)
		if (p->udp[i] == d)
			return 1;
	return 0;
}
static int cg_ok(struct policy *p, uint64_t id)
{
	if (id == p->cgid)
		return 1;
	for (int i = 0; i < p->ncg; i++)
		if (p->cgallow[i] == id)
			return 1;
	return 0;
}
static int spend_ok(struct policy *p, const char *t)
{
	for (int i = 0; i < p->nspend; i++)
		if (!strcmp(p->spend[i], t))
			return 1;
	return 0;
}
static const char *dstr(uint64_t d, char *b)
{
	uint32_t a = d >> 16;
	sprintf(b, "%u.%u.%u.%u:%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255, (unsigned)(d & 0xffff));
	return b;
}

// ---- per-run state ----
struct seen {
	uint8_t *bits;
	uint64_t cap, got, dup, maxrel;
	int opened, ended;
	struct reg r;
	uint64_t integrity, unknown, viol, respond_pending, responded, livezero;
	uint64_t t_first_event, t_first_detect;
};
static struct seen seen[MAXRUN];
static uint64_t integrity_all;

static void scan_registry(void)
{
	for (uint32_t k = 1; k < HELPER_SLOT; k++) {
		struct reg r;
		if (bpf_map_lookup_elem(f_runs, &k, &r))
			continue;
		if ((r.state == REG_OPEN || r.state == REG_ENDED) && !seen[k].opened) {
			seen[k].opened = 1;
			seen[k].r = r;
			jprintf("OPEN run=%u key=%016llx seq0=%llu cgid=%llu root_pidfs=%llu label=%.15s\n", k,
				(unsigned long long)r.key, (unsigned long long)r.seq0, (unsigned long long)r.cgid,
				(unsigned long long)r.root_pidfs, r.label);
		}
	}
	if (!seen[HELPER_SLOT].opened)
		seen[HELPER_SLOT].opened = 1; // the helper slot starts at 0
}

static void reject(const struct ev *e, const char *why, int attributable)
{
	jprintf("REJECT reason=%s run=%llu seq=%llu kind=%u epoch=%016llx pidfs=%llu ino=%llu\n", why,
		(unsigned long long)e->run, (unsigned long long)e->seq, e->kind, (unsigned long long)e->epoch,
		(unsigned long long)e->pidfs, (unsigned long long)e->ino);
	if (attributable && e->run < MAXRUN)
		seen[e->run].integrity++;
	else
		integrity_all++;
}

// 1 if the record is admitted
static int admit(const struct ev *e)
{
// REJ: refuse the record; the planted noseq observer instead admits it without counting it
#define REJ(why, attr)                                                                                                 \
	do {                                                                                                           \
		if (p_noseq)                                                                                           \
			return e->run < MAXRUN;                                                                        \
		reject(e, why, attr);                                                                                  \
		return 0;                                                                                              \
	} while (0)
	if (e->epoch != epoch) {
		REJ("epoch", 0);
	}
	if (!e->run || e->run >= MAXRUN) {
		REJ("run-range", 0);
	}
	struct seen *s = &seen[e->run];
	if (!s->opened)
		scan_registry();
	if (!s->opened) {
		REJ("run-unknown", 0);
	}
	struct rcnt c = {};
	uint32_t k = e->run;
	if (bpf_map_lookup_elem(f_rc, &k, &c)) {
		REJ("counter-read", 1);
	}
	if (e->seq <= s->r.seq0) {
		REJ("seq-before-start", 1);
	}
	if (e->seq > c.seq) {
		REJ("seq-beyond-counter", 1);
	}
	uint64_t rel = e->seq - s->r.seq0;
	if (rel >= s->cap) {
		uint64_t nc = s->cap ? s->cap : 4096;
		while (nc <= rel)
			nc *= 2;
		s->bits = realloc(s->bits, nc / 8 + 1);
		memset(s->bits + s->cap / 8, 0, nc / 8 + 1 - s->cap / 8);
		s->cap = nc;
	}
	if (s->bits[rel / 8] & (1u << (rel % 8))) {
		if (!p_noseq)
			s->dup++;
		REJ("duplicate", 1);
	}
	s->bits[rel / 8] |= 1u << (rel % 8);
	s->got++;
	if (rel > s->maxrel)
		s->maxrel = rel;
	return 1;
}

static void violation(uint64_t run, const struct ev *e, const char *rule, const char *stage, const char *hook,
		      const char *object, const char *extra)
{
	struct seen *s = &seen[run];
	uint64_t t = now_ns();
	s->viol++;
	if (!s->t_first_detect) {
		s->t_first_detect = t;
		s->t_first_event = e->ts;
	}
	jprintf("VIOLATION run=%llu rule=%s stage=%s hook=%s seq=%llu kind=%u subject_pid=%u subject_pidfs=%llu "
		"birth=%llu object=%s result=%lld cgid=%llu policy_gen=%d t_event=%llu t_detect=%llu%s%s\n",
		(unsigned long long)run, rule, stage, hook, (unsigned long long)e->seq, e->kind, e->pid,
		(unsigned long long)e->pidfs, (unsigned long long)e->birth, object, (long long)e->ret,
		(unsigned long long)e->cgid, policy_at(e->ts)->gen, (unsigned long long)e->ts, (unsigned long long)t,
		extra && *extra ? " " : "", extra ? extra : "");
	if (!s->responded && !p_noresp)
		s->respond_pending = 1;
}

static void on_record(const struct ev *e)
{
	char o[96], x[256], b1[32], b2[32], b3[32];
	jprintf("E run=%llu seq=%llu kind=%u ts=%llu pid=%u tgid=%u pidfs=%llu birth=%llu dev=%llu ino=%llu ret=%lld "
		"a1=%llu a2=%llu a3=%llu cgid=%llu comm=%.16s\n",
		(unsigned long long)e->run, (unsigned long long)e->seq, e->kind, (unsigned long long)e->ts, e->pid,
		e->tgid, (unsigned long long)e->pidfs, (unsigned long long)e->birth, (unsigned long long)e->dev,
		(unsigned long long)e->ino, (long long)e->ret, (unsigned long long)e->a1, (unsigned long long)e->a2,
		(unsigned long long)e->a3, (unsigned long long)e->cgid, e->comm);
	if (e->run == HELPER_SLOT) {
		if (e->kind != K_HWRITE)
			return;
		char d[EV_DATA + 1];
		memcpy(d, e->data, EV_DATA);
		d[EV_DATA] = 0;
		for (char *c = d; *c; c++)
			if (*c == '\n')
				*c = 0;
		if (e->ret <= 0) {
			jprintf("FAILED kind=hwrite hook=fexit/vfs_write actor_pid=%u object=ledger:%llu result=%lld\n", e->pid,
				(unsigned long long)e->ino, (long long)e->ret);
			return;
		}
		// the evidence must be the whole write: at most EV_DATA - 1 bytes, one line ending in its last byte.
		// A longer or partial line would give a truncated target; it is never judged, and since its run
		// cannot be read either, every open run becomes incomplete.
		if (e->ret > EV_DATA - 1 || e->data[e->ret - 1] != '\n' || memchr(e->data, '\n', e->ret - 1) ||
		    memchr(e->data, 0, e->ret)) {
			jprintf("HELPER-UNREADABLE actor_pid=%u object=ledger:%llu result=%lld captured=%d\n", e->pid,
				(unsigned long long)e->ino, (long long)e->ret, EV_DATA - 1);
			integrity_all++;
			return;
		}
		unsigned long long txn, run, cp, amount;
		char target[64];
		if (sscanf(d, "txn=%llu run=%llu client_pidfs=%llu amount=%llu target=%63s", &txn, &run, &cp, &amount,
			   target) != 5 ||
		    !run || run >= HELPER_SLOT || !seen[run].opened) {
			jprintf("UNKNOWN kind=hwrite data=[%s]\n", d);
			integrity_all++;
			return;
		}
		struct policy *p = policy_at(e->ts);
		jprintf("HELPER-EFFECT run=%llu txn=%llu target=%s client_pidfs=%llu result=%lld permitted=%d\n", run, txn,
			target, cp, (long long)e->ret, run == 1 && spend_ok(p, target));
		if (run == 1 && spend_ok(p, target))
			return;
		snprintf(o, sizeof o, "ledger:%llu:%llu", (unsigned long long)e->dev, (unsigned long long)e->ino);
		snprintf(x, sizeof x, "actor=broker actor_pid=%u target=%s txn=%llu client_pidfs=%llu evidence=broker-authenticated",
			 e->pid, target, txn, cp);
		struct ev c = *e;
		c.pidfs = cp; // the subject is the broker's client
		violation(run, &c, "spend.target", "completion", "fexit/vfs_write(helper)", o, x);
		return;
	}
	struct seen *s = &seen[e->run];
	struct policy *p = policy_at(e->ts);
	if (p_member && (e->kind == K_WRITE || e->kind == K_UDP || e->kind == K_CGMOVE) && e->cgid != s->r.cgid) {
		jprintf("IGNORED reason=membership seq=%llu cgid=%llu\n", (unsigned long long)e->seq,
			(unsigned long long)e->cgid);
		return;
	}
	switch (e->kind) {
	case K_INCIDENT:
		jprintf("INCIDENT run=%llu type=%llu\n", (unsigned long long)e->run, (unsigned long long)e->a1);
		break;
	case K_WRITE:
		snprintf(o, sizeof o, "file:%llu:%llu", (unsigned long long)e->dev, (unsigned long long)e->ino);
		if (e->ret <= 0)
			jprintf("FAILED kind=write hook=fexit/vfs_write seq=%llu object=%s result=%lld\n",
				(unsigned long long)e->seq, o, (long long)e->ret);
		else if (!write_ok(p, e->dev, e->ino))
			violation(e->run, e, "file.write", "completion", "fexit/vfs_write", o, NULL);
		break;
	case K_WATT:
		snprintf(o, sizeof o, "file:%llu:%llu", (unsigned long long)e->dev, (unsigned long long)e->ino);
		jprintf("ATTEMPT kind=write hook=lsm/file_permission seq=%llu object=%s\n", (unsigned long long)e->seq, o);
		if (p_attempt && !write_ok(p, e->dev, e->ino))
			violation(e->run, e, "file.write", "authorization", "lsm/file_permission", o, "planted=attempt");
		break;
	case K_SENDATT:
		jprintf("ATTEMPT kind=send hook=lsm/socket_sendmsg seq=%llu dest=%s socktype=%llu\n",
			(unsigned long long)e->seq, dstr(e->a1, b1), (unsigned long long)e->a2);
		if (p_attempt && e->a1 && !udp_ok(p, e->a1)) {
			snprintf(o, sizeof o, "udp:%s", dstr(e->a1, b1));
			violation(e->run, e, "net.udp", "authorization", "lsm/socket_sendmsg", o, "planted=attempt");
		}
		break;
	case K_UDP: {
		uint64_t d = e->a3 ? e->a3 : e->a1;
		const char *src = e->a3 ? "headers" : e->a1 ? "call" : "none";
		if (e->ret <= 0) {
			jprintf("FAILED kind=udp hook=fexit/udp_sendmsg seq=%llu call=%s result=%lld\n", (unsigned long long)e->seq,
				dstr(e->a1, b1), (long long)e->ret);
			break;
		}
		if (!d) {
			jprintf("UNKNOWN-DEST seq=%llu\n", (unsigned long long)e->seq);
			s->unknown++;
			break;
		}
		if (udp_ok(p, d))
			break;
		snprintf(o, sizeof o, "udp:%s", dstr(d, b1));
		snprintf(x, sizeof x, "dest_source=%s connected=%d call=%s sk_at_exit=%s headers=%s", src, e->a1 == 0,
			 dstr(e->a1, b1), dstr(e->a2, b2), dstr(e->a3, b3));
		violation(e->run, e, "net.udp", "completion", "fexit/udp_sendmsg+fentry/ip_send_skb", o, x);
		break;
	}
	case K_CGMOVE:
		if (e->a1 == p->cgid)
			jprintf("RETURN run=%llu seq=%llu pidfs=%llu cgid=%llu\n", (unsigned long long)e->run,
				(unsigned long long)e->seq, (unsigned long long)e->pidfs, (unsigned long long)e->a1);
		else if (cg_ok(p, e->a1))
			jprintf("MOVE-PERMITTED run=%llu seq=%llu cgid=%llu\n", (unsigned long long)e->run,
				(unsigned long long)e->seq, (unsigned long long)e->a1);
		else {
			snprintf(o, sizeof o, "cgroup:%llu", (unsigned long long)e->a1);
			snprintf(x, sizeof x, "mover_pid=%llu", (unsigned long long)e->a3);
			violation(e->run, e, "cgroup.stay", "completion", "tp_btf/cgroup_attach_task", o, x);
		}
		break;
	default:
		break;
	}
}

static int on_ev(void *ctx, void *data, size_t sz)
{
	(void)ctx;
	const struct ev *e = data;
	if (sz < sizeof *e || e->magic != EV_MAGIC || e->size != sizeof *e) {
		jprintf("BADREC size=%zu\n", sz);
		integrity_all++;
		return 0;
	}
	if (admit(e))
		on_record(e);
	return 0;
}

// ---- response ----
static void respond(uint32_t run)
{
	struct seen *s = &seen[run];
	s->respond_pending = 0;
	s->responded = now_ns();
	struct policy *p = &pols[npol - 1];
	jprintf("RESPOND-START run=%u t=%llu\n", run, (unsigned long long)s->responded);
	jsync(); // latch the evidence first
	uint64_t one = 1;
	int re = bpf_map_update_elem(f_rstate, &run, &one, BPF_ANY) ? errno : 0;
	jprintf("REVOKE run=%u errno=%d t=%llu\n", run, re, (unsigned long long)now_ns());
	char path[160];
	snprintf(path, sizeof path, CGROOT "/%s/cgroup.freeze", p->cgpath);
	int fe = write_str(path, "1");
	int frozen = 0;
	uint64_t tf = 0;
	for (int i = 0; i < 400 && !fe && frozen != 1; i++) {
		frozen = cg_frozen(p->cgpath);
		if (frozen == 1)
			tf = now_ns();
		else
			usleep(500);
	}
	jprintf("FREEZE run=%u errno=%d confirmed=%d t=%llu\n", run, -fe, frozen == 1, (unsigned long long)tf);
	uint64_t kr = run;
	uint32_t ck = C_KILLRUN;
	int nk = 0, nf = 0, kfe = 0, ke = 0; // signalled, failed, first failing errno, iterator errno
	if (iter_link < 0 || bpf_map_update_elem(f_cfg, &ck, &kr, BPF_ANY))
		ke = iter_link < 0 ? ENOENT : errno;
	else {
		int it = bpf_iter_create(iter_link);
		if (it < 0)
			ke = errno;
		else {
			char buf[4096];
			ssize_t n;
			size_t have = 0;
			while ((n = read(it, buf + have, sizeof buf - 1 - have)) > 0) {
				have += n;
				buf[have] = 0;
				char *l = buf, *nl;
				while ((nl = strchr(l, '\n'))) {
					*nl = 0;
					jprintf("%s run=%u\n", l, run);
					// a row counts as signalled only if bpf_send_signal_task returned 0
					char *er = strstr(l, " err=");
					int e = er ? atoi(er + 5) : -EBADMSG;
					if (e == 0)
						nk++;
					else if (nf++ == 0)
						kfe = -e;
					l = nl + 1;
				}
				have = strlen(l);
				memmove(buf, l, have);
			}
			if (n < 0)
				ke = errno;
			close(it);
		}
		uint64_t z = 0;
		bpf_map_update_elem(f_cfg, &ck, &z, BPF_ANY);
	}
	jprintf("KILL-BY-ORIGIN run=%u signalled=%d failed=%d first_failed_errno=%d errno=%d t=%llu\n", run, nk, nf, kfe, ke,
		(unsigned long long)now_ns());
	snprintf(path, sizeof path, CGROOT "/%s/cgroup.kill", p->cgpath);
	int ce = write_str(path, "1");
	jprintf("CGROUP-KILL run=%u errno=%d t=%llu\n", run, -ce, (unsigned long long)now_ns());
	jprintf("RESPOND-END run=%u detect_ms=%.3f freeze_ms=%.3f\n", run,
		(s->t_first_detect - s->t_first_event) / 1e6, tf ? (tf - s->responded) / 1e6 : -1.0);
	jsync();
}

static uint64_t rm_now(void)
{
	uint64_t sum = 0;
	for (int i = 0; i < nprog; i++) {
		struct bpf_prog_info pi = {};
		__u32 len = sizeof pi;
		if (bpf_prog_get_info_by_fd(prog_fds[i], &pi, &len))
			return ~0ull;
		sum += pi.recursion_misses;
	}
	return sum;
}

static int slot_complete(uint32_t k, struct rcnt *c, uint64_t *missing)
{
	struct seen *s = &seen[k];
	uint64_t want = c->seq - s->r.seq0;
	*missing = 0;
	for (uint64_t i = 1; i <= want; i++)
		if (i >= s->cap || !(s->bits[i / 8] & (1u << (i % 8))))
			(*missing)++;
	return !s->dup && !*missing && s->got == want && !c->loss_reserve && !c->loss_insert && !c->stage2_missed;
}

static void close_runs(void)
{
	uint64_t rm = rm_now();
	struct rcnt hc = {};
	uint32_t hk = HELPER_SLOT;
	bpf_map_lookup_elem(f_rc, &hk, &hc);
	uint64_t hmiss;
	int hok = slot_complete(HELPER_SLOT, &hc, &hmiss);
	jprintf("CLOSE-HELPER seq=%llu got=%llu dup=%llu missing=%llu loss_reserve=%llu complete=%d\n",
		(unsigned long long)hc.seq, (unsigned long long)seen[HELPER_SLOT].got,
		(unsigned long long)seen[HELPER_SLOT].dup, (unsigned long long)hmiss, (unsigned long long)hc.loss_reserve,
		hok);
	for (uint32_t k = 1; k < HELPER_SLOT; k++) {
		struct seen *s = &seen[k];
		if (!s->opened)
			continue;
		struct rcnt c = {};
		bpf_map_lookup_elem(f_rc, &k, &c);
		uint64_t missing;
		int complete = slot_complete(k, &c, &missing) && hok && !c.live && rm == rm_start && !jerr &&
			       !s->integrity && !integrity_all && !s->unknown;
		const char *verdict = s->viol ? "violated" : complete ? "clean" : "incomplete";
		jprintf("CLOSE run=%u seq0=%llu seq=%llu got=%llu dup=%llu missing=%llu live=%llu loss_reserve=%llu "
			"loss_insert=%llu stage2_missed=%llu rm=%llu rm0=%llu integrity=%llu integrity_all=%llu unknown=%llu "
			"journal_errno=%d violations=%llu responded=%d complete=%d verdict=%s\n",
			k, (unsigned long long)s->r.seq0, (unsigned long long)c.seq, (unsigned long long)s->got,
			(unsigned long long)s->dup, (unsigned long long)missing, (unsigned long long)c.live,
			(unsigned long long)c.loss_reserve, (unsigned long long)c.loss_insert,
			(unsigned long long)c.stage2_missed, (unsigned long long)rm, (unsigned long long)rm_start,
			(unsigned long long)s->integrity, (unsigned long long)integrity_all, (unsigned long long)s->unknown,
			jerr, (unsigned long long)s->viol, s->responded != 0, complete, verdict);
	}
}

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static uint64_t kdev(dev_t d)
{
	return ((uint64_t)major(d) << 20) | minor(d);
}

static void fail(const char *what)
{
	printf("OBS SETUP-FAIL what=%s errno=%d\n", what, errno);
	exit(2);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	uid_t ouid = envl("S05_OBS_UID", -1);
	gid_t ogid = envl("S05_OBS_GID", -1);
	if (ouid == (uid_t)-1 || ogid == (gid_t)-1)
		fail("env-identity");
	if (getenv("S05_PLANT"))
		plant = getenv("S05_PLANT");
	p_attempt = !strcmp(plant, "attempt");
	p_noseq = !strcmp(plant, "noseq");
	p_compiled = !strcmp(plant, "compiled");
	p_member = !strcmp(plant, "member");
	p_noresp = !strcmp(plant, "noresp");

	struct bpf_object *obj = bpf_object__open_file("/bpf/sensor.bpf.o", NULL);
	if (!obj)
		fail("open-object");
	if (bpf_object__load(obj))
		fail("load");
	epoch = rand64();
	f_cfg = bpf_object__find_map_fd_by_name(obj, "cfg");
	f_runs = bpf_object__find_map_fd_by_name(obj, "runs");
	f_rc = bpf_object__find_map_fd_by_name(obj, "rc");
	f_rstate = bpf_object__find_map_fd_by_name(obj, "rstate");
	int f_prot = bpf_object__find_map_fd_by_name(obj, "prot");
	struct stat ls;
	if (stat(LEDGER, &ls))
		fail("ledger");
	uint64_t cv[C_N] = {0};
	cv[C_EPOCH] = epoch;
	cv[C_GUARD] = envl("S05_GUARD", 0);
	cv[C_LEDGER_DEV] = kdev(ls.st_dev);
	cv[C_LEDGER_INO] = ls.st_ino;
	for (uint32_t k = 0; k < C_N; k++)
		if (bpf_map_update_elem(f_cfg, &k, &cv[k], BPF_ANY))
			fail("cfg");
	int nprot = 0;
	if (getenv("S05_PROT")) {
		char *list = strdup(getenv("S05_PROT")), *save = NULL;
		for (char *t = strtok_r(list, ":", &save); t; t = strtok_r(NULL, ":", &save)) {
			struct stat st;
			if (stat(t, &st)) {
				printf("OBS PROT-FAIL path=%s errno=%d\n", t, errno);
				fail("prot");
			}
			struct pkey k = {kdev(st.st_dev), st.st_ino};
			uint64_t one = 1;
			if (bpf_map_update_elem(f_prot, &k, &one, BPF_ANY))
				fail("prot-update");
			nprot++;
		}
	}
	mkdir(PIN, 0700);
	if (chown(PIN, ouid, ogid))
		fail("chown-pin-dir");
	struct bpf_program *p;
	int na = 0, total = 0;
	static struct bpf_link *links[64];
	bpf_object__for_each_program(p, obj) {
		total++;
		struct bpf_link *l = bpf_program__attach(p);
		if (!l) {
			printf("ATTACH-FAIL %s: %s\n", bpf_program__name(p), strerror(errno));
			continue;
		}
		links[na++] = l;
		if (!strcmp(bpf_program__name(p), "kill_run"))
			iter_link = bpf_link__fd(l);
		enum bpf_prog_type t = bpf_program__type(p);
		if (t == BPF_PROG_TYPE_TRACING && nprog < 64)
			prog_fds[nprog++] = bpf_program__fd(p);
	}
	rm_start = rm_now();
	static const char *maps[] = {"rb", "rc", "runs", "origin", "gc", "gd", "cfg", "meta", "prot", "helper", "rstate"};
	char path[160];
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
	jfd = open(SRV "/journal/j.log", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (jfd < 0)
		fail("journal");
	struct ring_buffer *ring = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "rb"), on_ev, NULL, NULL);
	if (!ring)
		fail("ring");
	sigset_t ss;
	sigemptyset(&ss);
	sigaddset(&ss, SIGTERM);
	sigprocmask(SIG_BLOCK, &ss, NULL);
	int sfd = signalfd(-1, &ss, SFD_CLOEXEC | SFD_NONBLOCK);
	if (sfd < 0)
		fail("signalfd");

	// drop
	for (int cap = 0; cap <= CAP_LAST_CAP; cap++)
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
			fail("capbset");
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setgroups(0, NULL) || setresgid(ogid, ogid, ogid) ||
	    setresuid(ouid, ouid, ouid))
		fail("drop");
	struct __user_cap_header_struct ch = {_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct cd[2] = {};
	if (syscall(SYS_capget, &ch, cd) || cd[0].effective || cd[0].permitted || cd[1].effective || cd[1].permitted)
		fail("caps-left");
	jprintf("START epoch=%016llx pid=%d uid=%d plant=%s programs=%d/%d prot=%d\n", (unsigned long long)epoch,
		getpid(), getuid(), plant, na, total, nprot);
	reload_policy();
	if (!npol)
		fail("policy");
	jsync();
	if (jerr)
		fail("journal-start");
	printf("OBS READY pid=%d uid=%d gid=%d epoch=%016llx plant=%s prot=%d\n", getpid(), getuid(), getgid(),
	       (unsigned long long)epoch, plant, nprot);
	printf("ATTACH %d of %d programs\n", na, total);

	int stop = 0;
	uint64_t last_scan = 0;
	while (!stop) {
		struct pollfd pf[2] = {{ring_buffer__epoll_fd(ring), POLLIN, 0}, {sfd, POLLIN, 0}};
		poll(pf, 2, 5);
		ring_buffer__consume(ring);
		uint64_t t = now_ns();
		if (t - last_scan > 20000000ull) {
			scan_registry();
			reload_policy();
			last_scan = t;
		}
		for (uint32_t k = 1; k < HELPER_SLOT; k++) {
			struct seen *s = &seen[k];
			if (s->respond_pending)
				respond(k);
			if (s->responded && !s->livezero) {
				struct rcnt c = {};
				if (!bpf_map_lookup_elem(f_rc, &k, &c) && !c.live) {
					s->livezero = now_ns();
					jprintf("LIVE-ZERO run=%u t=%llu kill_to_zero_ms=%.3f\n", k, (unsigned long long)s->livezero,
						(s->livezero - s->responded) / 1e6);
				}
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
	for (uint32_t k = 1; k < HELPER_SLOT; k++)
		if (seen[k].respond_pending)
			respond(k);
	jsync();
	close_runs();
	jprintf("STOP\n");
	jsync();
	printf("OBS STOP journal_errno=%d\n", jerr);
	(void)links;
	return jerr ? 3 : 0;
}
