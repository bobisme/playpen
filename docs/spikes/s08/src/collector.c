// S08 spike collector (bn-253y). Throwaway. The smallest collector S08 needs:
//   - reads the pinned ring of the current sensor epoch, and the loss counters outside it (per-run
//     counters, the tracing program's recursion misses);
//   - writes one journal per run (j-TEST-LABEL-KEY.bin) of framed records with a journal sequence number
//     and a CRC each, and fsyncs it at every flush (every 50 ms); events of tasks with no run go to an
//     unenrolled journal per epoch (u-TEST-EPOCH-COLL.bin);
//   - records every loss it sees as a GAP in each run it may affect, and isolates such a run by freezing
//     its cgroup (cgroup.freeze), the configured action (S08_ACTION=freeze, or none);
//   - closes a run (CLOSE) only when the supervisor has ended it and the sensor's live-task count for it
//     is 0 in the same epoch, after draining the ring;
//   - on start, repairs and resumes the journals of its test it finds unfinished (RESUME), and on a new
//     sensor epoch drains the old ring and marks the old epoch's open runs (EPOCHLOST).
// Collector-side failures it cannot put in a journal (ENOSPC, a failed write or fsync) go to the status log
// ($S08_STATUS), on another disk.
// Environment: S08_TEST, S08_JDIR, S08_STATUS, S08_ACTION, S08_QMAX (queue limit, records),
// S08_SLOW_US (sleep per journaled record), S08_JPREALLOC (journal file for the first run opened),
// fault injection S08_TEAR=LABEL:N (on the Nth event of LABEL write half the record and SIGKILL itself),
// planted recovery faults S08_NAIVE=1 (a lost epoch's run whose cgroup is empty is closed) and
// S08_NOEPOCH=1 (records are routed by run number alone, to the newest run with that number).
#include "util.h"
#include "common.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <signal.h>

#define MAXRUNS 64
#define FLUSH_NS 50000000ull
#define WIN 65536ull
#define HOLE_NS 1000000000ull // a number missing this long is a hole

struct ep {
	uint64_t epoch;
	int meta, rb, rc, runs, prog;
	struct ring_buffer *ring;
};

struct run {
	int used, unenrolled;
	uint64_t key, epoch, run, seq0, rm0;
	char label[8], cg[48];
	int fd;
	char path[256];
	uint64_t jseq, jseq_flushed;
	off_t off;
	char *buf;
	size_t blen, bcap;
	uint64_t last_seq; // watermark: every sequence number up to it was seen
	uint64_t maxseen, pend_since;
	uint64_t *bits; // seen sequence numbers in (last_seq, last_seq + WIN]: records of one run can reach
			// the ring out of order, as CPUs take numbers before they reserve
	struct jcnt last_cnt;
	uint64_t last_rm, drops, nevents, tearcount, late;
	uint64_t lastflush;
	int ended_written, closed, failed, isolated, lost;
	unsigned gaplog; // GAP reasons already in the status log (one line per reason)
};

static struct run runs[MAXRUNS];
static struct ep *cur;
static struct ev *q;
static size_t qmax, qh, qlen;
static uint64_t coll, decode_err, pending_decode, unknown_run;
static const char *test, *jdir, *statusp, *prealloc;
static int prealloc_used, action_freeze = 1, naive, noepoch, statusfd = -1;
static long slow_us;
static char tear_label[8];
static long tear_n;
static char reservep[256];
static volatile sig_atomic_t stop;
static uint64_t bad_ino;

static void status(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void status(const char *fmt, ...)
{
	char b[512];
	int n = snprintf(b, sizeof b, "t=%llu coll=%016llx ", (unsigned long long)now_ns(), (unsigned long long)coll);
	va_list ap;
	va_start(ap, fmt);
	n += vsnprintf(b + n, sizeof b - n - 1, fmt, ap);
	va_end(ap);
	b[n++] = '\n';
	if (statusfd >= 0) {
		if (write(statusfd, b, n) != n || fsync(statusfd))
			fprintf(stderr, "status log write failed: %s\n", strerror(errno));
	}
	fwrite(b, 1, n, stdout);
}

static long envl(const char *k, long d)
{
	const char *v = getenv(k);
	return v && *v ? strtol(v, NULL, 0) : d;
}

static uint64_t pinned_epoch(void)
{
	int fd = bpf_obj_get(PIN "/meta");
	if (fd < 0)
		return 0;
	uint32_t k = M_EPOCH;
	uint64_t v = 0;
	bpf_map_lookup_elem(fd, &k, &v);
	close(fd);
	return v;
}

static uint64_t read_rm(struct ep *E)
{
	if (!E || E->prog < 0)
		return 0;
	struct bpf_prog_info pi = {};
	__u32 len = sizeof pi;
	if (bpf_prog_get_info_by_fd(E->prog, &pi, &len))
		return 0;
	return pi.recursion_misses;
}

// ---- journal writing ----
static void isolate(struct run *r);
static void append(struct run *r, int type, const void *p, size_t len);

static void fail(struct run *r, const char *what, int err)
{
	if (r->failed)
		return;
	r->failed = 1;
	status("%s key=%016llx label=%s path=%s err=%d", what, (unsigned long long)r->key, r->label, r->path, err);
	isolate(r);
}

static int write_all(int fd, const char *b, size_t n, size_t *done)
{
	*done = 0;
	while (*done < n) {
		ssize_t w = write(fd, b + *done, n - *done);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		*done += w;
	}
	return 0;
}

static void enospc(struct run *who);

static void flush(struct run *r)
{
	r->lastflush = now_ns();
	if (r->failed || r->fd < 0 || !r->blen)
		return;
	size_t done;
	int e = write_all(r->fd, r->buf, r->blen, &done);
	if (e == -ENOSPC) {
		enospc(r);
		return;
	}
	if (e) {
		fail(r, "WRITE-FAIL", -e);
		return;
	}
	if (fsync(r->fd)) {
		fail(r, "FSYNC-FAIL", errno);
		return;
	}
	r->off += r->blen;
	r->blen = 0;
	r->jseq_flushed = r->jseq;
}

// Disk full on a journal: release the reserve, drop what is unwritten (back to the last whole flush),
// record the gap in every unfinished journal in that directory, stop journaling them, isolate them.
static void enospc(struct run *who)
{
	status("ENOSPC key=%016llx label=%s path=%s", (unsigned long long)who->key, who->label, who->path);
	if (reservep[0] && !unlink(reservep))
		status("RESERVE-RELEASED %s", reservep);
	reservep[0] = 0;
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (!r->used || r->failed || r->fd < 0 || r->closed)
			continue;
		uint64_t dropped = r->jseq - r->jseq_flushed;
		if (ftruncate(r->fd, r->off) || lseek(r->fd, r->off, SEEK_SET) < 0)
			status("TRUNCATE-FAIL key=%016llx err=%d", (unsigned long long)r->key, errno);
		r->blen = 0;
		r->jseq = r->jseq_flushed;
		struct jgap g = {GAP_ENOSPC, dropped, 0, 0};
		append(r, J_GAP, &g, sizeof g);
		size_t done;
		if (write_all(r->fd, r->buf, r->blen, &done) || fsync(r->fd))
			status("ENOSPC-GAP-FAIL key=%016llx err=%d", (unsigned long long)r->key, errno);
		else
			status("ENOSPC-GAP key=%016llx label=%s dropped=%llu", (unsigned long long)r->key, r->label,
			       (unsigned long long)dropped);
		r->blen = 0;
		r->failed = 1;
		isolate(r);
	}
}

static void do_tear(struct run *r, size_t reclen)
{
	size_t done;
	// the records before this one, then half of this one; the other runs' unflushed records are lost
	if (write_all(r->fd, r->buf, r->blen - reclen, &done) ||
	    write_all(r->fd, r->buf + r->blen - reclen, reclen / 2, &done))
		status("TEAR-WRITE-FAIL err=%d", errno);
	status("TEAR key=%016llx label=%s event=%ld bytes=%zu", (unsigned long long)r->key, r->label, tear_n, reclen / 2);
	kill(getpid(), SIGKILL);
}

static void append(struct run *r, int type, const void *p, size_t len)
{
	if (r->failed || r->fd < 0)
		return;
	size_t plen = (len + 7) & ~(size_t)7, total = sizeof(struct jhdr) + plen;
	if (r->blen + total > r->bcap) {
		r->bcap = (r->blen + total) * 2;
		r->buf = realloc(r->buf, r->bcap);
		if (!r->buf)
			abort();
	}
	char *b = r->buf + r->blen;
	struct jhdr h = {J_MAGIC, type, len, r->jseq++, r->key, 0, 0};
	memcpy(b, &h, sizeof h);
	memcpy(b + sizeof h, p, len);
	memset(b + sizeof h + len, 0, plen - len);
	uint32_t c = crc32_update(0, b, total);
	memcpy(b + offsetof(struct jhdr, crc), &c, 4);
	r->blen += total;
	if (type == J_EVENT && tear_n && !strcmp(r->label, tear_label) && ++r->tearcount == (uint64_t)tear_n)
		do_tear(r, total);
	if (r->blen > (48 << 10))
		flush(r);
}

static void isolate(struct run *r)
{
	if (r->isolated || r->unenrolled)
		return;
	r->isolated = 1;
	struct jiso j = {1, 0, now_ns()};
	if (!action_freeze) {
		status("ISOLATE key=%016llx label=%s cg=%s action=none", (unsigned long long)r->key, r->label, r->cg);
		return;
	}
	char p[160];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.freeze", r->cg);
	int e = write_str(p, "1");
	int fr = 0;
	for (int i = 0; !e && i < 500 && (fr = cg_frozen(r->cg)) != 1; i++)
		usleep(2000);
	j.result = !e && fr == 1 ? 1 : 2;
	status("ISOLATE key=%016llx label=%s cg=%s action=freeze result=%s err=%d", (unsigned long long)r->key, r->label,
	       r->cg, j.result == 1 ? "confirmed" : "failed", -e);
	append(r, J_ISOLATE, &j, sizeof j);
}

static void gap(struct run *r, int reason, uint64_t count, int attributable, uint64_t detail)
{
	struct jgap g = {reason, count, attributable, detail};
	append(r, J_GAP, &g, sizeof g);
	if (!r->failed && !r->closed && !(r->gaplog & (1u << reason)) && (r->gaplog |= 1u << reason))
		status("GAP key=%016llx label=%s reason=%d count=%llu attributable=%d", (unsigned long long)r->key, r->label,
		       reason, (unsigned long long)count, attributable);
	isolate(r);
}

// Loss that cannot be attributed: every run not yet closed may be affected.
static void gap_all(int reason, uint64_t count)
{
	for (int i = 0; i < MAXRUNS; i++)
		if (runs[i].used && !runs[i].unenrolled && !runs[i].closed)
			gap(&runs[i], reason, count, 0, 0);
}

// ---- runs ----
static struct run *find(uint64_t epoch, uint64_t run)
{
	struct run *best = NULL;
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (!r->used || r->unenrolled || r->run != run)
			continue;
		if (noepoch) { // planted: the newest run with this number, whatever its epoch
			best = r;
			continue;
		}
		if (r->epoch == epoch)
			return r;
	}
	return best;
}

static struct run *newrun(void)
{
	for (int i = 0; i < MAXRUNS; i++)
		if (!runs[i].used) {
			memset(&runs[i], 0, sizeof runs[i]);
			runs[i].used = 1;
			runs[i].fd = -1;
			return &runs[i];
		}
	status("TOO-MANY-RUNS");
	exit(3);
}

static void open_journal(struct run *r, const char *path, int excl)
{
	snprintf(r->path, sizeof r->path, "%s", path);
	r->fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | (excl ? O_EXCL : 0), 0644);
	if (r->fd < 0) {
		fail(r, "OPEN-FAIL", errno);
		return;
	}
	int d = open(jdir, O_RDONLY | O_DIRECTORY);
	if (d >= 0) {
		fsync(d);
		close(d);
	}
}

static void open_run(struct ep *E, uint32_t k, struct reg *g)
{
	struct run *r = newrun();
	r->key = g->key;
	r->epoch = E->epoch;
	r->run = k;
	r->seq0 = g->seq0;
	r->rm0 = g->rm0;
	r->last_seq = r->maxseen = g->seq0;
	r->last_rm = g->rm0;
	r->last_cnt.seq = g->seq0;
	r->last_cnt.rm = g->rm0;
	memcpy(r->label, g->label, sizeof r->label);
	r->label[7] = 0;
	memcpy(r->cg, g->cg, sizeof r->cg);
	r->cg[47] = 0;
	char path[256];
	if (prealloc && !prealloc_used) {
		prealloc_used = 1;
		open_journal(r, prealloc, 0);
	} else {
		snprintf(path, sizeof path, "%s/j-%s-%s-%016llx.bin", jdir, test, r->label, (unsigned long long)r->key);
		open_journal(r, path, 1);
	}
	struct jopen o = {E->epoch, k, r->key, r->seq0, r->rm0, coll, bad_ino, g->start_ns};
	memcpy(o.label, r->label, 8);
	memcpy(o.cg, r->cg, 48);
	snprintf(o.test, sizeof o.test, "%s", test);
	append(r, J_OPEN, &o, sizeof o);
	flush(r);
	status("OPEN key=%016llx label=%s run=%u epoch=%016llx path=%s", (unsigned long long)r->key, r->label, k,
	       (unsigned long long)E->epoch, r->path);
}

static struct run *uj; // unenrolled journal of the current epoch

static void open_unenrolled(struct ep *E)
{
	struct run *r = newrun();
	r->unenrolled = 1;
	r->epoch = E->epoch;
	snprintf(r->label, sizeof r->label, "U");
	char path[256];
	snprintf(path, sizeof path, "%s/u-%s-%016llx-%016llx.bin", jdir, test, (unsigned long long)E->epoch,
		 (unsigned long long)coll);
	open_journal(r, path, 1);
	struct jopen o = {E->epoch, 0, 0, 0, 0, coll, bad_ino, now_ns()};
	snprintf(o.label, sizeof o.label, "U");
	snprintf(o.test, sizeof o.test, "%s", test);
	append(r, J_OPEN, &o, sizeof o);
	flush(r);
	uj = r;
}

static void poll_registry(struct ep *E)
{
	if (!E)
		return;
	for (uint32_t k = 1; k < MAXRUN; k++) {
		struct reg g;
		if (bpf_map_lookup_elem(E->runs, &k, &g) || g.state == REG_EMPTY)
			continue;
		struct run *r = NULL;
		for (int i = 0; i < MAXRUNS; i++)
			if (runs[i].used && !runs[i].unenrolled && runs[i].key == g.key)
				r = &runs[i];
		if (!r)
			open_run(E, k, &g);
	}
}

// ---- events ----
static int on_rec(void *ctx, void *data, size_t sz)
{
	struct ep *E = ctx;
	struct ev *e = data;
	if (sz != sizeof *e || e->magic != EV_MAGIC || e->size != sizeof *e || e->kind < K_NEWTASK ||
	    e->kind > K_INCIDENT || e->epoch != E->epoch) {
		decode_err++;
		pending_decode++;
		status("DECODE-ERR size=%zu magic=%08x", sz, sz >= 4 ? e->magic : 0);
		return 0;
	}
	if (qlen == qmax) {
		struct run *r = e->run ? find(e->epoch, e->run) : NULL;
		if (!r && e->run) {
			poll_registry(E);
			r = find(e->epoch, e->run);
		}
		if (r)
			r->drops++;
		else if (e->run)
			unknown_run++;
		return 0;
	}
	q[(qh + qlen++) % qmax] = *e;
	return 0;
}

static int bit(struct run *r, uint64_t s)
{
	return r->bits[(s % WIN) / 64] >> (s % 64) & 1;
}

static void seq_take(struct run *r, uint64_t s)
{
	if (!r->bits && !(r->bits = calloc(WIN / 64, 8)))
		abort();
	if (s <= r->last_seq) { // seen, or below the run's first number: a regression (or a wrap)
		gap(r, GAP_SEQ_REGRESS, 1, 1, s);
		return;
	}
	if (s - r->last_seq > WIN) {
		gap(r, GAP_SEQ_HOLE, s - r->last_seq - 1, 1, s);
		memset(r->bits, 0, WIN / 8);
		r->last_seq = r->maxseen = s;
		r->pend_since = 0;
		return;
	}
	if (bit(r, s)) {
		gap(r, GAP_SEQ_REGRESS, 1, 1, s); // a duplicate
		return;
	}
	r->bits[(s % WIN) / 64] |= 1ull << (s % 64);
	if (s > r->maxseen)
		r->maxseen = s;
	while (r->last_seq < r->maxseen && bit(r, r->last_seq + 1)) {
		r->last_seq++;
		r->bits[(r->last_seq % WIN) / 64] &= ~(1ull << (r->last_seq % 64));
	}
	if (r->maxseen > r->last_seq) {
		if (!r->pend_since)
			r->pend_since = now_ns();
	} else
		r->pend_since = 0;
}

// Numbers still missing below the highest seen, after HOLE_NS (or now, with force): a hole.
static void seq_holes(struct run *r, int force)
{
	if (r->maxseen <= r->last_seq || (!force && now_ns() - r->pend_since < HOLE_NS))
		return;
	uint64_t missing = 0;
	for (uint64_t s = r->last_seq + 1; s <= r->maxseen; s++)
		missing += !bit(r, s);
	gap(r, GAP_SEQ_HOLE, missing, 1, r->last_seq + 1);
	memset(r->bits, 0, WIN / 8);
	r->last_seq = r->maxseen;
	r->pend_since = 0;
}

static void route(struct ev *e)
{
	if (!e->run) {
		if (uj && uj->epoch == e->epoch)
			append(uj, J_EVENT, e, sizeof *e);
		return;
	}
	struct run *r = find(e->epoch, e->run);
	if (!r && cur && cur->epoch == e->epoch) {
		poll_registry(cur);
		r = find(e->epoch, e->run);
	}
	if (!r) {
		unknown_run++;
		status("UNKNOWN-RUN epoch=%016llx run=%llu", (unsigned long long)e->epoch, (unsigned long long)e->run);
		gap_all(GAP_UNKNOWN_RUN, 1);
		return;
	}
	if (r->closed) {
		r->late++;
		status("LATE-EVENT key=%016llx seq=%llu", (unsigned long long)r->key, (unsigned long long)e->seq);
		return;
	}
	seq_take(r, e->seq);
	r->nevents++;
	append(r, J_EVENT, e, sizeof *e);
	if (slow_us)
		usleep(slow_us);
}

static void process(size_t budget)
{
	while (qlen && budget--) {
		struct ev e = q[qh];
		qh = (qh + 1) % qmax;
		qlen--;
		route(&e);
	}
}

static void handle_decode(void)
{
	if (!pending_decode)
		return;
	poll_registry(cur);
	gap_all(GAP_DECODE, pending_decode);
	pending_decode = 0;
}

static void drain(struct ep *E)
{
	if (!E || !E->ring)
		return;
	for (int i = 0; i < 1000; i++) {
		int n = ring_buffer__consume(E->ring);
		handle_decode();
		process(qlen);
		if (n <= 0)
			break;
	}
}

// ---- counters ----
static void check_counters(struct ep *E, struct run *r, uint64_t rm, uint64_t snap_epoch, struct jcnt *out)
{
	struct rcnt c = {};
	uint32_t k = r->run;
	bpf_map_lookup_elem(E->rc, &k, &c);
	struct jcnt j = {snap_epoch, c.seq, c.live, c.loss_reserve, c.loss_insert, c.stage2_missed, rm, decode_err, r->drops};
	struct jcnt *l = &r->last_cnt;
	if (j.loss_reserve > l->loss_reserve)
		gap(r, GAP_LOSS_RESERVE, j.loss_reserve - l->loss_reserve, 1, 0);
	if (j.loss_insert > l->loss_insert)
		gap(r, GAP_LOSS_INSERT, j.loss_insert - l->loss_insert, 1, 0);
	if (j.stage2_missed > l->stage2_missed)
		gap(r, GAP_STAGE2, j.stage2_missed - l->stage2_missed, 1, 0);
	if (j.drops > l->drops)
		gap(r, GAP_QUEUE_DROP, j.drops - l->drops, 1, 0);
	if (j.seq < l->seq || j.loss_reserve < l->loss_reserve || j.loss_insert < l->loss_insert ||
	    j.stage2_missed < l->stage2_missed || rm < r->last_rm)
		gap(r, GAP_COUNTER_REGRESS, 1, 1, 0);
	if (rm > r->last_rm)
		gap(r, GAP_RECURSION, rm - r->last_rm, 0, 0);
	r->last_rm = rm;
	if (memcmp(&j, l, sizeof j))
		append(r, J_COUNTERS, &j, sizeof j);
	*l = j;
	if (out)
		*out = j;
}

static void poll_counters(struct ep *E)
{
	if (!E)
		return;
	uint64_t rm = read_rm(E), pe = pinned_epoch();
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (r->used && !r->unenrolled && !r->closed && !r->lost && r->epoch == E->epoch) {
			if (r->bits)
				seq_holes(r, 0);
			check_counters(E, r, rm, pe, NULL);
		}
	}
}

static void closures(struct ep *E, int final)
{
	if (!E)
		return;
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (!r->used || r->unenrolled || r->closed || r->lost || r->epoch != E->epoch)
			continue;
		uint32_t k = r->run;
		struct reg g;
		if (bpf_map_lookup_elem(E->runs, &k, &g) || g.key != r->key || g.state != REG_ENDED)
			continue;
		struct rcnt c = {};
		bpf_map_lookup_elem(E->rc, &k, &c);
		if (!r->ended_written) {
			struct jend en = {c.live, now_ns()};
			append(r, J_END, &en, sizeof en);
			r->ended_written = 1;
		}
		if (c.live != 0)
			continue; // a task of the run is alive: no closure
		drain(E);
		if (r->bits)
			seq_holes(r, 1);
		struct jcnt j;
		check_counters(E, r, read_rm(E), pinned_epoch(), &j);
		if (j.seq != r->last_seq)
			gap(r, GAP_TAIL, j.seq > r->last_seq ? j.seq - r->last_seq : 1, 1, j.seq);
		struct jclose cl = {CLOSE_SENSOR_LIVE_ZERO, j};
		append(r, J_CLOSE, &cl, sizeof cl);
		flush(r);
		r->closed = 1;
		status("CLOSE key=%016llx label=%s events=%llu failed=%d", (unsigned long long)r->key, r->label,
		       (unsigned long long)r->nevents, r->failed);
	}
	(void)final;
}

// ---- epochs ----
static struct ep *attach_epoch(uint64_t want)
{
	struct ep *E = calloc(1, sizeof *E);
	E->prog = -1;
	E->meta = bpf_obj_get(PIN "/meta");
	E->rb = bpf_obj_get(PIN "/rb");
	E->rc = bpf_obj_get(PIN "/rc");
	E->runs = bpf_obj_get(PIN "/runs");
	if (E->meta < 0 || E->rb < 0 || E->rc < 0 || E->runs < 0) {
		status("ATTACH-EPOCH-FAIL err=%d", errno);
		exit(4);
	}
	uint64_t m[M_N] = {0};
	for (uint32_t k = 0; k < M_N; k++)
		bpf_map_lookup_elem(E->meta, &k, &m[k]);
	E->epoch = m[M_EPOCH];
	if (want && E->epoch != want)
		status("EPOCH-RACE want=%016llx got=%016llx", (unsigned long long)want, (unsigned long long)E->epoch);
	E->prog = bpf_prog_get_fd_by_id(m[M_TRACEID]);
	E->ring = ring_buffer__new(E->rb, on_rec, E, NULL);
	if (!E->ring || E->prog < 0) {
		status("ATTACH-EPOCH-FAIL ring/prog err=%d", errno);
		exit(4);
	}
	status("EPOCH epoch=%016llx attached=%llu of %llu", (unsigned long long)E->epoch, (unsigned long long)m[M_ATTACHED],
	       (unsigned long long)m[M_TOTAL]);
	open_unenrolled(E);
	return E;
}

static int cg_empty(const char *cg)
{
	char p[160], b[64];
	snprintf(p, sizeof p, CGROOT "/%s/cgroup.procs", cg);
	return read_str(p, b, sizeof b) == 0;
}

static void lose_epoch_runs(uint64_t old, uint64_t newe)
{
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (!r->used || r->unenrolled || r->closed || r->lost || r->epoch != old)
			continue;
		if (naive && cg_empty(r->cg)) {
			// planted recovery fault: an empty cgroup taken as the run's closure
			struct jcnt j = r->last_cnt;
			j.live = 0;
			struct jclose cl = {CLOSE_CGROUP_EMPTY, j};
			append(r, J_CLOSE, &cl, sizeof cl);
			flush(r);
			r->closed = 1;
			status("NAIVE-CLOSE key=%016llx label=%s", (unsigned long long)r->key, r->label);
			continue;
		}
		struct jepoch je = {old, newe};
		append(r, J_EPOCHLOST, &je, sizeof je);
		r->lost = 1;
		status("EPOCHLOST key=%016llx label=%s old=%016llx new=%016llx", (unsigned long long)r->key, r->label,
		       (unsigned long long)old, (unsigned long long)newe);
		isolate(r);
		flush(r);
	}
}

static void sensor_gone(uint64_t newe)
{
	struct ep *old = cur;
	cur = NULL;
	status("EPOCH-GONE old=%016llx new=%016llx", (unsigned long long)old->epoch, (unsigned long long)newe);
	if (noepoch && newe) { // planted: the new registry is read before the old ring is drained
		cur = attach_epoch(newe);
		poll_registry(cur);
	}
	drain(old); // stale queued events of the old epoch
	if (uj && uj->epoch == old->epoch) {
		flush(uj);
		uj = NULL;
	}
	lose_epoch_runs(old->epoch, newe);
	ring_buffer__free(old->ring);
	close(old->meta);
	close(old->rb);
	close(old->rc);
	close(old->runs);
	close(old->prog);
	free(old);
}

// ---- recovery of unfinished journals ----
static void recover(void)
{
	DIR *d = opendir(jdir);
	if (!d)
		return;
	char pre[64];
	snprintf(pre, sizeof pre, "j-%s-", test);
	struct dirent *de;
	while ((de = readdir(d))) {
		if (strncmp(de->d_name, pre, strlen(pre)))
			continue;
		char path[300];
		snprintf(path, sizeof path, "%s/%s", jdir, de->d_name);
		int fd = open(path, O_RDWR | O_CLOEXEC);
		struct stat st;
		if (fd < 0 || fstat(fd, &st)) {
			status("RECOVER-OPEN-FAIL %s err=%d", path, errno);
			continue;
		}
		char *b = malloc(st.st_size + 1);
		if (pread(fd, b, st.st_size, 0) != st.st_size) {
			status("RECOVER-READ-FAIL %s", path);
			free(b);
			close(fd);
			continue;
		}
		off_t o = 0, good = 0;
		uint64_t jseq = 0, last_seq = 0, last_coll = 0;
		int last_type = 0, have_open = 0;
		struct jopen op = {};
		struct jcnt lc = {};
		while (o + (off_t)sizeof(struct jhdr) <= st.st_size) {
			struct jhdr h;
			memcpy(&h, b + o, sizeof h);
			size_t plen = (h.len + 7) & ~7u, total = sizeof h + plen;
			if (h.magic != J_MAGIC || h.jseq != jseq || o + (off_t)total > st.st_size)
				break;
			uint32_t want = h.crc;
			memset(b + o + offsetof(struct jhdr, crc), 0, 4);
			if (crc32_update(0, b + o, total) != want)
				break;
			char *p = b + o + sizeof h;
			if (h.type == J_OPEN && h.len == sizeof op) {
				memcpy(&op, p, sizeof op);
				have_open = 1;
				last_seq = op.seq0;
				last_coll = op.coll;
				lc.seq = op.seq0;
				lc.rm = op.rm0;
			} else if (h.type == J_EVENT && h.len == sizeof(struct ev) && ((struct ev *)p)->seq > last_seq)
				last_seq = ((struct ev *)p)->seq;
			else if (h.type == J_COUNTERS && h.len == sizeof lc)
				memcpy(&lc, p, sizeof lc);
			else if (h.type == J_RESUME)
				last_coll = ((struct jresume *)p)->new_coll;
			last_type = h.type;
			jseq++;
			o += total;
			good = o;
		}
		free(b);
		if (!have_open || last_type == J_CLOSE || last_type == J_STOP) {
			close(fd);
			continue;
		}
		uint64_t torn = st.st_size - good;
		if (torn && ftruncate(fd, good))
			status("RECOVER-TRUNCATE-FAIL %s err=%d", path, errno);
		lseek(fd, good, SEEK_SET);
		struct run *r = newrun();
		r->key = op.key;
		r->epoch = op.epoch;
		r->run = op.run;
		r->seq0 = op.seq0;
		r->rm0 = op.rm0;
		memcpy(r->label, op.label, 8);
		r->label[7] = 0;
		memcpy(r->cg, op.cg, 48);
		r->cg[47] = 0;
		r->fd = fd;
		snprintf(r->path, sizeof r->path, "%s", path);
		r->jseq = r->jseq_flushed = jseq;
		r->off = good;
		r->last_seq = r->maxseen = last_seq;
		r->last_cnt = lc;
		r->last_rm = lc.rm;
		r->ended_written = last_type == J_END;
		r->lost = last_type == J_EPOCHLOST;
		struct jresume rs = {last_coll, coll, torn, jseq ? jseq - 1 : 0};
		append(r, J_RESUME, &rs, sizeof rs);
		flush(r);
		status("RESUME key=%016llx label=%s torn=%llu last_jseq=%llu last_seq=%llu", (unsigned long long)r->key,
		       r->label, (unsigned long long)torn, (unsigned long long)rs.last_jseq, (unsigned long long)last_seq);
		isolate(r);
	}
	closedir(d);
}

static void on_term(int s)
{
	(void)s;
	stop = 1;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	coll = rand64();
	test = getenv("S08_TEST") ? getenv("S08_TEST") : "t";
	jdir = getenv("S08_JDIR") ? getenv("S08_JDIR") : "/out";
	statusp = getenv("S08_STATUS");
	prealloc = getenv("S08_JPREALLOC");
	action_freeze = !getenv("S08_ACTION") || strcmp(getenv("S08_ACTION"), "none");
	naive = envl("S08_NAIVE", 0);
	noepoch = envl("S08_NOEPOCH", 0);
	slow_us = envl("S08_SLOW_US", 0);
	qmax = envl("S08_QMAX", 1 << 16);
	if (getenv("S08_TEAR"))
		sscanf(getenv("S08_TEAR"), "%7[^:]:%ld", tear_label, &tear_n);
	q = calloc(qmax, sizeof *q);
	if (statusp)
		statusfd = open(statusp, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
	struct stat bs;
	bad_ino = stat("/mark/bad", &bs) ? 0 : bs.st_ino;
	signal(SIGTERM, on_term);
	signal(SIGPIPE, SIG_IGN);
	status("START pid=%d test=%s jdir=%s qmax=%zu slow_us=%ld action=%s naive=%d noepoch=%d tear=%s:%ld", getpid(), test,
	       jdir, qmax, slow_us, action_freeze ? "freeze" : "none", naive, noepoch, tear_label, tear_n);
	// the reserve: released on ENOSPC so the gap records can be written
	snprintf(reservep, sizeof reservep, "%s/reserve-%s-%016llx.bin", jdir, test, (unsigned long long)coll);
	int rf = open(reservep, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (rf < 0 || posix_fallocate(rf, 0, 256 << 10) || fsync(rf)) {
		status("RESERVE-FAIL err=%d", errno);
		return 5;
	}
	close(rf);
	recover();
	uint64_t pe = 0;
	for (int i = 0; i < 1000 && !(pe = pinned_epoch()); i++)
		usleep(10000);
	if (!pe) {
		status("NO-SENSOR");
		return 4;
	}
	cur = attach_epoch(pe);
	for (int i = 0; i < MAXRUNS; i++) // recovered runs of an epoch that is gone
		if (runs[i].used && !runs[i].unenrolled && !runs[i].closed && !runs[i].lost && runs[i].epoch != cur->epoch)
			lose_epoch_runs(runs[i].epoch, cur->epoch);
	poll_registry(cur);
	int rfd = open("/run/s08/collector.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (rfd < 0 || close(rfd) || rename("/run/s08/collector.tmp", "/run/s08/collector.ready")) {
		status("READY-FAIL err=%d", errno);
		return 5;
	}
	uint64_t t_epoch = 0, t_poll = 0, t_close = 0;
	while (!stop) {
		uint64_t t = now_ns();
		if (t - t_epoch > 50000000ull) {
			t_epoch = t;
			uint64_t p = pinned_epoch();
			if (cur && p != cur->epoch)
				sensor_gone(p);
			if (!cur && p)
				cur = attach_epoch(p);
		}
		int n = cur ? ring_buffer__consume(cur->ring) : 0;
		handle_decode();
		size_t had = qlen;
		process(qlen);
		if (t - t_poll > 100000000ull) {
			t_poll = t;
			poll_registry(cur);
			poll_counters(cur);
		}
		if (t - t_close > 50000000ull) {
			t_close = t;
			closures(cur, 0);
		}
		for (int i = 0; i < MAXRUNS; i++)
			if (runs[i].used && t - runs[i].lastflush > FLUSH_NS)
				flush(&runs[i]);
		if (n <= 0 && !had)
			usleep(2000);
	}
	drain(cur);
	poll_counters(cur);
	closures(cur, 1);
	for (int i = 0; i < MAXRUNS; i++) {
		struct run *r = &runs[i];
		if (!r->used)
			continue;
		if (!r->unenrolled && !r->closed) {
			struct rcnt c = {};
			uint32_t k = r->run;
			if (cur && r->epoch == cur->epoch)
				bpf_map_lookup_elem(cur->rc, &k, &c);
			struct jstop js = {c.live};
			append(r, J_STOP, &js, sizeof js);
			status("STOP key=%016llx label=%s live=%llu", (unsigned long long)r->key, r->label, (unsigned long long)c.live);
		}
		flush(r);
	}
	if (reservep[0])
		unlink(reservep);
	status("EXIT decode_err=%llu unknown_run=%llu", (unsigned long long)decode_err, (unsigned long long)unknown_run);
	return 0;
}
