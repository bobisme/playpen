// S08 spike sensor (bn-253y). Throwaway. The S06 sensor cut down to what S08 needs, with its loss
// accounted outside the ring:
//   lsm/task_alloc       copies the creator's origin into the child's task storage and adds a live-lineage
//                        entry; a failed insertion is counted per run (loss_insert) and the child is
//                        marked incomplete with an incident (refusal was S06's subject)
//   tp_btf/task_newtask  second stage (a tracing program: the BPF recursion guard can skip it)
//   lsm/task_free        counts the run's live tasks down; reports a task whose second stage never ran
//   lsm/file_permission  marker writes (the effects); writes to the corrupt and short trigger files emit
//                        a record the collector cannot decode, as fault injection
// Each record of an enrolled task takes the run's next sequence number from the run's counters before it
// reserves ring space; a failed reservation is counted in the same place (loss_reserve).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

#define O_INCOMPLETE 1
#define O_ROOT 2
#define O_STAGE2 4
#define O_COUNTED 8

struct origin {
	u64 run, birth, parent_birth, cg_alloc;
	u32 flags, pad;
};
struct lin {
	u64 run, parent_birth, pidfs;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct origin);
} origin SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536); // the loader sets it (S08_LINEAGE)
	__type(key, u64);
	__type(value, struct lin);
} lineage SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); // the loader sets it (S08_RB)
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, struct rcnt);
} rc SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, struct reg);
} runs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, C_N);
	__type(key, u32);
	__type(value, u64);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, G_N);
	__type(key, u32);
	__type(value, u64);
} gc SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, M_N);
	__type(key, u32);
	__type(value, u64);
} meta SEC(".maps");

static __always_inline u64 cfgv(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&cfg, &k);
	return v ? *v : 0;
}
static __always_inline void gbump(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&gc, &k);
	if (v)
		__sync_fetch_and_add(v, 1);
}
static __always_inline struct rcnt *runc(u64 run)
{
	if (!run || run >= MAXRUN)
		return NULL;
	u32 k = run;
	return bpf_map_lookup_elem(&rc, &k);
}

// Reserve a record for run `run` (0: no run). Takes the run's sequence number first.
static __always_inline struct ev *reserve(u32 kind, u64 run)
{
	struct rcnt *c = runc(run);
	u64 seq = c ? __sync_fetch_and_add(&c->seq, 1) + 1 : 0;
	struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		if (c)
			__sync_fetch_and_add(&c->loss_reserve, 1);
		else
			gbump(G_RESERVE_NORUN);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->magic = EV_MAGIC;
	e->kind = kind;
	e->size = sizeof(*e);
	e->epoch = cfgv(C_EPOCH);
	e->run = c ? run : 0;
	e->seq = seq;
	return e;
}

static __always_inline void fill_task(struct ev *e, struct task_struct *t)
{
	e->pid = BPF_CORE_READ(t, pid);
	e->tgid = BPF_CORE_READ(t, tgid);
	e->pidfs = BPF_CORE_READ(t, thread_pid, ino);
	e->cgid = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
}

static __always_inline void fill_origin(struct ev *e, struct origin *o)
{
	e->birth = o->birth;
	e->pbirth = o->parent_birth;
	e->flags = o->flags;
}

SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, u64 clone_flags)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *po = bpf_task_storage_get(&origin, cur, 0, 0);
	if (!po || !po->run)
		return 0;
	u64 run = po->run, pbirth = po->birth;
	u32 pflags = po->flags;
	struct origin *co = bpf_task_storage_get(&origin, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!co)
		return -12; // ENOMEM: no origin, no task (S06)
	u64 births = 0;
	u32 bk = G_BIRTHS;
	u64 *bc = bpf_map_lookup_elem(&gc, &bk);
	if (bc)
		births = __sync_fetch_and_add(bc, 1) + 1;
	co->run = run;
	co->birth = births;
	co->parent_birth = pbirth;
	co->flags = (pflags & O_INCOMPLETE) | O_COUNTED;
	struct rcnt *c = runc(run);
	if (c)
		__sync_fetch_and_add(&c->live, 1);
	struct lin l = {.run = run, .parent_birth = pbirth};
	if (bpf_map_update_elem(&lineage, &births, &l, BPF_NOEXIST)) {
		co->flags |= O_INCOMPLETE;
		if (c)
			__sync_fetch_and_add(&c->loss_insert, 1);
		struct ev *e = reserve(K_INCIDENT, run);
		if (e) {
			e->birth = births;
			e->pbirth = pbirth;
			e->a1 = INC_INSERT;
			fill_task(e, cur);
			e->cpidfs = e->pidfs;
			e->pidfs = 0;
			bpf_ringbuf_submit(e, 0);
		}
	}
	return 0;
}

static long spin(u32 i, void *ctx)
{
	return 0;
}

SEC("tp_btf/task_newtask")
int BPF_PROG(task_newtask, struct task_struct *task, u64 clone_flags)
{
	u64 slow = cfgv(C_SLOWTRACE);
	if (slow)
		bpf_loop(slow > 1000000 ? 1000000 : slow, spin, NULL, 0);
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	if (!o || !o->run)
		return 0;
	o->flags |= O_STAGE2;
	struct ev *e = reserve(K_NEWTASK, o->run);
	if (!e)
		return 0;
	fill_task(e, task);
	fill_origin(e, o);
	e->cpidfs = BPF_CORE_READ(bpf_get_current_task_btf(), thread_pid, ino);
	e->a1 = clone_flags;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/task_free")
int BPF_PROG(task_free, struct task_struct *task)
{
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	if (!o)
		return 0;
	if (o->birth)
		bpf_map_delete_elem(&lineage, &o->birth);
	struct rcnt *c = runc(o->run);
	if (c && (o->flags & O_COUNTED)) {
		o->flags &= ~O_COUNTED;
		__sync_fetch_and_add(&c->live, -1);
	}
	if (o->run && !(o->flags & (O_STAGE2 | O_ROOT))) {
		if (c)
			__sync_fetch_and_add(&c->stage2_missed, 1);
		struct ev *e = reserve(K_INCIDENT, o->run);
		if (e) {
			fill_task(e, task);
			fill_origin(e, o);
			e->a1 = INC_STAGE2;
			bpf_ringbuf_submit(e, 0);
		}
	}
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask)
{
	if (!(mask & 2 /* MAY_WRITE */) || !file)
		return 0;
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	u64 dev = cfgv(C_MARKDEV);
	if (!inode || !dev || BPF_CORE_READ(inode, i_sb, s_dev) != dev)
		return 0;
	u64 ino = BPF_CORE_READ(inode, i_ino);
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *o = bpf_task_storage_get(&origin, cur, 0, 0);
	u64 run = o ? o->run : 0;
	if (ino == cfgv(C_CORRUPT_INO)) {
		// fault injection: a full-size record the decoder must reject (bad magic, garbage run)
		struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
		if (!e)
			return 0;
		__builtin_memset(e, 0xa5, sizeof(*e));
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	if (ino == cfgv(C_SHORT_INO)) {
		// fault injection: a partial record (48 bytes) whose first fields look valid
		struct {
			u32 magic;
			u16 kind, size;
			u64 epoch, run, seq, birth, pbirth;
		} *s = bpf_ringbuf_reserve(&rb, 48, 0);
		if (!s)
			return 0;
		s->magic = EV_MAGIC;
		s->kind = K_MARK;
		s->size = 48;
		s->epoch = cfgv(C_EPOCH);
		s->run = run;
		s->seq = 0;
		s->birth = 0;
		s->pbirth = 0;
		bpf_ringbuf_submit(s, 0);
		return 0;
	}
	struct ev *e = reserve(K_MARK, run);
	if (!e)
		return 0;
	fill_task(e, cur);
	if (o)
		fill_origin(e, o);
	e->ino = ino;
	e->a1 = mask;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
