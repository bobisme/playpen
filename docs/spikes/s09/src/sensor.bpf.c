// S09 spike sensor (bn-16m5). Throwaway. The S08 sensor (origin, per-run sequence numbers and loss counters
// outside the ring, marker writes on /mark) without its fault injection, plus the guard programs, the BPF LSM
// policy under test. The guards refuse only while cfg[C_GUARD] is 1, and only for a task with an origin (an
// enrolled workload task):
//   lsm/bpf                  every bpf() command
//   lsm/task_kill            a signal to a task outside the sender's run
//   lsm/ptrace_access_check  ptrace, process_vm_*, /proc/PID/mem and /proc/PID/fd, pidfd_getfd toward a task
//                            outside the run (the S07 boundary)
//   lsm/file_open, lsm/path_unlink, lsm/path_rename, lsm/path_truncate, lsm/path_link
//                            any open, unlink, rename, truncate or link of a protected inode or of an entry
//                            in a protected directory (the prot map: the service's config, reports and
//                            journal, its bpffs pins, the observer's and the runs' cgroups)
// Each refusal is counted in gd, so the harness can tell which layer refused.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1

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
	__uint(max_entries, 65536);
	__type(key, u64);
	__type(value, struct lin);
} lineage SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); // the observer sets it (S09_RB)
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
	__uint(max_entries, GD_N);
	__type(key, u32);
	__type(value, u64);
} gd SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, M_N);
	__type(key, u32);
	__type(value, u64);
} meta SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct pkey);
	__type(value, u64);
} prot SEC(".maps");

static __always_inline u64 cfgv(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&cfg, &k);
	return v ? *v : 0;
}
static __always_inline void bump(void *map, u32 k)
{
	u64 *v = bpf_map_lookup_elem(map, &k);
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

static __always_inline struct ev *reserve(u32 kind, u64 run)
{
	struct rcnt *c = runc(run);
	u64 seq = c ? __sync_fetch_and_add(&c->seq, 1) + 1 : 0;
	struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		if (c)
			__sync_fetch_and_add(&c->loss_reserve, 1);
		else
			bump(&gc, G_RESERVE_NORUN);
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

SEC("tp_btf/task_newtask")
int BPF_PROG(task_newtask, struct task_struct *task, u64 clone_flags)
{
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
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *o = bpf_task_storage_get(&origin, cur, 0, 0);
	if (!o || !o->run)
		return 0;
	struct ev *e = reserve(K_MARK, o->run);
	if (!e)
		return 0;
	fill_task(e, cur);
	fill_origin(e, o);
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->a1 = mask;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---- guards (the BPF LSM policy) ----

static __always_inline u64 run_of(struct task_struct *t)
{
	struct origin *o = bpf_task_storage_get(&origin, t, 0, 0);
	return o ? o->run : 0;
}

// The current task's run when the guard is on, else 0.
static __always_inline u64 guarded(void)
{
	if (!cfgv(C_GUARD))
		return 0;
	return run_of(bpf_get_current_task_btf());
}

static __always_inline int deny(u32 k)
{
	bump(&gd, k);
	return -EPERM;
}

static __always_inline int prot_inode(struct inode *i)
{
	if (!i)
		return 0;
	struct pkey k = {.dev = BPF_CORE_READ(i, i_sb, s_dev), .ino = BPF_CORE_READ(i, i_ino)};
	return bpf_map_lookup_elem(&prot, &k) != NULL;
}

// The dentry's inode or its parent directory is protected.
static __always_inline int prot_dentry(struct dentry *d)
{
	if (!d)
		return 0;
	return prot_inode(BPF_CORE_READ(d, d_inode)) || prot_inode(BPF_CORE_READ(d, d_parent, d_inode));
}

SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd)
{
	return guarded() ? deny(GD_BPF) : 0;
}

SEC("lsm/task_kill")
int BPF_PROG(guard_kill, struct task_struct *p)
{
	u64 r = guarded();
	if (!r || run_of(p) == r)
		return 0;
	return deny(GD_KILL);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace, struct task_struct *child, unsigned int mode)
{
	u64 r = guarded();
	if (!r || run_of(child) == r)
		return 0;
	return deny(GD_PTRACE);
}

SEC("lsm/file_open")
int BPF_PROG(guard_open, struct file *file)
{
	if (!guarded())
		return 0;
	return prot_dentry(BPF_CORE_READ(file, f_path.dentry)) ? deny(GD_OPEN) : 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(guard_unlink, const struct path *dir, struct dentry *dentry)
{
	if (!guarded())
		return 0;
	return prot_dentry(dentry) || prot_inode(BPF_CORE_READ(dir, dentry, d_inode)) ? deny(GD_UNLINK) : 0;
}

SEC("lsm/path_rename")
int BPF_PROG(guard_rename, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	if (!guarded())
		return 0;
	if (prot_dentry(old_dentry) || prot_dentry(new_dentry) || prot_inode(BPF_CORE_READ(old_dir, dentry, d_inode)) ||
	    prot_inode(BPF_CORE_READ(new_dir, dentry, d_inode)))
		return deny(GD_RENAME);
	return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(guard_trunc, const struct path *path)
{
	if (!guarded())
		return 0;
	return prot_dentry(BPF_CORE_READ(path, dentry)) ? deny(GD_TRUNC) : 0;
}

SEC("lsm/path_link")
int BPF_PROG(guard_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	if (!guarded())
		return 0;
	if (prot_dentry(old_dentry) || prot_inode(BPF_CORE_READ(new_dir, dentry, d_inode)))
		return deny(GD_LINK);
	return 0;
}
