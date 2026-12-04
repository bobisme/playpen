// S06 spike sensor (bn-229s). Throwaway. Origin propagation as plan §8.2 describes it:
//   lsm/task_alloc       copies the creator's origin into the child's task storage; can refuse
//   tp_btf/task_newtask  second stage: the child's pidfs inode, PID namespace and own cgroup
//   tp_btf/sched_process_fork  the fork tracepoint, only to compare the cgroup it sees
//   lsm/task_free        removes the child's live-lineage entry
//   lsm/file_permission  the "effect" used to check attribution: writes to files on the marker tmpfs
//   fexit/vfs_write      counts completed one-byte writes to the marker tmpfs, to measure how often the
//                        recursion guard skips a tracing program (S07's completion hooks are fexit)
// Origin lives in BPF task storage (never evicted; freed with the task). The live-lineage index is a
// non-evicting hash; when an insert fails the fork is refused (cfg[2] = 1) or the child is marked
// incomplete and an incident is emitted (cfg[2] = 0). Built with -DPLANT_NOTHREAD it skips threads:
// a deliberately broken sensor for the analyzer's planted negative.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define ENOMEM 12
#define CLONE_THREAD 0x00010000
#define O_INCOMPLETE 1
#define O_ROOT 2
#define O_STAGE2 4 // the second stage ran for this task

struct origin {
	u64 run;          // 0: none
	u64 birth;        // sensor-assigned, never reused in a load
	u64 parent_birth; // the creator's birth
	u64 cg_alloc;     // the child's own cgroup as read in task_alloc
	u32 flags;
	u32 pad;
};

struct lin {
	u64 run;
	u64 parent_birth;
	u64 pidfs;
};

enum { K_NEWTASK = 1, K_FORKTP, K_MARK, K_REFUSE, K_INCIDENT, K_EXEC };

struct ev {
	u32 kind;
	u32 flags;   // origin flags
	u64 run;
	u64 birth;
	u64 pbirth;
	u64 pidfs;   // the task's own pidfs inode (thread_pid->ino)
	u64 cpidfs;  // the current task's (creator's) pidfs inode
	u64 cga;     // child's cgroup at task_alloc
	u64 cgn;     // child's cgroup at this hook
	u64 cgc;     // current task's cgroup
	u64 ino;     // MARK: file inode
	u64 a1;      // clone flags / mask / reason
	u64 nsid;    // pid namespace ns_id
	u32 pid, tgid, nspid, lvl, nsino, tflags;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct origin);
} origin SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536); // the loader sets it (S06_LINEAGE)
	__type(key, u64);
	__type(value, struct lin);
} lineage SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); // the loader sets it (S06_RB)
} rb SEC(".maps");

// [0] marker filesystem s_dev, [1] tgid whose task_alloc storage is failed by injection, [2] refuse on capacity
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, u32);
	__type(value, u64);
} cfg SEC(".maps");

enum {
	S_EMITTED, S_RESERVE_FAIL, S_REFUSE_INJECT, S_REFUSE_CAPACITY, S_INCIDENT, S_ALLOC_ENROLLED,
	S_NEWTASK_ENROLLED, S_NEWTASK_MISSING, S_LINEAGE_DEL, S_BIRTH, S_STAGE2_MISSED, S_FEXIT_MARK_WRITES, S_NSTATS
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, S_NSTATS);
	__type(key, u32);
	__type(value, u64);
} stats SEC(".maps");

static __always_inline u64 *stat(u32 k) { return bpf_map_lookup_elem(&stats, &k); }
static __always_inline void bump(u32 k)
{
	u64 *c = stat(k);
	if (c)
		__sync_fetch_and_add(c, 1);
}
static __always_inline u64 cfgv(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&cfg, &k);
	return v ? *v : 0;
}

static __always_inline u64 task_cg(struct task_struct *t)
{
	return BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
}

static __always_inline struct ev *reserve(u32 kind)
{
	struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(S_RESERVE_FAIL);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->kind = kind;
	return e;
}

static __always_inline void submit(struct ev *e)
{
	bpf_ringbuf_submit(e, 0);
	bump(S_EMITTED);
}

// Identity of task t: pidfs inode, PIDs, its PID namespace (level, PID in it, ns_id and nsfs inode).
static __always_inline void fill_task(struct ev *e, struct task_struct *t)
{
	struct pid *p = BPF_CORE_READ(t, thread_pid);
	e->pid = BPF_CORE_READ(t, pid);
	e->tgid = BPF_CORE_READ(t, tgid);
	e->tflags = BPF_CORE_READ(t, flags);
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
	if (!p)
		return;
	e->pidfs = BPF_CORE_READ(p, ino);
	unsigned int lvl = BPF_CORE_READ(p, level);
	e->lvl = lvl;
	struct upid up = {};
	bpf_probe_read_kernel(&up, sizeof(up), &p->numbers[lvl & 31]);
	e->nspid = up.nr;
	if (up.ns) {
		e->nsid = BPF_CORE_READ(up.ns, ns.ns_id);
		e->nsino = BPF_CORE_READ(up.ns, ns.inum);
	}
}

static __always_inline void fill_origin(struct ev *e, struct origin *o)
{
	if (!o)
		return;
	e->run = o->run;
	e->birth = o->birth;
	e->pbirth = o->parent_birth;
	e->cga = o->cg_alloc;
	e->flags = o->flags;
}

SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, u64 clone_flags)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *po = bpf_task_storage_get(&origin, cur, 0, 0);
	if (!po || !po->run)
		return 0;
#ifdef PLANT_NOTHREAD
	if (clone_flags & CLONE_THREAD)
		return 0;
#endif
	bump(S_ALLOC_ENROLLED);
	u64 run = po->run, pbirth = po->birth;
	u32 pflags = po->flags;
	struct origin *co = NULL;
	int inject = cfgv(1) && cfgv(1) == (u64)cur->tgid;
	if (!inject)
		co = bpf_task_storage_get(&origin, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!co) {
		// the storage for the child's origin could not be had: refuse the task
		bump(S_REFUSE_INJECT);
		struct ev *e = reserve(K_REFUSE);
		if (e) {
			e->run = run;
			e->pbirth = pbirth;
			e->a1 = 1; // storage
			fill_task(e, cur);
			e->cpidfs = e->pidfs;
			e->pidfs = 0;
			submit(e);
		}
		return -ENOMEM;
	}
	u64 *ctr = stat(S_BIRTH);
	u64 birth = ctr ? __sync_fetch_and_add(ctr, 1) + 1 : 0;
	co->run = run;
	co->birth = birth;
	co->parent_birth = pbirth;
	co->flags = pflags & O_INCOMPLETE;
	co->cg_alloc = task_cg(task);
	struct lin l = {.run = run, .parent_birth = pbirth};
	if (bpf_map_update_elem(&lineage, &birth, &l, BPF_NOEXIST)) {
		if (cfgv(2)) {
			bpf_task_storage_delete(&origin, task);
			bump(S_REFUSE_CAPACITY);
			struct ev *e = reserve(K_REFUSE);
			if (e) {
				e->run = run;
				e->pbirth = pbirth;
				e->a1 = 2; // capacity
				fill_task(e, cur);
				e->cpidfs = e->pidfs;
				e->pidfs = 0;
				submit(e);
			}
			return -ENOMEM;
		}
		co->flags |= O_INCOMPLETE;
		bump(S_INCIDENT);
		struct ev *e = reserve(K_INCIDENT);
		if (e) {
			e->run = run;
			e->birth = birth;
			e->pbirth = pbirth;
			e->a1 = 2; // capacity
			fill_task(e, cur);
			e->cpidfs = e->pidfs;
			e->pidfs = 0;
			submit(e);
		}
	}
	return 0;
}

SEC("tp_btf/task_newtask")
int BPF_PROG(task_newtask, struct task_struct *task, u64 clone_flags)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	struct origin *po = bpf_task_storage_get(&origin, cur, 0, 0);
	struct ev *e = reserve(K_NEWTASK);
	if (o && o->run) {
		bump(S_NEWTASK_ENROLLED);
		o->flags |= O_STAGE2;
	}
	else if (po && po->run)
		bump(S_NEWTASK_MISSING);
	if (!e)
		return 0;
	fill_task(e, task);
	fill_origin(e, o);
	e->cgn = task_cg(task);
	e->cgc = bpf_get_current_cgroup_id();
	e->cpidfs = BPF_CORE_READ(cur, thread_pid, ino);
	e->a1 = clone_flags;
	if (o && o->birth) {
		struct lin *l = bpf_map_lookup_elem(&lineage, &o->birth);
		if (l)
			l->pidfs = e->pidfs;
	}
	submit(e);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(fork_tp, struct task_struct *parent, struct task_struct *child)
{
	struct origin *o = bpf_task_storage_get(&origin, child, 0, 0);
	if (!o || !o->run)
		return 0;
	struct ev *e = reserve(K_FORKTP);
	if (!e)
		return 0;
	fill_task(e, child);
	fill_origin(e, o);
	e->cgn = task_cg(child);
	e->cgc = bpf_get_current_cgroup_id();
	submit(e);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(exec_tp, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	struct origin *o = bpf_task_storage_get(&origin, p, 0, 0);
	if (!o || !o->run)
		return 0;
	struct ev *e = reserve(K_EXEC);
	if (!e)
		return 0;
	fill_task(e, p);
	fill_origin(e, o);
	e->a1 = old_pid;
	e->cgc = bpf_get_current_cgroup_id();
	submit(e);
	return 0;
}

// An LSM program, so the BPF recursion guard that can skip a tracing program does not apply: a task
// whose second stage never ran is reported here, by its birth and identity, as an incident.
SEC("lsm/task_free")
int BPF_PROG(task_free, struct task_struct *task)
{
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	if (!o)
		return 0;
	if (o->birth && !bpf_map_delete_elem(&lineage, &o->birth))
		bump(S_LINEAGE_DEL);
	if (o->run && !(o->flags & (O_STAGE2 | O_ROOT))) {
		bump(S_STAGE2_MISSED);
		struct ev *e = reserve(K_INCIDENT);
		if (e) {
			fill_task(e, task);
			fill_origin(e, o);
			e->a1 = 3; // second stage missed
			submit(e);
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
	u64 dev = cfgv(0);
	if (!inode || !dev || BPF_CORE_READ(inode, i_sb, s_dev) != dev)
		return 0;
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *o = bpf_task_storage_get(&origin, cur, 0, 0);
	struct ev *e = reserve(K_MARK);
	if (!e)
		return 0;
	fill_task(e, cur);
	fill_origin(e, o);
	e->cpidfs = e->pidfs;
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->cgc = bpf_get_current_cgroup_id();
	e->a1 = mask;
	submit(e);
	return 0;
}

SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	if (ret != 1 || !file)
		return 0;
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	u64 dev = cfgv(0);
	if (inode && dev && BPF_CORE_READ(inode, i_sb, s_dev) == dev)
		bump(S_FEXIT_MARK_WRITES);
	return 0;
}
