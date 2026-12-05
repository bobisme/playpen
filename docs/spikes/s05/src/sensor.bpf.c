// S05 spike sensor (bn-q77e). Throwaway. S09's origin propagation (task_alloc, task_newtask, task_free) and its
// guard (8 BPF LSM programs, on while cfg[C_GUARD] is 1, only for tasks with an origin), plus the completion and
// attempt hooks S05 needs for its four effect categories, and a task iterator for the response:
//   files     fexit/vfs_write (completion: object and result), lsm/file_permission with MAY_WRITE (attempt)
//   datagrams fexit/udp_sendmsg (completion: result, the call's destination, the socket's peer at exit),
//             fentry/ip_send_skb (the destination in the datagram's own IP and UDP headers, kept per thread for
//             the udp_sendmsg exit that follows; cleared at fentry/udp_sendmsg), lsm/socket_sendmsg (attempt)
//   cgroups   tp_btf/cgroup_attach_task (raised only after a migration succeeded)
//   broker    fexit/vfs_write by a registered helper on the ledger (result and the bytes written, whole up to 255)
//   response  iter/task kill_run: signals SIGKILL to every task whose origin is cfg[C_KILLRUN], wherever it is
// Every program only observes (returns 0) except the guard.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define MAY_WRITE 2

extern int bpf_send_signal_task(struct task_struct *task, int sig, enum pid_type type, u64 value) __ksym;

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
	__uint(max_entries, 1 << 24);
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
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, u64);
} rstate SEC(".maps");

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

// registered trusted helpers (the broker), by thread-group ID; written by the supervisor
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32);
	__type(value, u64);
} helper SEC(".maps");

// the destination in the headers of the datagram a run thread is sending, for the udp_sendmsg exit that follows
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} wire SEC(".maps");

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

// The run's next sequence number is taken before the reservation, so a failed reservation leaves a hole (S08).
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
	e->ts = bpf_ktime_get_ns();
	return e;
}

static __always_inline void fill_task(struct ev *e, struct task_struct *t)
{
	e->pid = BPF_CORE_READ(t, pid);
	e->tgid = BPF_CORE_READ(t, tgid);
	e->cgid = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
}

static __always_inline void fill_origin(struct ev *e, struct origin *o)
{
	e->birth = o->birth;
	e->pbirth = o->parent_birth;
	e->pidfs = o->pidfs;
	e->flags = o->flags;
}

static __always_inline struct origin *cur_origin(void)
{
	struct origin *o = bpf_task_storage_get(&origin, bpf_get_current_task_btf(), 0, 0);
	return o && o->run ? o : NULL;
}

static __always_inline void fill_inode(struct ev *e, struct inode *i)
{
	if (!i)
		return;
	e->dev = BPF_CORE_READ(i, i_sb, s_dev);
	e->ino = BPF_CORE_READ(i, i_ino);
}

// ---- origin (S06/S08/S09) ----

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
	co->pidfs = 0;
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
	o->pidfs = BPF_CORE_READ(task, thread_pid, ino);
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
	if (!o->run)
		return 0;
	if (!(o->flags & (O_STAGE2 | O_ROOT))) {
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
	struct ev *e = reserve(K_EXIT, o->run);
	if (e) {
		fill_task(e, task);
		fill_origin(e, o);
		e->a1 = BPF_CORE_READ(task, exit_code);
		bpf_ringbuf_submit(e, 0);
	}
	return 0;
}

// ---- files and the broker's ledger ----

SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	struct inode *inode = file ? BPF_CORE_READ(file, f_inode) : NULL;
	struct origin *o = cur_origin();
	if (o) {
		struct ev *e = reserve(K_WRITE, o->run);
		if (!e)
			return 0;
		fill_task(e, bpf_get_current_task_btf());
		fill_origin(e, o);
		fill_inode(e, inode);
		e->ret = ret;
		e->a1 = count;
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!inode || !bpf_map_lookup_elem(&helper, &tgid))
		return 0;
	if (BPF_CORE_READ(inode, i_sb, s_dev) != cfgv(C_LEDGER_DEV) || BPF_CORE_READ(inode, i_ino) != cfgv(C_LEDGER_INO))
		return 0;
	struct ev *e = reserve(K_HWRITE, HELPER_SLOT);
	if (!e)
		return 0;
	fill_task(e, bpf_get_current_task_btf());
	fill_inode(e, inode);
	e->ret = ret;
	e->a1 = count;
	if (ret > 0) {
		u32 n = ret < EV_DATA - 1 ? ret : EV_DATA - 1;
		n &= EV_DATA - 1;
		bpf_probe_read_user(e->data, n, buf);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask)
{
	if (!(mask & MAY_WRITE) || !file)
		return 0;
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct ev *e = reserve(K_WATT, o->run);
	if (!e)
		return 0;
	fill_task(e, bpf_get_current_task_btf());
	fill_origin(e, o);
	fill_inode(e, BPF_CORE_READ(file, f_inode));
	e->a1 = mask;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---- datagrams ----

// IPv4 destination as (address in host order << 16) | port in host order; 0 when not IPv4 (S07).
static __always_inline u64 inet_dest(struct sockaddr *name, int namelen)
{
	struct sockaddr_in sin = {};
	if (!name || namelen < (int)sizeof(sin))
		return 0;
	bpf_probe_read_kernel(&sin, sizeof(sin), name);
	if (sin.sin_family != 2 /* AF_INET */)
		return 0;
	return ((u64)bpf_ntohl(sin.sin_addr.s_addr) << 16) | bpf_ntohs(sin.sin_port);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)
{
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct ev *e = reserve(K_SENDATT, o->run);
	if (!e)
		return 0;
	fill_task(e, bpf_get_current_task_btf());
	fill_origin(e, o);
	e->a1 = inet_dest(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen));
	e->a2 = BPF_CORE_READ(sock, type);
	e->ret = size;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/ip_send_skb")
int BPF_PROG(ip_send_skb, struct net *net, struct sk_buff *skb)
{
	if (!cur_origin())
		return 0;
	unsigned char *head = BPF_CORE_READ(skb, head);
	u16 nh = BPF_CORE_READ(skb, network_header), th = BPF_CORE_READ(skb, transport_header);
	struct iphdr ip = {};
	struct udphdr uh = {};
	if (bpf_probe_read_kernel(&ip, sizeof(ip), head + nh) || ip.protocol != 17 /* UDP */)
		return 0;
	if (bpf_probe_read_kernel(&uh, sizeof(uh), head + th))
		return 0;
	u64 k = bpf_get_current_pid_tgid();
	u64 d = ((u64)bpf_ntohl(ip.daddr) << 16) | bpf_ntohs(uh.dest);
	bpf_map_update_elem(&wire, &k, &d, BPF_ANY);
	return 0;
}

// a destination stashed outside a udp_sendmsg call (a datagram sent by setsockopt(UDP_CORK, 0), not covered)
// must not be read as the destination of the next call, which may send nothing (MSG_MORE)
SEC("fentry/udp_sendmsg")
int BPF_PROG(e_udp_sendmsg)
{
	u64 k = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&wire, &k);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(x_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	struct origin *o = cur_origin();
	u64 k = bpf_get_current_pid_tgid();
	u64 *w = bpf_map_lookup_elem(&wire, &k);
	u64 wd = w ? *w : 0;
	if (w)
		bpf_map_delete_elem(&wire, &k);
	if (!o)
		return 0;
	struct ev *e = reserve(K_UDP, o->run);
	if (!e)
		return 0;
	fill_task(e, bpf_get_current_task_btf());
	fill_origin(e, o);
	e->ret = ret;
	e->a1 = inet_dest(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen));
	e->a2 = ((u64)bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr)) << 16) |
		bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	e->a3 = wd;
	e->dev = len;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---- cgroups ----

SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(cgroup_attach_task, struct cgroup *dst, const char *path, struct task_struct *task, bool threadgroup)
{
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	if (!o || !o->run)
		return 0;
	struct ev *e = reserve(K_CGMOVE, o->run);
	if (!e)
		return 0;
	fill_task(e, task);
	fill_origin(e, o);
	e->a1 = BPF_CORE_READ(dst, kn, id);
	e->a2 = threadgroup;
	e->a3 = bpf_get_current_pid_tgid() >> 32;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---- response: kill every task of a run, wherever it is ----

SEC("iter/task")
int kill_run(struct bpf_iter__task *ctx)
{
	struct task_struct *t = ctx->task;
	if (!t)
		return 0;
	u64 r = cfgv(C_KILLRUN);
	if (!r)
		return 0;
	struct origin *o = bpf_task_storage_get(&origin, t, 0, 0);
	if (!o || o->run != r)
		return 0;
	int err = bpf_send_signal_task(t, 9, PIDTYPE_TGID, 0);
	int pid = t->pid, tgid = t->tgid;
	u64 pf = o->pidfs, cg = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	BPF_SEQ_PRINTF(ctx->meta->seq, "KILL pid=%d tgid=%d pidfs=%llu cgid=%llu err=%d\n", pid, tgid, pf, cg, err);
	return 0;
}

// ---- guard (S09: the BPF LSM policy) ----

static __always_inline u64 run_of(struct task_struct *t)
{
	struct origin *o = bpf_task_storage_get(&origin, t, 0, 0);
	return o ? o->run : 0;
}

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
