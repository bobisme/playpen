// SPDX-License-Identifier: GPL-2.0-only
// The observer's BPF sensor (docs/sandbox-plan.md 14.17, bn-n9dq). build.rs compiles it with clang
// (CO-RE against the pinned vmlinux.h) and the binary embeds the object; src/observer/load.rs loads
// it with aya, attaches every program and pins the maps and links.
//
// The programs are the completion hooks the claims of 14.17 rely on, as S05 and S07 attached them on
// 7.3.6. Every program only observes: tracing programs return 0, and the LSM program returns the
// verdict it was given. A program emits one record for a task that has an
// origin in task storage (`origin`), with the run's next sequence number taken before the ring
// reservation (S08). Origin propagation (task_alloc, task_newtask, task_free), the guard, the mapping
// refusals and the kill iterator are added by their own bones; each effect bone refines the fields
// of its family.
//
// The section name of each program is the attach point: "KIND/TARGET", read by the loader. A
// program whose target the kernel lacks makes the load refuse, naming the program.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define EV_MAGIC 0x50505345u // "ESPP"
#define MAXRUN 1024          // run slots 1..1023; 0 is "no run"

// Record kinds: one per program, in the order of the programs below.
enum {
	K_VFS_WRITE = 1, K_VFS_WRITEV, K_DO_SPLICE, K_SPLICE_DIRECT, K_COPY_FILE_RANGE, K_DO_TRUNCATE,
	K_VFS_FALLOCATE, K_FSYNC_ENTRY, K_FSYNC, K_FDATASYNC_ENTRY, K_FDATASYNC,
	K_VFS_UNLINK = 20, K_VFS_RENAME, K_VFS_LINK, K_VFS_SYMLINK, K_VFS_MKNOD, K_VFS_MKDIR, K_VFS_SETXATTR,
	K_VFS_REMOVEXATTR, K_NOTIFY_CHANGE,
	K_VFS_READ = 40, K_VFS_READV,
	K_BPRM_EXECVE = 50, K_SCHED_EXEC,
	K_UDP_ENTRY = 60, K_UDP, K_UNIX_MAY_SEND, K_UNIX_DGRAM, K_TCP, K_UNIX_STREAM,
	K_CGROUP_ATTACH = 70,
};

struct ev {
	u32 magic;
	u16 kind;
	u16 size;
	u64 epoch;
	u64 run;
	u64 seq;
	u64 ts; // bpf_ktime_get_ns (CLOCK_MONOTONIC)
	u64 birth, pbirth, pidfs;
	u64 dev, ino;
	s64 ret;
	u64 a1, a2, a3;
	u64 cgid;
	u32 pid, tgid, flags, pad;
	char comm[16];
};

// Per-run counters outside the ring (S08): index = run.
struct rcnt {
	u64 seq;
	u64 live;
	u64 loss_reserve;
	u64 loss_insert;
	u64 stage2_missed;
	u64 pad[3];
};

// Origin in task storage (S06): set at enrollment and propagated by the origin bone.
struct origin {
	u64 run, birth, parent_birth, pidfs;
	u32 flags, pad;
};

// cfg (array, u64): [C_EPOCH] the load's epoch, written by the loader before any program attaches.
enum { C_EPOCH, C_N = 8 };
// gc (array, u64): counters no run owns.
enum { G_RESERVE_NORUN, G_N = 8 };

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct origin);
} origin SEC(".maps");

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

// The destination in the headers of the datagram a thread is sending (fentry/ip_send_skb), for the
// udp_sendmsg exit that follows (S05).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} wire SEC(".maps");

// The peer socket's inode seen by unix_may_send, for the unix_dgram_sendmsg exit that follows (S07).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} unix_peer SEC(".maps");

// The file an fsync or fdatasync names, read from the descriptor table at entry (S07).
struct fsync_obj {
	u64 dev, ino;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct fsync_obj);
} fsync_file SEC(".maps");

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

static __always_inline struct origin *origin_of(struct task_struct *t)
{
	struct origin *o = bpf_task_storage_get(&origin, t, 0, 0);
	return o && o->run ? o : NULL;
}

static __always_inline struct origin *cur_origin(void)
{
	return origin_of(bpf_get_current_task_btf());
}

// The run's next sequence number is taken before the reservation, so a failed reservation leaves
// a hole and is counted (S08).
static __always_inline struct ev *reserve(u32 kind, struct origin *o, struct task_struct *t)
{
	struct rcnt *c = runc(o->run);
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
	e->run = c ? o->run : 0;
	e->seq = seq;
	e->ts = bpf_ktime_get_ns();
	e->birth = o->birth;
	e->pbirth = o->parent_birth;
	e->pidfs = o->pidfs;
	e->flags = o->flags;
	e->pid = BPF_CORE_READ(t, pid);
	e->tgid = BPF_CORE_READ(t, tgid);
	e->cgid = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
	return e;
}

static __always_inline void set_inode(struct ev *e, struct inode *i)
{
	if (!i)
		return;
	e->dev = BPF_CORE_READ(i, i_sb, s_dev);
	e->ino = BPF_CORE_READ(i, i_ino);
}

static __always_inline struct inode *finode(struct file *f)
{
	return f ? BPF_CORE_READ(f, f_inode) : NULL;
}

static __always_inline u64 inode_id(struct inode *i)
{
	return i ? BPF_CORE_READ(i, i_ino) : 0;
}

// One record for the current task, if it has an origin.
static __always_inline void emit(u32 kind, s64 ret, u64 a1, u64 a2, u64 a3, struct inode *i)
{
	struct origin *o = cur_origin();
	if (!o)
		return;
	struct ev *e = reserve(kind, o, bpf_get_current_task_btf());
	if (!e)
		return;
	e->ret = ret;
	e->a1 = a1;
	e->a2 = a2;
	e->a3 = a3;
	set_inode(e, i);
	bpf_ringbuf_submit(e, 0);
}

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

static __always_inline u64 sock_peer4(struct sock *sk)
{
	return ((u64)bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr)) << 16) |
	       bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
}

static __always_inline struct inode *socket_inode(struct socket *sock)
{
	// struct socket_alloc { struct socket socket; struct inode vfs_inode; }: SOCK_INODE()
	return (struct inode *)((void *)sock + bpf_core_field_offset(struct socket_alloc, vfs_inode));
}

static __always_inline struct file *fd_file(unsigned int fd)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	struct file *f = NULL;
	if (!fdt || fd >= BPF_CORE_READ(fdt, max_fds))
		return NULL;
	struct file **arr = BPF_CORE_READ(fdt, fd);
	bpf_probe_read_kernel(&f, sizeof(f), &arr[fd]);
	return f;
}

// ---- file content (14.17: written, durable after fsync) ----

// a2: the descriptor's flags, for O_SYNC and O_DSYNC.
SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	emit(K_VFS_WRITE, ret, count, file ? BPF_CORE_READ(file, f_flags) : 0, 0, finode(file));
	return 0;
}

SEC("fexit/vfs_writev")
int BPF_PROG(x_vfs_writev, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	emit(K_VFS_WRITEV, ret, vlen, file ? BPF_CORE_READ(file, f_flags) : 0, flags, finode(file));
	return 0;
}

// Splice and copy: the object is the destination; a3 is the source's inode (the read side).
SEC("fexit/do_splice")
int BPF_PROG(x_do_splice, struct file *in, loff_t *off_in, struct file *out, loff_t *off_out, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit(K_DO_SPLICE, ret, len, flags, inode_id(finode(in)), finode(out));
	return 0;
}

SEC("fexit/do_splice_direct")
int BPF_PROG(x_do_splice_direct, struct file *in, loff_t *ppos, struct file *out, loff_t *opos, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit(K_SPLICE_DIRECT, ret, len, flags, inode_id(finode(in)), finode(out));
	return 0;
}

SEC("fexit/vfs_copy_file_range")
int BPF_PROG(x_vfs_copy_file_range, struct file *in, loff_t pin, struct file *out, loff_t pout, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit(K_COPY_FILE_RANGE, ret, len, flags, inode_id(finode(in)), finode(out));
	return 0;
}

SEC("fexit/do_truncate")
int BPF_PROG(x_do_truncate, struct mnt_idmap *idmap, struct dentry *dentry, loff_t length,
	     unsigned int time_attrs, struct file *filp, int ret)
{
	emit(K_DO_TRUNCATE, ret, length, filp ? 1 : 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_fallocate")
int BPF_PROG(x_vfs_fallocate, struct file *file, int mode, loff_t offset, loff_t len, int ret)
{
	emit(K_VFS_FALLOCATE, ret, len, mode, offset, finode(file));
	return 0;
}

// fsync(2) reaches neither vfs_fsync nor vfs_fsync_range as a function on 7.3.6 (S07): the syscall
// wrappers, with the file read from the descriptor table at entry.
static __always_inline void fsync_entry(u32 kind, struct pt_regs *regs)
{
	if (!cur_origin())
		return;
	u64 key = bpf_get_current_pid_tgid();
	struct inode *i = finode(fd_file(BPF_CORE_READ(regs, di)));
	struct fsync_obj v = {};
	if (i) {
		v.dev = BPF_CORE_READ(i, i_sb, s_dev);
		v.ino = BPF_CORE_READ(i, i_ino);
	}
	bpf_map_update_elem(&fsync_file, &key, &v, BPF_ANY);
	emit(kind, 0, BPF_CORE_READ(regs, di), v.dev, v.ino, NULL);
}

static __always_inline void fsync_exit(u32 kind, struct pt_regs *regs, long ret)
{
	u64 key = bpf_get_current_pid_tgid();
	struct fsync_obj *v = bpf_map_lookup_elem(&fsync_file, &key);
	struct fsync_obj o = {};
	if (v) {
		o = *v;
		bpf_map_delete_elem(&fsync_file, &key);
	}
	emit(kind, ret, BPF_CORE_READ(regs, di), o.dev, o.ino, NULL);
}

SEC("fentry/__x64_sys_fsync")
int BPF_PROG(n_sys_fsync, struct pt_regs *regs)
{
	fsync_entry(K_FSYNC_ENTRY, regs);
	return 0;
}

SEC("fexit/__x64_sys_fsync")
int BPF_PROG(x_sys_fsync, struct pt_regs *regs, long ret)
{
	fsync_exit(K_FSYNC, regs, ret);
	return 0;
}

SEC("fentry/__x64_sys_fdatasync")
int BPF_PROG(n_sys_fdatasync, struct pt_regs *regs)
{
	fsync_entry(K_FDATASYNC_ENTRY, regs);
	return 0;
}

SEC("fexit/__x64_sys_fdatasync")
int BPF_PROG(x_sys_fdatasync, struct pt_regs *regs, long ret)
{
	fsync_exit(K_FDATASYNC, regs, ret);
	return 0;
}

// ---- file metadata ----

SEC("fexit/vfs_unlink")
int BPF_PROG(x_vfs_unlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     void *delegated, int ret)
{
	emit(K_VFS_UNLINK, ret, inode_id(dir), 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_rename")
int BPF_PROG(x_vfs_rename, struct renamedata *rd, int ret)
{
	emit(K_VFS_RENAME, ret, BPF_CORE_READ(rd, flags), 0, 0, BPF_CORE_READ(rd, old_dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_link")
int BPF_PROG(x_vfs_link, struct dentry *old_dentry, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *new_dentry, void *delegated, int ret)
{
	emit(K_VFS_LINK, ret, inode_id(dir), 0, 0, BPF_CORE_READ(old_dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_symlink")
int BPF_PROG(x_vfs_symlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     const char *oldname, void *delegated, int ret)
{
	emit(K_VFS_SYMLINK, ret, 0, 0, 0, dir);
	return 0;
}

SEC("fexit/vfs_mknod")
int BPF_PROG(x_vfs_mknod, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     dev_t dev, void *delegated, int ret)
{
	emit(K_VFS_MKNOD, ret, mode, dev, 0, dir);
	return 0;
}

// vfs_mkdir returns a dentry or an error pointer.
SEC("fexit/vfs_mkdir")
int BPF_PROG(x_vfs_mkdir, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     void *delegated, struct dentry *ret)
{
	long r = (long)ret;
	emit(K_VFS_MKDIR, r < 0 && r > -4096 ? r : 0, mode, 0, 0, dir);
	return 0;
}

SEC("fexit/vfs_setxattr")
int BPF_PROG(x_vfs_setxattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
	     const void *value, size_t size, int flags, int ret)
{
	emit(K_VFS_SETXATTR, ret, size, flags, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_removexattr")
int BPF_PROG(x_vfs_removexattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name, int ret)
{
	emit(K_VFS_REMOVEXATTR, ret, 0, 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/notify_change")
int BPF_PROG(x_notify_change, struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr,
	     void *delegated, int ret)
{
	emit(K_NOTIFY_CHANGE, ret, BPF_CORE_READ(attr, ia_valid), BPF_CORE_READ(attr, ia_mode), 0,
	     BPF_CORE_READ(dentry, d_inode));
	return 0;
}

// ---- reads (sendfile and copy_file_range sources are the a3 of the splice and copy records) ----

SEC("fexit/vfs_read")
int BPF_PROG(x_vfs_read, struct file *file, char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	emit(K_VFS_READ, ret, count, 0, 0, finode(file));
	return 0;
}

SEC("fexit/vfs_readv")
int BPF_PROG(x_vfs_readv, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	emit(K_VFS_READV, ret, vlen, flags, 0, finode(file));
	return 0;
}

// ---- exec ----

SEC("fexit/bprm_execve")
int BPF_PROG(x_bprm_execve, struct linux_binprm *bprm, int ret)
{
	emit(K_BPRM_EXECVE, ret, 0, 0, 0, NULL);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(sched_process_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	emit(K_SCHED_EXEC, 0, old_pid, 0, 0, finode(BPF_CORE_READ(bprm, file)));
	return 0;
}

// ---- datagrams and streams ----

// A destination stashed outside a udp_sendmsg call must not be read as the destination of the next
// call (S05). a1: the socket's corked state, a2: its GSO segment size, which 14.17 makes incomplete.
SEC("fentry/udp_sendmsg")
int BPF_PROG(n_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
	u64 k = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&wire, &k);
	struct udp_sock *up = (struct udp_sock *)sk;
	emit(K_UDP_ENTRY, 0, BPF_CORE_READ(up, pending), BPF_CORE_READ(up, gso_size), len, NULL);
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

// a1: the call's own destination, a2: the socket's peer at exit, a3: the destination in the
// datagram's headers (fentry/ip_send_skb); dev: the length asked for.
SEC("fexit/udp_sendmsg")
int BPF_PROG(x_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	u64 k = bpf_get_current_pid_tgid();
	u64 *w = bpf_map_lookup_elem(&wire, &k);
	u64 wd = w ? *w : 0;
	if (w)
		bpf_map_delete_elem(&wire, &k);
	emit(K_UDP, ret, inet_dest(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen)), sock_peer4(sk),
	     wd, NULL);
	return 0;
}

// An LSM program gets the verdict of the BPF LSM programs before it as its last argument, `ret`,
// and its own return value replaces it. Every LSM program here only observes, so every path
// returns `ret` unchanged: returning 0 would overturn an earlier BPF denial, for every task
// (cr-1bvl5w). The unit test `every_lsm_program_returns_the_verdict_it_was_given` in
// src/observer/load.rs holds each lsm/ program of this file to that.
SEC("lsm/unix_may_send")
int BPF_PROG(unix_may_send, struct socket *sock, struct socket *other, int ret)
{
	if (!cur_origin())
		return ret;
	struct inode *peer = socket_inode(other);
	u64 key = bpf_get_current_pid_tgid(), pino = inode_id(peer);
	bpf_map_update_elem(&unix_peer, &key, &pino, BPF_ANY);
	emit(K_UNIX_MAY_SEND, ret, BPF_CORE_READ(sock, type), pino, 0, peer);
	return ret;
}

SEC("fexit/unix_dgram_sendmsg")
int BPF_PROG(x_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	u64 key = bpf_get_current_pid_tgid(), *pino = bpf_map_lookup_elem(&unix_peer, &key);
	u64 p = pino ? *pino : 0;
	if (pino)
		bpf_map_delete_elem(&unix_peer, &key);
	emit(K_UNIX_DGRAM, ret, len, p, 0, socket_inode(sock));
	return 0;
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(x_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size, int ret)
{
	emit(K_TCP, ret, size, sock_peer4(sk), BPF_CORE_READ(sk, __sk_common.skc_family), NULL);
	return 0;
}

SEC("fexit/unix_stream_sendmsg")
int BPF_PROG(x_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	emit(K_UNIX_STREAM, ret, len, 0, 0, socket_inode(sock));
	return 0;
}

// ---- cgroup departure (raised only after a migration succeeded) ----

SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(cgroup_attach_task, struct cgroup *dst, const char *path, struct task_struct *task,
	     bool threadgroup)
{
	struct origin *o = origin_of(task);
	if (!o)
		return 0;
	struct ev *e = reserve(K_CGROUP_ATTACH, o, task);
	if (!e)
		return 0;
	e->a1 = BPF_CORE_READ(dst, kn, id);
	e->a2 = threadgroup;
	e->a3 = bpf_get_current_pid_tgid() >> 32;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
