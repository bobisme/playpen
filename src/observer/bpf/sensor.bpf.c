// SPDX-License-Identifier: GPL-2.0-only
// The observer's BPF sensor (docs/sandbox-plan.md 14.17, bn-n9dq). build.rs compiles it with clang
// (CO-RE against the pinned vmlinux.h) and the binary embeds the object; src/observer/load.rs loads
// it with aya, attaches every program and pins the maps and links.
//
// The programs are the completion hooks the claims of 14.17 rely on, as S05 and S07 attached them on
// 7.3.6, and the origin propagation of S06 (14.13, bn-6awx). A program emits one record for a task
// that has an origin in task storage (`origin`), with the run's next sequence number taken before the
// ring reservation (S08). The guard, the mapping refusals and the kill iterator are added by their own
// bones; each effect bone refines the fields of its family.
//
// Origin (S06). The service enrolls a run's root by writing its origin into task storage through a
// pidfd (src/observer/origin.rs). `lsm/task_alloc` copies the creator's origin into the child's task
// storage and adds the child to the live-lineage map, or refuses the task with -ENOMEM when either
// cannot be had: a run task without origin is never created. `tp_btf/task_newtask` is the second stage:
// the child's pidfs inode, PID namespace and own initial cgroup, and the mark that it ran. It is a
// tracing program, so the kernel can skip it (a recursion miss, read by the loader as loss);
// `lsm/task_free`, which is not guarded that way, reports each task without the mark, by the pidfs inode
// `tp_btf/sched_process_exit` stored for it.
//
// The section name of each program is the attach point: "KIND/TARGET", read by the loader. A
// program whose target the kernel lacks makes the load refuse, naming the program.
//
// build/sensor.rs also compiles this file with SENSOR_TEST into test-only objects that only the guest
// tests embed: a live-lineage map of 64 entries and a `tcfg` map that fails the storage or skips the
// second stage for the tasks one thread group creates; with SENSOR_PLANT_SKIP_THREADS as well, a
// sensor that gives threads no origin, which the attribution check must catch. The collector's loss
// tests (bn-iei2) add three more: a 4 KiB ring (RB_BYTES), a lineage map of 16 entries
// (LINEAGE_ENTRIES), and a second stage slowed by an empty bpf_loop for run tasks
// (SENSOR_SLOW_STAGE2), which the kernel's recursion guard then skips. The released object is built
// without any of these: it has the 16 MiB ring, the full lineage map and no `tcfg` (unit tests in
// load.rs check).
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
	K_TASK_NEW = 80, K_TASK_REFUSED, K_TASK_UNSTAGED,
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
	u64 refuse_storage;
	u64 pad[2];
};

// Origin in task storage (S06), set by enrollment for a run's root and by task_alloc for every task
// it creates. birth: a number the sensor gives each task it propagates to, counting from 1 in a load;
// a root's is ROOT_BIRTH | its pidfs inode, given at enrollment. parent_birth: the creator's birth.
// pidfs: the task's pidfs inode, from the second stage (or enrollment, for a root); 0 until then.
struct origin {
	u64 run, birth, parent_birth, pidfs;
	u32 flags, pad;
};

#define O_ROOT 2    // enrolled by the service, not created by a run task
#define O_STAGE2 4  // the second stage ran for this task
#define O_COUNTED 8 // counted in its run's live count (and, unless a root, in the lineage map)

#define ENOMEM 12
#define TASK_NEW 0x00000800 // include/linux/sched.h: created, never woken

// Live lineage (S06): one entry per live task the sensor propagated an origin to, keyed by birth.
// An ordinary hash, preallocated at load and never evicting: a full map refuses the next task. Its
// size is the supported live lineage of the host, every run together: 65,536 tasks, 96 bytes an entry
// (6,292,704 bytes measured in S06). Roots are not in it.
#if defined(LINEAGE_ENTRIES) && !defined(SENSOR_TEST)
#error "LINEAGE_ENTRIES is for test builds"
#endif
#if defined(SENSOR_SLOW_STAGE2) && !defined(SENSOR_TEST)
#error "SENSOR_SLOW_STAGE2 is for test builds"
#endif
#ifndef LINEAGE_ENTRIES
#ifdef SENSOR_TEST
#define LINEAGE_ENTRIES 64
#else
#define LINEAGE_ENTRIES 65536
#endif
#endif
struct lineage_entry {
	u64 run, parent_birth, pidfs;
};

// cfg (array, u64): [C_EPOCH] the load's epoch, written by the loader before any program attaches.
enum { C_EPOCH, C_N = 8 };
// gc (array, u64): counters no run owns. G_BIRTHS: the last birth given. G_LINEAGE_KEPT: lineage
// entries task_free failed to remove (the map's capacity shrinks by each).
enum { G_RESERVE_NORUN, G_BIRTHS, G_LINEAGE_KEPT, G_N = 8 };

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct origin);
} origin SEC(".maps");

// Run slots claimed by enrollment (src/observer/origin.rs): run -> the root's pidfs inode. Only
// userspace uses it: an insert with BPF_NOEXIST is the atomic claim of a slot, shared by every
// holder of the map, and only the claim's holder sets the run's live count or gives the claim back.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, u64);
} runs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LINEAGE_ENTRIES);
	__type(key, u64);
	__type(value, struct lineage_entry);
} lineage SEC(".maps");

#ifdef SENSOR_TEST
// tcfg (array, u64), test builds only: [T_FAIL_STORAGE] a thread group ID whose new tasks get no task
// storage; [T_SKIP_STAGE2] one whose new tasks skip the second stage; [T_SLOW_FREE] one whose
// task_free spins between removing the lineage entry and the rest, to widen that window.
enum { T_FAIL_STORAGE, T_SKIP_STAGE2, T_SLOW_FREE, T_N = 4 };
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, T_N);
	__type(key, u32);
	__type(value, u64);
} tcfg SEC(".maps");

static __always_inline int test_current_is(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&tcfg, &k);
	return v && *v && *v == bpf_get_current_pid_tgid() >> 32;
}

static long test_spin(u32 i, void *ctx)
{
	return 0;
}

static __always_inline void test_slow_free(struct task_struct *t)
{
	u32 k = T_SLOW_FREE;
	u64 *v = bpf_map_lookup_elem(&tcfg, &k);
	if (v && *v && *v == (u64)BPF_CORE_READ(t, tgid))
		bpf_loop(1 << 22, test_spin, NULL, 0);
}
#endif

// The ring: 16 MiB. Test builds may name a smaller one (RB_BYTES, with SENSOR_TEST only).
#if defined(RB_BYTES) && !defined(SENSOR_TEST)
#error "RB_BYTES is for test builds"
#endif
#ifndef RB_BYTES
#define RB_BYTES (1 << 24)
#endif
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RB_BYTES);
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

// An LSM program on a hook that returns int gets the verdict of the BPF LSM programs before it as its
// last argument, `ret`, and its own return value replaces it. Every such program here returns `ret`
// unchanged on every path, except task_alloc's refusals, which return `ret ? ret : -ENOMEM`:
// returning 0 would overturn an earlier BPF denial, for every task (cr-1bvl5w). A program on a void
// hook (task_free) has no verdict to keep and returns 0, which the kernel ignores. The unit test
// `every_lsm_program_returns_the_verdict_it_was_given` in src/observer/load.rs holds each lsm/
// program of this file to that.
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

// ---- origin (S06, S08) ----

// The PID namespace ID (NS_GET_ID) of a namespace: `ns_id` is in an anonymous member of ns_common,
// which vmlinux.h cannot name without -fms-extensions; CO-RE finds the field by its name.
struct ns_common___pp {
	struct {
		u64 ns_id;
	};
} __attribute__((preserve_access_index));
struct pid_namespace___pp {
	struct ns_common___pp ns;
} __attribute__((preserve_access_index));

static __always_inline u64 pidfs_of(struct task_struct *t)
{
	struct pid *p = BPF_CORE_READ(t, thread_pid);
	return p ? BPF_CORE_READ(p, ino) : 0;
}

// A refused task: a record of the creator (its origin and identity), a1 the reason (1: no task
// storage, 2: no lineage entry), a2 the clone flags, ret -ENOMEM.
static __always_inline void refused(struct origin *po, struct task_struct *cur, u64 why, u64 clone_flags)
{
	struct ev *e = reserve(K_TASK_REFUSED, po, cur);
	if (!e)
		return;
	e->pidfs = pidfs_of(cur);
	e->ret = -ENOMEM;
	e->a1 = why;
	e->a2 = clone_flags;
	bpf_ringbuf_submit(e, 0);
}

// The creator's origin passes to every task it creates: processes, threads, io_uring workers. The
// verdict of the BPF programs before this one is kept: a task they refuse gets no origin, and every
// return keeps a nonzero `ret`. This program refuses with -ENOMEM only when the child's storage or
// its lineage entry cannot be had (S06).
SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	if (ret)
		return ret;
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *po = origin_of(cur);
	if (!po)
		return ret;
#ifdef SENSOR_PLANT_SKIP_THREADS
	if (clone_flags & 0x00010000 /* CLONE_THREAD */)
		return ret;
#endif
	u64 run = po->run, pbirth = po->birth;
	struct rcnt *c = runc(run);
	struct origin *co = NULL;
#ifdef SENSOR_TEST
	if (!test_current_is(T_FAIL_STORAGE))
#endif
		co = bpf_task_storage_get(&origin, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!co) {
		if (c)
			__sync_fetch_and_add(&c->refuse_storage, 1);
		refused(po, cur, 1, clone_flags);
		return ret ? ret : -ENOMEM;
	}
	u32 bk = G_BIRTHS;
	u64 *births = bpf_map_lookup_elem(&gc, &bk);
	u64 birth = births ? __sync_fetch_and_add(births, 1) + 1 : 0;
	struct lineage_entry l = {.run = run, .parent_birth = pbirth};
	if (!birth || bpf_map_update_elem(&lineage, &birth, &l, BPF_NOEXIST)) {
		bpf_task_storage_delete(&origin, task);
		if (c)
			__sync_fetch_and_add(&c->loss_insert, 1);
		refused(po, cur, 2, clone_flags);
		return ret ? ret : -ENOMEM;
	}
	co->run = run;
	co->birth = birth;
	co->parent_birth = pbirth;
	co->pidfs = 0;
	co->flags = O_COUNTED;
	if (c)
		__sync_fetch_and_add(&c->live, 1);
	return ret;
}

// The second stage, once the child has its PID: its pidfs inode goes into its origin and lineage
// entry, and a record names it. The record's pid, tgid, pidfs and cgid are the child's (cgid: its own
// initial cgroup, which task_alloc cannot read, 14.13); a1 the clone flags, a2 the creator's pidfs
// inode, a3 the ID of the child's PID namespace (NS_GET_ID), dev its PID in that namespace, ino the
// namespace's level.
SEC("tp_btf/task_newtask")
int BPF_PROG(task_newtask, struct task_struct *task, u64 clone_flags)
{
	struct origin *o = origin_of(task);
	if (!o)
		return 0;
#ifdef SENSOR_TEST
	if (test_current_is(T_SKIP_STAGE2))
		return 0;
#ifdef SENSOR_SLOW_STAGE2
	// A slow second stage for run tasks: a task that forks on this CPU while it runs finds the
	// program active, and the kernel skips it (a recursion miss).
	bpf_loop(SENSOR_SLOW_STAGE2, test_spin, NULL, 0);
#endif
#endif
	struct pid *p = BPF_CORE_READ(task, thread_pid);
	o->pidfs = p ? BPF_CORE_READ(p, ino) : 0;
	o->flags |= O_STAGE2;
	struct lineage_entry *l = bpf_map_lookup_elem(&lineage, &o->birth);
	if (l)
		l->pidfs = o->pidfs;
	struct ev *e = reserve(K_TASK_NEW, o, task);
	if (!e)
		return 0;
	e->a1 = clone_flags;
	e->a2 = pidfs_of(bpf_get_current_task_btf());
	if (p) {
		unsigned int level = BPF_CORE_READ(p, level);
		struct upid up = {};
		bpf_probe_read_kernel(&up, sizeof(up), &p->numbers[level & 31]);
		e->dev = (u32)up.nr;
		e->ino = level;
		if (up.ns)
			e->a3 = BPF_CORE_READ((struct pid_namespace___pp *)up.ns, ns.ns_id);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// A task without the second stage's mark still has its PID when it exits: its pidfs inode goes into
// its origin here, for task_free's incident. By task_free the kernel has detached the PID
// (release_task clears task->thread_pid; measured on 7.3.6, bn-6awx). This is a tracing program too,
// so it can be skipped as well; each skip is a recursion miss, which is loss already.
SEC("tp_btf/sched_process_exit")
int BPF_PROG(sched_process_exit, struct task_struct *task)
{
	struct origin *o = origin_of(task);
	if (o && !(o->flags & O_STAGE2) && !o->pidfs)
		o->pidfs = pidfs_of(task);
	return 0;
}

// A void hook: the kernel ignores the return value, and there is no verdict to keep. Removes the
// task's lineage entry and counts its run's live tasks down, as its last write: a collector that
// reads a live count of 0 then finds every count and record of the run's tasks (the closure fence of
// S08), the incident below included. A task that ran without its second stage
// is reported: the run, birth and parent birth, and in pidfs its pidfs inode, read from
// task->thread_pid if the kernel still has it, else the one sched_process_exit stored (0 when that
// was skipped too). A task still TASK_NEW never ran: its creation failed after task_alloc (a pids
// limit, a fatal signal), and it is not reported.
SEC("lsm/task_free")
int BPF_PROG(task_free, struct task_struct *task)
{
	struct origin *o = origin_of(task);
	if (!o)
		return 0;
	struct rcnt *c = runc(o->run);
	u32 counted = o->flags & O_COUNTED;
	if (counted) {
		o->flags &= ~O_COUNTED;
		if (!(o->flags & O_ROOT) && bpf_map_delete_elem(&lineage, &o->birth))
			bump(&gc, G_LINEAGE_KEPT);
	}
#ifdef SENSOR_TEST
	test_slow_free(task);
#endif
	if (!(o->flags & (O_STAGE2 | O_ROOT)) && BPF_CORE_READ(task, __state) != TASK_NEW) {
		if (c)
			__sync_fetch_and_add(&c->stage2_missed, 1);
		struct ev *e = reserve(K_TASK_UNSTAGED, o, task);
		if (e) {
			u64 pidfs = pidfs_of(task);
			e->pidfs = pidfs ? pidfs : o->pidfs;
			e->cgid = 0; // the task's cgroups are released before task_free
			bpf_ringbuf_submit(e, 0);
		}
	}
	if (counted && c)
		__sync_fetch_and_add(&c->live, -1);
	return 0;
}
