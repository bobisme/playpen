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
// (SENSOR_SLOW_STAGE2), which the kernel's recursion guard then skips. The effect tests (bn-2ffy) add
// three planted sensors: one that names a copy's destination as its source (SENSOR_PLANT_DEST_ONLY),
// one whose read records lack the inode number (SENSOR_PLANT_ZERO_READ_INODE), and one whose exec
// records name only the final file (SENSOR_PLANT_FINAL_ONLY). The peer tests (bn-14b9) add two: one
// that binds a stream send to the last connection its thread made instead of its socket's
// (SENSOR_PLANT_THREAD_CONNECT), and one that writes no K_FIFO record (SENSOR_PLANT_NO_FIFO). The UDP
// tests (bn-2f2p) add two: one that names a send's destination from its socket's peer at exit
// (SENSOR_PLANT_UDP_PEER), and one that ignores every GSO segment size (SENSOR_PLANT_NO_GSO). The
// released object is built without any of these: it has the 16 MiB ring, the full lineage map and
// no `tcfg` (unit tests in load.rs check).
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
	K_DIO_COMPLETE = 12, K_DIO_UNTRACKED, K_DIO_READ_COMPLETE, K_TEST_SYNCED = 19, // bn-28xt; 19 only in test builds
	K_VFS_UNLINK = 20, K_VFS_RENAME, K_VFS_LINK, K_VFS_SYMLINK, K_VFS_MKNOD, K_VFS_MKDIR, K_VFS_SETXATTR,
	K_VFS_REMOVEXATTR, K_NOTIFY_CHANGE, K_OVL_UPPER,
	K_VFS_READ = 40, K_VFS_READV,
	K_BPRM_EXECVE = 50, K_SCHED_EXEC,
	K_UDP_ENTRY = 60, K_UDP, K_UNIX_MAY_SEND, K_UNIX_DGRAM, K_TCP, K_UNIX_STREAM,
	K_INET_CONNECT = 66, K_UNIX_PEER, K_UNIX_NEW, K_FIFO,
	K_CGROUP_ATTACH = 70,
	K_TASK_NEW = 80, K_TASK_REFUSED, K_TASK_UNSTAGED,
	K_UDP6_ENTRY = 90, K_UDP6, // bn-2f2p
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
	u32 pid, tgid, flags, mode; // mode: the object's i_mode, 0 without an object
	char comm[16];
};

// Record flags, beside the origin's O_* flags in `flags`.
#define R_STACKED 0x10000 // made under overridden credentials: a stacked filesystem's own call
#define R_SRC_STREAM 0x20000 // a splice or copy whose source is a pipe, FIFO or socket, not a file
#define R_NAMED_FIFO 0x40000 // the object is a named FIFO: on a filesystem, not pipefs
#define R_SRC_NAMED_FIFO 0x80000 // a splice or copy whose source is a named FIFO
#define R_OFF_TASK 0x100000 // a completion that ran in a task outside the submitter's thread group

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

// The serial of the peer unix_may_send named (K_UNIX_PEER), for the unix_dgram_sendmsg exit that
// follows (S07).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} unix_peer SEC(".maps");

// The file an fsync or fdatasync names, read from the descriptor table at entry (S07), and the
// first file the call wrote back (the witness, bn-28xt): see fsync_exit.
struct fsync_obj {
	u64 file, dev, ino;
	u64 wfile, wdev, wino;
	u32 mode, witnessed;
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

// An object's identity as a record carries it.
struct obj {
	u64 dev, ino;
	u32 mode, named_fifo; // named_fifo: a FIFO on a filesystem other than pipefs
	u64 udev, uino; // an overlay inode's upper inode, when it has one
};

#define OVERLAYFS_SUPER_MAGIC 0x794c7630
#define PIPEFS_MAGIC 0x50495045

// The superblock's device as stat(2) and statx(2) give it (the kernel's new_encode_dev), so a record
// names the device the judge bound by stat: s_dev is major << 20 | minor inside the kernel, which agrees
// with the userspace encoding only for major 0 (tmpfs, pipes) and minors below 256.
static __always_inline u64 sb_dev(struct super_block *sb)
{
	u32 d = BPF_CORE_READ(sb, s_dev);
	u32 major = d >> 20, minor = d & 0xfffff;
	return (minor & 0xff) | (major << 8) | ((u64)(minor & ~0xffu) << 12);
}

// An overlay inode's upper inode: overlayfs's private struct ovl_inode holds the merged inode
// (vfs_inode) followed by the upper dentry (__upperdentry), so the upper dentry is at
// sizeof(struct inode) past the merged inode; Linux 7.3.6's overlay module BTF has vfs_inode at 32
// and __upperdentry at 592 in a struct inode of 560 bytes. Only for a superblock with overlayfs's
// magic; none before a copy-up.
static __always_inline void ovl_upper(struct inode *i, struct obj *o)
{
	if (BPF_CORE_READ(i, i_sb, s_magic) != OVERLAYFS_SUPER_MAGIC)
		return;
	struct dentry *ud = NULL;
	bpf_probe_read_kernel(&ud, sizeof(ud), (void *)i + bpf_core_type_size(struct inode));
	struct inode *ui = ud ? BPF_CORE_READ(ud, d_inode) : NULL;
	if (ui) {
		o->udev = sb_dev(BPF_CORE_READ(ui, i_sb));
		o->uino = BPF_CORE_READ(ui, i_ino);
	}
}

static __always_inline struct obj obj_of(struct inode *i)
{
	struct obj o = {};
	if (i) {
		o.dev = sb_dev(BPF_CORE_READ(i, i_sb));
		o.ino = BPF_CORE_READ(i, i_ino);
		o.mode = BPF_CORE_READ(i, i_mode);
		// An anonymous pipe's inode is on pipefs; a FIFO made with mknod
		// is on the filesystem it was made in, and a channel to whatever
		// else opens it.
		o.named_fifo = (o.mode & 0170000) == 0010000 &&
			       BPF_CORE_READ(i, i_sb, s_magic) != PIPEFS_MAGIC;
		ovl_upper(i, &o);
	}
	return o;
}

static __always_inline struct inode *finode(struct file *f)
{
	return f ? BPF_CORE_READ(f, f_inode) : NULL;
}

// The unique ID of the mount a file was reached through (statx's STATX_MNT_ID_UNIQUE): the judge binds
// a host tree by its mount, never by the host's superblock (14.17).
static __always_inline u64 mnt_of(struct file *f)
{
	struct vfsmount *v = f ? BPF_CORE_READ(f, f_path.mnt) : NULL;
	if (!v)
		return 0;
	struct mount *m = (void *)v - bpf_core_field_offset(struct mount, mnt);
	return BPF_CORE_READ(m, mnt_id_unique);
}

static __always_inline u64 inode_id(struct inode *i)
{
	return i ? BPF_CORE_READ(i, i_ino) : 0;
}

// One record for the current task, if it has an origin, naming the object `ob`. A call made while
// the task's credentials are overridden is marked R_STACKED: overlayfs does that for the calls it
// makes on its layers (the upper file's setxattr inside the merged file's, a copy-up's splice and
// link), so the evaluator counts them with the task's own call (14.12, "Overlay").
//
// A record naming an overlay inode with an upper inode is preceded by a K_OVL_UPPER record of the
// same task: the overlay inode as its object, the upper inode's device and number in a1 and a2. The
// evaluator pairs the layer's own (stacked) records on that upper inode with the task's call on
// the overlay inode by it (bn-2ffy's review).
static __always_inline void emit_obj_f(u32 kind, s64 ret, u64 a1, u64 a2, u64 a3, struct obj ob, u32 xflags)
{
	struct origin *o = cur_origin();
	if (!o)
		return;
	struct task_struct *t = bpf_get_current_task_btf();
	u32 stacked = BPF_CORE_READ(t, cred) != BPF_CORE_READ(t, real_cred) ? R_STACKED : 0;
	struct ev *e;
	if (ob.uino) {
		e = reserve(K_OVL_UPPER, o, t);
		if (e) {
			e->a1 = ob.udev;
			e->a2 = ob.uino;
			e->dev = ob.dev;
			e->ino = ob.ino;
			e->mode = ob.mode;
			e->flags |= stacked;
			bpf_ringbuf_submit(e, 0);
		}
	}
	e = reserve(kind, o, t);
	if (!e)
		return;
	e->ret = ret;
	e->a1 = a1;
	e->a2 = a2;
	e->a3 = a3;
	e->dev = ob.dev;
	e->ino = ob.ino;
	e->mode = ob.mode;
	e->flags |= stacked | xflags | (ob.named_fifo ? R_NAMED_FIFO : 0);
	bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_obj(u32 kind, s64 ret, u64 a1, u64 a2, u64 a3, struct obj ob)
{
	emit_obj_f(kind, ret, a1, a2, a3, ob, 0);
}

static __always_inline void emit(u32 kind, s64 ret, u64 a1, u64 a2, u64 a3, struct inode *i)
{
	emit_obj(kind, ret, a1, a2, a3, obj_of(i));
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

// ---- named FIFOs (bn-14b9) ----

#if defined(SENSOR_PLANT_NO_FIFO) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_FIFO is for test builds"
#endif

#define FIFO_IN 1  // bytes went into the FIFO: a write, or a splice or copy into it
#define FIFO_OUT 2 // bytes came out of it: a read, or a splice or copy from it

// A named FIFO (one on a filesystem, not pipefs) is a channel to whatever else opens it, by its inode,
// whoever opened it and however the descriptor came to the task (14.12: "a write to a FIFO is
// claimed as sent to that FIFO, by the inode vfs_write records"). One K_FIFO record for each end of
// a read, write, splice or copy that is a named FIFO, before the record of the call itself and from
// the same task: the FIFO as its object, a1 the mount it was reached through, a2 FIFO_IN or FIFO_OUT,
// ret the call's result. The evaluator judges bytes into the FIFO as a write of it and bytes out of it
// as a read of it, and a call's record whose named FIFO has no K_FIFO record before it leaves the run
// incomplete. With SENSOR_PLANT_NO_FIFO (test builds), none is written.
static __always_inline void fifo_end(struct file *f, s64 ret, u64 dir)
{
#ifndef SENSOR_PLANT_NO_FIFO
	struct inode *i = finode(f);
	if (!i)
		return;
	u32 mode = BPF_CORE_READ(i, i_mode);
	if ((mode & 0170000) != 0010000 || BPF_CORE_READ(i, i_sb, s_magic) == PIPEFS_MAGIC)
		return;
	struct origin *o = cur_origin();
	if (!o)
		return;
	struct task_struct *t = bpf_get_current_task_btf();
	struct ev *e = reserve(K_FIFO, o, t);
	if (!e)
		return;
	e->ret = ret;
	e->a1 = mnt_of(f);
	e->a2 = dir;
	e->dev = sb_dev(BPF_CORE_READ(i, i_sb));
	e->ino = BPF_CORE_READ(i, i_ino);
	e->mode = mode;
	e->flags |= R_NAMED_FIFO;
	bpf_ringbuf_submit(e, 0);
#endif
}

// ---- file content (14.17: written, durable after fsync) ----

// A device number as stat(2) gives it (new_encode_dev), from the kernel's dev_t.
static __always_inline u64 dev_enc(u32 d)
{
	u32 major = d >> 20, minor = d & 0xfffff;
	return (minor & 0xff) | (major << 8) | ((u64)(minor & ~0xffu) << 12);
}

// A written file's descriptor flags (O_SYNC, O_DSYNC, O_DIRECT) in the low 32 bits, and for a device
// node its device number (i_rdev, as stat gives it) in the high 32: the judge grants a device's
// content by its number (/dev/null), not by the filesystem the node is on (bn-28xt).
static __always_inline u64 wflags(struct file *f)
{
	if (!f)
		return 0;
	u64 v = (u32)BPF_CORE_READ(f, f_flags);
	struct inode *i = finode(f);
	u32 fmt = i ? BPF_CORE_READ(i, i_mode) & 0170000 : 0;
	if (fmt == 0020000 /* S_IFCHR */ || fmt == 0060000 /* S_IFBLK */)
		v |= dev_enc(BPF_CORE_READ(i, i_rdev)) << 32;
	return v;
}

// Content writes name their file (dev, ino, mode), the result, and in a3 the mount the file was
// reached through (bn-28xt). a1: the length asked for; a2: wflags.
SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	if (!cur_origin()) // the reads below only for a run task
		return 0;
	fifo_end(file, ret, FIFO_IN);
	emit(K_VFS_WRITE, ret, count, wflags(file), mnt_of(file), finode(file));
	return 0;
}

// a1: the vector count in the low 32 bits, the call's RWF_* flags in the high 32.
SEC("fexit/vfs_writev")
int BPF_PROG(x_vfs_writev, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	if (!cur_origin())
		return 0;
	fifo_end(file, ret, FIFO_IN);
	emit(K_VFS_WRITEV, ret, (u32)vlen | ((u64)(u32)flags << 32), wflags(file), mnt_of(file), finode(file));
	return 0;
}

// Splice and copy: the object is the destination (its mode tells a pipe or socket from a file); a1,
// a2 and a3 are the source's mount, device and inode, the file read (14.17: judged on the source),
// and R_SRC_STREAM marks a source that is a pipe, FIFO or socket, which is no file read
// (R_SRC_NAMED_FIFO as well for a named FIFO, whose K_FIFO record judges it). With
// SENSOR_PLANT_DEST_ONLY (test builds), a sensor that names the destination as the source too.
#if defined(SENSOR_PLANT_DEST_ONLY) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_DEST_ONLY is for test builds"
#endif
static __always_inline void emit_copy(u32 kind, s64 ret, struct file *in, struct file *out)
{
	fifo_end(in, ret, FIFO_OUT);
	fifo_end(out, ret, FIFO_IN);
	struct obj dst = obj_of(finode(out));
#ifdef SENSOR_PLANT_DEST_ONLY
	struct obj src = dst;
	u64 smnt = mnt_of(out);
#else
	struct obj src = obj_of(finode(in));
	u64 smnt = mnt_of(in);
#endif
	u32 fmt = src.mode & 0170000;
	u32 stream = fmt == 0010000 /* S_IFIFO */ || fmt == 0140000 /* S_IFSOCK */ ? R_SRC_STREAM : 0;
	if (src.named_fifo)
		stream |= R_SRC_NAMED_FIFO;
	emit_obj_f(kind, ret, smnt, src.dev, src.ino, dst, stream);
}

SEC("fexit/do_splice")
int BPF_PROG(x_do_splice, struct file *in, loff_t *off_in, struct file *out, loff_t *off_out, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit_copy(K_DO_SPLICE, ret, in, out);
	return 0;
}

SEC("fexit/do_splice_direct")
int BPF_PROG(x_do_splice_direct, struct file *in, loff_t *ppos, struct file *out, loff_t *opos, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit_copy(K_SPLICE_DIRECT, ret, in, out);
	return 0;
}

SEC("fexit/vfs_copy_file_range")
int BPF_PROG(x_vfs_copy_file_range, struct file *in, loff_t pin, struct file *out, loff_t pout, size_t len,
	     unsigned int flags, ssize_t ret)
{
	emit_copy(K_COPY_FILE_RANGE, ret, in, out);
	return 0;
}

SEC("fexit/do_truncate")
int BPF_PROG(x_do_truncate, struct mnt_idmap *idmap, struct dentry *dentry, loff_t length,
	     unsigned int time_attrs, struct file *filp, int ret)
{
	emit(K_DO_TRUNCATE, ret, length, filp ? 1 : 0, mnt_of(filp), BPF_CORE_READ(dentry, d_inode));
	return 0;
}

// a1: the length asked for, a2: the mode.
SEC("fexit/vfs_fallocate")
int BPF_PROG(x_vfs_fallocate, struct file *file, int mode, loff_t offset, loff_t len, int ret)
{
	emit(K_VFS_FALLOCATE, ret, len, mode, mnt_of(file), finode(file));
	return 0;
}

// fsync(2) reaches neither vfs_fsync nor vfs_fsync_range as a function on 7.3.6 (S07): the syscall
// wrappers, which have only the descriptor number. Another thread can close that descriptor and put
// another file at its number while the call runs (S07, "Not covered"), so the file is read three times
// (bn-28xt): from the descriptor table at entry; as the witness, the first file the call writes back
// (fentry/file_write_and_wait_range, which ext4, xfs, f2fs and the generic fsync call on the file
// they sync before anything else); and from the descriptor table again at exit. The exit record names
// a file (dev, ino, mode) only when all three agree; that is the only record a durability claim may
// rest on (14.12). A swap before the call took the file shows at the witness; a swap and a swap back
// can show the entry's file again at exit, but not at the witness, which is the file synced. A
// filesystem that writes nothing back for fsync (tmpfs) has no witness, and no durability to claim.
// The exit record's a1 is the descriptor, a2 what disagreed (FS_*). The entry record names no
// object: a2 and a3 are the entry read's device and inode.
#define FS_NO_ENTRY 1        // no entry read: a full map, or the entry program skipped
#define FS_NO_WITNESS 2      // the call wrote back no file
#define FS_WITNESS_DIFFERS 4 // it wrote back another file than the entry read named
#define FS_EXIT_DIFFERS 8    // the descriptor named another file at exit
#if defined(SENSOR_PLANT_FSYNC_ENTRY_ONLY) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_FSYNC_ENTRY_ONLY is for test builds"
#endif
static __always_inline void fsync_entry(u32 kind, struct pt_regs *regs)
{
	if (!cur_origin())
		return;
	u64 key = bpf_get_current_pid_tgid();
	struct file *f = fd_file(BPF_CORE_READ(regs, di));
	struct inode *i = finode(f);
	struct fsync_obj v = {.file = (u64)f};
	if (i) {
		v.dev = sb_dev(BPF_CORE_READ(i, i_sb));
		v.ino = BPF_CORE_READ(i, i_ino);
		v.mode = BPF_CORE_READ(i, i_mode);
	}
	bpf_map_update_elem(&fsync_file, &key, &v, BPF_ANY);
	emit(kind, 0, BPF_CORE_READ(regs, di), v.dev, v.ino, NULL);
#ifdef SENSOR_FSYNC_ORACLE
	// The race test's builds hold the call here, between the entry read and the call's own
	// descriptor lookup, so a swap of the descriptor lands in that window too.
	bpf_loop(1 << 16, test_spin, NULL, 0);
#endif
}

// The witness: only inside an fsync or fdatasync of a run task (an entry read is stashed for the
// thread), and only the call's first.
SEC("fentry/file_write_and_wait_range")
int BPF_PROG(n_file_write_and_wait_range, struct file *file, loff_t start, loff_t end)
{
	u64 key = bpf_get_current_pid_tgid();
	struct fsync_obj *v = bpf_map_lookup_elem(&fsync_file, &key);
	if (!v || v->witnessed)
		return 0;
	struct inode *i = finode(file);
	v->wfile = (u64)file;
	v->wdev = i ? sb_dev(BPF_CORE_READ(i, i_sb)) : 0;
	v->wino = inode_id(i);
	v->witnessed = 1;
	return 0;
}

// With SENSOR_PLANT_FSYNC_ENTRY_ONLY (test builds), the exit names the entry read's file whatever
// the witness and the exit read say, as before bn-28xt.
static __always_inline void fsync_exit(u32 kind, struct pt_regs *regs, long ret)
{
	u64 key = bpf_get_current_pid_tgid();
	struct fsync_obj *v = bpf_map_lookup_elem(&fsync_file, &key);
	struct fsync_obj s = {};
	u64 why = 0;
	if (v) {
		s = *v;
		bpf_map_delete_elem(&fsync_file, &key);
	} else {
		why |= FS_NO_ENTRY;
	}
	struct file *f = fd_file(BPF_CORE_READ(regs, di));
	struct inode *i = finode(f);
	u64 xdev = i ? sb_dev(BPF_CORE_READ(i, i_sb)) : 0, xino = inode_id(i);
	if (!s.witnessed)
		why |= FS_NO_WITNESS;
	else if (s.wfile != s.file || s.wdev != s.dev || s.wino != s.ino)
		why |= FS_WITNESS_DIFFERS;
	if ((u64)f != s.file || xdev != s.dev || xino != s.ino)
		why |= FS_EXIT_DIFFERS;
	struct obj o = {};
#ifdef SENSOR_PLANT_FSYNC_ENTRY_ONLY
	if (v) {
#else
	if (!why) {
#endif
		o.dev = s.dev;
		o.ino = s.ino;
		o.mode = s.mode;
	}
	emit_obj(kind, ret, BPF_CORE_READ(regs, di), why, 0, o);
}

// With SENSOR_FSYNC_ORACLE (test builds), the file ext4's fsync was called on, as a K_TEST_SYNCED
// record of the task: the ground truth the fsync race test checks each named file against. Those
// builds also hold each fsync after its entry read (fsync_entry).
#if defined(SENSOR_FSYNC_ORACLE) && !defined(SENSOR_TEST)
#error "SENSOR_FSYNC_ORACLE is for test builds"
#endif
#ifdef SENSOR_FSYNC_ORACLE
SEC("fentry/ext4_sync_file")
int BPF_PROG(t_ext4_sync_file, struct file *file, loff_t start, loff_t end, int datasync)
{
	emit(K_TEST_SYNCED, 0, datasync, 0, 0, finode(file));
	return 0;
}
#endif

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

// ---- asynchronous O_DIRECT completions (bn-28xt) ----

// An asynchronous O_DIRECT request (a kiocb with ki_complete: kernel AIO, io_uring) can complete
// outside the task that submitted it: in a workqueue's kworker, or in an interrupt over whatever task
// ran. S07 produced none such, and observed-native refuses both interfaces (14.17); this binds one by
// its request if one reaches the sensor anyway. A run task's request is tracked from its submission
// to iomap's direct I/O (__iomap_dio_rw, which iomap_dio_rw calls and btrfs calls itself; hooking
// both would track each request twice), keyed by its kiocb,
// with the submitter's origin, the file and the direction (iomap serves reads too). Wherever
// iomap_dio_complete then runs, it emits one record into the submitter's run: K_DIO_COMPLETE for a
// write, K_DIO_READ_COMPLETE for a read; the file, the result, a1 the submitter's thread, a2 and a3
// as for vfs_write, and R_OFF_TASK when the completing task is not of the submitter's thread group.
// A request the sensor cannot track is a K_DIO_UNTRACKED record of the submitter's run, an
// incident: its completion could not be tied to it, and the run is incomplete. That is a full
// request map at submission (result 0), or a full completion map at iomap_dio_complete's entry
// (result 1), where the request is dropped. A synchronous O_DIRECT write or read is not tracked: it
// completes before its own vfs_write, vfs_writev, vfs_read or vfs_readv returns, which records it.
// On Linux 7.3 an asynchronous read of at most one block within the file takes iomap's simple path
// (__iomap_dio_read_simple), which none of these hooks sees and older kernels lack: such a read is
// not recorded; observed-native refuses kernel AIO and io_uring, its only submitters. Test builds
// may name smaller maps (DIO_ENTRIES, DIO_DONE_ENTRIES) and hold each completion after its handoff
// (SENSOR_DIO_HOLD), with SENSOR_TEST only.
#if (defined(DIO_ENTRIES) || defined(DIO_DONE_ENTRIES) || defined(SENSOR_DIO_HOLD)) &&                 \
	!defined(SENSOR_TEST)
#error "DIO_ENTRIES, DIO_DONE_ENTRIES and SENSOR_DIO_HOLD are for test builds"
#endif
#ifndef DIO_ENTRIES
#define DIO_ENTRIES 4096
#endif
#ifndef DIO_DONE_ENTRIES
#define DIO_DONE_ENTRIES DIO_ENTRIES
#endif
#define EIOCBQUEUED 529

struct dio_req {
	struct origin o;
	u64 tgid, tid, dev, ino, mnt, wflags;
	u32 mode, read;
};

// Requests in flight: kiocb -> the request.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, DIO_ENTRIES);
	__type(key, u64);
	__type(value, struct dio_req);
} dio_req SEC(".maps");

// Requests being completed, from iomap_dio_complete's entry (the dio is freed by its exit): dio ->
// the request.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, DIO_DONE_ENTRIES);
	__type(key, u64);
	__type(value, struct dio_req);
} dio_done SEC(".maps");

static __always_inline void dio_submit(struct kiocb *iocb, struct iov_iter *iter)
{
	struct origin *o = cur_origin();
	if (!o || !iocb || !BPF_CORE_READ(iocb, ki_complete))
		return;
	struct file *f = BPF_CORE_READ(iocb, ki_filp);
	struct inode *i = finode(f);
	u64 id = bpf_get_current_pid_tgid();
	struct dio_req r = {.o = *o, .tgid = id >> 32, .tid = (u32)id, .mnt = mnt_of(f), .wflags = wflags(f)};
	// The iterator is the data's source for a write (ITER_SOURCE), its destination for a read.
	r.read = !BPF_CORE_READ(iter, data_source);
	if (i) {
		r.dev = sb_dev(BPF_CORE_READ(i, i_sb));
		r.ino = BPF_CORE_READ(i, i_ino);
		r.mode = BPF_CORE_READ(i, i_mode);
	}
	u64 k = (u64)iocb;
	if (bpf_map_update_elem(&dio_req, &k, &r, BPF_ANY))
		emit(K_DIO_UNTRACKED, 0, r.tid, r.wflags, r.mnt, i);
}

// A request that did not queue (it completed in the call, failed, or fell back to buffered I/O) is not
// in flight: a completion in the call has taken it already.
static __always_inline void dio_submitted(struct kiocb *iocb, long ret)
{
	if (ret == -EIOCBQUEUED)
		return;
	u64 k = (u64)iocb;
	bpf_map_delete_elem(&dio_req, &k);
}

SEC("fentry/__iomap_dio_rw")
int BPF_PROG(n___iomap_dio_rw, struct kiocb *iocb, struct iov_iter *iter)
{
	dio_submit(iocb, iter);
	return 0;
}

// __iomap_dio_rw returns the dio for its caller to complete, an error pointer, or NULL.
SEC("fexit/__iomap_dio_rw")
int BPF_PROG(x___iomap_dio_rw, struct kiocb *iocb, struct iov_iter *iter, const struct iomap_ops *ops,
	     const struct iomap_dio_ops *dops, unsigned int dio_flags, void *private, size_t done_before,
	     struct iomap_dio *ret)
{
	long r = (long)ret;
	if (!ret || (r < 0 && r > -4096))
		dio_submitted(iocb, ret ? r : 0);
	return 0;
}

SEC("fentry/iomap_dio_complete")
int BPF_PROG(n_iomap_dio_complete, struct iomap_dio *dio)
{
	u64 k = (u64)BPF_CORE_READ(dio, iocb);
	struct dio_req *r = bpf_map_lookup_elem(&dio_req, &k);
	if (!r)
		return 0;
	u64 d = (u64)dio;
	if (bpf_map_update_elem(&dio_done, &d, r, BPF_ANY)) {
		// The completion cannot be handed to the exit: the request is lost, and says so.
		struct dio_req q = *r;
		bpf_map_delete_elem(&dio_req, &k);
		struct ev *e = reserve(K_DIO_UNTRACKED, &q.o, bpf_get_current_task_btf());
		if (!e)
			return 0;
		e->ret = 1;
		e->a1 = q.tid;
		e->a2 = q.wflags;
		e->a3 = q.mnt;
		e->dev = q.dev;
		e->ino = q.ino;
		e->mode = q.mode;
		bpf_ringbuf_submit(e, 0);
		return 0;
	}
	bpf_map_delete_elem(&dio_req, &k);
#ifdef SENSOR_DIO_HOLD
	bpf_loop(1 << 18, test_spin, NULL, 0);
#endif
	return 0;
}

SEC("fexit/iomap_dio_complete")
int BPF_PROG(x_iomap_dio_complete, struct iomap_dio *dio, ssize_t ret)
{
	u64 d = (u64)dio;
	struct dio_req *p = bpf_map_lookup_elem(&dio_done, &d);
	if (!p)
		return 0;
	struct dio_req q = *p;
	bpf_map_delete_elem(&dio_done, &d);
	struct task_struct *t = bpf_get_current_task_btf();
	struct ev *e = reserve(q.read ? K_DIO_READ_COMPLETE : K_DIO_COMPLETE, &q.o, t);
	if (!e)
		return 0;
	e->ret = ret;
	e->a1 = q.tid;
	e->a2 = q.wflags;
	e->a3 = q.mnt;
	e->dev = q.dev;
	e->ino = q.ino;
	e->mode = q.mode;
	if ((u64)BPF_CORE_READ(t, tgid) != q.tgid)
		e->flags |= R_OFF_TASK;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---- file metadata ----

// The inode an unlink removes is gone from its dentry at exit (S07), so its identity is read at entry,
// per thread and dentry: overlayfs unlinks the upper file inside the merged file's unlink, from the
// same thread. path_unlink, which S07 read it from, is not raised for that inner call.
struct unlink_key {
	u64 tid, dentry;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct unlink_key);
	__type(value, struct obj);
} unlink_obj SEC(".maps");

SEC("fentry/vfs_unlink")
int BPF_PROG(n_vfs_unlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, void *delegated)
{
	if (!cur_origin())
		return 0;
	struct unlink_key k = {.tid = bpf_get_current_pid_tgid(), .dentry = (u64)dentry};
	struct obj v = obj_of(BPF_CORE_READ(dentry, d_inode));
	bpf_map_update_elem(&unlink_obj, &k, &v, BPF_ANY);
	return 0;
}

// Without the entry's identity (a full map, a skipped entry program) the record has none, and the
// run's coverage is incomplete.
SEC("fexit/vfs_unlink")
int BPF_PROG(x_vfs_unlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     void *delegated, int ret)
{
	struct unlink_key k = {.tid = bpf_get_current_pid_tgid(), .dentry = (u64)dentry};
	struct obj *v = bpf_map_lookup_elem(&unlink_obj, &k);
	struct obj o = {};
	if (v) {
		o = *v;
		bpf_map_delete_elem(&unlink_obj, &k);
	}
	emit_obj(K_VFS_UNLINK, ret, inode_id(dir), 0, 0, o);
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

// ---- reads (sendfile and copy_file_range sources are in the splice and copy records) ----
// a3: the file's mount.

// With SENSOR_PLANT_ZERO_READ_INODE (test builds), a read record without its inode number.
#if defined(SENSOR_PLANT_ZERO_READ_INODE) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_ZERO_READ_INODE is for test builds"
#endif
SEC("fexit/vfs_read")
int BPF_PROG(x_vfs_read, struct file *file, char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	fifo_end(file, ret, FIFO_OUT);
	struct obj o = obj_of(finode(file));
#ifdef SENSOR_PLANT_ZERO_READ_INODE
	o.ino = 0;
#endif
	emit_obj(K_VFS_READ, ret, count, 0, mnt_of(file), o);
	return 0;
}

SEC("fexit/vfs_readv")
int BPF_PROG(x_vfs_readv, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	fifo_end(file, ret, FIFO_OUT);
	emit(K_VFS_READV, ret, vlen, flags, mnt_of(file), finode(file));
	return 0;
}

// ---- exec ----

// Every file an exec opens to execute: the target (alloc_bprm), a #! script's interpreter and a
// binfmt_misc handler's (open_exec, after which exec_binprm replaces bprm->file with it, so the
// target is gone by sched_process_exec), and an ELF image's interpreter (open_exec). Each succeeded
// do_open_execat is stashed by thread, in order, and emitted at sched_process_exec, when the exec
// has succeeded; a failed exec drops the stash at bprm_execve's exit. More files than EXEC_FILES
// set `overflow`, and the exec emits a record without an object: the run is incomplete.
#define EXEC_FILES 8
struct exec_file {
	u64 dev, ino, mnt;
	u32 mode, pad;
};
struct exec_chain {
	u32 n, overflow;
	struct exec_file f[EXEC_FILES];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, struct exec_chain);
} exec_files SEC(".maps");

#if defined(SENSOR_PLANT_FINAL_ONLY) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_FINAL_ONLY is for test builds"
#endif

SEC("fexit/do_open_execat")
int BPF_PROG(x_do_open_execat, int fd, struct filename *name, int flags, struct file *ret)
{
	if (!cur_origin() || (unsigned long)ret >= (unsigned long)-4095L || !ret)
		return 0;
	u32 k = (u32)bpf_get_current_pid_tgid();
	struct exec_chain *c = bpf_map_lookup_elem(&exec_files, &k);
	if (!c) {
		struct exec_chain z = {};
		bpf_map_update_elem(&exec_files, &k, &z, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&exec_files, &k);
		if (!c)
			return 0; // no stash: the exec's record has no object
	}
	u32 n = c->n;
	if (n >= EXEC_FILES) {
		c->overflow = 1;
		return 0;
	}
	struct obj o = obj_of(finode(ret));
	struct exec_file *x = &c->f[n & (EXEC_FILES - 1)];
	x->dev = o.dev;
	x->ino = o.ino;
	x->mode = o.mode;
	x->mnt = mnt_of(ret);
	c->n = n + 1;
	return 0;
}

SEC("fexit/bprm_execve")
int BPF_PROG(x_bprm_execve, struct linux_binprm *bprm, int ret)
{
	if (ret) {
		u32 k = (u32)bpf_get_current_pid_tgid();
		bpf_map_delete_elem(&exec_files, &k);
	}
	emit(K_BPRM_EXECVE, ret, 0, 0, 0, NULL);
	return 0;
}

// One record per file the exec executed, in the order it opened them (a2 the position, a3 the
// mount); a1 the thread's id before the exec. Without the stash, or past EXEC_FILES, a record
// without an object. With SENSOR_PLANT_FINAL_ONLY (test builds), only bprm->file, as before
// bn-2ffy's review.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sched_process_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
#ifdef SENSOR_PLANT_FINAL_ONLY
	struct file *f = BPF_CORE_READ(bprm, file);
	emit(K_SCHED_EXEC, 0, old_pid, 0, mnt_of(f), finode(f));
#else
	u32 k = (u32)old_pid;
	struct exec_chain *c = bpf_map_lookup_elem(&exec_files, &k);
	if (!c) {
		emit(K_SCHED_EXEC, 0, old_pid, 0, 0, NULL);
		return 0;
	}
	u32 n = c->n;
	for (u32 i = 0; i < EXEC_FILES; i++) {
		if (i >= n)
			break;
		struct obj o = {.dev = c->f[i].dev, .ino = c->f[i].ino, .mode = c->f[i].mode};
		emit_obj(K_SCHED_EXEC, 0, old_pid, i, c->f[i].mnt, o);
	}
	if (c->overflow || n == 0)
		emit(K_SCHED_EXEC, 0, old_pid, EXEC_FILES, 0, NULL);
	bpf_map_delete_elem(&exec_files, &k);
#endif
	return 0;
}

// ---- stream and Unix peers (bn-14b9) ----

// A send names its destination through the connection of the socket it was made on, never the
// thread's last connect (14.12, the TCP and Unix stream rows): each connection a run task makes,
// accepts or pairs gets a serial, a number this load gives once (`net_serial`), kept in the socket's
// own storage (`sk_net`, freed with the socket). Its record, K_INET_CONNECT or K_UNIX_PEER, names
// the serial and the peer, and is written before the socket holds the serial, so it is in the ring
// before any send that read it. A send reads its socket's serial at entry and again at exit, and
// names it only when the two agree: a send that raced a reconnect names none. A send on a socket
// whose connection no run task made (inherited, received, or connected before the run) names none,
// and the evaluator does not establish its peer. With SENSOR_PLANT_THREAD_CONNECT (test builds), a
// send names its thread's last connection instead.
#if defined(SENSOR_PLANT_THREAD_CONNECT) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_THREAD_CONNECT is for test builds"
#endif

#define AF_UNIX_ 1
#define AF_INET_ 2
#define AF_INET6_ 10
#define SK_CLOSE 7 // TCP_CLOSE

struct sk_net {
	u64 conn; // the serial of the socket's connection; 0: none recorded
	u64 inst; // a Unix socket a run task created: its instance (K_UNIX_NEW); 0 otherwise
};
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sk_net);
} sk_net SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} net_serial SEC(".maps");

// The serial a send's thread read from its socket at entry, for the exit.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} send_conn SEC(".maps");

#ifdef SENSOR_PLANT_THREAD_CONNECT
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} last_conn SEC(".maps");
#endif

static __always_inline u64 next_serial(void)
{
	u32 k = 0;
	u64 *v = bpf_map_lookup_elem(&net_serial, &k);
	return v ? __sync_fetch_and_add(v, 1) + 1 : 0;
}

// Gives `sk` the connection `serial`.
static __always_inline void hold_conn(struct sock *sk, u64 serial)
{
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (n)
		n->conn = serial;
#ifdef SENSOR_PLANT_THREAD_CONNECT
	u64 key = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&last_conn, &key, &serial, BPF_ANY);
#endif
}

static __always_inline void emit_net(u32 kind, s64 ret, u64 a1, u64 a2, u64 a3, u64 dev, u64 ino, u32 mode)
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
	e->dev = dev;
	e->ino = ino;
	e->mode = mode;
	bpf_ringbuf_submit(e, 0);
}

static __always_inline u64 be64(const u8 *b)
{
	u64 v = 0;
	for (int i = 0; i < 8; i++)
		v = v << 8 | b[i];
	return v;
}

// A TCP connection of `sk`, at the exit of connect (ret: its result) or accept (accepted: 1). One
// K_INET_CONNECT record: a1 the serial; a2 and a3 the peer's address as an IPv6 address, high and low
// 64 bits (an IPv4 peer as ::ffff:a.b.c.d); dev the socket's network namespace (its inode number);
// ino the address family << 16 | the peer's port, | 1 << 32 for an accepted connection. A socket that
// is closed after the call (a refused connect, a disconnect with AF_UNSPEC) has no peer: family, port
// and address 0. The peer is read from the socket after the call, so a connect that failed with
// EISCONN or EALREADY names the connection the socket still has.
static __always_inline void inet_conn(struct sock *sk, s64 ret, u64 accepted)
{
	if (!sk || !cur_origin())
		return;
	u64 serial = next_serial();
	u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	u8 state = BPF_CORE_READ(sk, __sk_common.skc_state);
	u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	u64 hi = 0, lo = 0;
	if (state == SK_CLOSE || !port || (family != AF_INET_ && family != AF_INET6_)) {
		family = 0;
		port = 0;
	} else if (family == AF_INET_) {
		lo = 0xffff00000000ull | bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
	} else {
		u8 b[16] = {};
		bpf_probe_read_kernel(b, sizeof(b), &sk->__sk_common.skc_v6_daddr);
		hi = be64(b);
		lo = be64(b + 8);
	}
	u64 netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	emit_net(K_INET_CONNECT, ret, serial, hi, lo, netns, accepted << 32 | (u64)family << 16 | port, 0);
	hold_conn(sk, serial);
}

SEC("fexit/inet_stream_connect")
int BPF_PROG(x_inet_stream_connect, struct socket *sock, struct sockaddr_unsized *uaddr, int addr_len, int flags,
	     int ret)
{
	inet_conn(sock->sk, ret, 0);
	return 0;
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(x_inet_csk_accept, struct sock *sk, struct proto_accept_arg *arg, struct sock *ret)
{
	inet_conn(ret, 0, 1);
	return 0;
}

// The peer of a Unix connection or datagram: one K_UNIX_PEER record, a1 its serial, a2 the peer
// socket as its superblock's device << 32 | its inode number (sockfs numbers its inodes in 32 bits), ret
// the peer's instance (0: no run task created it), and the file the peer is bound at, if it is bound
// to a path, as the object (dev, ino, mode) with a3 its mount. A stream connection's peer is the
// socket connected to: the listener for a connect, the other end of a pair, the connecting socket
// for an accept. Returns the serial.
static __always_inline u64 unix_peer_rec(struct sock *peer)
{
	u64 serial = next_serial();
	u64 sid = 0, inst = 0, dev = 0, ino = 0, mnt = 0;
	u32 mode = 0;
	if (peer) {
		struct socket *ps = BPF_CORE_READ(peer, sk_socket);
		if (ps) {
			struct inode *si = socket_inode(ps);
			sid = sb_dev(BPF_CORE_READ(si, i_sb)) << 32 | (u32)BPF_CORE_READ(si, i_ino);
		}
		struct sk_net *n = bpf_sk_storage_get(&sk_net, peer, 0, 0);
		inst = n ? n->inst : 0;
		struct unix_sock *u = (struct unix_sock *)peer;
		struct dentry *d = BPF_CORE_READ(u, path.dentry);
		struct inode *pi = d ? BPF_CORE_READ(d, d_inode) : NULL;
		if (pi) {
			dev = sb_dev(BPF_CORE_READ(pi, i_sb));
			ino = BPF_CORE_READ(pi, i_ino);
			mode = BPF_CORE_READ(pi, i_mode);
			struct vfsmount *v = BPF_CORE_READ(u, path.mnt);
			if (v) {
				struct mount *m = (void *)v - bpf_core_field_offset(struct mount, mnt);
				mnt = BPF_CORE_READ(m, mnt_id_unique);
			}
		}
	}
	emit_net(K_UNIX_PEER, inst, serial, sid, mnt, dev, ino, mode);
	return serial;
}

// A Unix socket a run task created: one K_UNIX_NEW record, the socket as its object, a1 its instance,
// a number this load gives once. The evaluator holds the socket as one the run created, so a send to
// it is the run's own. Sockets the kernel makes for itself (kern) are not counted.
SEC("lsm/socket_post_create")
int BPF_PROG(socket_post_create, struct socket *sock, int family, int type, int protocol, int kern, int ret)
{
	if (ret || kern || family != AF_UNIX_ || !cur_origin())
		return ret;
	struct sock *sk = sock->sk;
	if (!sk)
		return ret;
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!n)
		return ret;
	u64 inst = next_serial();
	emit(K_UNIX_NEW, 0, inst, 0, 0, socket_inode(sock));
	n->inst = inst;
	return ret;
}

// Raised after every check of a Unix stream connect, with the peer's state locked: past it the
// connect succeeds.
SEC("lsm/unix_stream_connect")
int BPF_PROG(unix_stream_connect, struct sock *sock, struct sock *other, struct sock *newsk, int ret)
{
	if (ret || !cur_origin())
		return ret;
	hold_conn(sock, unix_peer_rec(other));
	return ret;
}

SEC("fexit/unix_socketpair")
int BPF_PROG(x_unix_socketpair, struct socket *socka, struct socket *sockb, int ret)
{
	if (ret || !cur_origin())
		return 0;
	struct sock *a = socka->sk, *b = sockb->sk;
	if (!a || !b)
		return 0;
	hold_conn(a, unix_peer_rec(b));
	hold_conn(b, unix_peer_rec(a));
	return 0;
}

SEC("fexit/unix_accept")
int BPF_PROG(x_unix_accept, struct socket *sock, struct socket *newsock, struct proto_accept_arg *arg, int ret)
{
	if (ret || !cur_origin())
		return 0;
	struct sock *nsk = newsock->sk;
	if (!nsk)
		return 0;
	struct unix_sock *u = bpf_skc_to_unix_sock(nsk);
	if (!u)
		return 0;
	hold_conn(nsk, unix_peer_rec(u->peer));
	return 0;
}

static __always_inline void send_enter(struct sock *sk)
{
	if (!sk || !cur_origin())
		return;
	u64 key = bpf_get_current_pid_tgid();
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, 0);
	u64 c = n ? n->conn : 0;
	bpf_map_update_elem(&send_conn, &key, &c, BPF_ANY);
}

// The serial a send names: its socket's at entry, if the socket still holds it at exit.
static __always_inline u64 send_exit(struct sock *sk)
{
	u64 key = bpf_get_current_pid_tgid();
	u64 *at = bpf_map_lookup_elem(&send_conn, &key);
	u64 c = at ? *at : 0;
	if (at)
		bpf_map_delete_elem(&send_conn, &key);
#ifdef SENSOR_PLANT_THREAD_CONNECT
	(void)c;
	u64 *last = bpf_map_lookup_elem(&last_conn, &key);
	return last ? *last : 0;
#else
	struct sk_net *n = sk ? bpf_sk_storage_get(&sk_net, sk, 0, 0) : NULL;
	return n && n->conn == c ? c : 0;
#endif
}

// An LSM program on a hook that returns int gets the verdict of the BPF LSM programs before it as its
// last argument, `ret`, and its own return value replaces it. Every such program here returns `ret`
// unchanged on every path, except task_alloc's refusals, which return `ret ? ret : -ENOMEM`:
// returning 0 would overturn an earlier BPF denial, for every task (cr-1bvl5w). A program on a void
// hook (task_free) has no verdict to keep and returns 0, which the kernel ignores. The unit test
// `every_lsm_program_returns_the_verdict_it_was_given` in src/observer/load.rs holds each lsm/
// program of this file to that.
//
// A Unix datagram's peer (S07): unix_may_send is raised in unix_dgram_sendmsg for the socket the
// datagram goes to, and also at a datagram connect. Each one that passed writes a K_UNIX_PEER record,
// and its serial is kept for the thread; K_UNIX_MAY_SEND's a2 is the peer socket's inode, a3 the
// serial. A send's entry drops a serial kept outside a send.
SEC("lsm/unix_may_send")
int BPF_PROG(unix_may_send, struct socket *sock, struct socket *other, int ret)
{
	if (!cur_origin())
		return ret;
	struct inode *peer = socket_inode(other);
	u64 key = bpf_get_current_pid_tgid(), serial = 0;
	if (!ret)
		serial = unix_peer_rec(other->sk);
	bpf_map_update_elem(&unix_peer, &key, &serial, BPF_ANY);
	emit(K_UNIX_MAY_SEND, ret, BPF_CORE_READ(sock, type), inode_id(peer), serial, peer);
	return ret;
}

SEC("fentry/unix_dgram_sendmsg")
int BPF_PROG(n_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
{
	u64 key = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&unix_peer, &key);
	return 0;
}

// a1 the length asked for, a2 the serial of the peer unix_may_send named in this call (0: none);
// the object is the sending socket.
SEC("fexit/unix_dgram_sendmsg")
int BPF_PROG(x_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	u64 key = bpf_get_current_pid_tgid(), *s = bpf_map_lookup_elem(&unix_peer, &key);
	u64 p = s ? *s : 0;
	if (s)
		bpf_map_delete_elem(&unix_peer, &key);
	emit(K_UNIX_DGRAM, ret, len, p, 0, socket_inode(sock));
	return 0;
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(n_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
	send_enter(sk);
	return 0;
}

// a1 the length asked for, a2 the connection's serial (0: not established), a3 the address family.
SEC("fexit/tcp_sendmsg")
int BPF_PROG(x_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size, int ret)
{
	emit(K_TCP, ret, size, send_exit(sk), BPF_CORE_READ(sk, __sk_common.skc_family), NULL);
	return 0;
}

SEC("fentry/unix_stream_sendmsg")
int BPF_PROG(n_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
{
	send_enter(sock->sk);
	return 0;
}

// a1 the length asked for, a2 the connection's serial (0: not established); the object is the
// sending socket.
SEC("fexit/unix_stream_sendmsg")
int BPF_PROG(x_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	emit(K_UNIX_STREAM, ret, len, send_exit(sock->sk), 0, socket_inode(sock));
	return 0;
}

// ---- UDP sends (S05, bn-2f2p) ----

// A UDP send names the destination in the headers of the datagram it built, read at
// fentry/ip_send_skb or fentry/ip6_send_skb in the same thread during the call, never the socket's
// peer at exit, which another thread can change by reconnecting (14.16). The per-thread state
// (`udp_tx`) is made at the outermost fentry/udp_sendmsg or fentry/udpv6_sendmsg, so a header
// seen outside a send is never read as the next send's. udpv6_sendmsg calls udp_sendmsg for a
// destination mapped from IPv4 on the same socket: that inner call adds to the outer call's state
// and its exit writes nothing; the outer exit writes the one record.
//
// The modes S05 did not qualify make the run incomplete (14.17): a send on a corked socket (data
// pending, UDP_CORK, or MSG_MORE in the call's flags; splice and sendfile to a UDP socket set
// MSG_MORE, and seccomp sees neither) is marked R_UDP_CORKED, and a send with a GSO segment size (the
// socket's UDP_SEGMENT option at entry, or a segment size on the datagram built, which a UDP_SEGMENT
// control message sets) R_UDP_GSO. A destination is established only from exactly one UDP header in
// the call with neither IPv4 options (a source route names the first hop) nor an IPv6 extension
// header (a routing header names the next segment); any other header seen marks the record
// R_UDP_HDR_UNUSABLE, with no destination, and the evaluator makes the run incomplete whatever the
// call returned, since the datagram reached IP output. An exit that finds no state of its own call
// (the map was full, or another socket's) cannot tell whether a header was built: it is marked
// R_UDP_UNTRACKED, which also makes the run incomplete. With SENSOR_PLANT_UDP_ANY_HEADER (test
// builds), a header with IPv4 options or an IPv6 extension header names its destination as any
// other. With SENSOR_PLANT_UDP_PEER (test builds), the record names
// the socket's peer at exit instead; with SENSOR_PLANT_NO_GSO, it ignores every segment size.
#if defined(SENSOR_PLANT_UDP_PEER) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_UDP_PEER is for test builds"
#endif
#if defined(SENSOR_PLANT_UDP_ANY_HEADER) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_UDP_ANY_HEADER is for test builds"
#endif
#if defined(SENSOR_PLANT_NO_GSO) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_GSO is for test builds"
#endif

#define R_UDP_CORKED 0x200000       // the send was corked: its datagram may leave later, or with others
#define R_UDP_GSO 0x400000          // the send had a GSO segment size: one call, several datagrams
#define R_UDP_HDR_UNUSABLE 0x800000 // a header in the call did not establish one destination
#define R_UDP_UNTRACKED 0x1000000   // the exit found no state of its call: headers unknown
#define MSG_MORE_ 0x8000
#define UDP_FLAGS_CORK_ 1 // bit UDP_FLAGS_CORK of udp_flags
#define IPPROTO_UDP_ 17
#define IPPROTO_ICMPV6_ 58

struct udp_tx {
	u64 sk;
	u64 hi, lo;   // the header's destination address as IPv6 (IPv4 as ::ffff:a.b.c.d)
	u32 fport;    // family << 16 | port; 0 when none
	u32 headers;  // UDP headers seen in the call
	u32 flags;    // R_UDP_*
	u16 outer_v6; // made by udpv6_sendmsg
	u16 inner;    // inside it, a udp_sendmsg on the same socket
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct udp_tx);
} udp_tx SEC(".maps");

// The send's mode at entry, as R_UDP_* flags.
static __always_inline u32 udp_mode(struct sock *sk, struct msghdr *msg)
{
	struct udp_sock *up = (struct udp_sock *)sk;
	u32 f = 0;
	if (BPF_CORE_READ(up, pending) || (BPF_CORE_READ(up, udp_flags) & UDP_FLAGS_CORK_) ||
	    (BPF_CORE_READ(msg, msg_flags) & MSG_MORE_))
		f |= R_UDP_CORKED;
#ifndef SENSOR_PLANT_NO_GSO
	if (BPF_CORE_READ(up, gso_size))
		f |= R_UDP_GSO;
#endif
	return f;
}

// One K_UDP_ENTRY or K_UDP6_ENTRY record at the outermost entry: a1 the socket's pending family
// (corked data), a2 its UDP_SEGMENT size, a3 the length asked for, flags the mode.
static __always_inline void udp_enter(u32 kind, struct sock *sk, struct msghdr *msg, size_t len, int v6)
{
	if (!cur_origin())
		return;
	u64 k = bpf_get_current_pid_tgid();
	u32 f = udp_mode(sk, msg);
	struct udp_tx *s = bpf_map_lookup_elem(&udp_tx, &k);
	if (!v6 && s && s->outer_v6 && !s->inner && s->sk == (u64)sk) {
		s->inner = 1;
		s->flags |= f;
		return;
	}
	struct udp_tx n = {.sk = (u64)sk, .flags = f, .outer_v6 = v6};
	bpf_map_update_elem(&udp_tx, &k, &n, BPF_ANY);
	struct udp_sock *up = (struct udp_sock *)sk;
	struct obj none = {};
	emit_obj_f(kind, 0, BPF_CORE_READ(up, pending), BPF_CORE_READ(up, gso_size), len, none, f);
}

// The headers of the datagram the thread's send built (v6: ip6_send_skb).
static __always_inline void udp_headers(struct sk_buff *skb, int v6)
{
	if (!cur_origin())
		return;
	u64 k = bpf_get_current_pid_tgid();
	struct udp_tx *s = bpf_map_lookup_elem(&udp_tx, &k);
	if (!s)
		return;
	unsigned char *head = BPF_CORE_READ(skb, head);
	u16 nh = BPF_CORE_READ(skb, network_header), th = BPF_CORE_READ(skb, transport_header);
	u64 hi = 0, lo = 0;
	u32 family;
	int usable;
	if (v6) {
		struct ipv6hdr ip = {};
		usable = !bpf_probe_read_kernel(&ip, sizeof(ip), head + nh);
		if (usable && ip.nexthdr == IPPROTO_ICMPV6_)
			return; // an ICMPv6 message (an error raised during the call), not the datagram
#ifdef SENSOR_PLANT_UDP_ANY_HEADER
		usable = usable && ip.version == 6;
#else
		usable = usable && ip.version == 6 && ip.nexthdr == IPPROTO_UDP_;
#endif
		hi = be64(ip.daddr.in6_u.u6_addr8);
		lo = be64(ip.daddr.in6_u.u6_addr8 + 8);
		family = AF_INET6_;
	} else {
		struct iphdr ip = {};
		usable = !bpf_probe_read_kernel(&ip, sizeof(ip), head + nh);
		if (usable && ip.protocol != IPPROTO_UDP_)
			return; // not a UDP datagram (an ICMP message raised during the call)
#ifdef SENSOR_PLANT_UDP_ANY_HEADER
		usable = usable && ip.version == 4;
#else
		usable = usable && ip.version == 4 && ip.ihl == 5;
#endif
		lo = 0xffff00000000ull | bpf_ntohl(ip.daddr);
		family = AF_INET_;
	}
	struct udphdr uh = {};
	if (bpf_probe_read_kernel(&uh, sizeof(uh), head + th))
		usable = 0;
#ifndef SENSOR_PLANT_NO_GSO
	struct skb_shared_info *si = (void *)(head + BPF_CORE_READ(skb, end));
	if (BPF_CORE_READ(si, gso_size))
		s->flags |= R_UDP_GSO;
#endif
	s->headers++;
	if (!usable || s->headers > 1) {
		s->flags |= R_UDP_HDR_UNUSABLE;
		s->fport = 0;
		s->hi = 0;
		s->lo = 0;
		return;
	}
	s->hi = hi;
	s->lo = lo;
	s->fport = family << 16 | bpf_ntohs(uh.dest);
}

// One K_UDP or K_UDP6 record at the outermost exit: a1 and a2 the destination in the datagram's
// headers as an IPv6 address (IPv4 as ::ffff:a.b.c.d), ino its family << 16 | its port (0: not
// established), dev the socket's network namespace (its inode number), a3 the length asked for,
// flags the mode (R_UDP_*), ret the call's result.
static __always_inline void udp_exit(u32 kind, struct sock *sk, size_t len, int ret, int v6)
{
	if (!cur_origin())
		return;
	u64 k = bpf_get_current_pid_tgid();
	struct udp_tx *s = bpf_map_lookup_elem(&udp_tx, &k);
	if (!v6 && s && s->inner && s->sk == (u64)sk) {
		s->inner = 0; // the outer udpv6_sendmsg writes the record
		return;
	}
	struct udp_tx t = {.flags = R_UDP_UNTRACKED};
	if (s) {
		if (s->sk == (u64)sk)
			t = *s;
		bpf_map_delete_elem(&udp_tx, &k);
	}
	u64 hi = t.headers == 1 ? t.hi : 0, lo = t.headers == 1 ? t.lo : 0;
	u32 fport = t.headers == 1 ? t.fport : 0;
#ifdef SENSOR_PLANT_UDP_PEER
	u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	u16 port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	hi = 0;
	lo = 0xffff00000000ull | bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr));
	fport = (u32)AF_INET_ << 16 | port;
	if (fam == AF_INET6_) {
		u8 b[16] = {};
		bpf_probe_read_kernel(b, sizeof(b), &sk->__sk_common.skc_v6_daddr);
		hi = be64(b);
		lo = be64(b + 8);
		fport = (u32)AF_INET6_ << 16 | port;
	}
#endif
	struct obj ob = {.dev = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum), .ino = fport};
	emit_obj_f(kind, ret, hi, lo, len, ob, t.flags);
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(n_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
	udp_enter(K_UDP_ENTRY, sk, msg, len, 0);
	return 0;
}

SEC("fentry/ip_send_skb")
int BPF_PROG(ip_send_skb, struct net *net, struct sk_buff *skb)
{
	udp_headers(skb, 0);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(x_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	udp_exit(K_UDP, sk, len, ret, 0);
	return 0;
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(n_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
{
	udp_enter(K_UDP6_ENTRY, sk, msg, len, 1);
	return 0;
}

SEC("fentry/ip6_send_skb")
int BPF_PROG(ip6_send_skb, struct sk_buff *skb)
{
	udp_headers(skb, 1);
	return 0;
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(x_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	udp_exit(K_UDP6, sk, len, ret, 1);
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
