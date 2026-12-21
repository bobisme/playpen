// SPDX-License-Identifier: GPL-2.0-only
// The observer's BPF sensor (docs/sandbox-plan.md 14.17, bn-n9dq). build.rs compiles it with clang
// (CO-RE against the pinned vmlinux.h) and the binary embeds the object; src/observer/load.rs loads
// it with aya, attaches every program and pins the maps and links.
//
// The programs are the completion hooks the claims of 14.17 rely on, as S05 and S07 attached them on
// 7.3.6, and the origin propagation of S06 (14.13, bn-6awx). A program emits one record for a task
// that has an origin in task storage (`origin`), with the run's next sequence number taken before the
// ring reservation (S08). The guard, the mapping refusals and the response's task iterator (`respond`,
// bn-1yt3) are added by their own bones; each effect bone refines the fields of its family.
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
// release tests (bn-1wy5) add one that writes no K_SK_RELEASE record (SENSOR_PLANT_NO_RELEASE), for a
// socket or a memfd. The memfd tests (bn-1774) add one that writes no K_MEMFD_NEW record
// (SENSOR_PLANT_NO_MEMFD_NEW). The io_uring tests (bn-3r89) add one that writes no K_IO_URING record
// (SENSOR_PLANT_NO_IO_URING). The
// backstop's tests (bn-sfo4) add two: one whose lsm/socket_sendmsg writes no K_SEND_UNHOOKED record
// and leaves no pending mark (SENSOR_PLANT_NO_BACKSTOP), and one that leaves no mark
// (SENSOR_PLANT_NO_PENDING). The
// released object is built without any of these: it has the 16 MiB ring, the full lineage map and
// no `tcfg` (unit tests in load.rs check).
//
// A run's registered helper (bn-285i, docs/sandbox-plan.md 14.29): the pass broker's threads carry
// O_HELPER in the same task storage, with run 0, so every program that judges run tasks passes them
// by; vfs_write captures their writes in the ledger's directory (K_HELPER_WRITE), task_alloc marks the
// threads they make, and guard_file_permission refuses those writes once the run's authority is revoked.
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
	K_SK_RELEASE = 92,         // bn-1wy5
	K_SEND_UNHOOKED = 93,      // bn-sfo4
	K_MEMFD_NEW = 94,          // bn-1774
	K_HELPER_WRITE = 95,       // bn-285i: a registered helper's write, with its bytes (struct hev)
	K_IO_URING = 96,           // bn-3r89
	K_SHARED_MEMORY = 97,      // bn-3r89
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
#define R_OFF_TASK 0x100000 // a completion that ran in a task outside the submitter's thread group;
                            // a socket's release written in a task that is not of the release's run

// Per-run counters outside the ring (S08): index = run.
struct rcnt {
	u64 seq;
	u64 live;
	u64 loss_reserve;
	u64 loss_insert;
	u64 stage2_missed;
	u64 refuse_storage;
	u64 helper_writes; // the run's helper's writes in its directory lsm/file_permission let through (bn-285i)
	// Live tasks its registered helper made since its registration (bn-2nnh), O_HELPER_LIVE, in the
	// low 32 bits; in the high 32, the slot's helper generation, which the service's release steps
	// (bn-2183): a count is made by a compare-and-exchange of the whole word, so a fork that tested
	// the claim before a release and counts after it finds the generation moved and counts nothing.
	u64 helper_live;
};

// Origin in task storage (S06), set by enrollment for a run's root and by task_alloc for every task
// it creates. birth: a number the sensor gives each task it propagates to, counting from 1 in a load;
// a root's is ROOT_BIRTH | its pidfs inode, given at enrollment. parent_birth: the creator's birth.
// pidfs: the task's pidfs inode, from the second stage (or enrollment, for a root); 0 until then.
// pend: the mark of a send lsm/socket_sendmsg let through as one a hooked inet function records, until
// that function's entry clears it (bn-sfo4, PEND_*); 0 at enrollment and in a new task's storage.
struct origin {
	u64 run, birth, parent_birth, pidfs;
	u32 flags, pend;
};

#define O_ROOT 2    // enrolled by the service, not created by a run task
#define O_STAGE2 4  // the second stage ran for this task
#define O_COUNTED 8 // counted in its run's live count (and, unless a root, in the lineage map)
#define O_POLICY 0x10 // of a run enrolled with a policy (ENROLL): its mappings need the run's tag (bn-314v)
// A thread of a run's registered helper (bn-285i): run is 0, so origin_of() and every program that
// judges run tasks pass it by; birth is the slot of the run it serves, pidfs its leader's pidfs inode.
#define O_HELPER 0x20
// On a helper thread: lsm/file_permission let this call's write in the registered directory through
// and counted it in the run's helper_writes (bn-285i). vfs_write's entry clears it and its return
// carries it onto the record (R_PERMITTED), so a record counts against the count only for the write
// the count is of (review th-2ei8w4 of cr-2vz21z).
#define O_HELPER_PERMIT 0x40
// On a task a helper thread made while the slot's claim was the one its helper was registered under
// (bn-2nnh): counted in the slot's helper_live until it is freed. A run with a helper closes, and its
// slot is given back, only once that count is 0 and the helper's leader has exited, so no task that
// carries the slot's helper mark lives to write a record numbered after the run's fence, which the
// next run of the slot would be handed (docs/sandbox-plan.md 14.35).
#define O_HELPER_LIVE 0x80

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
// G_FOWN_LOST: file owners set by a run task that guard_fown could not record (the guard).
// G_RELEASE_LOST: socket releases the ring had no room for (K_SK_RELEASE, bn-1wy5).
// G_HELPER_REFUSED: writes of a revoked helper refused in its ledger's directory (bn-285i).
// G_HELPER_CAS_REFUSED: tasks a registered helper made, refused (-ENOMEM) because each of the
// HELPER_COUNT_TRIES compare-and-exchanges of the slot's helper_live word found it changed (bn-36lh).
enum { G_RESERVE_NORUN, G_BIRTHS, G_LINEAGE_KEPT, G_FOWN_LOST, G_RELEASE_LOST, G_HELPER_REFUSED, G_HELPER_CAS_REFUSED, G_N = 8 };

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct origin);
} origin SEC(".maps");

// Run slots claimed by enrollment (src/observer/origin.rs): run -> the root's pidfs inode. Only
// userspace writes it: an insert with BPF_NOEXIST is the atomic claim of a slot, shared by every
// holder of the map, and only the claim's holder sets the run's live count or gives the claim back.
// The sensor reads it for a helper's write (helper_write): the claim must still be the run's the
// helper was registered for.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, u64);
} runs SEC(".maps");

// A run's registered helper (bn-285i; docs/sandbox-plan.md 14.16, 14.29): the pass broker, whose
// ledger writes are evidence for the run. Index: the run's slot. root: the run's claim in `runs`
// when the helper was registered (the root's pidfs inode), so a helper of an earlier run of the slot
// writes nothing into a later one; dev and ino: the directory of the ledger (the pass's), whose
// regular files' writes are captured; revoked: nonzero once the service revoked the run's broker
// authority, after which every write of the helper in that directory is refused (guard_file_permission).
// Only the service writes it.
// The registered helper of a run slot (bn-285i): the run's root, the ledger's directory (its
// superblock's device as sb_dev gives it, and inode), whether the run's broker authority is revoked,
// and how many times the helper's file_permission has matched a file in the directory, so a revocation
// is confirmed only for a directory the kernel has seen (review F1 of bn-285i). leader: the registered
// broker's leader's pidfs inode (bn-2nnh, review th-2wyy5c of cr-1b5t3r): a task whose mark names
// another leader (a broker whose registration was refused after its threads were marked, still
// alive when a later run of the slot registers its own) is not this entry's helper.
struct helper {
	u64 root, dev, ino, revoked, matched, leader;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, struct helper);
} helpers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LINEAGE_ENTRIES);
	__type(key, u64);
	__type(value, struct lineage_entry);
} lineage SEC(".maps");

#ifdef SENSOR_TEST
// tcfg (array, u64), test builds only: [T_FAIL_STORAGE] a thread group ID whose new tasks get no task
// storage; [T_SKIP_STAGE2] one whose new tasks skip the second stage; [T_SLOW_FREE] one whose
// task_free spins between removing the lineage entry and the rest, to widen that window;
// [T_SIGNAL_FAIL] one whose tasks the response's walk does not signal, reporting an error (bn-1yt3);
// [T_FLAGS_LATE] one whose tasks' flags the response's walk first reads without PF_EXITING, as a
// read made just before the task began to exit would (bn-wyk5); [T_SLOW_SEND] one whose sends
// lsm/socket_sendmsg lets through as hooked inet sends spin for a while after the check, so that a
// test can change the socket's protocol between the check and the send (bn-sfo4); [T_SLOW_MMSG] one
// whose messages of sendmmsg that the kernel sends past the LSM hook spin at the entry of
// ____sys_sendmsg before their check, so that a test can change the socket's protocol between two
// messages of one call (bn-sfo4); [T_NO_RET_STACK] one whose new tasks and execs read as having no
// function-graph return stack (bn-1jih); and the holds of a registered helper's work between its
// steps, so that a test can release the slot and enroll it again across work in flight: a hold point
// [at] holds a thread of the thread group tcfg[at] names, having set [T_HELPER_HELD] to at + 1, until
// [T_HELPER_GO] is nonzero or tcfg[at] no longer names its group (at most about 2 s). The points:
// [T_HELPER_HOLD], a helper's fork in helper_alloc between its test of the claim and its count
// (bn-2183); [T_HELPER_HOLD_EARLY], the same fork before it reads the word it counts from (bn-36lh);
// [T_WRITE_HOLD], a helper's write in helper_write between its test of the claim and its sequence
// number; [T_PERMIT_HOLD], one in helper_refused between its test of the claim and its count in
// helper_writes (bn-36lh); [T_ANY_HOLD], any thread's file_permission at its entry, before any test,
// so that a test can keep a program in flight, as a preempted one would be, across a disarm's wait
// (bn-36lh). [T_HELPER_CAS_MISS] names a thread group whose helper forks' every
// compare-and-exchange of the count misses, as against a word that changed each time (bn-36lh).
// [T_DISARM_FAULT] is read by no program: a planted service's test hooks fail each disarm's wait
// while its bit 0 is set (bn-36lh), and refuse the disarm waiter's thread while its bit 1 is
// (bn-1614).
enum {
	T_FAIL_STORAGE,
	T_SKIP_STAGE2,
	T_SLOW_FREE,
	T_SIGNAL_FAIL,
	T_FLAGS_LATE,
	T_SLOW_SEND,
	T_SLOW_MMSG,
	T_NO_RET_STACK,
	T_HELPER_HOLD,
	T_HELPER_GO,
	T_HELPER_HELD,
	T_WRITE_HOLD,
	T_PERMIT_HOLD,
	T_HELPER_HOLD_EARLY,
	T_HELPER_CAS_MISS,
	T_ANY_HOLD,
	T_DISARM_FAULT,
	T_N = 17
};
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

// A hold's state: when it ends at the latest, its point, and the held thread group.
struct test_hold {
	u64 end;
	u32 at, tgid;
};

// Whether a hold is over: the gate is open, its point no longer names its group, or its time is up.
static __always_inline int test_hold_over(struct test_hold *h)
{
	u32 k = T_HELPER_GO;
	u64 *go = bpf_map_lookup_elem(&tcfg, &k);
	if (go && *go)
		return 1;
	u32 at = h->at;
	u64 *v = bpf_map_lookup_elem(&tcfg, &at);
	return !v || *v != h->tgid || bpf_ktime_get_ns() >= h->end;
}

static long test_hold_spin(u64 i, void *ctx)
{
	return test_hold_over(ctx);
}

// Starts a hold at `at` when tcfg[at] names the current thread group: returns 1 with `h` set.
static __always_inline int test_hold_begin(u32 at, struct test_hold *h)
{
	if (!test_current_is(at))
		return 0;
	u32 k = T_HELPER_HELD;
	u64 *held = bpf_map_lookup_elem(&tcfg, &k);
	if (held)
		*held = at + 1;
	h->end = bpf_ktime_get_ns() + 2000000000ULL;
	h->at = at;
	h->tgid = bpf_get_current_pid_tgid() >> 32;
	return 1;
}

// The hold at `at`, for an LSM or tracing program.
static __always_inline void test_hold_at(u32 at)
{
	struct test_hold h;
	if (!test_hold_begin(at, &h))
		return;
	for (int i = 0; i < 8; i++)
		bpf_loop(1 << 23, test_hold_spin, &h, 0);
}

// test_hold_at for a kprobe program: src/observer/load.rs loads those with no BTF func_info, which a
// bpf_loop callback needs, so this waits in open-coded numeric iterators (kfuncs, which that loader
// resolves), each of at most 2^23 steps, four in turn, until the hold is over.
extern int bpf_iter_num_new(struct bpf_iter_num *it, int start, int end) __ksym;
extern int *bpf_iter_num_next(struct bpf_iter_num *it) __ksym;
extern void bpf_iter_num_destroy(struct bpf_iter_num *it) __ksym;

static __always_inline int test_hold_steps(struct test_hold *h)
{
	struct bpf_iter_num it;
	int done = 0;
	bpf_iter_num_new(&it, 0, 1 << 23);
	while (bpf_iter_num_next(&it)) {
		if (test_hold_over(h)) {
			done = 1;
			break;
		}
	}
	bpf_iter_num_destroy(&it);
	return done;
}

static __always_inline void test_hold_open(u32 at)
{
	struct test_hold h;
	if (!test_hold_begin(at, &h))
		return;
	if (test_hold_steps(&h) || test_hold_steps(&h) || test_hold_steps(&h))
		return;
	test_hold_steps(&h);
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

// Mappable (bn-2183): the service steps a slot's helper generation with an atomic add on its word
// in this mapping, and an enrollment sets the slot's live count with a compare-and-exchange on its
// word (bn-36lh), never by a write of the whole value through the map.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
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

// A task's origin, once written (the service's enrollment of a root, task_alloc's of a child), stays
// until the task is freed. So every fexit program returns at once for a task with none, before it
// reads any object, as the hooked call returns in every task on the host (bn-30fg, bn-2u2m): such a
// task had none at the call's entry either, so its entry program stashed nothing for the exit to
// take, and emit_obj would write nothing for it. Only exits that build no object (x___iomap_dio_rw,
// x_bprm_execve) and the completion of a request (x_iomap_dio_complete, whose task is not the
// submitter) do not; `every_fexit_program_returns_at_once_outside_every_run` in
// src/observer/load.rs holds each fexit/ program of this file to that.
static __always_inline struct origin *cur_origin(void)
{
	return origin_of(bpf_get_current_task_btf());
}

// The current task's storage when it is a run task or a thread of a registered helper (bn-285i): one
// lookup, as cur_origin's.
static __always_inline struct origin *cur_tracked(void)
{
	struct origin *o = bpf_task_storage_get(&origin, bpf_get_current_task_btf(), 0, 0);
	return o && (o->run || (o->flags & O_HELPER)) ? o : NULL;
}

// The slot a tracked task's records and losses count in: its run, or the run its helper serves.
static __always_inline __attribute__((unused)) u64 slot_of(struct origin *o)
{
	return o->run ? o->run : ((o->flags & O_HELPER) ? o->birth : 0);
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
static __always_inline u64 dev_stat(u32 d)
{
	u32 major = d >> 20, minor = d & 0xfffff;
	return (minor & 0xff) | (major << 8) | ((u64)(minor & ~0xffu) << 12);
}

static __always_inline u64 sb_dev(struct super_block *sb)
{
	return dev_stat(BPF_CORE_READ(sb, s_dev));
}

#define BTRFS_SUPER_MAGIC 0x9123683E

// The device a record names inode i by, as stat(2) gives it for i (bn-3ckf). btrfs numbers inodes per
// subvolume under one superblock (every subvolume's root is 256, its files from 257), so the
// superblock's device and a number name that number in every subvolume: the guard refused a protected
// inode's same-numbered twins in other subvolumes, and an allowance or held grant of one let its twins
// through. A btrfs inode is named by its subvolume's anonymous device, the root's anon_dev, which is
// what btrfs_getattr gives stat(2) as st_dev, in the low 32 bits, and its subvolume's ID, the root's
// root_key.objectid, which statx(2) gives as stx_subvol, in the high 32 (journal::sensor_name).
// Anonymous devices come from one allocator for the whole system, so no other live filesystem has one;
// but btrfs frees a subvolume's when it is deleted, even while a file in it is open, and the
// allocator gives out the lowest free number next, so a later subvolume can take it (independent
// review F1 of 653f5446): the ID, which btrfs never gives out again, tells them apart. A deleted
// subvolume's files read anon_dev 0. An ID above 32 bits (never seen) leaves the high bits 0: a name
// no subvolume's ID can make, which userspace does not name at all. A superblock's device has the
// high bits 0 too, and every subvolume ID is 5 or above 255, so no name of a subvolume is one.
// Only when the loader set by_subvolume: it does when the kernel BTF it relocates this program against
// has struct btrfs_inode and struct btrfs_root (journal::reads_subvolumes), and the service's own names
// take that same answer (journal::note_sensor_reads_subvolumes). by_subvolume is in .rodata, frozen at
// load, so the verifier prunes this branch when it is 0: then (btrfs a module, whose types the loader
// does not relocate against) a btrfs inode keeps its superblock's device, userspace names it so and
// treats the name as repeating, and refuses grants by it, as before bn-3ckf. When it is 1 and a type or
// field is missing, the read is poisoned and reachable, and the kernel refuses the sensor: the two
// sides never name a btrfs inode differently. Every other filesystem: the superblock's.
const volatile u32 by_subvolume = 0;

static __always_inline u64 ino_dev(struct inode *i)
{
	struct super_block *sb = BPF_CORE_READ(i, i_sb);
	if (by_subvolume && BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC) {
		struct btrfs_inode *bi = (void *)i - bpf_core_field_offset(struct btrfs_inode, vfs_inode);
		struct btrfs_root *root = BPF_CORE_READ(bi, root);
		u64 id = BPF_CORE_READ(root, root_key.objectid);
		u64 anon = dev_stat(BPF_CORE_READ(root, anon_dev));
		return id >> 32 ? anon : anon | id << 32;
	}
	return sb_dev(sb);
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
		o->udev = ino_dev(ui);
		o->uino = BPF_CORE_READ(ui, i_ino);
	}
}

static __always_inline struct obj obj_of(struct inode *i)
{
	struct obj o = {};
	if (i) {
		o.dev = ino_dev(i);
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

// ---- the run's registered helper (bn-285i; docs/sandbox-plan.md 14.29) ----
//
// The pass broker writes the ledger as the operator, outside every sandbox layer, so only an observer
// of its completed write sees a forbidden spend (S05). The service registers the broker's threads as
// the run's helper at enrollment (O_HELPER in their task storage, `helpers` at the run's slot), and
// task_alloc passes the mark to the threads they make. A write(2) or pwrite(2) of a helper thread to a
// regular file in the registered directory writes one K_HELPER_WRITE record (struct hev): the struct
// ev of the write, numbered in the run's sequence, followed by the first HELPER_CAP bytes written. ret
// is the call's result, a1 the length asked for, a2 the bytes captured (0 when none could be read;
// of a failed write, those it asked to write, bn-3hvh),
// a3 the mount; pidfs is the helper leader's pidfs inode, as registered. The observer judges the
// ledger line only when a2 == ret, so the capture holds the whole write, as one line (14.29).
// HELPER_CAP is the bound the broker refuses a request beyond (src/broker.rs, LEDGER_LINE_MAX).
#define HELPER_CAP 4096
#define R_CAP_FAULT 0x8000000 // the helper's bytes could not be read
#define R_PERMITTED 0x10000000 // lsm/file_permission counted this write in the run's helper_writes
struct hev {
	struct ev e;
	u8 cap[HELPER_CAP];
};

// The helper entry of a helper thread's storage, while its run's claim is the one registered and the
// thread's mark names the leader registered (bn-2nnh).
static __always_inline struct helper *helper_of(struct origin *o)
{
	if (!o || o->run || !(o->flags & O_HELPER) || !o->birth || o->birth >= MAXRUN)
		return NULL;
	u32 k = o->birth;
	struct helper *h = bpf_map_lookup_elem(&helpers, &k);
	u64 *root = bpf_map_lookup_elem(&runs, &k);
	if (!h || !root || !h->root || *root != h->root || !h->leader || h->leader != o->pidfs)
		return NULL;
	return h;
}

// Whether `f` is a regular file in the helper's registered directory.
static __always_inline int helper_file(struct helper *h, struct file *f)
{
	struct inode *i = f ? BPF_CORE_READ(f, f_inode) : NULL;
	if (!i || (BPF_CORE_READ(i, i_mode) & 0170000) != 0100000)
		return 0;
	struct inode *dir = BPF_CORE_READ(f, f_path.dentry, d_parent, d_inode);
	return dir && ino_dev(dir) == h->dev && BPF_CORE_READ(dir, i_ino) == h->ino;
}

// bpf_ringbuf_reserve does not zero what it gives: a slot holds whatever earlier records, of any run,
// left in that ring memory once the ring has wrapped. The collector journals a helper record whole,
// so every byte of the capture past the a2 the write gives is zeroed before anything is read into it
// (bn-2w2b): no record carries another's bytes. In 1 KiB steps with a compiler barrier between
// them: the BPF backend expands a memset inline only up to 128 stores, and without the barrier
// clang merges the steps into one memset of 4 KiB, a call to a memset the kernel has none of. Not
// inlined: its 512 stores, inlined, changed the register allocation of all of x_vfs_write, the hot
// path of every write on the host; called, x_vfs_write's code differs from before only by the call.
_Static_assert(HELPER_CAP == 4096, "zero_cap zeroes 4096 bytes");
static __noinline void zero_cap(struct hev *r)
{
	__builtin_memset(r->cap, 0, 1024);
	asm volatile("" ::: "memory");
	__builtin_memset(r->cap + 1024, 0, 1024);
	asm volatile("" ::: "memory");
	__builtin_memset(r->cap + 2048, 0, 1024);
	asm volatile("" ::: "memory");
	__builtin_memset(r->cap + 3072, 0, 1024);
}

static __always_inline void helper_write(struct origin *o, struct file *f, const char *buf, u64 count,
					 s64 ret)
{
	struct helper *h = helper_of(o);
	if (!h || !helper_file(h, f))
		return;
	struct rcnt *c = runc(o->birth);
	if (!c)
		return;
#ifdef SENSOR_TEST
	test_hold_open(T_WRITE_HOLD);
#endif
	u64 seq = __sync_fetch_and_add(&c->seq, 1) + 1;
	struct hev *r = bpf_ringbuf_reserve(&rb, sizeof(*r), 0);
	if (!r) {
		__sync_fetch_and_add(&c->loss_reserve, 1);
		return;
	}
	struct task_struct *t = bpf_get_current_task_btf();
	struct inode *i = BPF_CORE_READ(f, f_inode);
	struct ev *e = &r->e;
	__builtin_memset(e, 0, sizeof(*e));
	zero_cap(r);
	e->magic = EV_MAGIC;
	e->kind = K_HELPER_WRITE;
	e->size = sizeof(*e);
	e->epoch = cfgv(C_EPOCH);
	e->run = o->birth;
	e->seq = seq;
	e->ts = bpf_ktime_get_ns();
	e->pidfs = o->pidfs;
	e->flags = O_HELPER;
	if (o->flags & O_HELPER_PERMIT) {
		e->flags |= R_PERMITTED;
		o->flags &= ~O_HELPER_PERMIT;
	}
	e->pid = BPF_CORE_READ(t, pid);
	e->tgid = BPF_CORE_READ(t, tgid);
	e->cgid = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), t->comm);
	e->dev = ino_dev(i);
	e->ino = BPF_CORE_READ(i, i_ino);
	e->mode = BPF_CORE_READ(i, i_mode);
	e->ret = ret;
	e->a1 = count;
	e->a3 = mnt_of(f);
	// A failed write's bytes are those it asked to write (bn-3hvh): the broker's end line, refused
	// for want of room, still gives its count. No judgement reads them (each wants ret > 0).
	u64 n = ret > 0 ? (u64)ret : ret < 0 ? count : 0;
	if (n > HELPER_CAP)
		n = HELPER_CAP;
	if (n && n <= HELPER_CAP) {
		if (bpf_probe_read_user(r->cap, n, buf) == 0)
			e->a2 = n;
		else
			e->flags |= R_CAP_FAULT;
	}
	bpf_ringbuf_submit(r, 0);
}

// A helper's write in its registered directory, at lsm/file_permission (guard_file_permission),
// which every write path reaches before it writes: refused (1) once the run's broker authority was
// revoked, counted in G_HELPER_REFUSED; otherwise let through (0) and counted in the run's
// helper_writes. Each such write that vfs_write's session records is a K_HELPER_WRITE record of the
// run, so the collector's closure finds a write that no record holds as more writes than records: one
// by another path than write(2) and pwrite(2), or by a helper thread the function-graph tracer skips
// (no return stack, review th-3jwom3 of bn-285i). An LSM program has no recursion guard, so the count
// misses none.
static __always_inline int helper_refused(struct origin *o, struct file *f)
{
	struct helper *h = helper_of(o);
	if (!h || !helper_file(h, f))
		return 0;
	__sync_fetch_and_add(&h->matched, 1);
	if (h->revoked) {
		bump(&gc, G_HELPER_REFUSED);
		return 1;
	}
	struct rcnt *c = runc(o->birth);
#ifdef SENSOR_TEST
	test_hold_at(T_PERMIT_HOLD);
#endif
	if (c) {
		__sync_fetch_and_add(&c->helper_writes, 1);
		o->flags |= O_HELPER_PERMIT;
	}
	return 0;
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

// ---- programs a preemption cannot hold (bn-1jih, 14.22) ----
//
// The kernel's guard for a tracing program (fentry, fexit, tp_btf) is one counter per program per CPU,
// and the program runs preemptible: a task preempted inside it keeps the counter raised, and every
// other task on that CPU that calls the hooked function meanwhile is skipped (a recursion miss). On a
// busy run the skipped tasks are the run's own. A kprobe program runs with preemption disabled. Its
// guard is the CPU's bpf_prog_active, raised by another kprobe program it nests in (from an
// interrupt) and, preemptible, by a BPF map system call, which only a privileged process outside every
// run can make; each skip is counted. So the busiest programs that record a run task's own calls are
// kprobe programs, attached by the loader with kprobe.multi (fprobe):
//
// - a program in section kprobe/FUNCTION: at the function's entry (BPF_TRACE_KPROBE_MULTI);
// - one in section kretprobe/FUNCTION: a session program (BPF_TRACE_KPROBE_SESSION), run at the
//   entry and the return of the same call. Its entry keeps the arguments the return needs
//   (ks_enter) and asks for the return only for a task with an origin; its return takes them
//   (ks_args).
//
// Their arguments come from the registers, untyped: every read through them is a probe read
// (BPF_CORE_READ), as in the helpers above.
//
// The test build with SENSOR_HOT_TRAMPOLINE loads the same programs as the fentry and fexit programs
// they were before 14.22, with the TCP and Unix stream serials read from socket storage at entry and
// exit as before, so that guest_recursion can compare the records the two kinds write for the same
// calls.
#if defined(SENSOR_HOT_TRAMPOLINE) && !defined(SENSOR_TEST)
#error "SENSOR_HOT_TRAMPOLINE is for test builds"
#endif
// HOT_SOCK_SK: a socket's sock, typed for socket storage in a tracing program, read with a probe
// read in a kprobe program.
#ifdef SENSOR_HOT_TRAMPOLINE
#define HOT_SOCK_SK(sock) ((sock)->sk)
#else
#define HOT_SOCK_SK(sock) BPF_CORE_READ(sock, sk)
#endif
extern bool bpf_session_is_return(void *ctx) __ksym;
extern __u64 *bpf_session_cookie(void *ctx) __ksym;

// A session's arguments, from its entry to its return, under an ID the entry draws (kseq) and keeps
// in the call's cookie. IDs are never reused within a load.
//
// Only a task with an origin keeps arguments, one entry for each session it is inside, and the hooked
// functions nest at most three deep: write(2) or writev(2) on an IPv6 UDP socket to an IPv4-mapped
// address goes vfs_write -> udpv6_sendmsg -> udp_sendmsg (14.28). So every live run task (the live
// lineage and one root a run slot) inside three sessions at once fits: a full map means returns
// were skipped before, which is already loss. With 16,384 entries, 20,000 run tasks blocked in
// read(2) at once lost the records of every task past the 16,384th (bn-znw9, 14.28).
// Test builds may name the tasks it is sized for (KARGS_TASKS) and, for a plant, the depth
// (KARGS_DEPTH): guest_origin_corpus runs one task through the three-deep write with room for one
// task, and the plant with a depth of two loses that write's innermost record.
#if (defined(KARGS_TASKS) || defined(KARGS_DEPTH)) && !defined(SENSOR_TEST)
#error "KARGS_TASKS and KARGS_DEPTH are for test builds"
#endif
#ifndef KARGS_TASKS
#define KARGS_TASKS (LINEAGE_ENTRIES + MAXRUN)
#endif
#ifndef KARGS_DEPTH
#define KARGS_DEPTH 3
#endif
#define KARGS_ENTRIES (KARGS_DEPTH * KARGS_TASKS)
struct kargs {
	u64 a[4];
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KARGS_ENTRIES);
	__type(key, u64);
	__type(value, struct kargs);
} kargs SEC(".maps");
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} kseq SEC(".maps");

#ifndef SENSOR_HOT_TRAMPOLINE
// A session's entry: for a task with an origin, keeps a0..a3 and returns 0 (run the return);
// otherwise returns 1 (no return for this call). A call that begins before its task's enrollment is
// therefore not recorded at its return: only the launcher's own code runs in a task before then.
// When the arguments cannot be kept, the cookie stays 0 and the return counts its record as lost.
static __always_inline int ks_keep(void *ctx, u64 a0, u64 a1, u64 a2, u64 a3);

static __always_inline int ks_enter(void *ctx, u64 a0, u64 a1, u64 a2, u64 a3)
{
	if (!cur_origin())
		return 1;
	return ks_keep(ctx, a0, a1, a2, a3);
}

// As ks_enter, for a function a registered helper's call is also recorded at (vfs_write, bn-285i).
//
// With SENSOR_TEST_HELPER_NO_SESSION (test builds), the calls of a helper thread whose name begins
// with `nosess` get no session, as when the tracer skips a task with no return stack: neither the
// entry nor the return runs, and nothing is counted lost here (review th-3jwom3 of bn-285i). Only the
// helper_writes count shows the write.
#if defined(SENSOR_TEST_HELPER_NO_SESSION) && !defined(SENSOR_TEST)
#error "SENSOR_TEST_HELPER_NO_SESSION is for test builds"
#endif
static __always_inline int ks_enter_tracked(void *ctx, u64 a0, u64 a1, u64 a2, u64 a3)
{
	struct origin *o = cur_tracked();
	if (!o)
		return 1;
#ifdef SENSOR_TEST_HELPER_NO_SESSION
	char comm[8] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	if (!o->run && comm[0] == 'n' && comm[1] == 'o' && comm[2] == 's' && comm[3] == 'e' &&
	    comm[4] == 's' && comm[5] == 's')
		return 1;
#endif
	// A helper thread's mark is of this call's permission check only.
	if (!o->run)
		o->flags &= ~O_HELPER_PERMIT;
	return ks_keep(ctx, a0, a1, a2, a3);
}

static __always_inline int ks_keep(void *ctx, u64 a0, u64 a1, u64 a2, u64 a3)
{
	u64 *ck = bpf_session_cookie(ctx);
	u32 z = 0;
	u64 *seq = bpf_map_lookup_elem(&kseq, &z);
	if (!ck)
		return 0;
	*ck = 0;
	if (!seq)
		return 0;
	u64 id = __sync_fetch_and_add(seq, 1) + 1;
	struct kargs a = {.a = {a0, a1, a2, a3}};
	if (!bpf_map_update_elem(&kargs, &id, &a, BPF_NOEXIST))
		*ck = id;
	return 0;
}

// A session's return: 1 and the entry's arguments in `out`, or 0 when the entry kept none for this
// call. Then the record the return would write is lost, and it is counted as a lost record of the
// task's run (loss_reserve), which makes the run incomplete.
static __always_inline int ks_args(void *ctx, struct kargs *out)
{
	u64 *ck = bpf_session_cookie(ctx);
	u64 id = ck ? *ck : 0;
	struct kargs *a = id ? bpf_map_lookup_elem(&kargs, &id) : NULL;
	if (!a) {
		struct origin *o = cur_tracked();
		struct rcnt *c = o ? runc(slot_of(o)) : NULL;
		if (c)
			__sync_fetch_and_add(&c->loss_reserve, 1);
		else if (o)
			bump(&gc, G_RESERVE_NORUN);
		return 0;
	}
	*out = *a;
	bpf_map_delete_elem(&kargs, &id);
	return 1;
}
#endif

// A session program runs through the function graph tracer, which keeps each call's return on a
// stack of the task's own (task->ret_stack). The kernel gives every task one at fork once a graph
// user is registered, but when that allocation fails it warns once and lets the fork go on without
// one; then the tracer skips the task's calls before any entry handler runs, and counts nothing. So a
// run task without one is counted here as lost records of its run (loss_reserve), and the run is
// incomplete. task_newtask checks every task born in a run; sched_process_exec checks the run's root,
// which was born before its enrollment and execs the command after it.
static __always_inline void ks_stack_check(struct task_struct *t, struct origin *o)
{
	int none = !BPF_CORE_READ(t, ret_stack);
#ifdef SENSOR_TEST
	if (test_current_is(T_NO_RET_STACK))
		none = 1;
#endif
#ifdef SENSOR_HOT_TRAMPOLINE
	none = 0; // no session programs, so no return stack is needed
#endif
	if (!none)
		return;
	struct rcnt *c = runc(o->run);
	if (c)
		__sync_fetch_and_add(&c->loss_reserve, 1);
	else
		bump(&gc, G_RESERVE_NORUN);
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
	e->dev = ino_dev(i);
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
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
#else
SEC("kretprobe/vfs_write")
int x_vfs_write(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter_tracked(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), PT_REGS_PARM2(ctx), 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct file *file = (struct file *)k.a[0];
	size_t count = k.a[1];
	const char *buf = (const char *)k.a[2];
	ssize_t ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin()) { // the reads below only for a run task, or a helper's write (bn-285i)
		helper_write(cur_tracked(), file, buf, count, ret);
		return 0;
	}
	fifo_end(file, ret, FIFO_IN);
	emit(K_VFS_WRITE, ret, count, wflags(file), mnt_of(file), finode(file));
	return 0;
}

// a1: the vector count in the low 32 bits, the call's RWF_* flags in the high 32.
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/vfs_writev")
int BPF_PROG(x_vfs_writev, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
#else
SEC("kretprobe/vfs_writev")
int x_vfs_writev(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), PT_REGS_PARM5(ctx), 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct file *file = (struct file *)k.a[0];
	unsigned long vlen = k.a[1];
	rwf_t flags = k.a[2];
	ssize_t ret = PT_REGS_RC(ctx);
#endif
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
	if (!cur_origin())
		return 0;
	emit_copy(K_DO_SPLICE, ret, in, out);
	return 0;
}

SEC("fexit/do_splice_direct")
int BPF_PROG(x_do_splice_direct, struct file *in, loff_t *ppos, struct file *out, loff_t *opos, size_t len,
	     unsigned int flags, ssize_t ret)
{
	if (!cur_origin())
		return 0;
	emit_copy(K_SPLICE_DIRECT, ret, in, out);
	return 0;
}

SEC("fexit/vfs_copy_file_range")
int BPF_PROG(x_vfs_copy_file_range, struct file *in, loff_t pin, struct file *out, loff_t pout, size_t len,
	     unsigned int flags, ssize_t ret)
{
	if (!cur_origin())
		return 0;
	emit_copy(K_COPY_FILE_RANGE, ret, in, out);
	return 0;
}

SEC("fexit/do_truncate")
int BPF_PROG(x_do_truncate, struct mnt_idmap *idmap, struct dentry *dentry, loff_t length,
	     unsigned int time_attrs, struct file *filp, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_DO_TRUNCATE, ret, length, filp ? 1 : 0, mnt_of(filp), BPF_CORE_READ(dentry, d_inode));
	return 0;
}

// a1: the length asked for, a2: the mode.
SEC("fexit/vfs_fallocate")
int BPF_PROG(x_vfs_fallocate, struct file *file, int mode, loff_t offset, loff_t len, int ret)
{
	if (!cur_origin())
		return 0;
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
		v.dev = ino_dev(i);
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
	v->wdev = i ? ino_dev(i) : 0;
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
	u64 xdev = i ? ino_dev(i) : 0, xino = inode_id(i);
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
	if (!cur_origin())
		return 0;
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
	if (!cur_origin())
		return 0;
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
		r.dev = ino_dev(i);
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
	if (!cur_origin())
		return 0;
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
	if (!cur_origin())
		return 0;
	emit(K_VFS_RENAME, ret, BPF_CORE_READ(rd, flags), 0, 0, BPF_CORE_READ(rd, old_dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_link")
int BPF_PROG(x_vfs_link, struct dentry *old_dentry, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *new_dentry, void *delegated, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_VFS_LINK, ret, inode_id(dir), 0, 0, BPF_CORE_READ(old_dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_symlink")
int BPF_PROG(x_vfs_symlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     const char *oldname, void *delegated, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_VFS_SYMLINK, ret, 0, 0, 0, dir);
	return 0;
}

SEC("fexit/vfs_mknod")
int BPF_PROG(x_vfs_mknod, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     dev_t dev, void *delegated, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_VFS_MKNOD, ret, mode, dev, 0, dir);
	return 0;
}

// vfs_mkdir returns a dentry or an error pointer.
SEC("fexit/vfs_mkdir")
int BPF_PROG(x_vfs_mkdir, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     void *delegated, struct dentry *ret)
{
	if (!cur_origin())
		return 0;
	long r = (long)ret;
	emit(K_VFS_MKDIR, r < 0 && r > -4096 ? r : 0, mode, 0, 0, dir);
	return 0;
}

SEC("fexit/vfs_setxattr")
int BPF_PROG(x_vfs_setxattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
	     const void *value, size_t size, int flags, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_VFS_SETXATTR, ret, size, flags, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_removexattr")
int BPF_PROG(x_vfs_removexattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name, int ret)
{
	if (!cur_origin())
		return 0;
	emit(K_VFS_REMOVEXATTR, ret, 0, 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/notify_change")
int BPF_PROG(x_notify_change, struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr,
	     void *delegated, int ret)
{
	if (!cur_origin())
		return 0;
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
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/vfs_read")
int BPF_PROG(x_vfs_read, struct file *file, char *buf, size_t count, loff_t *pos, ssize_t ret)
{
#else
SEC("kretprobe/vfs_read")
int x_vfs_read(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct file *file = (struct file *)k.a[0];
	size_t count = k.a[1];
	ssize_t ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin()) // every read on the host comes here; the reads below only for a run task (bn-30fg)
		return 0;
	fifo_end(file, ret, FIFO_OUT);
	struct obj o = obj_of(finode(file));
#ifdef SENSOR_PLANT_ZERO_READ_INODE
	o.ino = 0;
#endif
	emit_obj(K_VFS_READ, ret, count, 0, mnt_of(file), o);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/vfs_readv")
int BPF_PROG(x_vfs_readv, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
#else
SEC("kretprobe/vfs_readv")
int x_vfs_readv(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), PT_REGS_PARM5(ctx), 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct file *file = (struct file *)k.a[0];
	unsigned long vlen = k.a[1];
	rwf_t flags = k.a[2];
	ssize_t ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin())
		return 0;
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
	struct origin *ro = origin_of(p);
	if (ro)
		ks_stack_check(p, ro);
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
//
// The socket's storage also keeps the run slot each value was given in, the slot's sequence counter
// just after (so a release can be told from a later run's of the slot), and, for a Unix socket a run
// task created, its identity as K_UNIX_NEW named it, for the record of the socket's release (below).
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
	u64 dev, ino; // with inst: the socket's identity, as K_UNIX_NEW named it
	u32 conn_run, inst_run; // the run slot of the task that gave conn, inst
	u64 conn_seq, inst_seq; // that slot's sequence counter just after conn, inst was given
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

// The serial a send's thread read from its socket at entry, for the exit, and where the socket's
// sk_net is (0: it has none).
struct send_at {
	u64 conn;
	u64 net;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct send_at);
} send_conn SEC(".maps");

// The socket of a run thread's send as lsm/socket_sendmsg saw it, and the address of its sk_net, for
// the entry of tcp_sendmsg or unix_stream_sendmsg in the same send. Those entries and exits are
// kprobe programs (14.22), which cannot call bpf_sk_storage_get; the LSM program, which is never
// skipped, can. The storage lives as long as the socket, and the send holds the socket, so the
// address stays the socket's sk_net from the check to the exit: the entry and the exit read the serial
// through it with a probe read. The entry takes the note, so it serves one send only; a note whose
// socket is not the entry's names nothing. A note the protocol's entry did not take (a send of
// another protocol) stays until the thread's next send replaces it. The one send of a run thread that
// passes no LSM check, a message of sendmmsg the kernel sends past the hook, gets its note at the
// entry of ____sys_sendmsg, a tracing program that can read the storage too (n_sys_sendmsg), so it
// names its connection as the first message did and cannot find a note of an earlier send on a freed
// socket at the same address. A send that reaches its protocol's entry with no note of its socket
// names serial 0: no record binds it, so a send that moved bytes is unknown and the run incomplete.
struct send_note {
	u64 sk;
	u64 net;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct send_note);
} send_sk SEC(".maps");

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

// The run slot `run`'s sequence counter now: at least the number of every record of the run
// reserved before. A later run of the slot starts above it (bn-1wy5, the release's a3).
static __always_inline u64 run_seq_now(u64 run)
{
	struct rcnt *c = runc(run);
	return c ? *(volatile u64 *)&c->seq : 0; // one aligned load; this task's own fetch_add came before it
}

// Gives `sk` the connection `serial`, made by a task of run `run`.
static __always_inline void hold_conn(struct sock *sk, u64 serial, u64 run)
{
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (n) {
		n->conn = serial;
		n->conn_run = run;
		n->conn_seq = run_seq_now(run);
	}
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
	struct origin *o = cur_origin(); // the run that holds the serial (bn-1wy5)
	if (!o)
		return;
	u64 run = o->run;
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
	hold_conn(sk, serial, run);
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
			sid = ino_dev(si) << 32 | (u32)BPF_CORE_READ(si, i_ino);
		}
		struct sk_net *n = bpf_sk_storage_get(&sk_net, peer, 0, 0);
		inst = n ? n->inst : 0;
		struct unix_sock *u = (struct unix_sock *)peer;
		struct dentry *d = BPF_CORE_READ(u, path.dentry);
		struct inode *pi = d ? BPF_CORE_READ(d, d_inode) : NULL;
		if (pi) {
			dev = ino_dev(pi);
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
	struct origin *o = cur_origin();
	if (ret || kern || family != AF_UNIX_ || !o)
		return ret;
	struct sock *sk = sock->sk;
	if (!sk)
		return ret;
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!n)
		return ret;
	u64 inst = next_serial();
	struct obj ob = obj_of(socket_inode(sock));
	emit_obj(K_UNIX_NEW, 0, inst, 0, 0, ob);
	n->dev = ob.dev;
	n->ino = ob.ino;
	n->inst_run = o->run;
	n->inst_seq = run_seq_now(o->run);
	n->inst = inst;
	return ret;
}

// Raised after every check of a Unix stream connect, with the peer's state locked: past it the
// connect succeeds.
SEC("lsm/unix_stream_connect")
int BPF_PROG(unix_stream_connect, struct sock *sock, struct sock *other, struct sock *newsk, int ret)
{
	struct origin *o = cur_origin();
	if (ret || !o)
		return ret;
	hold_conn(sock, unix_peer_rec(other), o->run);
	return ret;
}

SEC("fexit/unix_socketpair")
int BPF_PROG(x_unix_socketpair, struct socket *socka, struct socket *sockb, int ret)
{
	if (ret || !cur_origin())
		return 0;
	struct origin *o = cur_origin(); // the run that holds the serials (bn-1wy5)
	if (!o)
		return 0;
	u64 run = o->run;
	struct sock *a = socka->sk, *b = sockb->sk;
	if (!a || !b)
		return 0;
	hold_conn(a, unix_peer_rec(b), run);
	hold_conn(b, unix_peer_rec(a), run);
	return 0;
}

SEC("fexit/unix_accept")
int BPF_PROG(x_unix_accept, struct socket *sock, struct socket *newsock, struct proto_accept_arg *arg, int ret)
{
	if (ret || !cur_origin())
		return 0;
	struct origin *o = cur_origin(); // the run that holds the serial (bn-1wy5)
	if (!o)
		return 0;
	u64 run = o->run;
	struct sock *nsk = newsock->sk;
	if (!nsk)
		return 0;
	struct unix_sock *u = bpf_skc_to_unix_sock(nsk);
	if (!u)
		return 0;
	hold_conn(nsk, unix_peer_rec(u->peer), run);
	return 0;
}

// The task's send reached a hooked protocol function: it clears the task's pending mark (bn-sfo4).
static __always_inline void send_reached(struct origin *o)
{
	if (o->pend)
		o->pend = 0;
}

// The serial in the sk_net at `net` (an address lsm/socket_sendmsg noted), or 0.
static __always_inline u64 conn_at(u64 net)
{
	u64 c = 0;
	if (net)
		bpf_probe_read_kernel(&c, sizeof(c), (void *)net + __builtin_offsetof(struct sk_net, conn));
	return c;
}

static __always_inline void send_enter(struct sock *sk)
{
	struct origin *o = cur_origin();
	if (!o)
		return;
	send_reached(o);
	if (!sk)
		return;
	u64 key = bpf_get_current_pid_tgid();
	struct send_note *note = bpf_map_lookup_elem(&send_sk, &key);
	struct send_at at = {};
	if (note) {
		if (note->sk == (u64)sk)
			at.net = note->net;
		bpf_map_delete_elem(&send_sk, &key);
	}
	at.conn = conn_at(at.net);
#ifdef SENSOR_HOT_TRAMPOLINE
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, 0);
	at.conn = n ? n->conn : 0;
#endif
	bpf_map_update_elem(&send_conn, &key, &at, BPF_ANY);
}

// The serial a send names: its socket's at entry, if the socket still holds it at exit.
static __always_inline u64 send_exit(struct sock *sk)
{
	u64 key = bpf_get_current_pid_tgid();
	struct send_at *at = bpf_map_lookup_elem(&send_conn, &key);
	struct send_at a = {};
	if (at) {
		a = *at;
		bpf_map_delete_elem(&send_conn, &key);
	}
#ifdef SENSOR_PLANT_THREAD_CONNECT
	(void)a;
	u64 *last = bpf_map_lookup_elem(&last_conn, &key);
	return last ? *last : 0;
#elif defined(SENSOR_HOT_TRAMPOLINE)
	struct sk_net *n = sk ? bpf_sk_storage_get(&sk_net, sk, 0, 0) : NULL;
	return n && n->conn == a.conn ? a.conn : 0;
#else
	return a.net && conn_at(a.net) == a.conn ? a.conn : 0;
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

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/unix_dgram_sendmsg")
int BPF_PROG(n_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
#else
SEC("kprobe/unix_dgram_sendmsg")
int BPF_KPROBE(n_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
#endif
{
	u64 key = bpf_get_current_pid_tgid();
	bpf_map_delete_elem(&unix_peer, &key);
	return 0;
}

// a1 the length asked for, a2 the serial of the peer unix_may_send named in this call (0: none);
// the object is the sending socket.
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/unix_dgram_sendmsg")
int BPF_PROG(x_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
#else
SEC("kretprobe/unix_dgram_sendmsg")
int x_unix_dgram_sendmsg(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct socket *sock = (struct socket *)k.a[0];
	size_t len = k.a[1];
	int ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin())
		return 0;
	u64 key = bpf_get_current_pid_tgid(), *s = bpf_map_lookup_elem(&unix_peer, &key);
	u64 p = s ? *s : 0;
	if (s)
		bpf_map_delete_elem(&unix_peer, &key);
	emit(K_UNIX_DGRAM, ret, len, p, 0, socket_inode(sock));
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/tcp_sendmsg")
int BPF_PROG(n_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
#else
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(n_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
#endif
{
	send_enter(sk);
	return 0;
}

// a1 the length asked for, a2 the connection's serial (0: not established), a3 the address family.
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/tcp_sendmsg")
int BPF_PROG(x_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size, int ret)
{
#else
SEC("kretprobe/tcp_sendmsg")
int x_tcp_sendmsg(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct sock *sk = (struct sock *)k.a[0];
	size_t size = k.a[1];
	int ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin())
		return 0;
	emit(K_TCP, ret, size, send_exit(sk), BPF_CORE_READ(sk, __sk_common.skc_family), NULL);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/unix_stream_sendmsg")
int BPF_PROG(n_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
#else
SEC("kprobe/unix_stream_sendmsg")
int BPF_KPROBE(n_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len)
#endif
{
	send_enter(HOT_SOCK_SK(sock));
	return 0;
}

// a1 the length asked for, a2 the connection's serial (0: not established); the object is the
// sending socket.
#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/unix_stream_sendmsg")
int BPF_PROG(x_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
#else
SEC("kretprobe/unix_stream_sendmsg")
int x_unix_stream_sendmsg(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct socket *sock = (struct socket *)k.a[0];
	size_t len = k.a[1];
	int ret = PT_REGS_RC(ctx);
#endif
	if (!cur_origin())
		return 0;
	emit(K_UNIX_STREAM, ret, len, send_exit(HOT_SOCK_SK(sock)), 0, socket_inode(sock));
	return 0;
}

// ---- sends through no hooked function (bn-sfo4) ----
//
// The send hooks above see a send only in the protocol functions they are attached to: tcp_sendmsg,
// udp_sendmsg, udpv6_sendmsg, unix_stream_sendmsg and unix_dgram_sendmsg. A socket whose send goes
// to another function (MPTCP, kernel TLS, espintcp, ping, raw, packet, SCTP, a sockmap's) sends with
// no record, however the socket reached the run: made by it (seccomp refuses the inet kinds it knows,
// bn-31ov), passed in with SCM_RIGHTS, or made another protocol than the one asked for by a host
// program on update_socket_protocol. lsm/socket_sendmsg runs before the protocol's function in every
// send that goes through sock_sendmsg, with the socket readable: the spike of 14.21 saw it for write,
// writev, send, sendto, sendmsg, sendfile, splice and io_uring's send, sendmsg, write and zero-copy
// send (inline and in its workers), on fourteen kinds of socket. An LSM program is never skipped by the
// kernel's recursion guard. Two sends pass it by:
//
// - a message of sendmmsg after the first, when its address is the same as that of the last message
//   sent (____sys_sendmsg sends it through sock_sendmsg_nosec): fentry/____sys_sendmsg makes the
//   kernel's own test, on the same values, and makes the same check when the test says the LSM hook
//   will be skipped (review F2 of bn-sfo4; observed-native's filter also refuses sendmmsg);
// - an AF_XDP socket, which transmits from its rings without a send: see "AF_XDP" below.
//
// The check sorts the socket by the kernel's own objects, whose addresses the loader resolves from
// /proc/kallsyms (typeless ksyms; the load fails when one is missing or hidden):
//
// - AF_UNIX: hooked when its ops' sendmsg is unix_stream_sendmsg, unix_dgram_sendmsg or
//   unix_seqpacket_sendmsg, which sends through unix_dgram_sendmsg;
// - AF_INET, AF_INET6: hooked when its ops' sendmsg is inet_sendmsg or inet6_sendmsg, its sk_prot is
//   tcp_prot, tcpv6_prot, udp_prot or udpv6_prot, and, for TCP, it has no upper-layer protocol
//   (icsk_ulp_ops): kernel TLS and espintcp send through their own functions, and a ULP is counted
//   unhooked even where it keeps tcp_sendmsg. On the reference kernel both of its ULPs a run can set
//   replace sk_prot too, so the ULP term decides alone only for a ULP that keeps tcp_prot; the guest
//   test gives one with a test module;
// - AF_NETLINK with protocol NETLINK_ROUTE, which seccomp lets a run make: hooked when the send's
//   destination is the kernel (port 0, no group), from the message's address when it has one, else
//   from the socket's connected destination; a request that changes the kernel's state needs
//   CAP_NET_ADMIN of the sender, which the kernel checks on every message. A destination set by
//   connect() is not checked again at the send, so a socket connected to a user peer or a group
//   outside the run and passed in sends to it: that is unhooked (review th-s2lqjj of cr-oy7mo7);
// - every other socket is unhooked.
//
// An unhooked send writes one K_SEND_UNHOOKED record, and the evaluator makes the run incomplete,
// naming the protocol: a1 the socket's family | type << 16 | protocol << 32; a2 and a3 the name of a
// TCP socket's upper-layer protocol (16 bytes, NUL-padded, little-endian); ret the length asked for;
// the socket as the object. It is written before the send, whatever the send then returns. A send an
// earlier BPF LSM program refused (`ret`) writes nothing.
//
// A socket's sk_prot can change between this check and the protocol's dispatch, which reads it
// unlocked: another task holding the socket sets an upper-layer protocol (espintcp, which needs no
// privilege), or the host puts it in a sockmap. The spike saw 3 of 322,187 sends sorted as TCP reach
// espintcp_sendmsg instead (14.21). So a hooked inet send leaves a mark in the task's origin (`pend`),
// which the entry of tcp_sendmsg, udp_sendmsg or udpv6_sendmsg clears in the same task (the entry of
// unix_stream_sendmsg clears it too, which changes nothing: every check reads the mark before it sets
// one). A mark still
// set at the task's next send, or when the task is freed (lsm/task_free, before its run's live count
// drops), is a send that reached none of them: one K_SEND_UNHOOKED record with R_SEND_UNREACHED, no
// object, and the family, type and protocol the mark kept. A UDP send whose implicit bind fails
// (EAGAIN, no free port) also leaves its mark, and reads incomplete: a false incomplete, never a false
// clean. A hooked fentry the recursion guard skipped does the same, and is loss already. Unix sockets
// take no mark: their ops' sendmsg never changes, and a seqpacket send on an unconnected socket fails
// before unix_dgram_sendmsg.
//
// A route netlink send let through to the kernel leaves the same mark, which the entry of
// netlink_unicast clears when a user socket sends to port 0. Another holder can connect the socket
// between the check and the send, which reads its destination unlocked: so while a run task holds a
// route netlink mark, a user socket's netlink_unicast to another port, or its broadcast, writes the
// record there with R_SEND_UNREACHED (a2 the port, a3 the group) and clears the mark. The broadcast
// is seen at netlink_broadcast_filtered as well as netlink_broadcast: on the reference kernel
// netlink_sendmsg has netlink_broadcast inlined, and calls netlink_broadcast_filtered (a group race
// read clean with netlink_broadcast alone). And a netlink_unicast to port 0 from a socket whose
// connected group is set (dst_group) is recorded too, in case a kernel inlines both: the send may
// have gone to the group first. A send whose destination the check saw was not the kernel was
// recorded there and left no mark. The
// kernel's own sockets (NETLINK_F_KERNEL_SOCKET: its replies and notifications, sent inside the
// request) are not judged. A failed send that returns before netlink_unicast (no memory, a message
// past the send buffer) leaves its mark: a false incomplete, never a false clean, as is an entry the
// recursion guard skipped. So does an address the kernel refuses (too short, or of another family),
// which the check lets through as the kernel's; a send to a user port or group is recorded at the
// check even when the kernel then refuses it (EPERM without CAP_NET_ADMIN); and a send with an
// explicit kernel address on a socket connected to a group is recorded at netlink_unicast, which
// reads the connected group (open LOW th-33j3n5 of cr-oy7mo7, accepted as a limit). Each is a false
// incomplete (plan 14.21, Limits).
//
// With SENSOR_PLANT_NO_BACKSTOP (test builds), these programs write nothing and leave no mark; with
// SENSOR_PLANT_NO_PENDING, they leave no mark; with SENSOR_PLANT_NO_NEXT_CHECK, a send does not look
// for the mark of the task's last send; with SENSOR_PLANT_NO_MMSG, the entry of ____sys_sendmsg makes
// no check; with SENSOR_PLANT_ULP_IGNORED, a TCP socket's upper-layer protocol is not looked at; with
// SENSOR_PLANT_NO_XDP, the AF_XDP entries write nothing.
#if (defined(SENSOR_PLANT_NO_BACKSTOP) || defined(SENSOR_PLANT_NO_PENDING) ||                          \
     defined(SENSOR_PLANT_NO_NEXT_CHECK) || defined(SENSOR_PLANT_NO_MMSG) ||                            \
     defined(SENSOR_PLANT_ULP_IGNORED) || defined(SENSOR_PLANT_NO_XDP)) &&                              \
	!defined(SENSOR_TEST)
#error "the backstop's plants are for test builds"
#endif

#define R_SEND_UNREACHED 0x2000000 // a send let through as hooked that reached no hooked function
#define AF_NETLINK_ 16
#define NETLINK_ROUTE_ 0
#define IPPROTO_TCP_ 6
#define SOCK_STREAM_ 1
// pend: PEND_SET | family << 8 | protocol << 16 | type << 24 (each fits 8 bits for TCP and UDP).
#define PEND_SET 1

extern const void tcp_prot __ksym;
extern const void tcpv6_prot __ksym;
extern const void udp_prot __ksym;
extern const void udpv6_prot __ksym;
extern const void inet_sendmsg __ksym;
extern const void inet6_sendmsg __ksym;
extern const void unix_stream_sendmsg __ksym;
extern const void unix_dgram_sendmsg __ksym;
extern const void unix_seqpacket_sendmsg __ksym;

// `freed`: written at lsm/task_free, after the task's cgroups are released, so no cgroup is named.
static __always_inline void unhooked_rec(struct origin *o, struct task_struct *t, u64 ftp, u64 ulp_lo,
					 u64 ulp_hi, s64 len, struct obj ob, u32 xflags, int freed)
{
	struct ev *e = reserve(K_SEND_UNHOOKED, o, t);
	if (!e)
		return;
	if (freed)
		e->cgid = 0;
	e->ret = len;
	e->a1 = ftp;
	e->a2 = ulp_lo;
	e->a3 = ulp_hi;
	e->dev = ob.dev;
	e->ino = ob.ino;
	e->mode = ob.mode;
	e->flags |= xflags;
	bpf_ringbuf_submit(e, 0);
}

// ---- io_uring, used by a run task (bn-3r89; docs/sandbox-plan.md 14.32) ----
//
// No io_uring read or write reaches a hook of this sensor: io_read and io_write call the file's
// read_iter and write_iter directly, in the submitter's inline attempt and in an io-wq worker alike
// (14.12: vfs_write was not reached). observed-native refuses io_uring in seccomp and a policy run's
// task an io_uring instance (own_anon, below), but a run admitted with ADMIT has neither. So every
// use of io_uring by a run task writes one K_IO_URING record, and the evaluator makes the run
// incomplete (`unhooked-io-uring-<how>`); the requests themselves stay unrecorded and unclaimed.
// a1 says how:
//
// - URING_MADE: a run task made an instance (lsm/inode_init_security_anon, the anonymous inode
//   "[io_uring]"), its inode the record's object. Its SQPOLL thread and io-wq workers are threads the
//   kernel creates for the task (create_io_thread through copy_process), so they carry its origin.
// - URING_SUBMIT: a run task submitted requests (fentry/io_submit_sqes, which io_uring_enter, whatever
//   its ABI, and the SQPOLL thread both call; a2 the count asked for, a3 the ring's setup flags). This
//   is what covers a ring made before admission, inherited or received with SCM_RIGHTS: its
//   submissions are a run task's call. A tracing program: one the recursion guard skips is counted and
//   makes the run incomplete.
// - URING_MAPPED: a run task mapped a ring's file (lsm/mmap_file, f_op io_uring_fops), its inode the
//   object. A ring made outside the run with SQPOLL submits in its creator's thread, outside every
//   run, from the stores of whoever has its submission queue mapped; the mapping is the run's only call.
// - URING_REGISTER: a run task registered something with a ring (tp_btf/io_uring_register, raised
//   after every io_uring_register(2) on a ring; a2 the opcode, a3 the result): registered files and
//   buffers are the run's descriptors and memory, which a request then uses with no descriptor
//   lookup of its own, whichever thread submits it. A tracing program, as URING_SUBMIT's.
//
// - URING_MESSAGED: a run task posted a completion into a ring with IORING_REGISTER_SEND_MSG_RING and
//   no ring of its own (fentry/io_uring_sync_msg_ring), below.
// - URING_HELD: the run's root held a ring when it was admitted: the service's walk of the root just
//   after its registration (iter/task respond, RM_URING, below) found a mapping of a ring's file
//   (a2 bit URING_HELD_MAPPED) or a ring in its descriptor table (URING_HELD_FD), or could not look
//   (URING_HELD_UNCHECKED: the mapping lock was contended, or the table was past the walk's reach),
//   or the root has an io_uring task context (URING_HELD_TASK: task->io_uring, made at a task's
//   first submission or ring registration and kept until the task is freed). The context is what
//   a request submitted before the admission and still pending runs by, and what holds a ring
//   registered with IORING_REGISTER_RING_FDS, which is in no descriptor table: a root that
//   queued a read linked to a write, unmapped and closed its ring, would write after its
//   enrollment, in its own context, with no call of the run's (independent review of bn-3r89,
//   finding 1). With SENSOR_PLANT_NO_URING_TASK (test builds), it is not looked at.
//   A ring made outside and mapped into the root before its admission submits through its maker's
//   SQPOLL thread from the root's stores alone, and requests submitted before the admission can
//   complete after it: neither makes a call of the run's. A ring the root gets after the walk it
//   gets by a call of a run task (a ring is refused in SCM_RIGHTS; pidfd_getfd and /proc/PID/fd need
//   ptrace access, which the guard refuses toward any task outside the run), and that call or the
//   ring's use is recorded above.
//
// - URING_UNMAPPED: a run task removed a mapping of a ring's file (fentry/remove_vma: munmap, the
//   old range of an mremap, and the mapping's teardown when its last user exits or execs), its inode
//   the object. Between a root's enrollment and the walk, a root that is not parked can store a
//   request into a ring mapped before its admission and unmap it (review th-3jtn35): the walk then
//   finds nothing, and this record is the run's. A tracing program, as URING_SUBMIT's. With
//   SENSOR_PLANT_NO_URING_UNMAP (test builds) it writes nothing.
//
// Not covered: a ring whose rings are in memory its maker gave
// (IORING_SETUP_NO_MMAP), shared with the run, with an SQPOLL thread outside the run: the run's
// stores into that memory are stores through a mapping (14.17), as to any outside process sharing
// memory with it. With SENSOR_PLANT_NO_IO_URING (test builds), no record is written.
#if defined(SENSOR_PLANT_NO_IO_URING) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_IO_URING is for test builds"
#endif
#if defined(SENSOR_PLANT_NO_URING_UNMAP) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_URING_UNMAP is for test builds"
#endif
#if defined(SENSOR_PLANT_NO_SHARED_HELD) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_SHARED_HELD is for test builds"
#endif
#if defined(SENSOR_PLANT_SHARED_PROT) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_SHARED_PROT is for test builds"
#endif
#if defined(SENSOR_PLANT_MM_SHARED_IGNORED) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_MM_SHARED_IGNORED is for test builds"
#endif
#if defined(SENSOR_TEST_VMSHARE_FAIL) && !defined(SENSOR_TEST)
#error "SENSOR_TEST_VMSHARE_FAIL is for test builds"
#endif
#if defined(SENSOR_PLANT_NO_URING_TASK) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_URING_TASK is for test builds"
#endif
#if defined(SENSOR_PLANT_NO_VM_WATCH) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_VM_WATCH is for test builds"
#endif
#if defined(SENSOR_PLANT_WALK_THREADS_IGNORED) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_WALK_THREADS_IGNORED is for test builds"
#endif

#define URING_MADE 1
#define URING_SUBMIT 2
#define URING_MAPPED 3
#define URING_REGISTER 4
#define URING_HELD 5
#define URING_MESSAGED 6
#define URING_UNMAPPED 7

extern const void io_uring_fops __ksym;

// A K_IO_URING record of task t, of origin o.
static __always_inline void uring_rec_of(struct origin *o, struct task_struct *t, u64 how, u64 a2, u64 a3,
					 struct obj ob)
{
#ifdef SENSOR_PLANT_NO_IO_URING
	if (o)
		return;
#endif
	struct ev *e = reserve(K_IO_URING, o, t);
	if (!e)
		return;
	e->a1 = how;
	e->a2 = a2;
	e->a3 = a3;
	e->dev = ob.dev;
	e->ino = ob.ino;
	e->mode = ob.mode;
	bpf_ringbuf_submit(e, 0);
}

// A K_IO_URING record of the current task, of origin o.
static __always_inline void uring_rec(struct origin *o, u64 how, u64 a2, u64 a3, struct obj ob)
{
	uring_rec_of(o, bpf_get_current_task_btf(), how, a2, a3, ob);
}

SEC("fentry/io_submit_sqes")
int BPF_PROG(n_io_submit_sqes, struct io_ring_ctx *ring, unsigned int nr)
{
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct obj none = {};
	uring_rec(o, URING_SUBMIT, nr, BPF_CORE_READ(ring, flags), none);
	return 0;
}

SEC("tp_btf/io_uring_register")
int BPF_PROG(t_io_uring_register, void *ring, unsigned int opcode, unsigned int nr_files, unsigned int nr_bufs,
	     long ret)
{
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct obj none = {};
	uring_rec(o, URING_REGISTER, opcode, ret, none);
	return 0;
}

// The one registration that names no ring of the caller's: IORING_REGISTER_SEND_MSG_RING with fd -1
// (io_uring_register_blind), which posts a completion with the caller's data into the ring at
// sqe->fd, a descriptor of the caller's, and raises no io_uring_register tracepoint. a2 the
// message's target descriptor. (The other blind registrations, QUERY, RESTRICTIONS and BPF_FILTER,
// read the kernel's limits or restrict the caller itself.)
SEC("fentry/io_uring_sync_msg_ring")
int BPF_PROG(n_io_uring_sync_msg_ring, struct io_uring_sqe *sqe)
{
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct obj none = {};
	uring_rec(o, URING_MESSAGED, BPF_CORE_READ(sqe, fd), 0, none);
	return 0;
}

// The test build's hold of a send between its check and its dispatch (tcfg[T_SLOW_SEND]).
static __always_inline void test_slow_send(void)
{
#ifdef SENSOR_TEST
	if (test_current_is(T_SLOW_SEND))
		for (int i = 0; i < 32; i++)
			bpf_loop(1 << 23, test_spin, NULL, 0);
#endif
}

// The mark of a send let through as hooked (bn-sfo4): family, protocol and type.
static __always_inline void pend_set(struct origin *o, u16 family, u16 protocol, u16 type)
{
#ifndef SENSOR_PLANT_NO_PENDING
	o->pend = PEND_SET | (u32)(family & 0xff) << 8 | (u32)(protocol & 0xff) << 16 | (u32)(type & 0xff) << 24;
#endif
}

// A route netlink send's destination: the message's address when it has one, else the socket's
// connected one. True when it is the kernel. An address the kernel refuses (shorter than
// sockaddr_nl, or of another family) sends nothing, and is let through as the kernel's: its mark is
// never cleared, a false incomplete; one that cannot be read is not the kernel.
static __always_inline int nl_to_kernel(struct sock *sk, struct msghdr *msg, u32 *portid, u32 *group)
{
	int namelen = BPF_CORE_READ(msg, msg_namelen);
	if (namelen) {
		struct sockaddr_nl a = {};
		if (namelen < (int)sizeof(a))
			return 1;
		void *name = BPF_CORE_READ(msg, msg_name);
		if (!name || bpf_probe_read_kernel(&a, sizeof(a), name)) {
			*portid = ~0U;
			return 0;
		}
		if (a.nl_family != AF_NETLINK_)
			return 1;
		*portid = a.nl_pid;
		*group = a.nl_groups;
	} else {
		*portid = BPF_CORE_READ((struct netlink_sock *)sk, dst_portid);
		*group = BPF_CORE_READ((struct netlink_sock *)sk, dst_group);
	}
	return !*portid && !*group;
}

// The task's pending mark, if still set: the send it marked reached no hooked function. `freed`: at
// lsm/task_free.
static __always_inline void pend_check(struct origin *o, struct task_struct *t, int freed)
{
	u32 p = o->pend;
	if (!p)
		return;
	o->pend = 0;
	struct obj none = {};
	u64 ftp = (u64)((p >> 8) & 0xff) | (u64)(p >> 24) << 16 | (u64)((p >> 16) & 0xff) << 32;
	unhooked_rec(o, t, ftp, 0, 0, 0, none, R_SEND_UNREACHED, freed);
}

// A send's check, before it: first the mark of the task's last send, then the sort of this one.
static __always_inline void send_check(struct origin *o, struct task_struct *t, struct socket *sock,
				       struct msghdr *msg, s64 size)
{
#ifndef SENSOR_PLANT_NO_NEXT_CHECK
	pend_check(o, t, 0);
#endif
#ifdef SENSOR_PLANT_NO_BACKSTOP
	if (sock)
		return;
#endif
	struct sock *sk = BPF_CORE_READ(sock, sk);
	const struct proto_ops *ops = BPF_CORE_READ(sock, ops);
	void *send = ops ? (void *)BPF_CORE_READ(ops, sendmsg) : NULL;
	u16 family = 0, type = 0, protocol = 0;
	void *prot = NULL;
	if (sk) {
		family = BPF_CORE_READ(sk, __sk_common.skc_family);
		type = BPF_CORE_READ(sk, sk_type);
		protocol = BPF_CORE_READ(sk, sk_protocol);
		prot = BPF_CORE_READ(sk, __sk_common.skc_prot);
	}
	u64 ulp[2] = {};
	if (family == AF_UNIX_) {
		if (send == &unix_stream_sendmsg || send == &unix_dgram_sendmsg || send == &unix_seqpacket_sendmsg)
			return;
	} else if (family == AF_INET_ || family == AF_INET6_) {
		int tcp = prot == &tcp_prot || prot == &tcpv6_prot;
		int udp = prot == &udp_prot || prot == &udpv6_prot;
		const struct tcp_ulp_ops *u = NULL;
		if (protocol == IPPROTO_TCP_ && type == SOCK_STREAM_) {
			u = BPF_CORE_READ((struct inet_connection_sock *)sk, icsk_ulp_ops);
			if (u)
				bpf_probe_read_kernel_str(ulp, sizeof(ulp), &u->name);
		}
#ifdef SENSOR_PLANT_ULP_IGNORED
		u = NULL;
#endif
		if ((send == &inet_sendmsg || send == &inet6_sendmsg) && (udp || (tcp && !u))) {
			pend_set(o, family, protocol, type);
			test_slow_send();
			return;
		}
	} else if (family == AF_NETLINK_ && protocol == NETLINK_ROUTE_ && sk) {
		u32 portid = 0, group = 0;
		if (nl_to_kernel(sk, msg, &portid, &group)) {
			pend_set(o, family, protocol, type);
			test_slow_send();
			return;
		}
		ulp[0] = portid;
		ulp[1] = group;
	}
	unhooked_rec(o, t, (u64)family | (u64)type << 16 | (u64)protocol << 32, ulp[0], ulp[1], size,
		     obj_of(socket_inode(sock)), 0, 0);
}

// The note of a run thread's send for its protocol's entry (send_sk): the socket and its sk_net.
static __always_inline void send_note(struct socket *sock)
{
	struct sock *sk = sock ? sock->sk : NULL;
	u64 key = bpf_get_current_pid_tgid();
	if (!sk) {
		bpf_map_delete_elem(&send_sk, &key);
		return;
	}
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, 0);
	struct send_note note = {.sk = (u64)sk, .net = (u64)n};
	bpf_map_update_elem(&send_sk, &key, &note, BPF_ANY);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size, int ret)
{
	struct origin *o = cur_origin();
	if (ret || !o)
		return ret;
	send_note(sock);
	send_check(o, bpf_get_current_task_btf(), sock, msg, size);
	return ret;
}

// ____sys_sendmsg's own test for a message of sendmmsg it sends past the LSM hook: an address, of the
// length of the last message sent and equal to it byte for byte. The address is the kernel's copy
// (msg_namelen at most sizeof(struct sockaddr_storage)), and used_address its own record.
static __always_inline int mmsg_skips_check(struct msghdr *msg, struct used_address *used)
{
	void *name = BPF_CORE_READ(msg, msg_name);
	int namelen = BPF_CORE_READ(msg, msg_namelen);
	u32 len = BPF_CORE_READ(used, name_len);
	if (!name || (u32)namelen != len || len > sizeof(struct __kernel_sockaddr_storage))
		return 0;
	struct __kernel_sockaddr_storage a, b;
	if (bpf_probe_read_kernel(&a, sizeof(a), &used->name) || bpf_probe_read_kernel(&b, sizeof(b), name))
		return 1; // unreadable: checked, which errs to a record
	const u8 *pa = (const u8 *)&a, *pb = (const u8 *)&b;
	for (u32 i = 0; i < sizeof(a); i++) {
		if (i >= len)
			break;
		if (pa[i] != pb[i])
			return 0;
	}
	return 1;
}

// The test build's hold of a message of sendmmsg that will pass the LSM hook, before its check
// (tcfg[T_SLOW_MMSG]).
static __always_inline void test_slow_mmsg(void)
{
#ifdef SENSOR_TEST
	if (test_current_is(T_SLOW_MMSG))
		for (int i = 0; i < 32; i++)
			bpf_loop(1 << 23, test_spin, NULL, 0);
#endif
}

// Each message of sendmmsg (used_address set; sendmsg and io_uring pass none; the first message finds
// name_len UINT_MAX): the check, when the kernel will send it past lsm/socket_sendmsg. An earlier BPF
// LSM verdict is not in play: that hook does not run for it.
SEC("fentry/____sys_sendmsg")
int BPF_PROG(n_sys_sendmsg, struct socket *sock, struct msghdr *msg, unsigned int flags,
	     struct used_address *used)
{
	if (!used)
		return 0;
	struct origin *o = cur_origin();
	if (!o || !mmsg_skips_check(msg, used))
		return 0;
	test_slow_mmsg();
	send_note(sock);
#ifndef SENSOR_PLANT_NO_MMSG
	send_check(o, bpf_get_current_task_btf(), sock, msg, BPF_CORE_READ(msg, msg_iter.count));
#endif
	return 0;
}

// ---- AF_XDP (review F1 of bn-sfo4) ----
//
// An AF_XDP socket transmits the frames its transmit ring names, from memory the socket's owner
// registered: in copy mode from xsk_sendmsg or xsk_poll, in zero-copy mode from the driver, after a
// wakeup or on its own. So a run can send on one, made or passed in, with no send at all: register
// memory, make the rings, map the transmit ring, bind, write a descriptor and poll (the review's
// probe 9 read clean). Every call of a run task that makes an AF_XDP socket transmit, or lets it, is
// recorded as an unhooked send (K_SEND_UNHOOKED, family 44, `unhooked-send-xdp`), whatever the
// socket's state: its bind, a mapping of any of its rings, a poll and a receive (a receive wakes a
// zero-copy driver, which may transmit), at the entries of xsk_bind, xsk_mmap, xsk_poll and
// xsk_recvmsg; xsk_sendmsg passes lsm/socket_sendmsg. a2 names the call (its name, NUL-padded), ret
// is 0 (a receive: the length asked for). This errs broad: a socket that only receives reads
// incomplete too. A setsockopt that makes rings or registers memory is not recorded: it transmits
// nothing, and the rings cannot be written without a mapping. The entries are tracing programs: one
// the recursion guard skips is loss, and the run reads incomplete for it.
#define AF_XDP_ 44
#define XDP_BIND 0x646e6962ULL	     // "bind"
#define XDP_MMAP 0x70616d6dULL	     // "mmap"
#define XDP_POLL 0x6c6c6f70ULL	     // "poll"
#define XDP_RECVMSG 0x67736d76636572ULL // "recvmsg"

static __always_inline void xdp_rec(struct socket *sock, u64 call, s64 len)
{
#ifdef SENSOR_PLANT_NO_XDP
	if (sock)
		return;
#endif
	struct origin *o = cur_origin();
	if (!o || !sock)
		return;
	struct sock *sk = BPF_CORE_READ(sock, sk);
	u16 type = sk ? BPF_CORE_READ(sk, sk_type) : 0;
	u16 protocol = sk ? BPF_CORE_READ(sk, sk_protocol) : 0;
	unhooked_rec(o, bpf_get_current_task_btf(), (u64)AF_XDP_ | (u64)type << 16 | (u64)protocol << 32, call,
		     0, len, obj_of(socket_inode(sock)), 0, 0);
}

SEC("fentry/xsk_bind")
int BPF_PROG(n_xsk_bind, struct socket *sock)
{
	xdp_rec(sock, XDP_BIND, 0);
	return 0;
}

SEC("fentry/xsk_mmap")
int BPF_PROG(n_xsk_mmap, struct file *file, struct socket *sock)
{
	xdp_rec(sock, XDP_MMAP, 0);
	return 0;
}

SEC("fentry/xsk_poll")
int BPF_PROG(n_xsk_poll, struct file *file, struct socket *sock)
{
	xdp_rec(sock, XDP_POLL, 0);
	return 0;
}

SEC("fentry/xsk_recvmsg")
int BPF_PROG(n_xsk_recvmsg, struct socket *sock, struct msghdr *m, size_t len)
{
	xdp_rec(sock, XDP_RECVMSG, len);
	return 0;
}

// A user route netlink socket's delivery in a run task that holds a route netlink mark (bn-sfo4):
// to the kernel (port 0) it clears the mark; to another port, or to a group, the send the check let
// through as the kernel's went to another party: recorded, R_SEND_UNREACHED. The kernel's own
// sockets send replies and notifications inside the request, and are not judged.
static __always_inline void nl_deliver(struct sock *ssk, struct sk_buff *skb, u32 portid, u32 group,
				       int broadcast)
{
#ifdef SENSOR_PLANT_NO_BACKSTOP
	if (ssk)
		return;
#endif
	struct origin *o = cur_origin();
	if (!o || !ssk)
		return;
	if (BPF_CORE_READ(ssk, __sk_common.skc_family) != AF_NETLINK_ ||
	    BPF_CORE_READ(ssk, sk_protocol) != NETLINK_ROUTE_)
		return;
	unsigned long nlflags = BPF_CORE_READ((struct netlink_sock *)ssk, flags);
	if (nlflags & (1UL << NETLINK_F_KERNEL_SOCKET))
		return;
	u32 p = o->pend;
	if (!p || ((p >> 8) & 0xff) != AF_NETLINK_)
		return;
	o->pend = 0;
	if (!broadcast && !portid) {
		group = BPF_CORE_READ((struct netlink_sock *)ssk, dst_group);
		if (!group)
			return;
	}
	struct task_struct *t = bpf_get_current_task_btf();
	u16 type = BPF_CORE_READ(ssk, sk_type);
	s64 len = skb ? BPF_CORE_READ(skb, len) : 0;
	unhooked_rec(o, t, (u64)AF_NETLINK_ | (u64)type << 16 | (u64)NETLINK_ROUTE_ << 32, portid, group, len,
		     obj_of(socket_inode(BPF_CORE_READ(ssk, sk_socket))), R_SEND_UNREACHED, 0);
}

SEC("fentry/netlink_unicast")
int BPF_PROG(n_netlink_unicast, struct sock *ssk, struct sk_buff *skb, u32 portid, int nonblock)
{
	nl_deliver(ssk, skb, portid, 0, 0);
	return 0;
}

SEC("fentry/netlink_broadcast")
int BPF_PROG(n_netlink_broadcast, struct sock *ssk, struct sk_buff *skb, u32 portid, u32 group, gfp_t allocation)
{
	nl_deliver(ssk, skb, portid, group, 1);
	return 0;
}

SEC("fentry/netlink_broadcast_filtered")
int BPF_PROG(n_netlink_bcast_filtered, struct sock *ssk, struct sk_buff *skb, u32 portid, u32 group)
{
	nl_deliver(ssk, skb, portid, group, 1);
	return 0;
}

// ---- socket release (bn-1wy5) ----

// A socket that holds a connection's serial, or a Unix socket a run task created, is destroyed: one
// K_SK_RELEASE record, a1 the serial (0: none), a2 the instance (0: none) with the socket's identity
// as dev and ino, for the run the storage names; a3 that run slot's sequence counter just after the
// serial was given, and ret the same for the instance (0 for a value the record does not carry).
// Each value keeps its own counter: a Unix socket made in one run of a slot can be connected in a
// later run of the same slot (cr-398j2m). The detector then lets the
// serial go, and the judge the created socket, so both count live sockets (docs/sandbox-plan.md
// 14.20). When the serial and the instance were given in different run slots, each gets its own
// record.
//
// sk_destruct runs once for every socket freed, in __sk_free, before the socket's storage is freed
// (at once, or after an RCU grace period for SOCK_RCU_FREE sockets): the spike of 14.20 saw every
// Unix, IPv4 and IPv6 socket it destroyed there with its storage. It can run in any task, softirq
// included, long after the run's last task: so the record takes its run from the storage, never
// from the task, and takes no sequence number (the run's numbers prove its records complete up to
// its closure, which a release may come after). The collector admits it to the run open on the
// slot, outside the run's numbers, and drops it when none is. Of the values, it keeps those whose
// counter is above that run's start, and drops the record when it keeps none: a value at or below
// was given in an earlier run of the slot (a socket that outlived its run).
//
// The task the program runs in is not the run's as a rule (softirq, another process): the record
// names no task (pid, tgid and comm 0), and has R_OFF_TASK when that task is not of the record's run.
//
// A release that is lost (the ring full, counted in G_RELEASE_LOST; the program skipped by the
// recursion guard; storage unreadable in hard interrupt context) leaves the serial to the
// detector's eviction and the socket in the judge's budget, as before this record: it never makes a
// send read clean. So this program's recursion misses are not loss (collect.rs). With
// SENSOR_PLANT_NO_RELEASE (test builds), no release is written.
#if defined(SENSOR_PLANT_NO_RELEASE) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_RELEASE is for test builds"
#endif

static __always_inline void release_rec(u64 run, u64 conn, u64 conn_seq, u64 inst, u64 inst_seq, u64 dev,
					u64 ino)
{
	if (!run || run >= MAXRUN)
		return;
	struct origin *o = cur_origin();
	u32 off = !o || o->run != run ? R_OFF_TASK : 0;
	struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		bump(&gc, G_RELEASE_LOST);
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->magic = EV_MAGIC;
	e->kind = K_SK_RELEASE;
	e->size = sizeof(*e);
	e->epoch = cfgv(C_EPOCH);
	e->run = run;
	e->ts = bpf_ktime_get_ns();
	e->a1 = conn;
	e->a2 = inst;
	e->a3 = conn_seq;
	e->ret = (s64)inst_seq;
	e->dev = dev;
	e->ino = ino;
	e->flags = off;
	bpf_ringbuf_submit(e, 0);
}

SEC("fentry/sk_destruct")
int BPF_PROG(n_sk_destruct, struct sock *sk)
{
#ifdef SENSOR_PLANT_NO_RELEASE
	if (sk)
		return 0;
#endif
	struct sk_net *n = bpf_sk_storage_get(&sk_net, sk, 0, 0);
	if (!n)
		return 0;
	u64 conn = n->conn, inst = n->inst;
	if (conn && inst && n->conn_run == n->inst_run) {
		release_rec(n->conn_run, conn, n->conn_seq, inst, n->inst_seq, n->dev, n->ino);
		return 0;
	}
	if (conn)
		release_rec(n->conn_run, conn, n->conn_seq, 0, 0, 0, 0);
	if (inst)
		release_rec(n->inst_run, 0, 0, inst, n->inst_seq, n->dev, n->ino);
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
	struct origin *o = cur_origin();
	if (!o)
		return;
	send_reached(o);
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

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/udp_sendmsg")
int BPF_PROG(n_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
#else
SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(n_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
#endif
{
	udp_enter(K_UDP_ENTRY, sk, msg, len, 0);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/ip_send_skb")
int BPF_PROG(ip_send_skb, struct net *net, struct sk_buff *skb)
#else
SEC("kprobe/ip_send_skb")
int BPF_KPROBE(ip_send_skb, struct net *net, struct sk_buff *skb)
#endif
{
	udp_headers(skb, 0);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/udp_sendmsg")
int BPF_PROG(x_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
#else
SEC("kretprobe/udp_sendmsg")
int x_udp_sendmsg(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct sock *sk = (struct sock *)k.a[0];
	size_t len = k.a[1];
	int ret = PT_REGS_RC(ctx);
#endif
	udp_exit(K_UDP, sk, len, ret, 0);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/udpv6_sendmsg")
int BPF_PROG(n_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
#else
SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(n_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len)
#endif
{
	udp_enter(K_UDP6_ENTRY, sk, msg, len, 1);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fentry/ip6_send_skb")
int BPF_PROG(ip6_send_skb, struct sk_buff *skb)
#else
SEC("kprobe/ip6_send_skb")
int BPF_KPROBE(ip6_send_skb, struct sk_buff *skb)
#endif
{
	udp_headers(skb, 1);
	return 0;
}

#ifdef SENSOR_HOT_TRAMPOLINE
SEC("fexit/udpv6_sendmsg")
int BPF_PROG(x_udpv6_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
#else
SEC("kretprobe/udpv6_sendmsg")
int x_udpv6_sendmsg(struct pt_regs *ctx)
{
	if (!bpf_session_is_return(ctx))
		return ks_enter(ctx, PT_REGS_PARM1(ctx), PT_REGS_PARM3(ctx), 0, 0);
	struct kargs k;
	if (!ks_args(ctx, &k))
		return 0;
	struct sock *sk = (struct sock *)k.a[0];
	size_t len = k.a[1];
	int ret = PT_REGS_RC(ctx);
#endif
	udp_exit(K_UDP6, sk, len, ret, 1);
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

// ---- cgroup departure and return (S05; bn-g5qr) ----
//
// The kernel raises cgroup_attach_task only after a migration through cgroup.procs or
// cgroup.threads succeeded (cgroup_attach_task() in kernel/cgroup/cgroup.c: `if (!ret)
// TRACE_CGROUP_PATH(attach_task, ...)`), so a move the kernel refuses (EBUSY, say) writes nothing.
// One record names the task moved (its origin and pidfs inode; for a move of a process, the thread
// group's leader, and the move is the whole group's), the mover (the current task), and the source
// and destination cgroups on the default hierarchy:
//
//   dev  the source cgroup's ID, from the note n_cgroup_attach_task left; 0 if none was left
//   ino  the destination cgroup's ID
//   a1   CG_THREADGROUP for a move of the whole thread group; CG_OTHER_HIERARCHY for a move within
//        a cgroup v1 hierarchy, which leaves the task's cgroup on the default hierarchy as it was;
//        CG_NONE_MOVED when no task of the move is in the destination
//   a2   the mover's pidfs inode
//   a3   the mover's run slot << 32 | its thread group ID; slot 0 for a mover outside every run
//
// A run task can leave its cgroup in one other way: clone3(CLONE_INTO_CGROUP) puts a child in
// another cgroup and raises no cgroup_attach_task (14.5). native's and observed-native's filter
// refuse clone3 with ENOSYS, so no run task can make that call.
//
// Every call of cgroup_attach_task() holds cgroup_mutex (its comment, and each caller:
// __cgroup_procs_write, cgroup1's procs write, cgroup_transfer_tasks, cgroup_attach_task_all). So
// one tracepoint program runs at a time, and the recursion guard of a tracing program, which skips
// a call while the same program is held on the CPU by a task preempted inside it (14.22), cannot
// skip one: the second mover waits for the mutex the first holds. A skip would still be counted in
// the program's recursion_misses and charged to every open run as loss, as for every tracing
// program, so it could not pass unseen. One note at a time is likewise the whole state of the entry
// program below.
//
// A successful cgroup_attach_task() does not prove that the task named moved: the kernel skips an
// exiting task (cgroup_migrate_add_task: PF_EXITING) and still returns 0, so a zombie, or a
// thread group whose leader has exited, raises the tracepoint with nothing, or not the leader,
// moved (review th-2qa4ev). The program therefore looks, under the same locks (cgroup_mutex and
// the threadgroup lock keep the process's threads and their cgroups as they are), at the tasks of
// the move (the task, or the threads of its process, until one is found) for one now in the
// destination. None means nothing moved (CG_NONE_MOVED): it is kept and not judged. A task already
// in the destination before the call counts as in it too, so a move into a task's own cgroup is a
// stay. The walk keeps no count: the verifier proves an open-coded iterator's loop by finding its
// states equal, which a counter prevents.
#define CG_THREADGROUP 1
#define CG_OTHER_HIERARCHY 2
#define CG_NONE_MOVED 4

extern int bpf_iter_task_new(struct bpf_iter_task *it, struct task_struct *task,
			     unsigned int flags) __ksym;
extern struct task_struct *bpf_iter_task_next(struct bpf_iter_task *it) __ksym;
extern void bpf_iter_task_destroy(struct bpf_iter_task *it) __ksym;

#if defined(SENSOR_PLANT_MOVE_UNCHECKED) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_MOVE_UNCHECKED is for test builds"
#endif
#if defined(SENSOR_PLANT_MOVE_NAMED_ONLY) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_MOVE_NAMED_ONLY is for test builds"
#endif

#ifndef SENSOR_PLANT_NO_CGROUP_ATTACH
// Whether a task of the move is in `dst` now: `task` alone, or with `threadgroup` any thread of
// its process.
static __always_inline bool in_destination(struct task_struct *task, struct cgroup *dst, bool threadgroup)
{
#ifdef SENSOR_PLANT_MOVE_UNCHECKED
	return true;
#endif
#ifdef SENSOR_PLANT_MOVE_NAMED_ONLY
	threadgroup = false;
#endif
	if (!threadgroup)
		return (u64)BPF_CORE_READ(task, cgroups, dfl_cgrp) == (u64)dst;
	struct bpf_iter_task it;
	struct task_struct *t;
	bool in = false;
	bpf_iter_task_new(&it, task, BPF_TASK_ITER_PROC_THREADS);
	while ((t = bpf_iter_task_next(&it))) {
		if ((u64)BPF_CORE_READ(t, cgroups, dfl_cgrp) == (u64)dst) {
			in = true;
			break;
		}
	}
	bpf_iter_task_destroy(&it);
	return in;
}
#endif

#if defined(SENSOR_PLANT_NO_CGROUP_ATTACH) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_CGROUP_ATTACH is for test builds"
#endif

struct cg_note {
	u64 task, dst, src;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct cg_note);
} cg_note SEC(".maps");

// The source of a move: the leader's cgroup on the default hierarchy before the migration. A
// kprobe program cannot read task storage for a task it did not get as a trusted pointer, so this
// notes every move on the host; moves are rare, and the note is three words.
SEC("kprobe/cgroup_attach_task")
int BPF_KPROBE(n_cgroup_attach_task, struct cgroup *dst, struct task_struct *leader)
{
	u32 k = 0;
	struct cg_note *n = bpf_map_lookup_elem(&cg_note, &k);
	if (!n)
		return 0;
	n->task = (u64)leader;
	n->dst = (u64)dst;
	n->src = BPF_CORE_READ(leader, cgroups, dfl_cgrp, kn, id);
	return 0;
}

SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(cgroup_attach_task, struct cgroup *dst, const char *path, struct task_struct *task,
	     bool threadgroup)
{
	u32 k = 0;
	u64 src = 0;
	struct cg_note *n = bpf_map_lookup_elem(&cg_note, &k);
	if (n) {
		if (n->task == (u64)task && n->dst == (u64)dst)
			src = n->src;
		n->task = 0;
		n->dst = 0;
		n->src = 0;
	}
#ifdef SENSOR_PLANT_NO_CGROUP_ATTACH
	(void)src;
#else
	if (!task)
		return 0;
	struct origin *o = origin_of(task);
	if (!o)
		return 0;
	struct ev *e = reserve(K_CGROUP_ATTACH, o, task);
	if (!e)
		return 0;
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *mo = origin_of(cur);
	u64 flags = threadgroup ? CG_THREADGROUP : 0;
	// The task's cgroup on the default hierarchy is always of that hierarchy's root.
	if (BPF_CORE_READ(dst, root) != BPF_CORE_READ(task, cgroups, dfl_cgrp, root))
		flags |= CG_OTHER_HIERARCHY;
	else if (!in_destination(task, dst, threadgroup))
		flags |= CG_NONE_MOVED;
	e->dev = src;
	e->ino = BPF_CORE_READ(dst, kn, id);
	e->a1 = flags;
	e->a2 = pidfs_of(cur);
	e->a3 = (mo ? mo->run : 0) << 32 | (u32)BPF_CORE_READ(cur, tgid);
	bpf_ringbuf_submit(e, 0);
#endif
	return 0;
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
// A registered helper's thread makes a task (bn-285i): a thread or a child of the helper is the
// helper too, its mark copied with the slot and leader it serves. A task that cannot have the mark
// is refused with -ENOMEM, as a run task's child that cannot have an origin: a helper thread
// without it would write the ledger unobserved.
#define HELPER_COUNT_TRIES 8

// A helper's task refused for want of storage, counted against the slot only while the maker is its
// registered helper (bn-36lh): a mark that outlived its registration (a refused broker's) makes no
// later run of the slot incomplete. Not inlined: inlined, its test of the claim changed the register
// allocation of task_alloc's run-task path; called, that path is main's.
static __noinline void helper_storage_refused(struct origin *ho)
{
	struct rcnt *c = runc(ho->birth);
	if (c && helper_of(ho))
		__sync_fetch_and_add(&c->refuse_storage, 1);
}

static __always_inline int helper_alloc(struct origin *ho, struct task_struct *task)
{
	if (ho->run || !(ho->flags & O_HELPER))
		return 0;
	struct origin *co = NULL;
#ifdef SENSOR_TEST
	if (!test_current_is(T_FAIL_STORAGE))
#endif
		co = bpf_task_storage_get(&origin, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!co) {
		helper_storage_refused(ho);
		return 1;
	}
	co->run = 0;
	co->birth = ho->birth;
	co->parent_birth = 0;
	co->pidfs = ho->pidfs;
	co->flags = O_HELPER;
	co->pend = 0;
	// Counted only while the slot is still the registered helper's run and the maker's mark names its
	// registered leader (helper_of's test): a mark that outlived its claim (a broker whose run was
	// refused after its threads were marked) counts against no later run of the slot, whatever
	// helper that run registers.
	//
	// The test and the count are one step with respect to a release (bn-2183). The word (count and
	// generation) is read before the test, by a fully ordered atomic, and the count is a
	// compare-and-exchange from that value. The release deletes the claim and then steps the
	// generation. So a count whose test passed before the delete either lands before the step,
	// where the release sees it, or finds the word changed and tries again, and its next test
	// finds the claim gone. A fork held between its test and its count across a release and the
	// next enrollment of the slot no longer counts against that run, and no count is made between
	// that enrollment's read of the counters and its write. A word changed by another count or
	// free is tried again; after HELPER_COUNT_TRIES the task is refused (-ENOMEM), as one whose
	// mark cannot be had: a helper task the count does not hold could write after its run's fence.
	// Such a refusal is counted in gc[G_HELPER_CAS_REFUSED] (bn-36lh), so it reads apart from a
	// failure of the task's storage.
	struct rcnt *c = runc(ho->birth);
	if (!c)
		return 0;
	for (int i = 0; i < HELPER_COUNT_TRIES; i++) {
#ifdef SENSOR_TEST
		test_hold_at(T_HELPER_HOLD_EARLY);
#endif
		u64 w = __sync_fetch_and_add(&c->helper_live, 0);
		if (!helper_of(ho))
			return 0;
		u64 want = w;
#ifdef SENSOR_TEST
		test_hold_at(T_HELPER_HOLD);
		if (test_current_is(T_HELPER_CAS_MISS))
			want = ~w;
#endif
		if (__sync_val_compare_and_swap(&c->helper_live, want, w + 1) == want) {
			co->flags |= O_HELPER_LIVE;
			return 0;
		}
	}
	bump(&gc, G_HELPER_CAS_REFUSED);
	return 1;
}

#ifdef SENSOR_TEST_HELPER_NO_SESSION
static long slow_clone_spin(u64 i, void *ctx)
{
	return bpf_ktime_get_ns() >= *(u64 *)ctx;
}

// With SENSOR_TEST_HELPER_NO_SESSION (test builds): a thread named `slowclone` spins about 40 ms in
// task_alloc after the new task's mark is decided from its maker's, so the new task joins the
// thread list `/proc` shows that much later, as a slow copy_process would. A registration that
// marks the maker in that time and lists the threads again before the new task joins leaves it
// unmarked (review F2 of bn-285i).
static __always_inline void test_slow_clone(void)
{
	char comm[10] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	if (comm[0] != 's' || comm[1] != 'l' || comm[2] != 'o' || comm[3] != 'w' || comm[4] != 'c' ||
	    comm[5] != 'l' || comm[6] != 'o' || comm[7] != 'n' || comm[8] != 'e')
		return;
	u64 end = bpf_ktime_get_ns() + 40000000ULL;
	bpf_loop(1 << 23, slow_clone_spin, &end, 0);
}
#endif

// A root under admission, watched for the tasks it makes that share its memory (bn-3r89, reviews of
// rounds 7 and 8, and the independent review's findings 3 and 4). The service's walk of a root
// (iter/task respond, RM_PIDFS and RM_URING, below) makes the root's entry here, VM_WATCHED, before it
// reads the root's memory users; from then on every task the root makes that shares its memory
// (clone with CLONE_VM: a thread, an io_uring worker, vfork, posix_spawn, a raw clone) sets
// VM_MADE (tp_btf/task_newtask, below), and the walk flags a root with VM_MADE as it flags one
// whose memory has more users than threads (RF_MM_SHARED). A thread or process the root made
// between the first check and its enrollment, which acts after the enrollment with no origin and
// exits before the second check, would otherwise go unseen. Only a task already using a memory can
// make another share it, and the first check refuses a root with a second thread or with more users
// than threads, so after it a new sharer is the root's own (marked); one made before it is counted
// while alive, and one gone before it never acts after the enrollment. task_newtask runs after the
// child took the memory (copy_mm), so a clone that races the first check is counted by it or
// marked (task_newtask is the second stage's program, below). Host tasks pay one storage lookup per
// CLONE_VM creation and get no storage. An entry the
// walk cannot make flags that root alone (RF_MM_MARK_LOST): it is refused `mm-mark-lost`. With
// SENSOR_TEST_VMSHARE_FAIL (test builds) no entry can be made; with SENSOR_PLANT_NO_VM_WATCH (test
// builds) task_newtask marks nothing.
#define VM_WATCHED 1
#define VM_MADE 2
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, u64);
} vm_sharer SEC(".maps");

#define CLONE_VM_ 0x00000100

SEC("lsm/task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	if (ret)
		return ret;
	struct task_struct *cur = bpf_get_current_task_btf();
	struct origin *po = bpf_task_storage_get(&origin, cur, 0, 0);
#ifdef SENSOR_TEST_HELPER_NO_SESSION
	test_slow_clone();
#endif
	if (!po)
		return ret;
	if (!po->run) {
		if (helper_alloc(po, task))
			return ret ? ret : -ENOMEM;
		return ret;
	}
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
	co->flags = O_COUNTED | (po->flags & O_POLICY);
	if (c)
		__sync_fetch_and_add(&c->live, 1);
	return ret;
}

// The second stage, once the child has its PID: its pidfs inode goes into its origin and lineage
// entry, and a record names it. The record's pid, tgid, pidfs and cgid are the child's (cgid: its own
// initial cgroup, which task_alloc cannot read, 14.13); a1 the clone flags, a2 the creator's pidfs
// inode, a3 the ID of the child's PID namespace (NS_GET_ID), dev its PID in that namespace, ino the
// namespace's level.
// First, for every task made sharing its maker's memory (CLONE_VM), on the host: its maker, if
// watched (vm_sharer, above), is marked VM_MADE. With SENSOR_PLANT_NO_VM_WATCH (test builds), not.
SEC("tp_btf/task_newtask")
int BPF_PROG(task_newtask, struct task_struct *task, u64 clone_flags)
{
#ifndef SENSOR_PLANT_NO_VM_WATCH
	if (clone_flags & CLONE_VM_) {
		u64 *m = bpf_task_storage_get(&vm_sharer, bpf_get_current_task_btf(), 0, 0);
		if (m)
			__sync_fetch_and_or(m, VM_MADE);
	}
#endif
	struct origin *o = origin_of(task);
	if (!o)
		return 0;
	ks_stack_check(task, o);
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
	struct origin *o = bpf_task_storage_get(&origin, task, 0, 0);
	if (!o)
		return 0;
	if (!o->run) {
		// A helper's task (bn-2nnh): written after every record it made, so a closure that reads
		// helper_live 0 has them all in the ring. A counted task's count is in the word's low 32 bits
		// until this decrement, whatever generation the word has stepped to since (bn-2183), so it
		// never goes below 0 there. It does not stop at 0: a count that did would hide a lost one
		// and let the run close while a task of its helper lived; a wrapped count holds the slot.
		// Below 0 it borrows from the generation: the low half reads 4294967295 (helper_live in
		// RunCounters) and the generation steps back by one (bn-36lh).
		if (o->flags & O_HELPER_LIVE) {
			struct rcnt *hc = runc(o->birth);
			o->flags &= ~O_HELPER_LIVE;
			if (hc)
				__sync_fetch_and_add(&hc->helper_live, -1);
		}
		return 0;
	}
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
	// A send the task's last check let through that reached no hooked function (bn-sfo4): written
	// before the live count drops, so the run's closure finds it.
	pend_check(o, task, 1);
	if (counted && c)
		__sync_fetch_and_add(&c->live, -1);
	return 0;
}

// ---- the guard (14.15, bn-37h7) ----
//
// BPF LSM programs that refuse, with -EPERM, what an enrolled task (one with an origin) could use to
// control the service, its sensor or tasks outside its run. A task without an origin is never refused
// here: the service, operators and the rest of the host are not changed. Each refusal is counted in
// guard_counts, one slot per program (GD_*), which the service and the tests read through the pin.
//
// - lsm/bpf: every bpf() command. Getting a pinned map or link (BPF_OBJ_GET), a map or program by ID,
//   or loading a program all start there.
// - lsm/task_kill: a signal to a task outside the sender's run (a task with no origin or another
//   run's): kill, tgkill, pidfd_send_signal, sigqueue.
// - lsm/ptrace_access_check: ptrace access to a task outside the run, in every mode (attach or read,
//   real or file-system credentials): ptrace, process_vm_readv and writev, /proc/PID/mem, a reopen
//   through /proc/PID/fd, /proc/PID/environ, pidfd_getfd, process_madvise, kcmp (S07). A task of the
//   same thread group never reaches the hook.
// - lsm/file_open, path_unlink, path_rename, path_truncate, path_link, path_mknod, path_mkdir,
//   path_symlink, path_rmdir: an open, unlink, rename, truncate or link of a protected inode or of
//   anything below a protected directory, and a new entry (a file made by open with O_CREAT or
//   mknod, a directory, a symbolic link) or an rmdir there. The service registers the inodes in
//   guard_inodes at start, by device (ino_dev: a btrfs subvolume's, else the superblock's) and number: its
//   configuration, its state, journal, probe, reports, status and runtime directories, the pin
//   directory and its own cgroup's directory (src/observer/guard.rs). A dentry is protected
//   when it or one of its first GUARD_DEPTH ancestors, up to its mount's root, is registered.
// - lsm/file_truncate, file_permission, mmap_file: an ftruncate, a read or write (also fallocate,
//   copy_file_range, splice and sendfile, which check MAY_WRITE or MAY_READ through
//   file_permission) or an mmap through a descriptor of a protected inode, or of anything below a
//   protected directory, that the task holds from before its enrollment: file_open refuses only new
//   opens. A mapping made before enrollment is not refused. A file the service hands to a run (its
//   probe's target, in guard_allow with that run) is that run's to use.
// - Signals the kernel sends for the task without task_kill (SEND_SIG_PRIV), to a process group or
//   session that can hold tasks outside the run (the inventory is in src/observer/guard.rs):
//   lsm/file_ioctl and file_ioctl_compat refuse, on a terminal whose session or foreground process
//   group, or its pty peer's, has a process outside the task's run, the commands that signal them or
//   feed its input: TIOCSWINSZ (SIGWINCH), TIOCSIG, TIOCSTI and TCXONC (a character into the input,
//   which ISIG turns into SIGINT, SIGQUIT or SIGTSTP), TIOCVHANGUP and TIOCNOTTY (SIGHUP, SIGCONT),
//   TIOCSPGRP and TIOCSCTTY (job control). lsm/file_permission refuses a write to a terminal whose
//   pty peer is such a terminal (a pty master: the slave's ISIG characters), and any write to a
//   cgroup file (cgroup.kill sends SIGKILL to every task in the cgroup; cgroup.freeze, the limits
//   and cgroup.procs control them too). lsm/task_setpgid refuses joining a process group that has a
//   process outside the run, which would put outside tasks in reach of the SIGTTIN, SIGTTOU and
//   orphaned-group SIGHUP the kernel sends to the task's own group. Membership is read by walking
//   the group's or session's processes, at most PID_WALK; past that, or when a process cannot be
//   looked up, the answer is outside (refused).
// - lsm/file_send_sigiotask: SIGIO, SIGURG or an F_SETSIG signal sent through a file's owner to a
//   task outside the run of the task with an origin that set the owner, or outside the run of one
//   that changed the file's signal or turned on its O_ASYNC. The signal is sent by whoever triggers
//   the I/O, often a task with no origin, so the file's record in guard_fown keeps both: owner, the
//   run of the task that last set the owner (0: a task with no origin), written only by
//   lsm/file_set_fowner, which runs when the kernel has set it; and sig, the run of the task that
//   changed the signal or O_ASYNC, or FOWN_RUNS when tasks of two runs did (joined with a
//   compare-and-swap, so two runs racing from 0 always end at FOWN_RUNS). sig is written before
//   the command (F_SETSIG, F_SETFL turning on O_ASYNC, FIOASYNC), which has no hook after it, so a
//   command that then fails leaves only a further restriction. A failed owner command changes
//   nothing: the kernel's owner and its credentials stay as they were, and so does owner. Only a
//   task with an origin makes a record, so nothing outside the runs uses the map's capacity. Room is
//   made before the command, in a hook that can refuse: lsm/file_fcntl for F_SETOWN, F_SETOWN_EX,
//   F_SETSIG, F_SETFL turning on O_ASYNC (a tty's fasync sets the owner), F_NOTIFY and F_SETLEASE
//   (which set it to the caller), and lsm/file_ioctl and file_ioctl_compat for FIOSETOWN,
//   SIOCSPGRP and FIOASYNC, which are every path to __f_setown and to a file's signal number. The
//   room is a record that keeps what the file had (owner 0, sig 0 for a new one); when the map has
//   none, the command is refused and counted. lsm/file_set_fowner then writes in place and cannot
//   fail. A run task's owner change with no room made before it, which it cannot record, is counted
//   in gc[G_FOWN_LOST], and the collector makes every run open while that is above 0 incomplete. A
//   record whose owner and sig are 0 means what no record means. lsm/file_free_security removes a
//   freed file's record, so room made for a command that failed lasts no longer than its file. A
//   file whose owner was set by a task with no origin (or before the load) is also judged by the run
//   of the task that sends the signal.
//
// With SENSOR_PLANT_NO_GUARD (test builds), the programs attach and refuse nothing, and count nothing.
#if defined(SENSOR_PLANT_NO_GUARD) && !defined(SENSOR_TEST)
#error "SENSOR_PLANT_NO_GUARD is for test builds"
#endif

#define EPERM 1

enum {
	GD_BPF, GD_KILL, GD_PTRACE, GD_OPEN, GD_UNLINK, GD_RENAME, GD_TRUNCATE, GD_LINK, GD_MKNOD, GD_MKDIR,
	GD_SYMLINK, GD_RMDIR, GD_SIGIO, GD_FCNTL, GD_IOCTL, GD_IOCTL_COMPAT, GD_FILE_TRUNCATE,
	GD_FILE_PERMISSION, GD_MMAP, GD_SETPGID, GD_MPROTECT, GD_ANON, GD_N = 22
};

#define GUARD_DEPTH 16 // ancestors of a dentry looked up in guard_inodes

struct guard_key {
	u64 dev, ino; // the inode's name (ino_dev: the superblock's device, a btrfs subvolume's; bn-1q17, bn-3ckf)
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct guard_key);
	__type(value, u32);
} guard_inodes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, GD_N);
	__type(key, u32);
	__type(value, u64);
} guard_counts SEC(".maps");

// A file's record, keyed by its address (see file_send_sigiotask): owner, the run of the task that
// last set its owner (0: a task with no origin), and sig, the run of the task that changed its signal
// or O_ASYNC (FOWN_RUNS: tasks of more than one run did). Both are written in place, so a record,
// once made, takes no new room.
#define GUARD_FOWN_MAX 65536
#define FOWN_RUNS (~0ULL) // no task's run: every target is outside it
struct fown {
	u64 owner, sig;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, GUARD_FOWN_MAX);
	__type(key, u64);
	__type(value, struct fown);
} guard_fown SEC(".maps");

// The run of the current task, 0 when it has no origin.
static __always_inline u64 guarded(void)
{
	struct origin *o = cur_origin();
	return o ? o->run : 0;
}

// Whether `t` is outside run `run` (`run` nonzero): it has no origin or another run's.
static __always_inline int outside(struct task_struct *t, u64 run)
{
	struct origin *o = t ? origin_of(t) : NULL;
	return !o || o->run != run;
}

// The refusal of program slot k: counted, then -EPERM.
static __always_inline int deny(u32 k)
{
#ifdef SENSOR_PLANT_NO_GUARD
	return 0;
#else
	bump(&guard_counts, k);
	return -EPERM;
#endif
}

static __always_inline int prot_inode(struct inode *i)
{
	if (!i)
		return 0;
	struct guard_key k = {.dev = ino_dev(i), .ino = BPF_CORE_READ(i, i_ino)};
	return bpf_map_lookup_elem(&guard_inodes, &k) != NULL;
}

// The dentry's inode or one of its first GUARD_DEPTH ancestors' is protected. A mount's root is its
// own parent, so the walk stops there.
static __always_inline int prot_dentry(struct dentry *d)
{
	for (int i = 0; i <= GUARD_DEPTH && d; i++) {
		if (prot_inode(BPF_CORE_READ(d, d_inode)))
			return 1;
		struct dentry *up = BPF_CORE_READ(d, d_parent);
		if (up == d)
			return 0;
		d = up;
	}
	return 0;
}

static __always_inline int prot_dir(const struct path *p)
{
	return p && prot_dentry(BPF_CORE_READ(p, dentry));
}

SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd, union bpf_attr *attr, unsigned int size, bool kernel, int ret)
{
	if (ret || !guarded())
		return ret;
	return ret ? ret : deny(GD_BPF);
}

SEC("lsm/task_kill")
int BPF_PROG(guard_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred,
	     int ret)
{
	u64 run = guarded();
	if (ret || !run || !outside(p, run))
		return ret;
	return ret ? ret : deny(GD_KILL);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	u64 run = guarded();
	if (ret || !run || !outside(child, run))
		return ret;
	return ret ? ret : deny(GD_PTRACE);
}

SEC("lsm/file_open")
int BPF_PROG(guard_file_open, struct file *file, int ret)
{
	if (ret || !guarded() || !prot_dentry(BPF_CORE_READ(file, f_path.dentry)))
		return ret;
	return ret ? ret : deny(GD_OPEN);
}

SEC("lsm/path_unlink")
int BPF_PROG(guard_path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
	if (ret || !guarded() || !(prot_dentry(dentry) || prot_dir(dir)))
		return ret;
	return ret ? ret : deny(GD_UNLINK);
}

SEC("lsm/path_rename")
int BPF_PROG(guard_path_rename, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry, unsigned int flags, int ret)
{
	if (ret || !guarded() ||
	    !(prot_dentry(old_dentry) || prot_dentry(new_dentry) || prot_dir(old_dir) || prot_dir(new_dir)))
		return ret;
	return ret ? ret : deny(GD_RENAME);
}

SEC("lsm/path_truncate")
int BPF_PROG(guard_path_truncate, const struct path *path, int ret)
{
	if (ret || !guarded() || !prot_dentry(BPF_CORE_READ(path, dentry)))
		return ret;
	return ret ? ret : deny(GD_TRUNCATE);
}

SEC("lsm/path_link")
int BPF_PROG(guard_path_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry,
	     int ret)
{
	if (ret || !guarded() || !(prot_dentry(old_dentry) || prot_dir(new_dir)))
		return ret;
	return ret ? ret : deny(GD_LINK);
}

SEC("lsm/path_mknod")
int BPF_PROG(guard_path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev, int ret)
{
	if (ret || !guarded() || !prot_dir(dir))
		return ret;
	return ret ? ret : deny(GD_MKNOD);
}

SEC("lsm/path_mkdir")
int BPF_PROG(guard_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode, int ret)
{
	if (ret || !guarded() || !prot_dir(dir))
		return ret;
	return ret ? ret : deny(GD_MKDIR);
}

SEC("lsm/path_symlink")
int BPF_PROG(guard_path_symlink, const struct path *dir, struct dentry *dentry, const char *old_name, int ret)
{
	if (ret || !guarded() || !prot_dir(dir))
		return ret;
	return ret ? ret : deny(GD_SYMLINK);
}

SEC("lsm/path_rmdir")
int BPF_PROG(guard_path_rmdir, const struct path *dir, struct dentry *dentry, int ret)
{
	if (ret || !guarded() || !(prot_dentry(dentry) || prot_dir(dir)))
		return ret;
	return ret ? ret : deny(GD_RMDIR);
}

// fcntl commands that set a file's owner or signal, or turn on O_ASYNC (asm-generic/fcntl.h).
#define F_SETFL_ 4
#define F_SETOWN_ 8
#define F_SETSIG_ 10
#define F_SETOWN_EX_ 15
#define F_SETLEASE_ 1024
#define F_NOTIFY_ 1026
#define FASYNC_ 020000
// ioctl commands that set a file's owner or turn on O_ASYNC.
#define FIOSETOWN_ 0x8901
#define SIOCSPGRP_ 0x8902
#define FIOASYNC_ 0x5452

static __always_inline int fown_fcntl(unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case F_SETOWN_:
	case F_SETOWN_EX_:
	case F_SETSIG_:
	case F_SETLEASE_:
	case F_NOTIFY_:
		return 1;
	case F_SETFL_:
		return (arg & FASYNC_) != 0;
	}
	return 0;
}

static __always_inline int fown_ioctl(unsigned int cmd)
{
	return cmd == FIOSETOWN_ || cmd == SIOCSPGRP_ || cmd == FIOASYNC_;
}

// The commands that change a file's signal or turn on its O_ASYNC, with no hook after them.
static __always_inline int fown_sig_fcntl(unsigned int cmd, unsigned long arg)
{
	return cmd == F_SETSIG_ || (cmd == F_SETFL_ && (arg & FASYNC_));
}

// Joins run to *sig, atomically: 0 becomes run, another run becomes FOWN_RUNS, and FOWN_RUNS stays.
// The value only moves up that order, so a compare-and-swap that fails means another task moved it,
// at most twice (0 to a run, a run to FOWN_RUNS); three tries suffice, and FOWN_RUNS, the top, is
// stored if they ever do not.
static __always_inline void fown_join(u64 *sig, u64 run)
{
	for (int i = 0; i < 3; i++) {
		u64 was = *(volatile u64 *)sig;
		u64 next = (!was || was == run) ? run : FOWN_RUNS;
		if (was == next || __sync_val_compare_and_swap(sig, was, next) == was)
			return;
	}
	__sync_lock_test_and_set(sig, FOWN_RUNS);
}

// Makes room for the file's record before a command of the current task, without changing owner:
// a new record keeps what the file had (owner 0, sig 0). For a command that changes the signal or
// O_ASYNC (sig_cmd), the task's run joins sig. 1 when the map has no room.
static __always_inline int fown_unreserved(struct file *file, int sig_cmd)
{
	u64 key = (u64)file;
	struct fown *r = bpf_map_lookup_elem(&guard_fown, &key);
	if (!r) {
		struct fown none = {};
		bpf_map_update_elem(&guard_fown, &key, &none, BPF_NOEXIST);
		r = bpf_map_lookup_elem(&guard_fown, &key);
		if (!r)
			return 1;
	}
	if (sig_cmd)
		fown_join(&r->sig, guarded());
	return 0;
}

SEC("lsm/file_fcntl")
int BPF_PROG(guard_file_fcntl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret || !guarded() || !fown_fcntl(cmd, arg) || !fown_unreserved(file, fown_sig_fcntl(cmd, arg)))
		return ret;
	return ret ? ret : deny(GD_FCNTL);
}

// ---- Signals the kernel sends on the task's behalf (bn-37h7, th-egn9yq) ----

extern struct task_struct *bpf_task_from_pid(s32 pid) __ksym;
extern struct task_struct *bpf_task_from_vpid(s32 vpid) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;

#define PID_WALK 64
#define S_IFMT_ 0170000
#define S_IFCHR_ 0020000
#define MAY_WRITE_ 2
#define CGROUP_SUPER_MAGIC_ 0x27e0eb
#define CGROUP2_SUPER_MAGIC_ 0x63677270

// 1 when the hlist of a struct pid's processes of one type, from its first node n, whose nodes sit
// off bytes into their task_struct, has a process outside run, has more than PID_WALK, or has one
// that the global PID table does not give back as the same task (exiting, or the walk read a node
// being changed): outside, so refused. 0 for an empty list.
static __always_inline int members_outside(struct hlist_node *n, u64 off, u64 run)
{
	for (int i = 0; i < PID_WALK; i++) {
		if (!n)
			return 0;
		struct task_struct *t = (void *)n - off;
		struct task_struct *live = bpf_task_from_pid(BPF_CORE_READ(t, pid));
		if (!live)
			return 1;
		int out = (u64)live != (u64)t || outside(live, run);
		bpf_task_release(live);
		if (out)
			return 1;
		n = BPF_CORE_READ(n, next);
	}
	return 1;
}

static __always_inline u64 links_at(int type)
{
	return bpf_core_field_offset(struct task_struct, pid_links) + type * sizeof(struct hlist_node);
}

static __always_inline int group_outside(struct pid *g, u64 run)
{
	return g && members_outside(BPF_CORE_READ(g, tasks[PIDTYPE_PGID].first), links_at(PIDTYPE_PGID), run);
}

static __always_inline int session_outside(struct pid *s, u64 run)
{
	return s && members_outside(BPF_CORE_READ(s, tasks[PIDTYPE_SID].first), links_at(PIDTYPE_SID), run);
}

// The terminal of a character-device file: a tty's file keeps a tty_file_private whose file is the
// file itself. NULL for any other file.
static __always_inline struct tty_struct *tty_of(struct file *file)
{
	struct inode *i = BPF_CORE_READ(file, f_inode);
	if (!i || (BPF_CORE_READ(i, i_mode) & S_IFMT_) != S_IFCHR_)
		return NULL;
	struct tty_file_private *priv = BPF_CORE_READ(file, private_data);
	if (!priv || BPF_CORE_READ(priv, file) != file)
		return NULL;
	return BPF_CORE_READ(priv, tty);
}

// The terminal's session or foreground process group has a process outside run.
static __always_inline int tty_outside(struct tty_struct *tty, u64 run)
{
	return tty && (session_outside(BPF_CORE_READ(tty, ctrl.session), run) ||
		       group_outside(BPF_CORE_READ(tty, ctrl.pgrp), run));
}

// The terminal commands that make the kernel signal a terminal's session or foreground group, or
// put a character into its input (which ISIG may turn into a signal), or move its job control.
static __always_inline int tty_signal_cmd(unsigned int cmd)
{
	switch (cmd) {
	case 0x5412:     // TIOCSTI
	case 0x5414:     // TIOCSWINSZ
	case 0x40045436: // TIOCSIG
	case 0x540A:     // TCXONC (TCIOFF, TCION send a STOP or START character to the peer)
	case 0x5437:     // TIOCVHANGUP
	case 0x5422:     // TIOCNOTTY
	case 0x5410:     // TIOCSPGRP
	case 0x540E:     // TIOCSCTTY
		return 1;
	}
	return 0;
}

// A terminal command of the current task that could signal a process outside its run: the command
// acts on the file's terminal and, for a pty, its peer.
static __always_inline int tty_refused(struct file *file, unsigned int cmd, u64 run)
{
	if (!tty_signal_cmd(cmd))
		return 0;
	struct tty_struct *tty = tty_of(file);
	return tty && (tty_outside(tty, run) || tty_outside(BPF_CORE_READ(tty, link), run));
}

// A write of the current task that could signal a process outside its run: a write to a terminal
// whose pty peer's session or foreground group has one (its input, with ISIG), or a write to a
// cgroup file.
static __always_inline int write_refused(struct file *file, u64 run)
{
	unsigned long magic = BPF_CORE_READ(file, f_inode, i_sb, s_magic);
	if (magic == CGROUP_SUPER_MAGIC_ || magic == CGROUP2_SUPER_MAGIC_)
		return 1;
	struct tty_struct *tty = tty_of(file);
	return tty && tty_outside(BPF_CORE_READ(tty, link), run);
}

SEC("lsm/task_setpgid")
int BPF_PROG(guard_task_setpgid, struct task_struct *p, pid_t pgid, int ret)
{
	u64 run = guarded();
	if (ret || !run)
		return ret;
	// The kernel checked that a group pgid exists in the caller's session (or that pgid is p's own
	// PID: a new group). Its leader may have exited: then the group cannot be named here, and the
	// join is refused.
	struct task_struct *g = bpf_task_from_vpid(pgid);
	int out = 1;
	if (g) {
		out = (u64)g != (u64)p &&
		      group_outside(BPF_CORE_READ(g, thread_pid), run);
		bpf_task_release(g);
	}
	if (!out)
		return ret;
	return ret ? ret : deny(GD_SETPGID);
}

// ---- Devices that put packets on a network without a send (bn-1bh9) ----
//
// A descriptor of a tun or tap device, of /dev/vhost-net, of an RDMA device, and of a few other
// drivers moves packets onto a network with no socket send: a write to a tun descriptor is a packet
// the host receives from the tun interface; vhost-net's worker (a thread of the device's owner)
// calls its backend socket's sendmsg directly, past lsm/socket_sendmsg; an RDMA device sends what
// a queue pair names, after verbs commands by ioctl and a mapping of its queues or doorbell. Making
// such a descriptor needs CAP_NET_ADMIN or a device node the run's root does not have, so a run
// gets one handed in (SCM_RIGHTS, or as a standard stream, which playpen run grants by its device
// number). Every transmit of these needs a write, an ioctl or a mapping of the device's file by a
// task of the run (vhost-net: VHOST_SET_OWNER, without which every other command is refused; RDMA:
// the commands that make a queue pair, by ioctl, and its mapping). So the guard's programs on
// those hooks, which run for every task already and return at once for one with no origin, record
// each such call of a run task on a file of one of these drivers as an unhooked send
// (K_SEND_UNHOOKED with R_SEND_DEVICE), read as `unhooked-send-device-<driver>`: a1 the call
// (DEV_WRITE, DEV_IOCTL, DEV_MMAP) in its low 8 bits and the ioctl command or the mapping's
// protection in its high 32; a2 and a3 the driver's name (16 bytes, NUL-padded, little-endian);
// the file as the object. It is written before the call, whatever the call then returns, and not
// when this program or an earlier BPF LSM program refused it. This errs broad: a run that only
// configures such a device, or reads from it after a mapping, reads incomplete too. Reads are not
// recorded: a read from a tun descriptor is a packet the run received.
//
// The driver is the module that owns the file's operations (f_op->owner): every one of them sets
// it, and the misc and character-device layers put the driver's own operations in the file at open.
// A driver built into the kernel has no owner; the loader puts the address of each such driver's
// operations that /proc/kallsyms lists outside a module, with the driver's name, in dev_builtin.
// The drivers: tun (tun and tap), tap (macvtap, ipvtap), vhost_net, vhost_vdpa, vhost_vsock,
// ppp_generic (a PPP unit or channel), ib_uverbs, ib_umad, rdma_ucm, vfio (a device a run could
// drive, a network card among them), uio (the same, for user-space drivers).
//
// With SENSOR_PLANT_NO_DEVICE (test builds), nothing is recorded; with SENSOR_PLANT_DEVICE_NO_OWNER,
// the owner is not looked at, and only dev_builtin names a driver.
#if (defined(SENSOR_PLANT_NO_DEVICE) || defined(SENSOR_PLANT_DEVICE_NO_OWNER)) && !defined(SENSOR_TEST)
#error "the device plants are for test builds"
#endif

#define R_SEND_DEVICE 0x4000000 // a K_SEND_UNHOOKED record of a packet device's file, not a socket
#define DEV_WRITE 1
#define DEV_IOCTL 2
#define DEV_MMAP 3
#define DEV_BUILTIN_N 16

// The operations of drivers built into the kernel, from the loader: n entries.
struct dev_builtin {
	u64 n;
	u64 fops[DEV_BUILTIN_N];
	u64 name[DEV_BUILTIN_N][2];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct dev_builtin);
} dev_builtin SEC(".maps");

#ifndef SENSOR_PLANT_DEVICE_NO_OWNER
#define DEV_IS(lo, hi) (nm[0] == (lo) && nm[1] == (hi))

// Whether nm, a module's name read NUL-padded into 16 bytes, is one of the drivers.
static __always_inline int dev_module(const u64 *nm)
{
	return DEV_IS(0x6e7574ULL, 0x0ULL) ||			   // "tun"
	       DEV_IS(0x706174ULL, 0x0ULL) ||			   // "tap"
	       DEV_IS(0x656e5f74736f6876ULL, 0x74ULL) ||	   // "vhost_net"
	       DEV_IS(0x64765f74736f6876ULL, 0x6170ULL) ||	   // "vhost_vdpa"
	       DEV_IS(0x73765f74736f6876ULL, 0x6b636fULL) ||	   // "vhost_vsock"
	       DEV_IS(0x656e65675f707070ULL, 0x636972ULL) ||	   // "ppp_generic"
	       DEV_IS(0x62726576755f6269ULL, 0x73ULL) ||	   // "ib_uverbs"
	       DEV_IS(0x64616d755f6269ULL, 0x0ULL) ||		   // "ib_umad"
	       DEV_IS(0x6d63755f616d6472ULL, 0x0ULL) ||	   // "rdma_ucm"
	       DEV_IS(0x6f696676ULL, 0x0ULL) ||			   // "vfio"
	       DEV_IS(0x6f6975ULL, 0x0ULL);			   // "uio"
}
#endif

// The driver of a file, into nm: 1 when it is one of the drivers.
static __always_inline int dev_driver(struct file *file, u64 *nm)
{
	const struct file_operations *fop = BPF_CORE_READ(file, f_op);
	if (!fop)
		return 0;
#ifndef SENSOR_PLANT_DEVICE_NO_OWNER
	struct module *owner = BPF_CORE_READ(fop, owner);
	if (owner) {
		bpf_probe_read_kernel_str(nm, 16, &owner->name);
		return dev_module(nm);
	}
#endif
	u32 zero = 0;
	struct dev_builtin *b = bpf_map_lookup_elem(&dev_builtin, &zero);
	if (!b)
		return 0;
	for (int i = 0; i < DEV_BUILTIN_N; i++) {
		if (i >= b->n)
			break;
		if (b->fops[i] == (u64)fop) {
			nm[0] = b->name[i][0];
			nm[1] = b->name[i][1];
			return 1;
		}
	}
	return 0;
}

// A run task's call on a file: an unhooked send when the file is a packet device's.
static __always_inline void device_check(struct file *file, u64 call)
{
#ifdef SENSOR_PLANT_NO_DEVICE
	if (file)
		return;
#endif
	struct origin *o = cur_origin();
	u64 nm[2] = {};
	if (!o || !file || !dev_driver(file, nm))
		return;
	unhooked_rec(o, bpf_get_current_task_btf(), call, nm[0], nm[1], 0, obj_of(finode(file)), R_SEND_DEVICE,
		     0);
}

// An ioctl on a userfaultfd by a task of a run enrolled with a policy (O_POLICY; bn-314v, review
// th-2d8ry9 of cr-cdsjm3). UFFDIO_COPY fills a hole of a shared shmem mapping its context
// registered with VM_MAYWRITE alone, so a run could write a file it may only read through a
// permitted read-only shared mapping; and a userfaultfd made outside the run acts on its maker's
// memory. The creation of one is refused in the run (own_anon), but a root may hold one made
// before its enrollment, or receive one. So every ioctl on such a file is refused: the file of a
// userfaultfd is the anonymous inode named "[userfaultfd]". With SENSOR_PLANT_ANON_ALLOWED (test
// builds) none is.
static __always_inline int uffd_ioctl_refused(struct file *file)
{
#ifdef SENSOR_PLANT_ANON_ALLOWED
	return 0;
#else
	struct origin *o = cur_origin();
	if (!o || !(o->flags & O_POLICY) || BPF_CORE_READ(file, f_inode, i_sb, s_magic) != 0x09041934 /* anon */)
		return 0;
	u64 nm[2] = {};
	const unsigned char *p = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	if (!p || bpf_probe_read_kernel_str(nm, sizeof(nm), p) < 0)
		return 0;
	return nm[0] == 0x756166726573755bULL && nm[1] == 0x5d6466746cULL; // "[userfaultfd]"
#endif
}

// An ioctl of the current task refused: an owner command with no room for its record, a
// terminal command that could signal a process outside its run, or an ioctl on a userfaultfd by a
// task of a policy run.
static __always_inline int ioctl_refused(struct file *file, unsigned int cmd)
{
	if (fown_ioctl(cmd) && fown_unreserved(file, cmd == FIOASYNC_))
		return 1;
	return tty_refused(file, cmd, guarded()) || uffd_ioctl_refused(file);
}

SEC("lsm/file_ioctl")
int BPF_PROG(guard_file_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret || !guarded())
		return ret;
	if (ioctl_refused(file, cmd))
		return ret ? ret : deny(GD_IOCTL);
	device_check(file, DEV_IOCTL | (u64)cmd << 32);
	return ret;
}

SEC("lsm/file_ioctl_compat")
int BPF_PROG(guard_file_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	if (ret || !guarded())
		return ret;
	if (ioctl_refused(file, cmd))
		return ret ? ret : deny(GD_IOCTL_COMPAT);
	device_check(file, DEV_IOCTL | (u64)cmd << 32);
	return ret;
}

// A void hook, after the kernel set the file's owner: owner becomes the current task's run, in place
// (room was made before the command); a task with no origin sets owner 0. The record is not removed
// here, even when owner and sig are 0: a run's sig join may be in flight on it, and would be lost
// with it. It goes when the file is freed. A run task's change with no record, whose record cannot
// be made, is counted. owner is one store of a whole value, never a read and a write, so it is always
// some setter's run; that two racing setters' stores land in the kernel's order rests on the kernel
// calling this hook under the owner's lock (f_modown), which is not verified here.
SEC("lsm/file_set_fowner")
int BPF_PROG(guard_file_set_fowner, struct file *file)
{
	u64 key = (u64)file;
	u64 run = guarded();
	struct fown *r = bpf_map_lookup_elem(&guard_fown, &key);
	if (r) {
		r->owner = run;
		return 0;
	}
	if (!run)
		return 0;
	struct fown rec = { .owner = run };
	if (bpf_map_update_elem(&guard_fown, &key, &rec, BPF_NOEXIST)) {
		r = bpf_map_lookup_elem(&guard_fown, &key);
		if (r)
			r->owner = run;
		else
			bump(&gc, G_FOWN_LOST);
	}
	return 0;
}

// A void hook: a freed file's record goes with it.
SEC("lsm/file_free_security")
int BPF_PROG(guard_file_free_security, struct file *file)
{
	u64 key = (u64)file;
	if (bpf_map_lookup_elem(&guard_fown, &key))
		bpf_map_delete_elem(&guard_fown, &key);
	return 0;
}

// Whether a signal to t breaks the record r, or, where r has no owner, the sending task's run.
static __always_inline int fown_breaks(struct task_struct *t, struct fown *r)
{
	u64 owner = r ? r->owner : 0;
	u64 sig = r ? r->sig : 0;
	u64 sender = owner ? 0 : guarded();
	return (owner && outside(t, owner)) || (sig && outside(t, sig)) || (sender && outside(t, sender));
}

// A signal through a file's owner: refused when the target is outside the run that set the owner,
// outside the run (or runs) that changed the signal or O_ASYNC, or, when no run set the owner,
// outside the sending task's run.
SEC("lsm/file_send_sigiotask")
int BPF_PROG(guard_file_send_sigiotask, struct task_struct *tsk, struct fown_struct *fown, int sig, int ret)
{
	if (ret)
		return ret;
	u64 key = (u64)BPF_CORE_READ(fown, file);
	if (!fown_breaks(tsk, bpf_map_lookup_elem(&guard_fown, &key)))
		return ret;
	return ret ? ret : deny(GD_SIGIO);
}

// Files the service hands to one run through a descriptor (the probe's target), by device and
// inode number, with that run: the descriptor hooks let that run's tasks use them.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, struct guard_key);
	__type(value, u64);
} guard_allow SEC(".maps");

// The file of a descriptor the task already holds (one opened before its enrollment, or inherited)
// is protected, unless the service handed it to the task's run.
static __always_inline int prot_file(struct file *file)
{
	if (!file)
		return 0;
	struct inode *i = BPF_CORE_READ(file, f_inode);
	if (i) {
		struct guard_key k = {.dev = ino_dev(i), .ino = BPF_CORE_READ(i, i_ino)};
		u64 *run = bpf_map_lookup_elem(&guard_allow, &k);
		if (run && *run == guarded())
			return 0;
	}
	return prot_dentry(BPF_CORE_READ(file, f_path.dentry));
}

SEC("lsm/file_truncate")
int BPF_PROG(guard_file_truncate, struct file *file, int ret)
{
	if (ret || !guarded() || !prot_file(file))
		return ret;
	return ret ? ret : deny(GD_FILE_TRUNCATE);
}

SEC("lsm/file_permission")
int BPF_PROG(guard_file_permission, struct file *file, int mask, int ret)
{
#ifdef SENSOR_TEST
	test_hold_at(T_ANY_HOLD);
#endif
	if (ret)
		return ret;
	struct origin *o = cur_tracked();
	if (!o)
		return ret;
	if (!o->run) { // a registered helper's thread (bn-285i): once revoked, no write in its directory
		if ((mask & MAY_WRITE_) && helper_refused(o, file))
			return ret ? ret : deny(GD_FILE_PERMISSION);
		return ret;
	}
	u64 run = o->run;
	if (prot_file(file) || ((mask & MAY_WRITE_) && write_refused(file, run)))
		return ret ? ret : deny(GD_FILE_PERMISSION);
	if (mask & MAY_WRITE_)
		device_check(file, DEV_WRITE);
	return ret;
}

// ---- Mappings (bn-314v; docs/sandbox-plan.md 14.12, 14.17, 14.26) ----
//
// Stores and loads through a mapping raise no hook (S07), so a run task may map only what the run's
// P_authorized makes harmless to map:
//
// - Any mapping of a file the run may not read is refused, PROT_NONE included, at lsm/mmap_file;
//   a protection other than PROT_NONE on one, at lsm/file_mprotect, for a mapping made before
//   enrollment. On x86_64 a private PROT_WRITE-only mapping is readable (review cr-215ji0), and
//   /proc/self/mem reads a PROT_NONE mapping (FOLL_FORCE honours VM_MAYREAD, mm/gup.c
//   check_vma_flags, with CONFIG_PROC_MEM_ALWAYS_FORCE=y on the reference kernel), so no mapping
//   of such a file is safe. Judged on the mapped file itself, however the descriptor came to the
//   task (opened, inherited, received with SCM_RIGHTS).
// - A shared mapping with PROT_WRITE (at mmap_file, or VM_SHARED and PROT_WRITE at file_mprotect)
//   is refused unless the file is on one of the run's own filesystems that it may write, or is an
//   object of the run's (below), or is /dev/zero, whose shared mapping is new anonymous memory
//   (mmap_zero). Outside files, POSIX shared memory outside the run's /dev/shm, a memfd the run
//   did not create and an anonymous inode's file (anon_inodefs holds every one of the host's) are
//   refused. A private mapping of a file is copied on write and stores into no file, so it is judged
//   by the read rule only. A device's is not judged so (review th-1ii5d0 of cr-cdsjm3): a driver
//   maps what it chooses (/dev/mem remaps physical page frames), so a writable mapping of a
//   character or block device, private or shared, needs the device's write grant, and a shared
//   one is refused but for /dev/zero.
//
// What the run may read and write is the launcher's policy, bound to kernel identities: the
// service writes it into map_pol, under a tag of its own, and the tag into map_run at the run's
// slot, before it enrolls the root, so no task of the run exists without them; the root's origin
// carries O_POLICY, which task_alloc passes to every task the run makes
// (src/observer/mappings.rs, src/observer/admission.rs). The lookups
// follow the judge's Domain::holds (src/observer/judge.rs): a run filesystem by its superblock, a
// held object by device and inode, a device node by its number, a host tree by the mount the file
// was reached through (only off the run's filesystems), and an object the run created. A socket is
// never refused by the read rule: its bytes are no file, and the judge does not judge them. A task
// with O_POLICY whose slot has no tag gets no file mapping at all: its policy is missing (fail
// closed; with SENSOR_PLANT_NO_FAIL_CLOSED, test builds, it gets every one). A task without
// O_POLICY and no tag is not checked: a run admitted with ADMIT, which carries no policy, the
// service's own probe, and a task the library enrolls with no admission (tests).
//
// The run's objects are those a run task created, marked in map_own by inode with the run's tag,
// its inode number, superblock and generation, which the check compares, so an entry left by a
// freed inode names no other:
// - a memfd, and the other secure anonymous inodes, at lsm/inode_init_security_anon, which
//   memfd_alloc_file calls in the creating task;
// - shared anonymous memory (MAP_SHARED with MAP_ANONYMOUS, or a shared mapping of /dev/zero), at
//   the exits of shmem_zero_setup and shmem_zero_setup_desc, with the file they put in the
//   mapping;
// - hugetlb memory (a MAP_HUGETLB mapping, a huge segment, a huge memfd), at the exit of
//   hugetlb_file_setup;
// - a System V segment: lsm/shm_alloc_security records in map_shm, by its kern_ipc_perm, the tag
//   of the run whose task made it (lsm/shm_free_security forgets it), and lsm/shm_shmat, which
//   do_shmat calls before mmap_file, marks the segment's inode when the attaching task's run made
//   it. So a segment made outside the run is not the run's, whatever IPC namespace the run shares
//   (review th-bhenz7 of cr-cdsjm3: an earlier build counted every S_PRIVATE tmpfs inode, shared
//   anonymous memory and segments, as the run's, which held only with a private IPC namespace and
//   no inherited mapping, and the service enforces neither for ENROLL).
// A mark the maps have no room for, or a skipped exit (loss, read as such), refuses the run's own
// object, never another's. Not by vm_ops: shmem_mmap_prepare gives every unlinked shmem file, a
// memfd included, shmem_anon_vm_ops.
//
// With SENSOR_PLANT_NO_MAP_WRITE (test builds) no shared writable mapping is refused; with
// SENSOR_PLANT_NO_MAP_READ no mapping is refused for its file's reads; with
// SENSOR_PLANT_MAP_NONE_ALLOWED a PROT_NONE mapping of a file the run may not read is let through
// at mmap_file (the rule the bone first stated); with SENSOR_PLANT_PRIVATE_OWNED every S_PRIVATE
// tmpfs inode is the run's (the rule th-bhenz7 refused).
#if (defined(SENSOR_PLANT_NO_MAP_WRITE) || defined(SENSOR_PLANT_NO_MAP_READ) ||                         \
     defined(SENSOR_PLANT_MAP_NONE_ALLOWED) || defined(SENSOR_PLANT_PRIVATE_OWNED) ||                    \
     defined(SENSOR_PLANT_NO_FAIL_CLOSED) || defined(SENSOR_PLANT_ANON_ALLOWED)) &&                      \
	!defined(SENSOR_TEST)
#error "the mapping plants are for test builds"
#endif

#define PROT_READ_ 1
#define PROT_WRITE_ 2
#define PROT_EXEC_ 4
#define MAP_TYPE_ 0x0f
#define MAP_SHARED_ 1
#define MAP_SHARED_VALIDATE_ 3
#define VM_SHARED_ 0x8
#define S_IFSOCK_ 0140000
#define S_IFBLK_ 0060000
#define ANON_INODE_FS_MAGIC_ 0x09041934
#define MKDEV_ZERO ((1u << 20) | 5) // /dev/zero, as the kernel's dev_t
#define S_PRIVATE_ (1 << 9)
#define TMPFS_MAGIC_ 0x01021994

enum { MP_SB = 1, MP_MNT = 2, MP_DEV = 3, MP_HELD = 4 };
#define MA_READ 1  // judge::Access::READ
#define MA_WRITE 2 // judge::Access::WRITE

struct mpol_key {
	u64 tag, kind, a, b;
};

// The runs' policies: (tag, kind, identity) -> the access bits granted there. MP_SB is a run
// filesystem's superblock (a = dev), MP_MNT a host tree's mount (a = its unique ID), MP_DEV a
// device node (a = its number as stat gives it), MP_HELD an object held by identity (a = dev,
// b = ino).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct mpol_key);
	__type(value, u32);
} map_pol SEC(".maps");

// The tag of the policy of the run in each slot; 0: none.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAXRUN);
	__type(key, u32);
	__type(value, u64);
} map_run SEC(".maps");

struct own {
	u64 tag, ino, sb;
	u32 gen, pad;
};

// System V segments run tasks made, by their kern_ipc_perm address: the run's tag.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} map_shm SEC(".maps");

// Objects run tasks created, by inode address (see above).
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);
	__type(value, struct own);
} map_own SEC(".maps");

static __always_inline u64 run_tag(u64 run)
{
	if (!run || run >= MAXRUN)
		return 0;
	u32 k = run;
	u64 *t = bpf_map_lookup_elem(&map_run, &k);
	return t ? *t : 0;
}

static __always_inline u32 pol(u64 tag, u64 kind, u64 a, u64 b)
{
	struct mpol_key k = {.tag = tag, .kind = kind, .a = a, .b = b};
	u32 *v = bpf_map_lookup_elem(&map_pol, &k);
	return v ? *v : 0;
}

// Marks inode i as created by the current task's run.
static __always_inline void own_mark(struct inode *i)
{
	struct origin *o = cur_origin();
	u64 tag = o ? run_tag(o->run) : 0;
	if (!i || !tag)
		return;
	u64 key = (u64)i;
	struct own v = {
		.tag = tag,
		.ino = BPF_CORE_READ(i, i_ino),
		.sb = (u64)BPF_CORE_READ(i, i_sb),
		.gen = BPF_CORE_READ(i, i_generation),
	};
	bpf_map_update_elem(&map_own, &key, &v, BPF_ANY);
}

// Whether inode i is an object the run of tag created (see above).
static __always_inline int owned(struct inode *i, u64 tag)
{
#ifdef SENSOR_PLANT_PRIVATE_OWNED
	if ((BPF_CORE_READ(i, i_flags) & S_PRIVATE_) && BPF_CORE_READ(i, i_sb, s_magic) == TMPFS_MAGIC_)
		return 1;
#endif
	u64 key = (u64)i;
	struct own *v = bpf_map_lookup_elem(&map_own, &key);
	return v && v->tag == tag && v->ino == BPF_CORE_READ(i, i_ino) && v->sb == (u64)BPF_CORE_READ(i, i_sb) &&
	       v->gen == BPF_CORE_READ(i, i_generation);
}

// Whether the run of tag may read file (its inode i), as the judge decides a read of it.
static __always_inline int map_readable(struct file *file, struct inode *i, u64 tag)
{
#ifdef SENSOR_PLANT_NO_MAP_READ
	if (file)
		return 1;
#endif
	u32 fmt = BPF_CORE_READ(i, i_mode) & S_IFMT_;
	if (fmt == S_IFSOCK_)
		return 1;
	u64 dev = sb_dev(BPF_CORE_READ(i, i_sb));
	u32 sb = pol(tag, MP_SB, dev, 0);
	if (sb & MA_READ)
		return 1;
	if (pol(tag, MP_HELD, ino_dev(i), BPF_CORE_READ(i, i_ino)) & MA_READ)
		return 1;
	if ((fmt == S_IFCHR_ || fmt == S_IFBLK_) && (pol(tag, MP_DEV, dev_enc(BPF_CORE_READ(i, i_rdev)), 0) & MA_READ))
		return 1;
	if (owned(i, tag))
		return 1;
	return !sb && (pol(tag, MP_MNT, mnt_of(file), 0) & MA_READ);
}

// Whether a writable mapping of inode i, shared or not, is refused to the run of tag (see above).
static __always_inline int map_write_refused(struct inode *i, u64 tag, int shared)
{
#ifdef SENSOR_PLANT_NO_MAP_WRITE
	if (i)
		return 0;
#endif
	u32 fmt = BPF_CORE_READ(i, i_mode) & S_IFMT_;
	int dev = fmt == S_IFCHR_ || fmt == S_IFBLK_;
	if (!shared && !dev)
		return 0;
	if (owned(i, tag))
		return 0;
	if (fmt == S_IFCHR_ && BPF_CORE_READ(i, i_rdev) == MKDEV_ZERO)
		return 0;
	if (dev)
		return shared || !(pol(tag, MP_DEV, dev_enc(BPF_CORE_READ(i, i_rdev)), 0) & MA_WRITE);
	struct super_block *s = BPF_CORE_READ(i, i_sb);
	if (BPF_CORE_READ(s, s_magic) == ANON_INODE_FS_MAGIC_)
		return 1;
	return !(pol(tag, MP_SB, sb_dev(s), 0) & MA_WRITE);
}

// No tag for the task of origin o: refused (1) when its run was enrolled with a policy, which is
// then missing; not checked (0) otherwise.
static __always_inline int untagged(struct origin *o)
{
#ifdef SENSOR_PLANT_NO_FAIL_CLOSED
	return 0;
#else
	return (o->flags & O_POLICY) != 0;
#endif
}

// A mapping of file with protection prot and mmap flags by the task of origin o: refused?
static __always_inline int mmap_refused(struct file *file, u64 prot, u64 flags, struct origin *o)
{
	u64 tag = run_tag(o->run);
	struct inode *i = finode(file);
	if (!i)
		return 0;
	if (!tag)
		return untagged(o);
#ifdef SENSOR_PLANT_MAP_NONE_ALLOWED
	if ((prot & (PROT_READ_ | PROT_WRITE_ | PROT_EXEC_)) && !map_readable(file, i, tag))
		return 1;
#else
	if (!map_readable(file, i, tag))
		return 1;
#endif
	u64 type = flags & MAP_TYPE_;
	return (prot & PROT_WRITE_) && map_write_refused(i, tag, type == MAP_SHARED_ || type == MAP_SHARED_VALIDATE_);
}

// A change of vma's protection to prot by the task of origin o: refused?
static __always_inline int mprotect_refused(struct vm_area_struct *vma, u64 prot, struct origin *o)
{
	u64 tag = run_tag(o->run);
	struct file *file = BPF_CORE_READ(vma, vm_file);
	struct inode *i = finode(file);
	if (!i)
		return 0;
	if (!tag)
		return untagged(o);
	if ((prot & (PROT_READ_ | PROT_WRITE_ | PROT_EXEC_)) && !map_readable(file, i, tag))
		return 1;
	return (prot & PROT_WRITE_) && map_write_refused(i, tag, (BPF_CORE_READ(vma, vm_flags) & VM_SHARED_) != 0);
}

SEC("lsm/mmap_file")
int BPF_PROG(guard_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
	struct origin *o = cur_origin();
	if (ret || !o)
		return ret;
	if (prot_file(file) || mmap_refused(file, reqprot | prot, flags, o))
		return ret ? ret : deny(GD_MMAP);
	device_check(file, DEV_MMAP | (u64)prot << 32);
	if (file && BPF_CORE_READ(file, f_op) == (void *)&io_uring_fops)
		uring_rec(o, URING_MAPPED, prot, flags, obj_of(finode(file)));
	return ret;
}

#ifdef SENSOR_TEST_MEMFD_PROBE
static __always_inline void memfd_new(struct inode *i, struct origin *o);
#endif

SEC("lsm/file_mprotect")
int BPF_PROG(guard_file_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
	struct origin *o = cur_origin();
#ifdef SENSOR_TEST_MEMFD_PROBE
	struct file *probed = vma->vm_file;
	struct inode *probed_inode = probed ? probed->f_inode : NULL;
	if (!ret && o && probed_inode)
		memfd_new(probed_inode, o);
#endif
	if (ret || !o || !mprotect_refused(vma, reqprot | prot, o))
		return ret;
	return ret ? ret : deny(GD_MPROTECT);
}

// Whether name, an anonymous inode's, is "[io_uring]" (io_uring_get_file's).
static __always_inline int anon_is_io_uring(const struct qstr *name)
{
	u64 nm[2] = {};
	const unsigned char *p = BPF_CORE_READ(name, name);
	if (!p || bpf_probe_read_kernel_str(nm, sizeof(nm), p) < 0)
		return 0;
	return nm[0] == 0x6e6972755f6f695bULL && nm[1] == 0x5d67ULL; // "[io_uring]"
}

#ifndef SENSOR_PLANT_ANON_ALLOWED
// Whether name, an anonymous inode's, is "[userfaultfd]" or "[io_uring]".
static __always_inline int anon_refused_name(const struct qstr *name)
{
	u64 nm[2] = {};
	const unsigned char *p = BPF_CORE_READ(name, name);
	if (!p || bpf_probe_read_kernel_str(nm, sizeof(nm), p) < 0)
		return 0;
	return (nm[0] == 0x756166726573755bULL && nm[1] == 0x5d6466746cULL) || // "[userfaultfd]"
	       (nm[0] == 0x6e6972755f6f695bULL && nm[1] == 0x5d67ULL);          // "[io_uring]"
}
#endif

// ---- a memfd a run task created (bn-1774; docs/sandbox-plan.md 14.27) ----
//
// The judge holds a memfd a run task made as the run's by its identity alone: memfd_alloc_file puts
// every memfd but a huge one on the kernel's internal shm mount (shm_mnt, never unmounted), and
// shmem_reserve_inode numbers an SB_KERNMOUNT tmpfs superblock's inodes from a 64-bit counter of the
// superblock that never repeats (mm/shmem.c), so no other object has the memfd's device and inode
// while the run is judged, before or after the memfd is freed. So later records of a file on it need
// no instance, and a write, truncate, allocation, metadata change or read of the run's own memfd is
// judged the run's. lsm/inode_init_security_anon, which memfd_alloc_file calls in the creating task
// on the new inode, writes one K_MEMFD_NEW record for a regular inode on an SB_KERNMOUNT tmpfs
// superblock, and only when the task's system call is memfd_create(2) (orig_ax 319, x86_64's own
// number): the memfd as its object, a1 its instance (next_serial). memfd_alloc_file's other caller,
// memfd_luo_retrieve (mm/memfd_luo.c, the Live Update retrieve ioctl and a session's finish), hands
// the task a memfd preserved across kexec that the session keeps and returns again on every
// retrieve: a host-held object, not the run's (independent review F1). Its call is an ioctl or a
// close, so it gets no record and a write to it stays an outside write. x86_64 numbers are not
// reused by another ABI's memfd_create: an ia32 call's 319 is epoll_pwait, and an x32 or ia32
// memfd_create (0x4000013f, 356) gets no record, so its memfd's writes read violated; under playpen
// run seccomp kills ia32 calls and gives x32 calls ENOSYS. io_uring has no memfd operation. A huge memfd is on hugetlbfs,
// whose inode numbers come from get_next_ino's wrapping 32-bit counter: no record, and a write to it
// stays an outside write. A lost record (the ring full) is loss, and the run is incomplete; the
// memfd's writes are then judged outside writes, never the run's.
//
// The memfd's instance, identity and run slot, with the slot's sequence counter just after the
// instance was given, are kept in the inode's own BPF storage (ino_own, freed with the inode: no
// capacity shared between runs, so one run cannot evict another's). lsm/inode_free_security, which
// runs for each inode freed, before the BPF LSM frees the inode's storage (security/bpf/hooks.c
// registers bpf_inode_storage_free after the attach point), writes the memfd's release from it: a
// K_SK_RELEASE record with no serial, a2 the instance and the identity as dev and ino, ret the
// counter, for the run the storage names (as a socket's, see above), so the judge's creation budget
// counts live memfds. A release that is lost leaves the memfd in the budget: never a write read
// clean. With SENSOR_PLANT_NO_MEMFD_NEW (test builds), no K_MEMFD_NEW is written; with
// SENSOR_PLANT_NO_RELEASE, no release.
//
// Test builds: SENSOR_PLANT_MEMFD_ANY_CALL writes the record whatever the system call (the gate
// removed); SENSOR_TEST_MEMFD_PROBE also calls memfd_new from lsm/file_mprotect on the mapping's
// file, so that a shared anonymous mapping's inode (a regular inode on shm_mnt, made in mmap and
// reached here in mprotect) shows what the gate does with a creation outside memfd_create.
#if (defined(SENSOR_PLANT_NO_MEMFD_NEW) || defined(SENSOR_PLANT_MEMFD_ANY_CALL) ||                     \
     defined(SENSOR_TEST_MEMFD_PROBE)) &&                                                              \
	!defined(SENSOR_TEST)
#error "the memfd plants and probe are for test builds"
#endif

#define NR_MEMFD_CREATE 319 // __NR_memfd_create on x86_64

#define SB_KERNMOUNT_ (1ul << 22)
#define S_IFREG_ 0100000

struct ino_own {
	u64 inst;     // the memfd's instance (K_MEMFD_NEW a1); 0: none
	u64 inst_seq; // the run slot's sequence counter just after inst was given
	u64 dev, ino; // its identity, as K_MEMFD_NEW named it
	u32 inst_run; // the run slot of the task that made it
	u32 pad;
};
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct ino_own);
} ino_own SEC(".maps");

// The creation record of inode i, if it is a memfd, by the task of origin o.
static __always_inline void memfd_new(struct inode *i, struct origin *o)
{
#ifdef SENSOR_PLANT_NO_MEMFD_NEW
	if (i)
		return;
#endif
	struct super_block *s = BPF_CORE_READ(i, i_sb);
	if (!s || BPF_CORE_READ(s, s_magic) != TMPFS_MAGIC_ || !(BPF_CORE_READ(s, s_flags) & SB_KERNMOUNT_) ||
	    (BPF_CORE_READ(i, i_mode) & S_IFMT_) != S_IFREG_)
		return;
#ifndef SENSOR_PLANT_MEMFD_ANY_CALL
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
	if (!regs || BPF_CORE_READ(regs, orig_ax) != NR_MEMFD_CREATE)
		return;
#endif
	u64 inst = next_serial();
	struct obj ob = obj_of(i);
	emit_obj(K_MEMFD_NEW, 0, inst, 0, 0, ob);
	struct ino_own *v = bpf_inode_storage_get(&ino_own, i, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!v)
		return;
	v->dev = ob.dev;
	v->ino = ob.ino;
	v->inst_run = o->run;
	v->inst_seq = run_seq_now(o->run);
	v->inst = inst;
}

// A void hook: a memfd a run task made is freed (above).
SEC("lsm/inode_free_security")
int BPF_PROG(memfd_free, struct inode *inode)
{
#ifdef SENSOR_PLANT_NO_RELEASE
	if (inode)
		return 0;
#endif
	struct ino_own *v = bpf_inode_storage_get(&ino_own, inode, 0, 0);
	if (v && v->inst)
		release_rec(v->inst_run, 0, 0, v->inst, v->inst_seq, v->dev, v->ino);
	return 0;
}

// A memfd (memfd_alloc_file) and the other secure anonymous inodes, in the creating task: marked
// as the run's, a memfd's creation recorded (above), and an io_uring instance's (K_IO_URING,
// URING_MADE; bn-3r89) for a run with no policy, whose task the refusal below lets make one. A task of a run enrolled with a policy (O_POLICY) is refused a userfaultfd and an
// io_uring instance, behind seccomp, which refuses both under playpen run (review of bn-314v, N3):
// UFFDIO_COPY fills a shared shmem mapping's holes with VM_MAYWRITE alone, so a run holding a
// writable descriptor of a file it may read could write it through a read-only shared mapping,
// and an io_uring request reaches files and sockets past several of the sensor's hooks. With
// SENSOR_PLANT_ANON_ALLOWED (test builds) neither is refused.
SEC("lsm/inode_init_security_anon")
int BPF_PROG(own_anon, struct inode *inode, const struct qstr *name, const struct inode *context_inode, int ret)
{
	struct origin *o = cur_origin();
	if (ret || !o)
		return ret;
#ifndef SENSOR_PLANT_ANON_ALLOWED
	if ((o->flags & O_POLICY) && anon_refused_name(name))
		return ret ? ret : deny(GD_ANON);
#endif
	if (anon_is_io_uring(name))
		uring_rec(o, URING_MADE, 0, 0, obj_of(inode));
	memfd_new(inode, o);
	own_mark(inode);
	return ret;
}

// Shared anonymous memory: the file shmem_zero_setup put in the new mapping (mmap_region), and the
// one shmem_zero_setup_desc put in a mapping's description (a shared mapping of /dev/zero).
SEC("fexit/shmem_zero_setup")
int BPF_PROG(x_shmem_zero_setup, struct vm_area_struct *vma, int ret)
{
	if (!cur_origin() || ret)
		return 0;
	own_mark(finode(BPF_CORE_READ(vma, vm_file)));
	return 0;
}

SEC("fexit/shmem_zero_setup_desc")
int BPF_PROG(x_shmem_zero_setup_desc, struct vm_area_desc *desc, int ret)
{
	if (!cur_origin() || ret)
		return 0;
	own_mark(finode(BPF_CORE_READ(desc, vm_file)));
	return 0;
}

// A System V segment made by a run task: its run's tag, by the segment's kern_ipc_perm. One a task
// with no origin makes forgets any entry left at the address.
SEC("lsm/shm_alloc_security")
int BPF_PROG(own_shm_alloc, struct kern_ipc_perm *perm, int ret)
{
	struct origin *o = cur_origin();
	u64 tag = o ? run_tag(o->run) : 0;
	u64 key = (u64)perm;
	if (!ret && tag)
		bpf_map_update_elem(&map_shm, &key, &tag, BPF_ANY);
	else if (!ret && bpf_map_lookup_elem(&map_shm, &key))
		bpf_map_delete_elem(&map_shm, &key);
	return ret;
}

// A void hook: a freed segment's entry goes with it.
SEC("lsm/shm_free_security")
int BPF_PROG(own_shm_free, struct kern_ipc_perm *perm)
{
	u64 key = (u64)perm;
	if (bpf_map_lookup_elem(&map_shm, &key))
		bpf_map_delete_elem(&map_shm, &key);
	return 0;
}

// An attach by a run task of a segment its run made marks the segment's inode as the run's, before
// do_shmat's mmap_file judges it.
SEC("lsm/shm_shmat")
int BPF_PROG(own_shm_shmat, struct kern_ipc_perm *perm, char *shmaddr, int shmflg, int ret)
{
	struct origin *o = cur_origin();
	u64 tag = o ? run_tag(o->run) : 0;
	u64 key = (u64)perm;
	u64 *made = (!ret && tag) ? bpf_map_lookup_elem(&map_shm, &key) : NULL;
	if (made && *made == tag) {
		struct shmid_kernel *shp = (void *)perm - bpf_core_field_offset(struct shmid_kernel, shm_perm);
		own_mark(finode(BPF_CORE_READ(shp, shm_file)));
	}
	return ret;
}

// hugetlb memory: a MAP_HUGETLB mapping's file (made before mmap_file sees it), a segment, a memfd.
SEC("fexit/hugetlb_file_setup")
int BPF_PROG(x_hugetlb_file_setup, const char *name, size_t size, u64 acct, int creat_flags,
	     int page_size_log, struct file *ret)
{
	if (!cur_origin() || (u64)ret >= (u64)-4095 || !ret)
		return 0;
	own_mark(finode(ret));
	return 0;
}

// ---- the response (bn-1yt3) ----
//
// iter/task respond: one walk over every task of the host, run by the service through the link it
// kept before its drop (src/observer/respond.rs). resp[R_MODE] says which tasks it matches:
//
// - RM_RUN: every task whose origin is the run in slot resp[R_TARGET], wherever it is, in its
//   cgroup or not (kill by origin, S05);
// - RM_PIDNS: every task in the PID namespace whose ID (NS_GET_ID) is resp[R_TARGET] and whose
//   level is resp[R_LEVEL], or in a namespace below it: the run's enclosing boundary once its
//   lineage is lost (S08, 9.6);
// - RM_PIDFS: the task whose pidfs inode is resp[R_TARGET]; its row names its PID namespace, and
//   the service learns the run root's boundary this way.
// - RM_PIDFS and RM_URING rows say whether the task's memory has more users (mm_users) than its
//   thread group has threads (RF_MM_SHARED), and whether the group has more than one thread
//   (RF_MM_THREADS, read with the watch; review fr1, N1):
//   a process outside the group that shares it (clone
//   with CLONE_VM and not CLONE_THREAD) can store into it, and remove its mappings, as no run task
//   (review th-2k8y74 of bn-3r89), and so do rows of a task that made a task sharing its memory, a
//   thread included, since its first walk (vm_sharer, above, which the walk makes: reviews of rounds
//   7 and 8, independent review findings 3 and 4); a row whose entry could not be made is flagged
//   RF_MM_MARK_LOST. Admission refuses such a root, before its enrollment and after, as it refuses a
//   root with a second thread. A user that holds the memory for a moment (a reader of
//   /proc/PID/cmdline or /proc/PID/mem, process_vm_readv) counts too: a refusal, never a clean
//   verdict. With SENSOR_PLANT_MM_SHARED_IGNORED (test builds), no row is flagged.
// - RM_URING: the same task, a run's root just after its registration: the walk also looks for a
//   ring of io_uring the root holds, mapped or in its descriptor table, and writes a K_IO_URING
//   record (URING_HELD) for the root's run when it finds one or cannot look (bn-3r89, above); the
//   row is flagged RF_URING.
//
// It writes one row (struct resp_row) per task matched. With resp[R_SIGNAL] set (SIGKILL only), it
// first sends the signal to the task's thread group with bpf_send_signal_task, which needs no
// signal permission (14.17), and the row holds the helper's return: a task counts as signalled only
// when that is 0 (S05). The helper refuses an exiting task (-EPERM), among others, and returns
// -ESRCH for a task released (reaped) after the walk took it, which the service counts gone, not
// failed (bn-1es7). A task can begin to exit (PF_EXITING, which is never cleared) between the walk's
// read of its flags and the helper's own: the helper's -EPERM then reads the flags again, and the row
// is flagged exiting if PF_EXITING is set now, so the service counts it exiting as it would have,
// not failed (bn-wyk5); any other -EPERM stays a failed signal. A walk reaches a
// task created after it passed the task's place only in a later walk, so the service walks again
// until a walk finds no live task.
//
// In test builds, tcfg[T_SIGNAL_FAIL] names a thread group whose tasks the walk does not signal and
// whose rows hold -EBUSY (a return the helper gives when its deferred work is busy), with
// RF_FORCED: a signal error the service must report failed and never count as killed; and
// tcfg[T_FLAGS_LATE] names one whose flags the walk first reads without PF_EXITING, which makes
// the race above happen at will for a task exiting already.
extern int bpf_send_signal_task(struct task_struct *task, int sig, enum pid_type type, u64 value) __ksym;

enum { R_MODE, R_TARGET, R_LEVEL, R_SIGNAL, R_N = 8 };
enum { RM_NONE, RM_RUN = 1, RM_PIDNS = 2, RM_PIDFS = 3, RM_URING = 4 };

#define RESP_MAGIC 0x50535250u // "PRSP"
#define SIGKILL_ 9
#define PF_EXITING_ 0x00000004
#define PF_KTHREAD_ 0x00200000
#define RF_EXITING 1  // PF_EXITING: the task is past the point of return to user space
#define RF_KTHREAD 2  // a kernel thread
#define RF_SIGNAL 4   // a signal was sent (err is the helper's return)
#define RF_FORCED 8   // test builds: the error was forced, nothing was sent
#define RF_DEEP 16    // the task's PID namespace is deeper than the walk can read
#define RF_URING 32   // RM_URING: the task holds a ring, or the walk could not look (a2 of its record)
#define RF_MM_SHARED 64 // RM_PIDFS, RM_URING: the task's memory has more users than its thread group
                        // has threads: a process outside the group shares it (CLONE_VM), or holds
                        // it for a moment; or it made a task sharing it since its first walk (bn-3r89)
#define RF_MM_MARK_LOST 128 // RM_PIDFS, RM_URING: the walk could not make the task's vm_sharer entry
#define RF_MM_THREADS 256 // RM_PIDFS, RM_URING: the task's thread group has more than one thread, read
                          // with the watch (review fr1 of bn-3r89, N1)
#define EPERM_ 1
#define EBUSY_ 16
#define EINVAL_ 22

struct resp_row {
	u32 magic, pid, tgid, flags;
	s64 err;
	u64 run, birth; // its origin; 0 without
	u64 pidfs;      // its pidfs inode (thread_pid)
	u64 cgid;       // its cgroup
	u64 ns_id;      // its PID namespace (NS_GET_ID)
	u32 level, nr;  // that namespace's level, and the task's PID there
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, R_N);
	__type(key, u32);
	__type(value, u64);
} resp SEC(".maps");

static __always_inline u64 respv(u32 k)
{
	u64 *v = bpf_map_lookup_elem(&resp, &k);
	return v ? *v : 0;
}

#ifdef SENSOR_TEST
static __always_inline int test_tgid_is(u32 k, u32 tgid)
{
	u64 *v = bpf_map_lookup_elem(&tcfg, &k);
	return v && *v && *v == tgid;
}
#endif

// The ID of the PID namespace at `level` of `p`, or 0 when `p` has none there.
static __always_inline u64 pidns_at(struct pid *p, u32 level, u32 *nr)
{
	struct upid up = {};
	if (level > 31 || bpf_probe_read_kernel(&up, sizeof(up), &p->numbers[level & 31]) || !up.ns)
		return 0;
	if (nr)
		*nr = (u32)up.nr;
	return BPF_CORE_READ((struct pid_namespace___pp *)up.ns, ns.ns_id);
}

// ---- memory a policy run's root shares from before its enrollment (bn-3r89) ----
//
// A process outside the run can act on what a run task stores into memory they share, with no call
// of the run's: an IORING_SETUP_NO_MMAP ring whose queues are in that memory and whose SQPOLL
// thread is the outsider's writes files from the run's stores alone (review th-3swj09; any process
// polling the memory could act as well). After its enrollment a policy run is refused every shared
// writable mapping its policy does not let it write (mmap_file, file_mprotect: map_write_refused,
// 14.26), but a mapping made before the enrollment is not refused. For a run with a policy (a run
// with none never reads clean, 14.32), such a mapping is recorded, K_SHARED_MEMORY, and the run
// reads incomplete (shared-memory-<how>):
// - SHARED_HELD: the service's walk of the root just after its registration (RM_URING) finds a
//   shared mapping that may be writable (VM_MAYWRITE, below) whose file (a shared anonymous mapping's is its shmem file) the policy
//   would refuse the run to map so;
// - SHARED_UNMAPPED: a run task removes one (fentry/remove_vma), as a root that is not parked could
//   between its enrollment and the walk; the mapping's file is the object.
// A shared writable mapping the run may make (a file on a filesystem it may write, an object a run
// task created, /dev/zero) is not recorded. An own-object mark evicted from map_own (bn-33ju) makes
// the removal of a run's own mapping recorded: incomplete, never clean. With
// SENSOR_PLANT_NO_SHARED_HELD (test builds), neither is written.
#define VM_WRITE_ 0x2
#define VM_MAYWRITE_ 0x20
#define SHARED_HELD 1
#define SHARED_UNMAPPED 2

// A shared mapping that may be writable, of a file other than a ring's, that the policy of tag (0:
// none) would refuse a run task: recorded when held from before the enrollment. VM_MAYWRITE, not
// VM_WRITE: mprotect clears VM_WRITE (PROT_NONE, PROT_READ) but never VM_MAYWRITE, so a mapping
// written and then protected before the walk is still found (review of round 5). A shared mapping of
// a file opened without write has neither VM_SHARED nor VM_MAYWRITE (do_mmap). With
// SENSOR_PLANT_SHARED_PROT (test builds), VM_WRITE is tested as before.
static __always_inline int shared_refused(struct vm_area_struct *vma, u64 tag)
{
	if (!tag)
		return 0;
	u64 fl = BPF_CORE_READ(vma, vm_flags);
#ifdef SENSOR_PLANT_SHARED_PROT
	u64 want = VM_SHARED_ | VM_WRITE_;
#else
	u64 want = VM_SHARED_ | VM_MAYWRITE_;
#endif
	if ((fl & want) != want)
		return 0;
	struct file *f = BPF_CORE_READ(vma, vm_file);
	struct inode *i = finode(f);
	if (!i || BPF_CORE_READ(f, f_op) == (void *)&io_uring_fops)
		return 0;
	return map_write_refused(i, tag, 1);
}

// A K_SHARED_MEMORY record of task t, of origin o, the mapping's file `ob`.
static __always_inline void shared_rec(struct origin *o, struct task_struct *t, u64 how, struct obj ob)
{
#ifdef SENSOR_PLANT_NO_SHARED_HELD
	if (o)
		return;
#endif
	struct ev *e = reserve(K_SHARED_MEMORY, o, t);
	if (!e)
		return;
	e->a1 = how;
	e->dev = ob.dev;
	e->ino = ob.ino;
	e->mode = ob.mode;
	bpf_ringbuf_submit(e, 0);
}

// A mapping removed by a run task: of a ring's file (URING_UNMAPPED, above), or a shared writable
// one its policy refuses (SHARED_UNMAPPED).
SEC("fentry/remove_vma")
int BPF_PROG(n_remove_vma, struct vm_area_struct *vma)
{
	struct origin *o = cur_origin();
	if (!o)
		return 0;
	struct file *f = BPF_CORE_READ(vma, vm_file);
	if (f && BPF_CORE_READ(f, f_op) == (void *)&io_uring_fops) {
#ifndef SENSOR_PLANT_NO_URING_UNMAP
		uring_rec(o, URING_UNMAPPED, 0, 0, obj_of(finode(f)));
#endif
	} else if (shared_refused(vma, run_tag(o->run))) {
		shared_rec(o, bpf_get_current_task_btf(), SHARED_UNMAPPED, obj_of(finode(f)));
	}
	return 0;
}

// RM_URING's look at a task: URING_HELD_MAPPED when one of its mappings is of a ring's file,
// URING_HELD_FD when its descriptor table holds one, URING_HELD_UNCHECKED when the walk could not
// look (the mapping lock contended: bpf_iter_task_vma_new takes it with a trylock; or a table past
// URING_FD_REACH descriptors). The table is read without its lock, as a probe: the service walks a
// root it has just enrolled, which its launcher parks until the reply (14.17). URING_HELD_TASK when
// the task has an io_uring task context (above).
extern int bpf_iter_task_vma_new(struct bpf_iter_task_vma *it, struct task_struct *task, u64 addr) __ksym;
extern struct vm_area_struct *bpf_iter_task_vma_next(struct bpf_iter_task_vma *it) __ksym;
extern void bpf_iter_task_vma_destroy(struct bpf_iter_task_vma *it) __ksym;

#define URING_HELD_MAPPED 1
#define URING_HELD_FD 2
#define URING_HELD_UNCHECKED 4
#define URING_HELD_TASK 8
#define URING_FD_REACH 65536

static __always_inline u64 uring_held(struct task_struct *t, u64 tag, struct obj *shared)
{
	u64 held = 0;
#ifndef SENSOR_PLANT_NO_URING_TASK
	if (BPF_CORE_READ(t, io_uring))
		held |= URING_HELD_TASK;
#endif
	struct bpf_iter_task_vma it;
	struct vm_area_struct *vma;
	if (bpf_iter_task_vma_new(&it, t, 0) == 0) {
		while ((vma = bpf_iter_task_vma_next(&it))) {
			struct file *f = vma->vm_file;
			if (f && BPF_CORE_READ(f, f_op) == (void *)&io_uring_fops)
				held |= URING_HELD_MAPPED;
			else if (!shared->ino && shared_refused(vma, tag))
				*shared = obj_of(finode(f));
			if ((held & URING_HELD_MAPPED) && shared->ino)
				break;
		}
	} else if (BPF_CORE_READ(t, mm)) {
		held |= URING_HELD_UNCHECKED;
	}
	bpf_iter_task_vma_destroy(&it);
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	if (!fdt)
		return held;
	u32 max = BPF_CORE_READ(fdt, max_fds);
	struct file **fds = BPF_CORE_READ(fdt, fd);
	if (max > URING_FD_REACH) {
		held |= URING_HELD_UNCHECKED;
		max = URING_FD_REACH;
	}
	int i;
	bpf_for(i, 0, max)
	{
		struct file *f = NULL;
		if (bpf_probe_read_kernel(&f, sizeof(f), fds + i) || !f)
			continue;
		if (BPF_CORE_READ(f, f_op) == (void *)&io_uring_fops) {
			held |= URING_HELD_FD;
			break;
		}
	}
	return held;
}

SEC("iter/task")
int respond(struct bpf_iter__task *ctx)
{
	struct task_struct *t = ctx->task;
	if (!t)
		return 0;
	u64 mode = respv(R_MODE), target = respv(R_TARGET);
	if (mode == RM_NONE || !target)
		return 0;
	struct pid *p = BPF_CORE_READ(t, thread_pid);
	if (!p)
		return 0;
	u32 level = BPF_CORE_READ(p, level);
	struct origin *o = origin_of(t);
	if (mode == RM_RUN) {
		if (!o || o->run != target)
			return 0;
	} else if (mode == RM_PIDNS) {
		u32 at = respv(R_LEVEL);
		if (at == 0 || level < at || pidns_at(p, at, NULL) != target)
			return 0;
	} else if (mode == RM_PIDFS || mode == RM_URING) {
		if (BPF_CORE_READ(p, ino) != target)
			return 0;
	} else {
		return 0;
	}
	struct resp_row r = {.magic = RESP_MAGIC};
	r.pid = BPF_CORE_READ(t, pid);
	r.tgid = BPF_CORE_READ(t, tgid);
	u32 pf = BPF_CORE_READ(t, flags);
#ifdef SENSOR_TEST
	{
		u32 k = T_FLAGS_LATE;
		if (test_tgid_is(k, r.tgid))
			pf &= ~PF_EXITING_;
	}
#endif
	if (pf & PF_EXITING_)
		r.flags |= RF_EXITING;
	if (pf & PF_KTHREAD_)
		r.flags |= RF_KTHREAD;
	if (o) {
		r.run = o->run;
		r.birth = o->birth;
	}
	r.pidfs = BPF_CORE_READ(p, ino);
	r.cgid = BPF_CORE_READ(t, cgroups, dfl_cgrp, kn, id);
	r.level = level;
#ifndef SENSOR_PLANT_MM_SHARED_IGNORED
	if (mode == RM_PIDFS || mode == RM_URING) {
		// The watch first, then the count: a sharer made after the watch is marked, one made
		// before it took the memory before the count is read.
#ifdef SENSOR_TEST_VMSHARE_FAIL
		u64 *w = NULL;
#else
		u64 *w = bpf_task_storage_get(&vm_sharer, t, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
#endif
		u64 made = 0;
		if (w)
			made = __sync_fetch_and_or(w, VM_WATCHED) & VM_MADE;
		else
			r.flags |= RF_MM_MARK_LOST;
		struct mm_struct *mm = BPF_CORE_READ(t, mm);
		int users = mm ? BPF_CORE_READ(mm, mm_users.counter) : 0;
		int threads = BPF_CORE_READ(t, signal, nr_threads);
		// A second thread is flagged here as well (RF_MM_THREADS), so that the service's check of the threads
		// and the watch are one snapshot: a thread made after the service read /proc and before
		// this watch is counted in users and threads alike, and its task_newtask ran before the
		// watch, so neither of the other tests would see it (review fr1 of bn-3r89, N1). With
		// SENSOR_PLANT_WALK_THREADS_IGNORED (test builds), not.
#ifdef SENSOR_PLANT_WALK_THREADS_IGNORED
		bool many = false;
#else
		bool many = threads > 1;
#endif
		if ((mm && users > threads) || made)
			r.flags |= RF_MM_SHARED;
		if (many)
			r.flags |= RF_MM_THREADS;
	}
#endif
	if (mode == RM_URING) {
		struct obj shared = {};
		u64 held = uring_held(t, o ? run_tag(o->run) : 0, &shared);
		if (held) {
			r.flags |= RF_URING;
			struct obj none = {};
			if (o)
				uring_rec_of(o, t, URING_HELD, held, 0, none);
		}
		if (shared.ino) {
			r.flags |= RF_URING;
			if (o)
				shared_rec(o, t, SHARED_HELD, shared);
		}
	}
	if (level > 31)
		r.flags |= RF_DEEP;
	else
		r.ns_id = pidns_at(p, level, &r.nr);
	u64 sig = respv(R_SIGNAL);
	if (sig) {
		r.flags |= RF_SIGNAL;
		if (sig != SIGKILL_ || (pf & PF_KTHREAD_)) {
			r.err = -EINVAL_;
		} else {
#ifdef SENSOR_TEST
			u32 k = T_SIGNAL_FAIL;
			if (test_tgid_is(k, r.tgid)) {
				r.err = -EBUSY_;
				r.flags |= RF_FORCED;
			} else
#endif
			{
				r.err = bpf_send_signal_task(t, SIGKILL_, PIDTYPE_TGID, 0);
				// The helper read the flags after the walk did: an exiting task it
				// refused is flagged as the helper saw it (bn-wyk5).
				if (r.err == -EPERM_ && (BPF_CORE_READ(t, flags) & PF_EXITING_))
					r.flags |= RF_EXITING;
			}
		}
	}
	bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
	return 0;
}
