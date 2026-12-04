// S08 spike (bn-253y): layouts shared by the sensor, the loader, the collector and the harness.
// Throwaway. The journal layout is also parsed by evaluate.py and analyze.py (struct formats there).
#ifndef S08_COMMON_H
#define S08_COMMON_H
#ifndef __bpf__
#include <linux/types.h>
#endif

#define EV_MAGIC 0x45383053u // "S08E"
#define MAXRUN 16            // run numbers 1..15 in one sensor epoch; 0 is "no run"

enum { K_NEWTASK = 1, K_MARK = 2, K_INCIDENT = 3 };
enum { INC_INSERT = 2, INC_STAGE2 = 3 }; // ev.a1 of an incident

// One ring record. Every record of an enrolled task carries its run's sequence number, taken from the
// run's counter (outside the ring) before the reservation, so a failed reservation leaves a hole.
struct ev {
	__u32 magic;
	__u16 kind;
	__u16 size;
	__u64 epoch; // the sensor load that emitted it
	__u64 run;
	__u64 seq;
	__u64 birth, pbirth;
	__u64 pidfs, cpidfs; // the task's pidfs inode; for NEWTASK the creator's
	__u64 ino;           // MARK: file inode
	__u64 a1;            // INCIDENT: reason
	__u64 cgid;
	__u32 pid, tgid, flags, pad;
	char comm[16];
};

// Per-run counters, outside the ring (array map "rc", index = run). Only the sensor writes them; the
// harness writes them only to enroll a run and to simulate a reset or wrap.
struct rcnt {
	__u64 seq;           // last sequence number taken
	__u64 live;          // tasks of the run alive (enrolled root included)
	__u64 loss_reserve;  // ring reservations that failed
	__u64 loss_insert;   // live-lineage insertions that failed
	__u64 stage2_missed; // tasks freed whose second stage never ran
	__u64 pad[3];
};

// Run registry (array map "runs", index = run), written by the supervisor (the harness).
enum { REG_EMPTY = 0, REG_OPEN = 1, REG_ENDED = 2 };
struct reg {
	__u64 key;  // the run's identity across epochs; the journal is keyed by it
	__u64 seq0; // sequence number before the first record
	__u64 rm0;  // the tracing programs' recursion misses at enrollment
	__u64 state;
	__u64 start_ns, end_ns;
	char label[8];
	char cg[48]; // cgroup path under /sys/fs/cgroup/s08
};

// meta (array map, u64): [0] epoch, [1] ID of the tracing program task_newtask, [2] programs attached,
// [3] programs in the object
enum { M_EPOCH, M_TRACEID, M_ATTACHED, M_TOTAL, M_N = 8 };
// cfg (array map, u64)
// C_SLOWTRACE: iterations of an empty bpf_loop in task_newtask (fault injection: a long second stage is
// more likely to be preempted, and the next run of it on that CPU is then skipped as a recursion miss)
enum { C_MARKDEV, C_CORRUPT_INO, C_SHORT_INO, C_EPOCH, C_SLOWTRACE, C_N = 8 };
// gc (array map, u64): global counters
enum { G_RESERVE_NORUN, G_BIRTHS, G_N = 8 };

// Journal: framed records, each a 32-byte header and a payload padded to 8 bytes. crc is the CRC-32
// (zlib) of the header with crc = 0, the payload and the padding.
#define J_MAGIC 0x4a383053u // "S08J"
struct jhdr {
	__u32 magic;
	__u16 type;
	__u16 len;
	__u64 jseq; // 0, 1, 2, ... in each journal
	__u64 key;
	__u32 crc;
	__u32 resv;
};
enum { J_OPEN = 1, J_EVENT, J_COUNTERS, J_GAP, J_ISOLATE, J_RESUME, J_EPOCHLOST, J_END, J_CLOSE, J_STOP };
struct jopen {
	__u64 epoch, run, key, seq0, rm0, coll, bad_ino, start_ns;
	char label[8];
	char cg[48];
	char test[24];
};
struct jcnt {
	__u64 snap_epoch; // the epoch the counters were read from (meta[0] at the read)
	__u64 seq, live, loss_reserve, loss_insert, stage2_missed;
	__u64 rm;         // recursion misses of the tracing programs
	__u64 decode_err; // collector: ring records it could not decode (all runs)
	__u64 drops;      // collector: this run's records dropped at the queue limit
};
enum {
	GAP_SEQ_HOLE = 1, GAP_SEQ_REGRESS, GAP_LOSS_RESERVE, GAP_LOSS_INSERT, GAP_STAGE2, GAP_RECURSION,
	GAP_DECODE, GAP_QUEUE_DROP, GAP_COUNTER_REGRESS, GAP_ENOSPC, GAP_TAIL, GAP_UNKNOWN_RUN
};
struct jgap {
	__u64 reason, count, attributable, detail;
};
struct jiso {
	__u64 action, result, t_ns; // action 1 freeze; result 1 confirmed, 2 failed
};
struct jresume {
	__u64 old_coll, new_coll, torn_bytes, last_jseq;
};
struct jepoch {
	__u64 old_epoch, new_epoch;
};
struct jend {
	__u64 live, t_ns;
};
enum { CLOSE_SENSOR_LIVE_ZERO = 1, CLOSE_CGROUP_EMPTY = 2 };
struct jclose {
	__u64 basis;
	struct jcnt c;
};
struct jstop {
	__u64 live;
};
#endif
