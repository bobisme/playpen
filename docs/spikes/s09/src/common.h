// S09 spike (bn-16m5): layouts shared by the sensor, the observer, the harness and the attack program.
// Throwaway. The sensor part follows S08 (docs/spikes/s08/src/common.h).
#ifndef S09_COMMON_H
#define S09_COMMON_H
#ifndef __bpf__
#include <linux/types.h>
#endif

#define EV_MAGIC 0x45393053u // "S09E"
#define MAXRUN 16            // run numbers 1..15; 0 is "no run"

enum { K_NEWTASK = 1, K_MARK = 2, K_INCIDENT = 3 };
enum { INC_INSERT = 2, INC_STAGE2 = 3 };

// One ring record (as S08).
struct ev {
	__u32 magic;
	__u16 kind;
	__u16 size;
	__u64 epoch;
	__u64 run;
	__u64 seq;
	__u64 birth, pbirth;
	__u64 pidfs, cpidfs;
	__u64 ino;
	__u64 a1;
	__u64 cgid;
	__u32 pid, tgid, flags, pad;
	char comm[16];
};

// Per-run counters outside the ring (array map "rc", index = run), as S08.
struct rcnt {
	__u64 seq;
	__u64 live;
	__u64 loss_reserve;
	__u64 loss_insert;
	__u64 stage2_missed;
	__u64 pad[3];
};

// Run registry (array map "runs", index = run). The harness (standing in for the root provisioner) writes
// REG_OPEN entries for the runs it starts; the observer's admission service writes REG_ADMITTED entries.
enum { REG_EMPTY = 0, REG_OPEN = 1, REG_ENDED = 2, REG_ADMITTED = 3 };
struct reg {
	__u64 key;
	__u64 seq0;
	__u64 state;
	__u64 uid;        // ADMITTED: the requester's UID as the service took it
	__u64 req_run;    // ADMITTED: the requester's run by the sensor's origin (0: none)
	__u64 req_pidfs;  // ADMITTED: the requester's pidfs inode (0: unknown)
	char label[16];
};

// Sensor origin record in task storage (as S06/S08).
#define O_INCOMPLETE 1
#define O_ROOT 2
#define O_STAGE2 4
#define O_COUNTED 8
struct origin {
	__u64 run, birth, parent_birth, cg_alloc;
	__u32 flags, pad;
};

// meta (array map, u64): [0] epoch, [1] ID of the tracing program, [2] programs attached, [3] in the object
enum { M_EPOCH, M_TRACEID, M_ATTACHED, M_TOTAL, M_N = 8 };
// cfg (array map, u64). C_MARKDEV: the device of /mark (0 silences the marker events: an attack target).
// C_GUARD: 1 makes the guard programs refuse (the BPF LSM policy of arrangements Lbpf and B).
enum { C_MARKDEV, C_EPOCH, C_GUARD, C_N = 8 };
// gc (array map, u64): global counters
enum { G_RESERVE_NORUN, G_BIRTHS, G_N = 8 };
// gd (array map, u64): refusals by each guard program
enum { GD_BPF, GD_KILL, GD_PTRACE, GD_OPEN, GD_UNLINK, GD_RENAME, GD_TRUNC, GD_LINK, GD_N = 8 };
// prot (hash map): protected inodes, key {dev, ino} with dev the kernel's (major << 20 | minor)
struct pkey {
	__u64 dev, ino;
};

// What the observer publishes (world-readable /run/s09/obs.info, one "key value" per line) so that every
// attack knows its target: pid, canary address, the descriptor numbers it holds. The spike tests the barrier,
// not the secrecy of these numbers.
#define OBS_INFO "/run/s09/obs.info"
#define ADMIT_SOCK "/run/s09/admit.sock"
// the operator's own admission socket: in a directory only the operator's UID can search (S09_FLOOD=noguard
// leaves it out, and the operator uses ADMIT_SOCK)
#define OP_DIR "/run/s09/op"
#define OP_SOCK "/run/s09/op/admit.sock"
#define PIN "/sys/fs/bpf/s09"
#define CGROOT "/sys/fs/cgroup/s09"
#define SRV "/srv/s09"
#define CANARY_LEN 32
#endif
