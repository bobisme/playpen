// S05 spike (bn-q77e): layouts shared by the sensor, the injector, the observer, the harness, the broker and
// the workload. Throwaway. The origin part follows S09's (docs/spikes/s09/src/common.h, removed by bn-2e1v; in git before it).
#ifndef S05_COMMON_H
#define S05_COMMON_H
#ifndef __bpf__
#include <linux/types.h>
#endif

#define EV_MAGIC 0x45353053u // "S05E"
#define MAXRUN 16            // run numbers 1..14; 0 is "no run"
#define HELPER_SLOT 15       // the counter slot of trusted-helper (broker) records

// Record kinds. Stage: K_WATT and K_SENDATT are authorization (LSM attempt) records; K_WRITE, K_UDP, K_CGMOVE
// and K_HWRITE are completion records (the hook runs after the operation, with its result).
enum {
	K_NEWTASK = 1, // tp_btf/task_newtask: a run task's second stage (pidfs, initial cgroup)
	K_EXIT,        // lsm/task_free: a run task is gone
	K_INCIDENT,    // lineage insertion failed, or a second stage was missed
	K_WRITE,       // fexit/vfs_write by a run task: object, result
	K_WATT,        // lsm/file_permission with MAY_WRITE by a run task: an attempt
	K_SENDATT,     // lsm/socket_sendmsg by a run task: an attempt, with the call's own destination
	K_UDP,         // fexit/udp_sendmsg by a run task: result; a1 the call's destination, a2 the socket's peer at
	               // exit, a3 the destination in the datagram's headers at fentry/ip_send_skb
	K_CGMOVE,      // tp_btf/cgroup_attach_task for a run task: a1 the destination cgroup, a3 the mover's pid
	K_HWRITE,      // fexit/vfs_write by a registered helper on the ledger: result and the first bytes written
};
enum { INC_INSERT = 2, INC_STAGE2 = 3 };

#define EV_DATA 256 // a helper write is captured whole up to 255 bytes; the broker's lines are at most 219
struct ev {
	__u32 magic;
	__u16 kind;
	__u16 size;
	__u64 epoch;
	__u64 run;
	__u64 seq;
	__u64 ts; // bpf_ktime_get_ns (CLOCK_MONOTONIC)
	__u64 birth, pbirth;
	__u64 pidfs, cpidfs;
	__u64 dev, ino;
	__s64 ret;
	__u64 a1, a2, a3;
	__u64 cgid;
	__u32 pid, tgid, flags, pad;
	char comm[16];
	char data[EV_DATA];
};

// Per-run counters outside the ring (array map "rc", index = run; HELPER_SLOT for helper records), as S08.
struct rcnt {
	__u64 seq;
	__u64 live;
	__u64 loss_reserve;
	__u64 loss_insert;
	__u64 stage2_missed;
	__u64 pad[3];
};

// Run registry (array map "runs", index = run), written by the harness standing in for the supervisor.
enum { REG_EMPTY = 0, REG_OPEN = 1, REG_ENDED = 2 };
struct reg {
	__u64 key;
	__u64 seq0;
	__u64 state;
	__u64 cgid;       // the run's cgroup
	__u64 root_pidfs; // the enrolled root task's pidfs inode
	char label[16];
};

// Origin in task storage (as S06/S08/S09), with the task's pidfs inode from its second stage (or enrollment).
#define O_INCOMPLETE 1
#define O_ROOT 2
#define O_STAGE2 4
#define O_COUNTED 8
struct origin {
	__u64 run, birth, parent_birth, pidfs;
	__u32 flags, pad;
};

// meta (array, u64): [0] epoch, [2] programs attached, [3] in the object
enum { M_EPOCH, M_TRACEID, M_ATTACHED, M_TOTAL, M_N = 8 };
// cfg (array, u64). C_GUARD: the BPF LSM guard of S09 refuses (1). C_LEDGER_DEV/INO: the ledger the helper writes
// (kernel dev encoding). C_KILLRUN: the run the kill iterator signals (0: none).
enum { C_EPOCH, C_GUARD, C_LEDGER_DEV, C_LEDGER_INO, C_KILLRUN, C_N = 8 };
// gc (array, u64): global counters
enum { G_RESERVE_NORUN, G_BIRTHS, G_N = 8 };
// gd (array, u64): refusals by each guard program
enum { GD_BPF, GD_KILL, GD_PTRACE, GD_OPEN, GD_UNLINK, GD_RENAME, GD_TRUNC, GD_LINK, GD_N = 8 };
// rstate (array, u64, index = run): 1 once the observer has found a violation; the broker refuses that run
struct pkey {
	__u64 dev, ino;
};

#define PIN "/sys/fs/bpf/s05"
#define CGROOT "/sys/fs/cgroup/s05"
#define SRV "/srv/s05"
#define POLICY SRV "/etc/policy"     // P_authorized of run 1, as the operator approved it (read by the observer)
#define COMPILED SRV "/etc/compiled" // P_compiled as installed in this test (read only by the planted observer)
#define PASS SRV "/etc/pass"         // the targets the broker's own check allows
#define LEDGER SRV "/ledger/ledger"
#define BROKER_SOCK "/run/s05/broker.sock"
#define RUNCG "runs/w"
#endif
