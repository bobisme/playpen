// SPDX-License-Identifier: GPL-2.0-only
// Test-only BPF program for tests/guest_collect.rs (bn-iei2); not part of the sensor object, and the
// collector never loads it. It puts a record of the test's choosing into a loaded sensor's ring, so the
// tests can show what the collector does with a record no sensor program wrote: one the decoder
// rejects, a partial one, and the replays and forgeries of S05 (another epoch, a duplicate, a number
// beyond the run's counter, an unknown run).
//
// The test loads it with the sensor's pinned ring reused (aya's map_pin_path), writes the record and
// its length into `inj`, its own thread group into `inj_cfg[0]`, and calls getppid(2): the program
// copies the record into the ring and counts it in `inj_cfg[1]`. Lengths other than 48 and 152 are
// not put in.
//
// A busy record (review th-2eobun): getpid(2) from the same thread group reserves 152 bytes in the
// ring, spins `inj_cfg[2]` rounds of bpf_loop with the reservation held, then discards it and counts
// it in `inj_cfg[3]`. Until then the record's header has the busy bit, so a reader stops at it.
//
// A held-back record (bn-2g38): with `inj_cfg[4]` nonzero, the spin is 64 times as long, and the
// busy record is not discarded: the 152 bytes in `inj` are copied into it and it is committed after
// the spin, so a record reserved before a run's closure reaches the reader after it.
//
// A helper's record (bn-285i): a record of 4248 bytes (struct hev: the struct ev and the 4096 bytes of
// a helper's write) is put in too. With `inj_cfg[5]` a run slot, the record takes that slot's next
// sequence number first, from the sensor's own counter (`rc`, pinned and reused as the ring is), as
// the sensor's reserve does: a forgery inside the run's sequence space, which only the collector's
// other checks can tell from a record of the sensor's.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define REC 152
#define REC_HELPER (152 + 4096)

struct inj_rec {
	u8 bytes[REC_HELPER];
	u64 len;
};

// The sensor's per-run counters (struct rcnt), reused from its pin.
struct rcnt {
	u64 seq, live, loss_reserve, loss_insert, stage2_missed, refuse_storage, pad[2];
};
// Its flags must be the sensor's for the pin to be reused: mappable since bn-2183.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1024);
	__type(key, u32);
	__type(value, struct rcnt);
} rc SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct inj_rec);
} inj SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 6);
	__type(key, u32);
	__type(value, u64);
} inj_cfg SEC(".maps");

static long spin(u32 i, void *ctx)
{
	return 0;
}

static int busy(void)
{
	u32 k0 = 0, k2 = 2, k3 = 3, k4 = 4;
	u64 *rounds = bpf_map_lookup_elem(&inj_cfg, &k2);
	u64 *commit = bpf_map_lookup_elem(&inj_cfg, &k4);
	struct inj_rec *e = bpf_map_lookup_elem(&inj, &k0);
	if (!rounds || !commit || !e)
		return 0;
	void *r = bpf_ringbuf_reserve(&rb, REC, 0);
	if (!r)
		return 0;
	u32 per = *rounds > (1 << 23) ? (1 << 23) : (u32)*rounds;
	u32 reps = *commit ? 64 : 1;
	for (u32 i = 0; i < 64; i++) {
		if (i >= reps)
			break;
		bpf_loop(per, spin, NULL, 0);
	}
	if (*commit) {
		__builtin_memcpy(r, e->bytes, REC);
		bpf_ringbuf_submit(r, 0);
	} else {
		bpf_ringbuf_discard(r, 0);
	}
	u64 *n = bpf_map_lookup_elem(&inj_cfg, &k3);
	if (n)
		__sync_fetch_and_add(n, 1);
	return 0;
}

// The raw sys_enter tracepoint: the kernel's BTF has no __x64_sys_getppid for fentry (S05).
SEC("tp_btf/sys_enter")
int BPF_PROG(inject, struct pt_regs *regs, long id)
{
	if (id != 110 && id != 39) // getppid, getpid on x86_64
		return 0;
	u32 k = 0, k1 = 1;
	u64 *tg = bpf_map_lookup_elem(&inj_cfg, &k);
	if (!tg || !*tg || *tg != (bpf_get_current_pid_tgid() >> 32))
		return 0;
	if (id == 39)
		return busy();
	struct inj_rec *e = bpf_map_lookup_elem(&inj, &k);
	if (!e)
		return 0;
	u32 k5 = 5;
	u64 *slot = bpf_map_lookup_elem(&inj_cfg, &k5);
	if (slot && *slot && *slot < 1024) {
		u32 s = *slot;
		struct rcnt *c = bpf_map_lookup_elem(&rc, &s);
		if (!c)
			return 0;
		u64 seq = __sync_fetch_and_add(&c->seq, 1) + 1;
		__builtin_memcpy(e->bytes + 24, &seq, sizeof(seq));
	}
	long r;
	if (e->len == 48)
		r = bpf_ringbuf_output(&rb, e->bytes, 48, 0);
	else if (e->len == REC)
		r = bpf_ringbuf_output(&rb, e->bytes, REC, 0);
	else if (e->len == REC_HELPER)
		r = bpf_ringbuf_output(&rb, e->bytes, REC_HELPER, 0);
	else
		return 0;
	if (!r) {
		u64 *n = bpf_map_lookup_elem(&inj_cfg, &k1);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
	return 0;
}
