// S05 spike, test only (bn-q77e): puts a record of the driver's choosing into the sensor's ring, so that the
// replay negative control can show the observer rejects records that no sensor program produced. The driver
// (root, outside every run) loads it with the sensor's pinned ring reused, sets inj_tgid to its own thread group,
// writes the record into inj[0] and calls getppid(2); the program copies inj[0] into the ring. It is never part
// of the sensor object and the observer does not load it.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct ev);
} inj SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, u64);
} inj_cfg SEC(".maps"); // [0] the driver's tgid, [1] records put into the ring

// the raw sys_enter tracepoint: this kernel's BTF has no __x64_sys_getppid for fentry
SEC("tp_btf/sys_enter")
int BPF_PROG(inject, struct pt_regs *regs, long id)
{
	if (id != 110) // getppid on x86_64
		return 0;
	u32 k = 0, k1 = 1;
	u64 *tg = bpf_map_lookup_elem(&inj_cfg, &k);
	if (!tg || *tg != (bpf_get_current_pid_tgid() >> 32))
		return 0;
	struct ev *e = bpf_map_lookup_elem(&inj, &k);
	if (!e)
		return 0;
	if (!bpf_ringbuf_output(&rb, e, sizeof(*e), 0)) {
		u64 *n = bpf_map_lookup_elem(&inj_cfg, &k1);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
	return 0;
}
