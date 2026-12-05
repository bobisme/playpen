// SPDX-License-Identifier: GPL-2.0-only
// Test-only BPF LSM program for tests/guest_sensor.rs (cr-1bvl5w); not part of the sensor object.
// Attached to lsm/unix_may_send before the sensor, it refuses with EPERM a sender whose thread group
// `verdict` holds as nonzero, allows one held as 0, and passes any other task's verdict through. The test
// checks that the sensor, attached after it, keeps that verdict.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32);
	__type(value, s32);
} verdict SEC(".maps");

SEC("lsm/unix_may_send")
int BPF_PROG(verdict_unix_send, struct socket *sock, struct socket *other, int ret)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	s32 *v = bpf_map_lookup_elem(&verdict, &tgid);
	if (ret || !v)
		return ret;
	return *v ? -1 /* -EPERM */ : 0;
}
