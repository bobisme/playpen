// SPDX-License-Identifier: GPL-2.0-only
// Test-only BPF LSM program for tests/guest_observed.rs (bn-1yt3); not part of the sensor object.
// Attached to lsm/file_permission, it refuses with EACCES a write to a file named cgroup.freeze or
// cgroup.kill by a task whose UID `refuse_cfg[0]` holds (the observer service's), and counts each
// refusal in `refuse_cfg[1]`: the kernel refusing the service's write through the descriptors the
// launcher passed, as a host's own LSM policy could. The response must then ask the launcher.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define MAY_WRITE_ 2
#define EACCES_ 13

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, u64);
} refuse_cfg SEC(".maps");

static __always_inline int named(const char *buf, const char *want, int n)
{
	for (int i = 0; i < n; i++)
		if (buf[i] != want[i])
			return 0;
	return 1;
}

SEC("lsm/file_permission")
int BPF_PROG(refuse_cgroup_write, struct file *file, int mask, int ret)
{
	if (ret || !(mask & MAY_WRITE_))
		return ret;
	u32 k = 0;
	u64 *uid = bpf_map_lookup_elem(&refuse_cfg, &k);
	if (!uid || !*uid || (u32)bpf_get_current_uid_gid() != (u32)*uid)
		return 0;
	const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	char buf[16] = {};
	if (bpf_probe_read_kernel_str(buf, sizeof(buf), name) < 0)
		return 0;
	// "cgroup.freeze" and "cgroup.kill", each with its NUL.
	if (!named(buf, "cgroup.freeze", 14) && !named(buf, "cgroup.kill", 12))
		return 0;
	u32 c = 1;
	u64 *count = bpf_map_lookup_elem(&refuse_cfg, &c);
	if (count)
		__sync_fetch_and_add(count, 1);
	return -EACCES_;
}
