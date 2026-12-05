// Writes vmlinux.h from kernel BTF (as `bpftool btf dump file ... format c`), for the sensor's build.
// Not built by cargo. To regenerate on a new reference kernel, then update the pin in build/sensor.rs:
//   gcc -O2 -o gen_vmlinux src/observer/bpf/gen_vmlinux.c -lbpf
//   ./gen_vmlinux > src/observer/bpf/vmlinux.h
// The checked-in header came from /sys/kernel/btf/vmlinux of Linux 7.3.6-arch1-2 (BTF SHA-256
// 44a97088f7f72076df24783e16f5830dee30cb366384e4815ff21635278a2ea0) with libbpf 1.8.0.
#include <bpf/btf.h>
#include <stdarg.h>
#include <stdio.h>

static void pr(void *ctx, const char *fmt, va_list args)
{
	vfprintf(stdout, fmt, args);
}

int main(int argc, char **argv)
{
	struct btf *btf = btf__parse(argc > 1 ? argv[1] : "/sys/kernel/btf/vmlinux", NULL);
	if (!btf) {
		perror("btf__parse");
		return 1;
	}
	int n = btf__type_cnt(btf);
	struct btf_dump *d = btf_dump__new(btf, pr, NULL, NULL);
	if (!d) {
		perror("btf_dump__new");
		return 1;
	}
	printf("#ifndef __VMLINUX_H__\n#define __VMLINUX_H__\n"
	       "#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)\n");
	for (int i = 1; i < n; i++)
		if (btf_dump__dump_type(d, i)) {
			fprintf(stderr, "dump %d failed\n", i);
			return 1;
		}
	printf("#pragma clang attribute pop\n#endif\n");
	return 0;
}
