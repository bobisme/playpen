// Dump kernel BTF as C (like bpftool btf dump format c), or list FUNC names.
#include <bpf/btf.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
static void pr(void *ctx, const char *fmt, va_list args) { vfprintf(stdout, fmt, args); }
int main(int argc, char **argv) {
    struct btf *btf = btf__parse(argc > 2 ? argv[2] : "/sys/kernel/btf/vmlinux", NULL);
    if (!btf) { perror("btf__parse"); return 1; }
    int n = btf__type_cnt(btf);
    if (argc > 1 && !strcmp(argv[1], "funcs")) {
        for (int i = 1; i < n; i++) {
            const struct btf_type *t = btf__type_by_id(btf, i);
            if (btf_is_func(t)) printf("%s\n", btf__name_by_offset(btf, t->name_off));
        }
        return 0;
    }
    struct btf_dump *d = btf_dump__new(btf, pr, NULL, NULL);
    printf("#ifndef __VMLINUX_H__\n#define __VMLINUX_H__\n#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)\n");
    for (int i = 1; i < n; i++) if (btf_dump__dump_type(d, i)) { fprintf(stderr, "dump %d failed\n", i); return 1; }
    printf("#pragma clang attribute pop\n#endif\n");
    return 0;
}
