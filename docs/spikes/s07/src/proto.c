#include <bpf/btf.h>
#include <stdio.h>
#include <string.h>
static void type_str(struct btf *b, int id, char *out, int n) {
    const struct btf_type *t = btf__type_by_id(b, id); int ptr = 0;
    while (t && (btf_is_ptr(t) || btf_is_const(t) || btf_is_volatile(t) || btf_is_typedef(t)&&0)) { if (btf_is_ptr(t)) ptr++; id = t->type; t = btf__type_by_id(b, id); }
    const char *k = !t ? "void" : btf_is_struct(t) ? "struct " : btf_is_union(t) ? "union " : btf_is_enum(t) ? "enum " : "";
    snprintf(out, n, "%s%s%.*s", k, t ? btf__name_by_offset(b, t->name_off) : "", ptr, "****");
}
int main(int argc, char **argv) {
    struct btf *b = btf__parse("/sys/kernel/btf/vmlinux", NULL);
    for (int a = 1; a < argc; a++) {
        int id = btf__find_by_name_kind(b, argv[a], BTF_KIND_FUNC);
        if (id < 0) { printf("%s: missing\n", argv[a]); continue; }
        const struct btf_type *fp = btf__type_by_id(b, btf__type_by_id(b, id)->type);
        char s[128]; type_str(b, fp->type, s, sizeof s); printf("%s %s(", s, argv[a]);
        const struct btf_param *p = btf_params(fp);
        for (int i = 0; i < btf_vlen(fp); i++) { type_str(b, p[i].type, s, sizeof s); printf("%s%s %s", i?", ":"", s, btf__name_by_offset(b, p[i].name_off)); }
        printf(")\n");
    }
}
