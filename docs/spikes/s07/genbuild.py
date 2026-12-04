#!/usr/bin/env python3
"""Write the build-like workload: 48 generated C translation units, main.c and a Makefile."""
import os
import sys

d = sys.argv[1]
n = 48
for i in range(n):
    with open(os.path.join(d, f"u{i}.c"), "w") as f:
        f.write("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n")
        for j in range(40):
            f.write(f"""
static double helper_{i}_{j}(double x, int k) {{
    double acc = 0; char buf[64];
    for (int t = 0; t < k; t++) {{ acc += sin(x * t) / (1 + t); snprintf(buf, sizeof buf, "%d", t); acc += strlen(buf); }}
    return acc;
}}
""")
        f.write(f"double unit_{i}(double x) {{ double s = 0;\n")
        for j in range(40):
            f.write(f"  s += helper_{i}_{j}(x + {j}, {j % 7 + 3});\n")
        f.write("  return s; }\n")
with open(os.path.join(d, "main.c"), "w") as f:
    f.write("#include <stdio.h>\n")
    for i in range(n):
        f.write(f"double unit_{i}(double);\n")
    f.write("int main(void) { double s = 0;\n")
    for i in range(n):
        f.write(f"  s += unit_{i}(1.5);\n")
    f.write('  printf("%f\\n", s); return 0; }\n')
objs = " ".join(f"$(O)/u{i}.o" for i in range(n))
with open(os.path.join(d, "Makefile"), "w") as f:
    f.write(f"O ?= /tmp/bo\nall: $(O)/prog\n$(O)/prog: {objs} $(O)/main.o\n\tgcc -o $@ $^ -lm\n")
    f.write("$(O)/%.o: %.c | $(O)\n\tgcc -O2 -c -o $@ $<\n$(O):\n\tmkdir -p $@\n")
