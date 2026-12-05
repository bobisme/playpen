#!/usr/bin/env bash
# Build the S09 spike programs into $S09_DIR/build (bn-16m5): the sensor, the observer, the harness and the
# attack program. Needs clang, gcc, libbpf and the running kernel's BTF; the guest boots the same kernel image.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s09_guard || exit 2
B=$D/build
mkdir -p "$B"
cd "$HERE/src"
gcc -O2 -o "$B/gen_vmlinux" gen_vmlinux.c -lbpf
"$B/gen_vmlinux" > "$B/vmlinux.h"
# -fms-extensions: 7.3's ns_common embeds struct ns_tree without a member name
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -fms-extensions -Wno-microsoft-anon-tag -I"$B" -I. \
	-Wno-missing-declarations -c sensor.bpf.c -o "$B/sensor.bpf.o"
for p in observer harness; do
	gcc -O2 -Wall -Wextra -Werror -Wno-missing-field-initializers -Wno-format-truncation -o "$B/$p" "$p.c" -lbpf
done
gcc -O2 -Wall -Wextra -Werror -Wno-missing-field-initializers -Wno-format-truncation -pthread -o "$B/attack" attack.c
