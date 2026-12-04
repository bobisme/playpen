#!/usr/bin/env bash
# Build the S07 spike programs into $S07_DIR/build (bn-24im). Needs clang, gcc, libbpf, liburing and
# the running kernel's BTF; the guest boots the same kernel image, so vmlinux.h matches it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S07_DIR:?set S07_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s07_guard || exit 2
B=$D/build
mkdir -p "$B"
cd "$HERE/src"
gcc -O2 -o "$B/gen_vmlinux" gen_vmlinux.c -lbpf
"$B/gen_vmlinux" > "$B/vmlinux.h"
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I"$B" -Wno-missing-declarations -c sensor.bpf.c -o "$B/sensor.bpf.o"
gcc -O2 -Wall -o "$B/loader" loader.c -lbpf
gcc -O2 -Wall -Wno-stringop-overflow -Wno-format-truncation -o "$B/driver" driver.c -luring
gcc -O2 -static -o "$B/sysloop" sysloop.c
gcc -O2 -o "$B/proto" proto.c -lbpf
