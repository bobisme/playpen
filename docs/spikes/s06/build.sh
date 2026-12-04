#!/usr/bin/env bash
# Build the S06 spike programs into $S06_DIR/build (bn-229s): the sensor, its planted variant (skips
# threads), the loader and the driver. Needs clang, gcc, libbpf, liburing and the running kernel's BTF;
# the guest boots the same kernel image, so vmlinux.h matches it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S06_DIR:?set S06_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s06_guard || exit 2
B=$D/build
mkdir -p "$B"
cd "$HERE/src"
gcc -O2 -o "$B/gen_vmlinux" gen_vmlinux.c -lbpf
"$B/gen_vmlinux" > "$B/vmlinux.h"
# -fms-extensions: 7.3's ns_common embeds struct ns_tree without a member name
BPFCC=(clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -fms-extensions -Wno-microsoft-anon-tag -I"$B" -Wno-missing-declarations)
"${BPFCC[@]}" -c sensor.bpf.c -o "$B/sensor.bpf.o"
"${BPFCC[@]}" -DPLANT_NOTHREAD -c sensor.bpf.c -o "$B/sensor-plant.bpf.o"
gcc -O2 -Wall -o "$B/loader" loader.c -lbpf
gcc -O2 -Wall -o "$B/driver" driver.c -luring -lpthread
