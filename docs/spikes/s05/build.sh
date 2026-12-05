#!/usr/bin/env bash
# Build the S05 spike programs into $S05_DIR/build (bn-q77e): the sensor, the injector, the observer, the harness,
# the workload, the broker and the receiver. Needs clang, gcc, libbpf and the running kernel's BTF; the guest
# boots the same kernel image.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S05_DIR:?set S05_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s05_guard || exit 2
B=$D/build
mkdir -p "$B"
cd "$HERE/src"
gcc -O2 -o "$B/gen_vmlinux" gen_vmlinux.c -lbpf
"$B/gen_vmlinux" > "$B/vmlinux.h"
# -fms-extensions: 7.3's ns_common embeds struct ns_tree without a member name
for o in sensor inject; do
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -fms-extensions -Wno-microsoft-anon-tag -I"$B" -I. \
		-Wno-missing-declarations -c $o.bpf.c -o "$B/$o.bpf.o"
done
W="-O2 -Wall -Wextra -Werror -Wno-missing-field-initializers -Wno-format-truncation"
for p in observer harness broker; do
	gcc $W -o "$B/$p" "$p.c" -lbpf
done
gcc $W -pthread -o "$B/wl" wl.c
gcc $W -o "$B/rcv" rcv.c
