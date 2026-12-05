#!/usr/bin/env bash
# S16 (bn-3ccv): build everything a cycle needs into $S16_DIR, rootless. Usage: build.sh ARTS
# ARTS is the output of fetch.sh (its `ART name path` lines). Each artifact is checked against its pin again
# and copied into $S16_DIR/art; the C programs are built static (the nested guest has no libc of the host's
# version guarantee); the initrd holds only /init; the input image (ext4, made with mkfs.ext4 -d) holds the
# workload and the app; the gate is built offline against the playpen library as committed at HEAD.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
. "$HERE/guard.sh"
s16_guard || exit 2
D=$S16_DIR
ARTS=${1:?usage: build.sh ARTS}
art() { awk -v n="$1" '$1=="ART" && $2==n {print $3}' "$ARTS"; }
pin() { # path sha256
	local got
	got=$(sha256sum -- "$1" | cut -d' ' -f1)
	[ "$got" = "$2" ] || { echo "FAIL pin $1: $got" >&2; exit 1; }
}
mkdir -p "$D/art" "$D/build"
pin "$(art firecracker)" b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba
pin "$(art kernel)" e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2
pin "$(art rootfs)" 68321e0482baeb3844dafe8a6b08a6902401a7afc41fbfd8c3d9ea08aadd244f
install -m 0755 "$(art firecracker)" "$D/art/firecracker"
install -m 0644 "$(art kernel)" "$D/art/vmlinux"
install -m 0644 "$(art rootfs)" "$D/art/rootfs.squashfs"
install -m 0644 "$(art seccomp_json)" "$D/art/seccomp-filter.json"

B=$D/build
for p in vmmjail jprobe init; do
	gcc -O2 -Wall -Wextra -static -o "$B/$p" "$HERE/src/$p.c"
done
mkdir "$B/initrd-root"
cp "$B/init" "$B/initrd-root/init"
(cd "$B/initrd-root" && printf 'init\n' | cpio -o -H newc -R 0:0 --quiet) > "$B/initrd.cpio"
rm -r "$B/initrd-root"
mkdir "$B/input-root"
cp "$HERE/guest/workload.py" "$B/input-root/"
cp -r "$HERE/guest/app" "$B/input-root/app"
mkfs.ext4 -q -L s16in -E root_owner=0:0 -d "$B/input-root" "$B/input.ext4" 16M
rm -r "$B/input-root"

# The gate links the playpen library as committed at HEAD, not the working tree: git archive exports the
# crate's files into the cycle, and the revision is recorded.
mkdir "$B/playpen-src"
git -C "$REPO" archive --format=tar HEAD -- Cargo.toml Cargo.lock build.rs build README.md src | tar -x -C "$B/playpen-src"
echo "playpen library for the gate: $(git -C "$REPO" rev-parse HEAD)" | tee "$B/playpen-src.rev"
cp -r "$HERE/gate" "$B/gate-src"
sed -i "s|PLAYPEN_ROOT|$B/playpen-src|" "$B/gate-src/Cargo.toml"
cp "$B/playpen-src/Cargo.lock" "$B/gate-src/Cargo.lock"
CARGO_TARGET_DIR=$B/target cargo build -q --offline --release --manifest-path "$B/gate-src/Cargo.toml"
cp "$B/target/release/s16-gate" "$B/gate"
chmod 0755 "$B"/vmmjail "$B"/jprobe "$B"/gate
chmod 0644 "$B/initrd.cpio" "$B/input.ext4"
sha256sum "$D"/art/* "$B"/vmmjail "$B"/jprobe "$B"/init "$B"/initrd.cpio "$B"/input.ext4 "$B"/gate
