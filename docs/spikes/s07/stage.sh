#!/usr/bin/env bash
# Make the guest's disks in $S07_DIR, rootless (mkfs.ext4 -d): root.img (read-only root with the
# programs, a minimal toolchain for the build workload, the overlay module), work.img (test files),
# out.img (results), tiny.img (4 MiB, for ENOSPC) and eio.img (blkdebug fails writes to one block of
# /victim; its sector goes to eio.sector). Throwaway (bn-24im).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S07_DIR:?set S07_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s07_guard || exit 2
R=$D/root
B=$D/build
[ -d "$R" ] && rm -r "$R"
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,work,out,bpf,run,lower,upper,merged,merged1,merged2,tiny,eio,etc,root}
ln -s usr/bin "$R/bin"; ln -s usr/bin "$R/sbin"; ln -s usr/lib "$R/lib"; ln -s usr/lib "$R/lib64"
ln -s lib "$R/usr/lib64"

copy() { # copy a host file to the same path in the root, with its shared-library closure
	local f
	for f in "$@"; do
		mkdir -p "$R$(dirname "$f")"
		cp -L "$f" "$R$f"
		ldd "$f" 2>/dev/null | awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}' | while read -r l; do
			[ -e "$R$l" ] || { mkdir -p "$R$(dirname "$l")"; cp -L "$l" "$R$l"; }
		done
	done
}
copy /usr/bin/bash /usr/bin/mount /usr/bin/umount /usr/bin/cat /usr/bin/ls /usr/bin/mkdir /usr/bin/cp \
	/usr/bin/sha256sum /usr/bin/sleep /usr/bin/date /usr/bin/stat /usr/bin/rm /usr/bin/head /usr/bin/grep \
	/usr/bin/make /usr/bin/gcc /usr/bin/as /usr/bin/ld /usr/bin/uname /usr/bin/echo /usr/bin/kill /usr/bin/insmod \
	/usr/bin/sync /usr/bin/wc /usr/bin/nproc /usr/bin/seq /usr/bin/true /usr/bin/env /usr/bin/dd /usr/bin/tee \
	/usr/bin/cut /usr/bin/sed /usr/bin/ln /usr/bin/printf /usr/bin/tr
ln -sf bash "$R/usr/bin/sh"
G=/usr/lib/gcc/x86_64-pc-linux-gnu/16
copy $G/cc1 $G/collect2 $G/lto-wrapper $G/liblto_plugin.so
for f in crtbegin.o crtbeginS.o crtend.o crtendS.o libgcc.a libgcc_eh.a libgcc_s.so libgcc_s_asneeded.so \
	libatomic_asneeded.so libatomic.so libatomic_asneeded.a libatomic.a; do
	cp -L $G/$f "$R$G/"
done
cp -r $G/include "$R$G/"
for f in crt1.o crti.o crtn.o Scrt1.o libc.so libc_nonshared.a libm.so libm.so.6 libmvec.so.1 libmvec.so \
	libatomic.so.1 libgcc_s.so.1 libc.so.6 ld-linux-x86-64.so.2; do
	cp -L /usr/lib/$f "$R/usr/lib/"
done
# headers the generated sources need
mkdir -p "$D/gen"
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\nint main(void) { return 0; }\n' > "$D/gen/probe.c"
gcc -O2 -M "$D/gen/probe.c" | tr ' \\' '\n\n' | grep '^/usr/include' | sort -u | while read -r h; do
	mkdir -p "$R$(dirname "$h")"; cp -L "$h" "$R$h"
done
cp -r /usr/include/bits "$R/usr/include/"
# spike programs
cp "$B/driver" "$B/loader" "$B/sysloop" "$R/usr/bin/"
copy "$R/usr/bin/driver" "$R/usr/bin/loader"
cp "$B/sensor.bpf.o" "$R/bpf/"
zstd -dqf "/usr/lib/modules/$(uname -r)/kernel/fs/overlayfs/overlay.ko.zst" -o "$R/bpf/overlay.ko"
# the build-like workload: 48 generated translation units and a Makefile
mkdir -p "$R/build"
python3 "$HERE/genbuild.py" "$R/build"
cp "$HERE/init.sh" "$R/init"
chmod 755 "$R/init"
printf 'root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:user:/tmp:/bin/bash\n' > "$R/etc/passwd"
rm -f "$D/root.img" "$D/work.img" "$D/out.img" "$D/tiny.img" "$D/eio.img"
mkfs.ext4 -q -L s07root -d "$R" "$D/root.img" 1200M
mkfs.ext4 -q -L s07work "$D/work.img" 256M
mkfs.ext4 -q -L s07out "$D/out.img" 64M
mkfs.ext4 -q -L s07tiny -b 4096 "$D/tiny.img" 4M
mkdir -p "$D/eiotree" && rm -f "$D/eiotree/victim"
python3 -c "import sys; open(sys.argv[1],'wb').write(b'V'*8192)" "$D/eiotree/victim"
mkfs.ext4 -q -L s07eio -b 4096 -d "$D/eiotree" "$D/eio.img" 16M
blk=$(debugfs -R 'bmap /victim 0' "$D/eio.img" 2>/dev/null)
echo $((blk * 8)) > "$D/eio.sector"
echo "staged: root $(du -sh "$R" | cut -f1); victim block $blk, sector $(cat "$D/eio.sector")"
