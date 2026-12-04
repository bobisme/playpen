#!/usr/bin/env bash
# Make the guest's disks in $S08_DIR, rootless (mkfs.ext4 -d): root.img (read-only root with the programs
# and the test list), out.img (results and most journals), tiny.img (4 MiB, for a full journal disk) and
# eio.img (holds jpre.bin, a 1 MiB journal file filled with 0xEE; QEMU's blkdebug fails every write to
# its block 2, whose sector goes to eio.sector). Throwaway (bn-253y).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S08_DIR:?set S08_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s08_guard || exit 2
R=$D/root
B=$D/build
[ -d "$R" ] && rm -r "$R"
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,out,bpf,run,mark,tiny,eio,etc,root}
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
	/usr/bin/uname /usr/bin/echo /usr/bin/sync /usr/bin/wc /usr/bin/nproc /usr/bin/true /usr/bin/env \
	/usr/bin/tee /usr/bin/cut /usr/bin/sed /usr/bin/chmod /usr/bin/tr /usr/bin/touch /usr/bin/df
ln -sf bash "$R/usr/bin/sh"
for p in loader collector harness work; do cp "$B/$p" "$R/usr/bin/"; done
copy "$R/usr/bin/loader" "$R/usr/bin/collector" "$R/usr/bin/harness" "$R/usr/bin/work"
cp "$B/sensor.bpf.o" "$R/bpf/"
cp "$HERE/tests.txt" "$R/etc/s08-tests"
cp "$HERE/init.sh" "$R/init"
chmod 755 "$R/init"
printf 'root:x:0:0:root:/root:/bin/bash\n' > "$R/etc/passwd"
printf 'root:x:0:\n' > "$R/etc/group"
rm -f "$D/root.img" "$D/out.img" "$D/tiny.img" "$D/eio.img"
mkfs.ext4 -q -L s08root -d "$R" "$D/root.img" 256M
mkfs.ext4 -q -L s08out "$D/out.img" 512M
mkfs.ext4 -q -L s08tiny -b 4096 "$D/tiny.img" 4M
mkdir -p "$D/eiotree" && rm -f "$D/eiotree/jpre.bin"
python3 -c "import sys; open(sys.argv[1],'wb').write(b'\xee'*(1<<20))" "$D/eiotree/jpre.bin"
mkfs.ext4 -q -L s08eio -b 4096 -d "$D/eiotree" "$D/eio.img" 16M
blk=$(debugfs -R 'bmap /jpre.bin 2' "$D/eio.img")
case $blk in "" | *[!0-9]*) echo "stage.sh: bmap of jpre.bin gave '$blk'" >&2; exit 1 ;; esac
echo $((blk * 8)) > "$D/eio.sector"
echo "staged: root $(du -sh "$R" | cut -f1); jpre.bin block 2 is disk block $blk, sector $(cat "$D/eio.sector")"
