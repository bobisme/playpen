#!/usr/bin/env bash
# Make the guest's disks in $S06_DIR, rootless (mkfs.ext4 -d): root.img (read-only root with the
# programs and the test list) and out.img (results). Throwaway (bn-229s).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S06_DIR:?set S06_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s06_guard || exit 2
R=$D/root
B=$D/build
[ -d "$R" ] && rm -r "$R"
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,out,bpf,run,mark,etc,root}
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
	/usr/bin/tee /usr/bin/cut /usr/bin/sed /usr/bin/chmod /usr/bin/chown /usr/bin/tr /usr/bin/rmdir /usr/bin/touch
ln -sf bash "$R/usr/bin/sh"
cp "$B/driver" "$B/loader" "$R/usr/bin/"
copy "$R/usr/bin/driver" "$R/usr/bin/loader"
cp "$B/sensor.bpf.o" "$B/sensor-plant.bpf.o" "$R/bpf/"
cp "$HERE/tests.txt" "$R/etc/s06-tests"
cp "$HERE/init.sh" "$R/init"
chmod 755 "$R/init"
printf 'root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:user:/tmp:/bin/bash\n' > "$R/etc/passwd"
printf 'root:x:0:\nuser:x:1000:\n' > "$R/etc/group"
rm -f "$D/root.img" "$D/out.img"
mkfs.ext4 -q -L s06root -d "$R" "$D/root.img" 256M
mkfs.ext4 -q -L s06out "$D/out.img" 512M
echo "staged: root $(du -sh "$R" | cut -f1)"
