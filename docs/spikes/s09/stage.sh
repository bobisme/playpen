#!/usr/bin/env bash
# Make the guest's disks in $S09_DIR, rootless (mkfs.ext4 -d): root.img (read-only root with the programs,
# apparmor_parser and the ABI file from the verified package, the AppArmor policy and the arrangement list)
# and out.img (results). Throwaway (bn-16m5).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s09_guard || exit 2
R=$D/root
B=$D/build
A=$D/aa-pkg
[ -x "$A/usr/bin/apparmor_parser" ] || { echo "stage.sh: run fetch-apparmor.sh first" >&2; exit 1; }
[ -d "$R" ] && rm -r "$R"
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,out,bpf,run,mark,srv,etc/s09,etc/apparmor.d,etc/apparmor,root}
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
for p in observer harness attack; do cp "$B/$p" "$R/usr/bin/"; done
copy "$R/usr/bin/observer" "$R/usr/bin/harness" "$R/usr/bin/attack"
cp "$A/usr/bin/apparmor_parser" "$R/usr/bin/"
copy "$R/usr/bin/apparmor_parser"
cp -r "$A/etc/apparmor.d/abi" "$R/etc/apparmor.d/"
cp "$A/etc/apparmor/parser.conf" "$R/etc/apparmor/"
cp "$B/sensor.bpf.o" "$R/bpf/"
cp "$HERE/aa/s09-workload" "$R/etc/s09/"
cp "${S09_ARRANGEMENTS:-$HERE/arrangements.txt}" "$R/etc/s09/arrangements"
cp "$HERE/init.sh" "$R/init"
chmod 755 "$R/init"
printf 'root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000::/:/bin/bash\ns09obs:x:990:990::/:/bin/bash\nwl:x:100000:100000::/:/bin/bash\n' > "$R/etc/passwd"
printf 'root:x:0:\nop:x:1000:\ns09obs:x:990:\nwl:x:100000:\n' > "$R/etc/group"
rm -f "$D/root.img" "$D/out.img"
mkfs.ext4 -q -L s09root -d "$R" "$D/root.img" 128M
mkfs.ext4 -q -L s09out "$D/out.img" 256M
rm -r "$R"
echo "staged: root.img $(du -sh "$D/root.img" | cut -f1) allocated"
