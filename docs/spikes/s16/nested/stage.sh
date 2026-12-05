#!/usr/bin/env bash
# S16 (bn-3ccv), group-restricted /dev/kvm: make the nested guest's read-only root disk, rootless
# (mkfs.ext4 -d), in $S16_DIR/nested. Usage: nested/stage.sh    (after build.sh in the same cycle)
# The guest boots the host's own kernel (Arch 7.3.6), loads KVM from the host's modules, and gets the host's
# binaries with their shared-library closure, the same pinned Firecracker, guest kernel and initrd as the
# host half, vmmjail and jprobe.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../guard.sh"
s16_guard || exit 2
D=$S16_DIR
N=$D/nested
R=$N/root
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,run,mnt,etc,opt/s16,lib/kvm,root,home/op}
ln -s usr/bin "$R/bin"; ln -s usr/bin "$R/sbin"; ln -s usr/lib "$R/lib64"; ln -s lib "$R/usr/lib64"
copy() {
	local f l
	for f in "$@"; do
		mkdir -p "$R$(dirname "$f")"
		cp -L "$f" "$R$f"
		ldd "$f" 2> /dev/null | awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}' | while read -r l; do
			[ -e "$R$l" ] || { mkdir -p "$R$(dirname "$l")"; cp -L "$l" "$R$l"; }
		done
	done
}
copy /usr/bin/bash /usr/bin/mount /usr/bin/umount /usr/bin/cat /usr/bin/ls /usr/bin/mkdir /usr/bin/chmod /usr/bin/chown \
	/usr/bin/cp /usr/bin/id /usr/bin/sleep /usr/bin/grep /usr/bin/head /usr/bin/tail /usr/bin/setpriv /usr/bin/unshare \
	/usr/bin/newuidmap /usr/bin/newgidmap /usr/bin/setfacl /usr/bin/getfacl /usr/bin/insmod /usr/bin/stat /usr/bin/date \
	/usr/bin/sync /usr/bin/env /usr/bin/timeout /usr/bin/mktemp /usr/bin/uname /usr/bin/tr /usr/bin/cut /usr/bin/wc \
	/usr/bin/sha256sum /usr/bin/ps /usr/bin/rm /usr/bin/sed
ln -sf bash "$R/usr/bin/sh"
K=/lib/modules/$(uname -r)/kernel
for m in virt/lib/irqbypass arch/x86/kvm/kvm drivers/crypto/ccp/ccp arch/x86/kvm/kvm-amd; do
	zstd -q -d -c "$K/$m.ko.zst" > "$R/lib/kvm/$(basename "$m").ko"
done
cp "$D/art/firecracker" "$D/art/vmlinux" "$D/build/initrd.cpio" "$D/build/vmmjail" "$D/build/jprobe" "$R/opt/s16/"
cp "$HERE/init.sh" "$R/init"
cp "$HERE/trial.sh" "$HERE/jail.sh" "$R/opt/s16/"
chmod 0755 "$R/init" "$R/opt/s16/"*
printf 'root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000::/home/op:/bin/bash\n' > "$R/etc/passwd"
printf 'root:x:0:\nop:x:1000:\nkvm:x:992:\n' > "$R/etc/group"
printf 'op:100000:65536\n' > "$R/etc/subuid"
printf 'op:100000:65536\n' > "$R/etc/subgid"
rm -f "$N/root.img"
mkfs.ext4 -q -L s16nested -E root_owner=0:0 -d "$R" "$N/root.img" 384M
rm -r "$R"
sha256sum "$N/root.img"
