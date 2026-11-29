#!/bin/sh
# usage: run.sh <dir-with-idov_oproot.c> <linux-7.3-package.tar.zst>
# Question: does the ID-mapped overlay workspace work under the operator-rooted ID map of
# sandbox-plan.md 7.4 (0 -> operator, 1.. -> subordinate IDs)? It was measured only under the
# opposite map. Boots the same static test as init in two disposable KVM guests (no NIC, no
# host share): the host's own kernel as control, and the distribution's 7.3 kernel package.
# Real root exists only inside the guest, where it plays the host.
set -u
D=$1; PKG=$2
cd "$D" || exit 2
cc -static -O2 -Wall -o idov idov_oproot.c || exit 2
X=$D/pkg; mkdir -p "$X" || exit 2
K73=$(bsdtar -tf "$PKG" | grep -m1 -E '^usr/lib/modules/[^/]+/vmlinuz$')
M73=$(bsdtar -tf "$PKG" | grep -m1 -E '^usr/lib/modules/[^/]+/kernel/fs/overlayfs/overlay\.ko\.zst$')
bsdtar -xf "$PKG" -C "$X" "$K73" "$M73" || exit 2
boot() { # <label> <kernel-image> <overlay.ko.zst>
  R=$D/root-$1; mkdir -p "$R/proc" "$R/sys" "$R/mnt" "$R/tmp" || exit 2
  cp idov "$R/init"; zstd -q -d -f "$3" -o "$R/overlay.ko" || exit 2
  ( cd "$R" && find . | cpio -o -H newc ) | tee "initrd-$1.cpio" > /dev/null
  echo "host: booting $1 guest as uid $(id -u), kernel image $(basename "$(dirname "$2")")/$(basename "$2")"
  timeout 90 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 -display none -no-reboot -nodefaults \
    -serial stdio -kernel "$2" -initrd "initrd-$1.cpio" \
    -append "console=ttyS0 quiet loglevel=3 rdinit=/init panic=-1" < /dev/null 2>&1 | tr -d '\r' | grep -E '^IDOV|anic|rror'
  echo "host: $1 guest finished"
}
boot control-7.2 /boot/vmlinuz-linux "/usr/lib/modules/$(uname -r)/kernel/fs/overlayfs/overlay.ko.zst"
boot candidate-7.3 "$X/$K73" "$X/$M73"
