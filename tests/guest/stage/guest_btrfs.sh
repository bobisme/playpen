# Staging for tests/guest_btrfs.rs (bn-mjx1), sourced by runner.sh with its put, copy, die and $R.
# Puts mkfs.btrfs at /usr/bin/mkfs.btrfs with its shared-library closure, and the running kernel's loop
# module, decompressed, at /etc/guest/loop.ko (the guest kernel has btrfs built in; the test checks).
# mkfs.btrfs is the host's (btrfs-progs), or the one PLAYPEN_GUEST_MKFS_BTRFS names, as on a host
# without btrfs-progs installed.
mk=${PLAYPEN_GUEST_MKFS_BTRFS:-$(command -v mkfs.btrfs || true)}
[ -n "$mk" ] && [ -f "$mk" ] && [ -x "$mk" ] ||
	die "guest_btrfs needs mkfs.btrfs: install btrfs-progs, or set PLAYPEN_GUEST_MKFS_BTRFS to its path"
put "$mk" "$R/usr/bin/mkfs.btrfs"
libs=$(ldd -- "$mk") || die "ldd $mk failed"
! grep -q 'not found' <<< "$libs" || die "ldd $mk: a library is not found"
for l in $(awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}' <<< "$libs"); do
	[ -e "$R$l" ] || { mkdir -p -- "$R$(dirname -- "$l")"; put "$l" "$R$l"; }
done
loop=/usr/lib/modules/$(uname -r)/kernel/drivers/block/loop.ko.zst
[ -r "$loop" ] || die "guest_btrfs needs the loop module $loop"
zstd -dq -o "$R/etc/guest/loop.ko" -- "$loop" || die "cannot decompress $loop"
