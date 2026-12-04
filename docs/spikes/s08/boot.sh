#!/usr/bin/env bash
# Boot the S08 guest once from the host's own kernel image: read-only root disk, results, tiny and eio
# disks, no network device, no host share. The eio disk sits on QEMU's blkdebug driver, which fails every
# write that covers the sector in $S08_DIR/eio.sector with EIO (as in S07). Usage: boot.sh. Refuses to
# start beside another qemu or with 40 GiB or less of available memory.
set -euo pipefail
D=${S08_DIR:?set S08_DIR to the scratch directory stage.sh used}
if pgrep -a qemu; then echo "another qemu is running; not booting" >&2; exit 3; fi
avail=$(free -g | awk '/^Mem:/{print $7}')
[ "$avail" -gt 40 ] || { echo "available memory ${avail} GiB <= 40; not booting" >&2; exit 3; }
sector=$(cat "$D/eio.sector")
case $sector in "" | *[!0-9]*) echo "boot.sh: bad eio.sector '$sector'" >&2; exit 3 ;; esac
eio='{"driver":"raw","node-name":"eio","file":{"driver":"blkdebug","inject-error":[{"event":"write_aio","iotype":"write","errno":5,"sector":'$sector',"immediately":true}],"image":{"driver":"file","filename":"'$D/eio.img'"}}}'
timeout 1800 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8G -nographic -no-reboot \
	-nic none -nodefaults -serial stdio \
	-kernel /boot/vmlinuz-linux \
	-append "console=ttyS0 root=/dev/vda ro rootfstype=ext4 init=/init lsm=capability,landlock,lockdown,yama,bpf panic=-1" \
	-drive file="$D/root.img",format=raw,if=none,id=root,readonly=on -device virtio-blk-pci,drive=root \
	-drive file="$D/out.img",format=raw,if=none,id=out -device virtio-blk-pci,drive=out \
	-drive file="$D/tiny.img",format=raw,if=none,id=tiny -device virtio-blk-pci,drive=tiny \
	-blockdev "$eio" -device virtio-blk-pci,drive=eio
