#!/usr/bin/env bash
# Boot the S09 guest once from the host's own kernel image: read-only root disk and a results disk, no
# network device, no host share; bpf and apparmor in the LSM list. Usage: boot.sh. Refuses to start beside
# another qemu or with 40 GiB or less of available memory.
set -euo pipefail
D=${S09_DIR:?set S09_DIR to the scratch directory stage.sh used}
if pgrep -a qemu; then echo "another qemu is running; not booting" >&2; exit 3; fi
avail=$(free -g | awk '/^Mem:/{print $7}')
[ "$avail" -gt 40 ] || { echo "available memory ${avail} GiB <= 40; not booting" >&2; exit 3; }
echo "boot: available ${avail} GiB, no other qemu" >&2
timeout 2400 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8G -nographic -no-reboot \
	-nic none -nodefaults -serial stdio \
	-kernel /boot/vmlinuz-linux \
	-append "console=ttyS0 root=/dev/vda ro rootfstype=ext4 init=/init lsm=capability,landlock,lockdown,yama,apparmor,bpf panic=-1" \
	-drive file="$D/root.img",format=raw,if=none,id=root,readonly=on -device virtio-blk-pci,drive=root \
	-drive file="$D/out.img",format=raw,if=none,id=out -device virtio-blk-pci,drive=out
