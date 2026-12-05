#!/usr/bin/env bash
# S16 (bn-3ccv), group-restricted /dev/kvm: stage the nested guest's disk, boot it once from the host's kernel
# image (4 vCPUs, 4 GiB, no network device, no host share, read-only root), and judge its serial log.
# Usage: nested/run.sh NAME     (S16_DIR and S16_CYCLE from cycle.sh; build.sh done). Writes
# $S16_DIR/nested/serial-NAME.log and prints the S16N lines and one PASS/FAIL line per expectation.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/../guard.sh"
s16_guard || exit 2
D=$S16_DIR
NAME=${1:?NAME}
[[ $NAME =~ ^[A-Za-z0-9_-]+$ ]] || exit 2
[ -f "$D/nested/root.img" ] || bash "$HERE/stage.sh"
s16_bootcheck
LOG=$D/nested/serial-$NAME.log
timeout 900 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G -nographic -no-reboot \
	-nic none -nodefaults -serial "file:$LOG" \
	-kernel /boot/vmlinuz-linux \
	-append "console=ttyS0 root=/dev/vda ro rootfstype=ext4 init=/init lsm=capability,landlock,lockdown,yama,bpf panic=-1" \
	-drive file="$D/nested/root.img",format=raw,if=none,id=root,readonly=on -device virtio-blk-pci,drive=root
grep -a '^S16N' "$LOG" | tr -d '\r'
python3 -I "$HERE/verify.py" "$LOG"
