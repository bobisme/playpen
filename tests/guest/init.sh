#!/bin/bash
# /init of a tests/guest run (bn-2yrb). The root disk is read-only; /out (results), /tiny and /eio are
# ext4 disks found by label; /tmp and /run are tmpfs. Runs the test binary named in /etc/guest/bin as
# root with --include-ignored and the arguments in /etc/guest/args (one per line), from /tmp, with a
# clean environment plus PLAYPEN_GUEST=1. Its output goes to /out/test.log and its exit status to
# /out/status, then the run's token to /out/end. The guest prints its end marker, with the token, only
# after the results disk was unmounted cleanly; then it powers off.
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t tmpfs run /run
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -t cgroup2 cg /sys/fs/cgroup
mount -o rw LABEL=pgout /out
mount -o rw LABEL=pgtiny /tiny
mount -o rw LABEL=pgeio /eio
token=$(cat /etc/guest/token)
bin=$(cat /etc/guest/bin)
mapfile -t args < /etc/guest/args
echo "=== playpen-guest start $token"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "=== test $bin --include-ignored ${args[*]}"
cd /tmp || exit 1
env -i PATH=/usr/bin HOME=/root TMPDIR=/tmp RUST_BACKTRACE=1 PLAYPEN_GUEST=1 \
	"$bin" --include-ignored "${args[@]}" > /out/test.log 2>&1 < /dev/null
status=$?
echo "$status" > /out/status
echo "=== test exit status $status"
echo "$token" > /out/end
sync
umount /tiny /eio
# Kernel messages written to the console now (the power-off's among them) would split the marker's line.
echo 1 > /proc/sys/kernel/printk
umount /out && echo "=== playpen-guest done $token"
sleep 1
echo o > /proc/sysrq-trigger
sleep 5
