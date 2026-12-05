#!/bin/bash
# Guest init for the S05 spike (bn-q77e). Root disk read-only; /out is the results disk; /srv and /run are tmpfs
# (the harness mounts /work, /outside and the ledger's filesystem per test). For each line of
# /etc/s05/arrangements it runs the harness with the arrangement's environment; its output goes to
# /out/h-NAME.log.
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t tmpfs -o mode=0755 run /run
mount -t tmpfs -o mode=0755 srv /srv
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -o rw LABEL=s05out /out
mount -t cgroup2 cg /sys/fs/cgroup
main() {
echo "=== S05 guest $(date -u +%FT%TZ)"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "CPUS $(nproc) MEM $(grep MemTotal /proc/meminfo)"
echo "SHA sensor $(sha256sum /bpf/sensor.bpf.o | cut -c1-16) inject $(sha256sum /bpf/inject.bpf.o | cut -c1-16) observer $(sha256sum /usr/bin/observer | cut -c1-16) harness $(sha256sum /usr/bin/harness | cut -c1-16) wl $(sha256sum /usr/bin/wl | cut -c1-16) broker $(sha256sum /usr/bin/broker | cut -c1-16) rcv $(sha256sum /usr/bin/rcv | cut -c1-16)"
echo 1 > /proc/sys/fs/protected_hardlinks
echo 1 > /proc/sys/fs/protected_symlinks
echo 1 > /proc/sys/fs/protected_regular
echo "SYSCTL unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled) yama=$(cat /proc/sys/kernel/yama/ptrace_scope)"
echo 1 > /proc/sys/kernel/yama/ptrace_scope
echo "+pids +memory +cpu" > /sys/fs/cgroup/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/s05
echo "+pids" > /sys/fs/cgroup/s05/cgroup.subtree_control
declare -A lists
while IFS= read -r line; do
	case $line in "#"* | "") continue ;; @*=*) k=${line%%=*}; lists[$k]=${line#*=}; continue ;; esac
	IFS='|' read -r name envs tests <<< "$line"
	case $tests in @*) tests=${lists[$tests]} ;; esac
	echo "=== arrangement $name $(date -u +%T)"
	# shellcheck disable=SC2086
	env $envs harness "$name" $tests >> "/out/h-$name.log" 2>&1 < /dev/null
	echo "harness exit=$? lines=$(wc -l < "/out/h-$name.log")"
	grep -E '^H (ARR|END arr|SETUP-FAIL|OBS-FAIL|OBS-NO-EXIT|WL-TIMEOUT|UNKNOWN-TEST|INJECT-FAIL)|^ATTACH-FAIL' "/out/h-$name.log" | cut -c1-400
done < /etc/s05/arrangements
echo "=== done $(date -u +%FT%TZ)"
}
main 2>&1 | tee -a /out/log.txt
kill -KILL -1 # anything a failed harness left
sleep 1
sync
umount /out
echo o > /proc/sysrq-trigger
sleep 5
