#!/bin/bash
# Guest init for the S09 spike (bn-16m5). Root disk read-only; /out is the results disk; /srv (the service's
# data), /mark (marker files the sensor reports) and /run are tmpfs. Loads nothing until an arrangement asks:
# for each line of /etc/s09/arrangements it sets Yama, loads or removes the AppArmor policy, and runs the
# harness with the arrangement's environment; its output goes to /out/h-NAME.log.
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t tmpfs -o mode=0755 run /run
mount -t tmpfs -o mode=0755 srv /srv
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -o rw LABEL=s09out /out
mount -t tmpfs -o mode=0755 mark /mark
mount -t cgroup2 cg /sys/fs/cgroup
main() {
echo "=== S09 guest $(date -u +%FT%TZ)"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "CPUS $(nproc) MEM $(grep MemTotal /proc/meminfo)"
echo "SHA sensor $(sha256sum /bpf/sensor.bpf.o | cut -c1-16) observer $(sha256sum /usr/bin/observer | cut -c1-16) harness $(sha256sum /usr/bin/harness | cut -c1-16) attack $(sha256sum /usr/bin/attack | cut -c1-16) parser $(sha256sum /usr/bin/apparmor_parser | cut -c1-16) profile $(sha256sum /etc/s09/s09-workload | cut -c1-16)"
echo "AA enabled=$(cat /sys/module/apparmor/parameters/enabled 2>&1) features=$(ls /sys/kernel/security/apparmor/features 2>&1 | tr '\n' ',')"
# the reference host's values (systemd's sysctl.d defaults there; the kernel's defaults are 0)
echo 1 > /proc/sys/fs/protected_hardlinks
echo 1 > /proc/sys/fs/protected_symlinks
echo 1 > /proc/sys/fs/protected_regular
echo 2 > /proc/sys/fs/suid_dumpable
echo "SYSCTL unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled) protected_hardlinks=$(cat /proc/sys/fs/protected_hardlinks) protected_symlinks=$(cat /proc/sys/fs/protected_symlinks) protected_regular=$(cat /proc/sys/fs/protected_regular) suid_dumpable=$(cat /proc/sys/fs/suid_dumpable)"
# AppArmor and Yama report through printk: no rate limit, so every refusal of an attempt is in the log
echo 0 > /proc/sys/kernel/printk_ratelimit
echo 0 > /proc/sys/kernel/printk_ratelimit_burst
touch /mark/ok && chmod 666 /mark/ok
echo "+pids +memory +cpu" > /sys/fs/cgroup/cgroup.subtree_control
mkdir -p /sys/fs/cgroup/s09
echo "+pids +memory +cpu" > /sys/fs/cgroup/s09/cgroup.subtree_control
declare -A lists
while IFS= read -r line; do
	case $line in "#"* | "") continue ;; @*=*) k=${line%%=*}; lists[$k]=${line#*=}; continue ;; esac
	IFS='|' read -r name yama aa envs atts <<< "$line"
	case $atts in @*) atts=${lists[$atts]} ;; esac
	echo "=== arrangement $name yama=$yama apparmor=$aa $(date -u +%T)"
	echo "$yama" > /proc/sys/kernel/yama/ptrace_scope
	if [ "$aa" = 1 ]; then
		apparmor_parser -r -K -I /etc/apparmor.d /etc/s09/s09-workload || echo "AA-LOAD-FAIL $name"
	else
		grep -q '^s09-workload ' /sys/kernel/security/apparmor/profiles && \
			{ apparmor_parser -R -K -I /etc/apparmor.d /etc/s09/s09-workload || echo "AA-REMOVE-FAIL $name"; }
	fi
	echo "AA-PROFILES $name $(tr '\n' ';' < /sys/kernel/security/apparmor/profiles)"
	echo "YAMA $name $(cat /proc/sys/kernel/yama/ptrace_scope)"
	# shellcheck disable=SC2086
	env $envs harness "$name" $atts >> "/out/h-$name.log" 2>&1 < /dev/null
	echo "harness exit=$? lines=$(wc -l < "/out/h-$name.log")"
	grep -E '^H (P|ARR|END|TIMEOUT|SETUP-FAIL|OBS-FAIL|OBS-NO-EXIT)|^ATTACH-FAIL' "/out/h-$name.log" | cut -c1-400
done < /etc/s09/arrangements
echo "=== done $(date -u +%FT%TZ)"
}
main 2>&1 | tee -a /out/log.txt
kill -KILL -1 # anything a failed harness left (an observer holds its log open on /out)
sleep 1
sync
umount /out
echo o > /proc/sysrq-trigger
sleep 5
