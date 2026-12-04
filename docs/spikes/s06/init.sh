#!/bin/bash
# Guest init for the S06 spike (bn-229s). Root disk read-only; /out is the results disk (by label);
# /mark is a tmpfs whose writes the sensor reports; /tmp is a tmpfs. Runs every test of
# /etc/s06-tests: one loader (one sensor load) per test, output in /out/NAME.txt; the driver's
# ground truth is appended to /out/truth.log.
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -o rw LABEL=s06out /out
mount -t tmpfs -o mode=1777 mark /mark
mount -t cgroup2 cg /sys/fs/cgroup
main() {
echo "=== S06 guest $(date -u +%FT%TZ)"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "CPUS $(nproc) MEM $(grep MemTotal /proc/meminfo)"
echo "PIDMAX $(cat /proc/sys/kernel/pid_max) THREADSMAX $(cat /proc/sys/kernel/threads-max)"
echo "SHA sensor $(sha256sum /bpf/sensor.bpf.o | cut -c1-16) plant $(sha256sum /bpf/sensor-plant.bpf.o | cut -c1-16) driver $(sha256sum /usr/bin/driver | cut -c1-16) loader $(sha256sum /usr/bin/loader | cut -c1-16)"
mkdir -p /sys/fs/cgroup/s06/run1 /sys/fs/cgroup/s06/run2 /sys/fs/cgroup/s06/ctl /sys/fs/cgroup/s06/into
for c in run1 run2 ctl into; do echo "CGROUP $c id=$(stat -c %i /sys/fs/cgroup/s06/$c)"; done
echo "CGROUP root id=$(stat -c %i /sys/fs/cgroup)"
touch /out/truth.log && chmod 666 /out/truth.log
# a set-user-ID root copy of the driver, for the credential test
cp /usr/bin/driver /tmp/sdriver && chown 0:0 /tmp/sdriver && chmod 4755 /tmp/sdriver
ulimit -u unlimited
ulimit -n 65536
pidmax0=$(cat /proc/sys/kernel/pid_max)
grep -v '^#' /etc/s06-tests | while IFS='|' read -r name envs groups; do
	[ -n "$name" ] || continue
	pm=$(echo "$envs" | tr ' ' '\n' | sed -n 's/^PIDMAX=//p')
	envs=$(echo "$envs" | tr ' ' '\n' | grep -v '^PIDMAX=' | tr '\n' ' ')
	[ -z "$pm" ] || echo "$pm" > /proc/sys/kernel/pid_max
	echo "=== test $name env=[$envs] pid_max=$(cat /proc/sys/kernel/pid_max) $(date -u +%T)"
	# shellcheck disable=SC2086
	env $envs loader "$name" $groups > "/out/$name.txt" 2>&1 < /dev/null
	echo "loader exit=$? lines=$(wc -l < "/out/$name.txt")"
	echo "$pidmax0" > /proc/sys/kernel/pid_max
	grep -E '^(ATTACH|STATS|EXIT|LINEAGE|TIMEOUT|LOAD-FAIL|ENROLL-FAIL|SETUP-FAIL)' "/out/$name.txt"
done
echo "TRUTH lines=$(wc -l < /out/truth.log) errors=$(grep -c '^E ' /out/truth.log)"
grep '^E ' /out/truth.log | head -20
echo "=== done $(date -u +%FT%TZ)"
}
main 2>&1 | tee -a /out/log.txt
sync
umount /out
echo o > /proc/sysrq-trigger
sleep 5
