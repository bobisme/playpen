#!/bin/bash
# Guest init for the S08 spike (bn-253y). Root disk read-only; /out, /tiny and /eio are ext4 disks found by
# label; /mark is a tmpfs whose writes the sensor reports (ok, bad: forbidden by the policy, corrupt and
# short: fault-injection triggers). Runs every test of /etc/s08-tests: `env ENV harness NAME`, its output
# (the harness's H records, the loader's and the collector's lines) in /out/h-NAME.log.
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t tmpfs run /run
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -o rw LABEL=s08out /out
mount -o rw LABEL=s08tiny /tiny
mount -o rw LABEL=s08eio /eio
mount -t tmpfs -o mode=1777 mark /mark
mount -t cgroup2 cg /sys/fs/cgroup
main() {
echo "=== S08 guest $(date -u +%FT%TZ)"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "CPUS $(nproc) MEM $(grep MemTotal /proc/meminfo)"
echo "SHA sensor $(sha256sum /bpf/sensor.bpf.o | cut -c1-16) loader $(sha256sum /usr/bin/loader | cut -c1-16) collector $(sha256sum /usr/bin/collector | cut -c1-16) harness $(sha256sum /usr/bin/harness | cut -c1-16) work $(sha256sum /usr/bin/work | cut -c1-16)"
echo "DISKS $(df -k /out /tiny /eio | tr -s ' ' | tr '\n' ';')"
mkdir -p /run/s08 /sys/fs/cgroup/s08
touch /mark/ok /mark/bad /mark/corrupt /mark/short && chmod 666 /mark/*
for f in ok bad corrupt short; do echo "MARK $f ino=$(stat -c %i /mark/$f)"; done
grep -v '^#' /etc/s08-tests | while IFS='|' read -r name envs _expect; do
	[ -n "$name" ] || continue
	echo "=== test $name env=[$envs] $(date -u +%T)"
	# shellcheck disable=SC2086
	env $envs harness "$name" >> "/out/h-$name.log" 2>&1 < /dev/null
	echo "harness exit=$? lines=$(wc -l < "/out/h-$name.log")"
	grep -E '^(H (EXIT|FROZEN|CGSTATE|COLLECTOR-EXIT|LOADER-EXIT|TIMEOUT|SETUP-FAIL|END))|^ATTACH|^LOAD-FAIL|^SETUP-FAIL' "/out/h-$name.log"
done
echo "=== done $(date -u +%FT%TZ)"
}
main 2>&1 | tee -a /out/log.txt
sync
umount /out /tiny /eio
echo o > /proc/sysrq-trigger
sleep 5
