#!/bin/bash
# S16 (bn-3ccv) nested guest init, root. Root disk read-only, no network device, no host share; everything is
# reported on the serial console with an S16N prefix. Loads KVM (nested), sets /dev/kvm to Ubuntu's 0660
# root:kvm, makes newuidmap/newgidmap set-user-ID copies (the image cannot hold file capabilities), and runs
# each candidate as the operator `op` (UID 1000):
#   T0  no jail, op without the kvm group          (control: the mode restricts)
#   T1  no jail, op in the kvm group               (control: the operator can)
#   K1  sub       subordinate-ID VMM, groups cleared (the arrangement of the world-accessible host)
#   K2  caller    caller-mapped VMM: op's own UID, its groups kept, in the same empty mount view
#   K3  fd        subordinate-ID VMM handed an open /dev/kvm descriptor by the launcher
#   K4  sub-acl   K1 after root (standing in for the installed service) adds an ACL entry for the VMM's UID
#   K5  sub-0666  K1 with /dev/kvm 0666 (control: the guest itself is not the cause)
export PATH=/run/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs -o mode=1777 tmp /tmp
mount -t tmpfs -o mode=0755 run /run
mount -t securityfs sec /sys/kernel/security 2> /dev/null
main() {
	echo "S16N guest $(uname -r) lsm $(cat /sys/kernel/security/lsm 2> /dev/null)"
	for m in irqbypass kvm ccp kvm-amd; do insmod "/lib/kvm/$m.ko" || echo "S16N insmod $m failed"; done
	echo "S16N nested svm: $(grep -c -w svm /proc/cpuinfo) cpus; /dev/kvm before: $(stat -c '%a %U:%G' /dev/kvm 2>&1)"
	mkdir -p /run/bin
	cp /usr/bin/newuidmap /usr/bin/newgidmap /run/bin/
	chmod 4755 /run/bin/newuidmap /run/bin/newgidmap
	chown root:992 /dev/kvm
	chmod 0660 /dev/kvm
	echo "S16N /dev/kvm now: $(stat -c '%a %U:%G' /dev/kvm)"
	echo "S16N T0 $(setpriv --reuid=1000 --regid=1000 --clear-groups -- /opt/s16/jprobe kvm)"
	echo "S16N T1 $(setpriv --reuid=1000 --regid=1000 --groups=992 -- /opt/s16/jprobe kvm)"
	for c in sub caller fd; do
		setpriv --reuid=1000 --regid=1000 --groups=992 -- bash /opt/s16/trial.sh "$c"
	done
	# Root grants the device to the VMM's UID alone, as an installed service could at its start.
	setfacl -m u:164999:rw /dev/kvm
	echo "S16N acl: $(getfacl -c /dev/kvm 2>&1 | tr '\n' ' ')"
	setpriv --reuid=1000 --regid=1000 --groups=992 -- bash /opt/s16/trial.sh sub-acl
	setfacl -b /dev/kvm
	chmod 0666 /dev/kvm
	echo "S16N /dev/kvm now: $(stat -c '%a %U:%G' /dev/kvm)"
	setpriv --reuid=1000 --regid=1000 --groups=992 -- bash /opt/s16/trial.sh sub-0666
	echo "S16N END"
}
main 2>&1
sync
echo o > /proc/sysrq-trigger
sleep 5
