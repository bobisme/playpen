# Staging for tests/guest_reboot.rs (bn-24co), sourced by runner.sh: a guest that boots systemd
# (systemd.sh), booted at most twice on the same disks. The test resets the guest mid-run in its first
# boot and checks, in the second, what the service made of that run.
#
# Its second boot also starts a bystander before the observer service: playpen-guest-bystander.service
# (ordered Before= the observer's unit) reads the PID the first boot's run root had
# (/etc/guest/bystander-pid, which the test writes before the reset), sets
# /proc/sys/kernel/ns_last_pid so that its next child gets that PID, and leaves a sleep running with it,
# its PID in /run/playpen-guest-bystander. A recovery that acts on a PID from an earlier boot would
# reach it; the test checks that it is alive and was not signalled.
# shellcheck source=tests/guest/stage/systemd.sh
. "$HERE/stage/systemd.sh"
guest_boots=2
cat > "$R/etc/systemd/system/playpen-guest-bystander.service" << 'EOF'
[Unit]
Description=a bystander with the PID of the earlier boot's run root (tests/guest/stage/guest_reboot.sh)
Before=playpen-observer.service
ConditionPathExists=/etc/guest/bystander-pid

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/etc/guest/bystander.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
EOF
ln -s ../playpen-guest-bystander.service \
	"$R/etc/systemd/system/multi-user.target.wants/playpen-guest-bystander.service"
cat > "$R/etc/guest/bystander.sh" << 'EOF'
#!/bin/bash
# Leaves a sleep running with the PID in /etc/guest/bystander-pid; a few tries, since another fork
# may take the PID first.
export PATH=/usr/bin
want=$(cat /etc/guest/bystander-pid)
for _ in 1 2 3 4 5 6 7 8; do
	echo $((want - 1)) > /proc/sys/kernel/ns_last_pid
	sleep 1000000 &
	got=$!
	if [ "$got" = "$want" ]; then
		echo "$got" > /run/playpen-guest-bystander
		echo "=== bystander $got"
		exit 0
	fi
	kill "$got"
done
echo "=== bystander: PID $want not had"
exit 0
EOF
chmod 755 "$R/etc/guest/bystander.sh"
