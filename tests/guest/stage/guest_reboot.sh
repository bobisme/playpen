# Staging for tests/guest_reboot.rs (bn-24co), sourced by runner.sh: a guest that boots systemd
# (systemd.sh), booted at most twice on the same disks. The test resets the guest mid-run in its first
# boot and checks, in the second, what the service made of that run.
#
# Its second boot also starts a bystander before the observer service: playpen-guest-bystander.service
# (ordered Before= the observer's unit) runs the test binary as `--bystander`, which reads the PID the
# first boot's run root had (/etc/guest/bystander-pid, which the test writes before the reset) and
# leaves a sleep running with that exact PID, made with clone3's set_tid, its PID in
# /run/playpen-guest-bystander; or, if the kernel refuses the PID, why in
# /run/playpen-guest-bystander.refused. Boot 1 forks its root at PID 20000 or above, which boot 2 does
# not reach on its own (bn-rc0h). A recovery that acts on a PID from an earlier boot would reach the
# bystander; the test checks that it is alive and was not signalled.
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
# The test binary's --bystander mode (tests/guest_reboot.rs): a sleep with the PID in
# /etc/guest/bystander-pid.
export PATH=/usr/bin
exec "$(cat /etc/guest/bin)" --bystander
EOF
chmod 755 "$R/etc/guest/bystander.sh"
# Its second boot also starts a racer that does not wait for the observer service:
# playpen-guest-racer.service (Type=exec, ordered Before= the observer's unit, so it runs while the
# service starts) runs the test binary as `--racer`, which asks for admission as soon as the operator's
# socket takes a connection and writes what it got to /run/playpen-guest-racer (review: N8 of bn-24co).
cat > "$R/etc/systemd/system/playpen-guest-racer.service" << 'EOF'
[Unit]
Description=an admission sent while the observer service starts (tests/guest/stage/guest_reboot.sh)
Before=playpen-observer.service
ConditionPathExists=/etc/guest/bystander-pid

[Service]
Type=exec
ExecStart=/etc/guest/racer.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
EOF
ln -s ../playpen-guest-racer.service \
	"$R/etc/systemd/system/multi-user.target.wants/playpen-guest-racer.service"
cat > "$R/etc/guest/racer.sh" << 'EOF'
#!/bin/bash
# The test binary's --racer mode (tests/guest_reboot.rs).
export PATH=/usr/bin
exec "$(cat /etc/guest/bin)" --racer
EOF
chmod 755 "$R/etc/guest/racer.sh"
