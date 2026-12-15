# A guest that boots systemd (bn-24co), sourced by a target's staging script (guest_lifecycle.sh,
# guest_reboot.sh) inside runner.sh, with its put, copy, die, $R and $D.
#
# The guest's /init (init.sh) sees /etc/guest/systemd, mounts the results disk at /out and its
# directory var-log-playpen at /var/log/playpen, and makes /usr/lib/systemd/systemd PID 1. systemd then runs the test as
# playpen-guest-test.service (/etc/guest/systemd-test.sh), which powers the guest off as init.sh does.
# The root disk is writable (guest_root_rw=1), so `playpen observer install` can write /etc and
# /usr/local, systemd-sysusers can add the service's user, and what it installs is still there when
# the guest boots again on the same disks (guest_boots).
#
# What is staged: systemd (PID 1, its executor, systemctl, systemd-sysusers, systemd-tmpfiles) from the
# host, with their shared libraries and the libraries PID 1 and the executor load at run time
# (libmount, libblkid, libacl, libseccomp); a handful of target units of the guest's own, since the
# host's unit tree is not staged; a fixed machine ID, so the first boot applies no presets; and a
# manager configuration that sends services' output to the console, since no journald runs. Nothing
# else of a distribution's boot runs: no udev, no journald, no logind, no tmpfiles at boot.
guest_root_rw=1
for f in /usr/lib/systemd/systemd /usr/lib/systemd/systemd-executor /usr/bin/systemctl \
	/usr/bin/systemd-sysusers /usr/bin/systemd-tmpfiles /usr/bin/chown \
	/usr/lib/libmount.so.1 /usr/lib/libblkid.so.1 /usr/lib/libacl.so.1 /usr/lib/libseccomp.so.2; do
	[ -e "$R$f" ] || copy "$f"
done
mkdir -p "$R/etc/systemd/system/multi-user.target.wants" "$R/usr/local/bin" "$R/var/lib" "$R/var/log"
# The staged files are the caller's; init.sh makes the root disk's files root's at the first boot, as a
# distribution's are. /tmp is for every user.
chmod 1777 "$R/tmp"
printf 'NAME="playpen guest"\nID=playpen-guest\n' > "$R/usr/lib/os-release"
ln -s ../usr/lib/os-release "$R/etc/os-release"
printf '0123456789abcdef0123456789abcdef\n' > "$R/etc/machine-id"
printf 'playpen-guest\n' > "$R/etc/hostname"
mkdir -p "$R/etc/systemd"
cat > "$R/etc/systemd/system.conf" << 'EOF'
[Manager]
DefaultStandardOutput=tty
DefaultStandardError=tty
EOF
u=$R/etc/systemd/system
printf '[Unit]\nDescription=System Initialization\nDefaultDependencies=no\n' > "$u/sysinit.target"
printf '[Unit]\nDescription=Local File Systems\nDefaultDependencies=no\n' > "$u/local-fs.target"
printf '[Unit]\nDescription=Shutdown\nDefaultDependencies=no\nRefuseManualStart=yes\n' > "$u/shutdown.target"
printf '[Unit]\nDescription=Basic System\nRequires=sysinit.target\nAfter=sysinit.target\n' > "$u/basic.target"
printf '[Unit]\nDescription=Multi-User System\nRequires=basic.target\nAfter=basic.target\nAllowIsolate=yes\n' > "$u/multi-user.target"
printf '[Unit]\nDescription=System Slice\nDefaultDependencies=no\n' > "$u/system.slice"
ln -s multi-user.target "$u/default.target"
cat > "$u/playpen-guest-test.service" << 'EOF'
[Unit]
Description=the guest's test (tests/guest/stage/systemd.sh)

[Service]
Type=simple
ExecStart=/etc/guest/systemd-test.sh
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
EOF
ln -s ../playpen-guest-test.service "$u/multi-user.target.wants/playpen-guest-test.service"
cat > "$R/etc/guest/systemd-test.sh" << 'EOF'
#!/bin/bash
# Runs the test binary as init.sh does, from playpen-guest-test.service, with the boot's number in
# PLAYPEN_GUEST_BOOT, then powers the guest off once the results disk is unmounted. A test that
# resets the guest (the reboot marker) does not come back here; the next boot runs the binary again.
export PATH=/usr/bin
token=$(cat /etc/guest/token)
bin=$(cat /etc/guest/bin)
mapfile -t args < /etc/guest/args
boot=$(cat /out/boots)
{
	echo "=== playpen-guest start $token (boot $boot, under systemd)"
	echo "KERNEL $(uname -r) $(uname -v)"
	echo "LSM $(cat /sys/kernel/security/lsm)"
	echo "=== test $bin --include-ignored ${args[*]}"
} > /dev/console
cd /tmp || exit 1
env -i PATH=/usr/bin HOME=/root TMPDIR=/tmp RUST_BACKTRACE=1 PLAYPEN_GUEST=1 PLAYPEN_GUEST_BOOT="$boot" \
	"$bin" --include-ignored "${args[@]}" > /out/test.log 2>&1 < /dev/null
status=$?
echo "$status" > /out/status
echo "=== test exit status $status" > /dev/console
echo "$token" > /out/end
sync
echo 1 > /proc/sys/kernel/printk
# A failed test may leave the service running, its status log open on /var/log/playpen.
systemctl kill --signal=SIGKILL playpen-observer.service 2> /dev/null
systemctl stop playpen-observer.service 2> /dev/null
umount /var/log/playpen && umount /out && echo "=== playpen-guest done $token" > /dev/console
sleep 1
echo o > /proc/sysrq-trigger
sleep 5
EOF
chmod 755 "$R/etc/guest/systemd-test.sh"
: > "$R/etc/guest/systemd"
# The operator's subordinate range, as useradd makes one: the service's IDs must be outside it.
printf 'op:100000:65536\n' > "$R/etc/subuid"
printf 'op:100000:65536\n' > "$R/etc/subgid"
