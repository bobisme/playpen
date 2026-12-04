#!/bin/bash
# Runs as root inside the launch-benchmark guest (bn-njc9), from the Arch
# boot unit, as /data/trial-root.sh. /data is the per-guest disk (this
# script, launchbench-user.sh, launchbench-plant.sh, playpen, its SHA-256
# and revision, and the prebuilt launch_bench test binary), /out the
# result disk. The guest has no network device.
#
# It installs playpen as README "Install" does for the group-only mode,
# `install -o root -g playpen-users -m 0750`, so a native launch's
# subordinate ID cannot execute it and gets its own copy (bn-2y72), and
# runs tests/launch_bench.rs as the test user, a member of playpen-users,
# with PLAYPEN_BIN=/usr/local/bin/playpen, four times:
#  1. candidate-1: the binary, group-only;
#  2. plant: launchbench-plant.sh at /usr/local/bin/playpen, group-only,
#     which sleeps 0.12 s before a native launch and execs the same
#     binary, itself installed group-only, so its own-copy path still runs;
#  3. candidate-2: the binary, group-only, again;
#  4. control-0755: the binary installed 0755 root:root, where the
#     subordinate ID can execute it and no copy is made.
# Each run's files go to /out/user/RUN (launchbench-user.sh); root's
# facts to /out/result.txt as NAME=VALUE.
set -u
U=tester
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1
section() { echo; echo "######## $*"; }
mark() { echo "$1=$2" >>/out/result.txt; echo "MARK $1=$2"; }
fail() {
    echo "LAUNCHBENCH-SETUP FAILED: $*"
    mark launchbench-setup "failed: $*"
    sync
    exit 1
}
mode() { stat -c '%a %U:%G' "$1"; }

section "guest"
date -u
uname -a
. /etc/os-release
{
    echo "guest: $(cat /data/guest.txt)"
    echo "distro: $PRETTY_NAME"
    echo "kernel: $(uname -r)"
    echo "cpus: $(nproc), memory: $(free -m | awk '/^Mem:/ {print $2}') MiB"
    echo "network links: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
    echo "load average at start: $(cat /proc/loadavg)"
} | tee /out/guest.txt
want=$(cat /data/playpen.sha256)
mark playpen-sha256 "$(sha256sum /data/playpen | cut -d' ' -f1)"
[ "$(sha256sum /data/playpen | cut -d' ' -f1)" = "$want" ] || fail "/data/playpen is not $want"

section "the test user in playpen-users"
useradd -m -s /bin/bash "$U" || fail "useradd $U"
grep -H "^$U:" /etc/subuid /etc/subgid
groupadd playpen-users || fail "groupadd"
usermod -aG playpen-users "$U" || fail "usermod -aG"
uid=$(id -u "$U")
# The manager starts after usermod, so its processes have the group.
loginctl enable-linger "$U" || fail "loginctl enable-linger $U"
for _ in $(seq 90); do
    [ -S "/run/user/$uid/bus" ] && break
    sleep 1
done
[ -S "/run/user/$uid/bus" ] || fail "no user bus for $U after 90 s"
mkdir -p /out/user
chown "$U:" /out/user
mark launchbench-setup ok

# bench RUN: launchbench-user.sh RUN under the test user's manager.
bench() {
    section "bench $1 (as $U): /usr/local/bin/playpen $(mode /usr/local/bin/playpen)"
    mark "mode-$1" "$(mode /usr/local/bin/playpen)"
    mark "installed-$1" "$(sha256sum /usr/local/bin/playpen | cut -d' ' -f1)"
    mark "load-before-$1" "$(cat /proc/loadavg)"
    runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/launchbench-user.sh /out/user "$1"
    mark "systemd-run:$1" $?
    cat "/out/user/$1/bench.out"
}

install -o root -g playpen-users -m 0750 /data/playpen /usr/local/bin/playpen || fail "group-only install"
bench candidate-1

mkdir -p /usr/local/lib/playpen-plant
install -o root -g playpen-users -m 0750 /data/playpen /usr/local/lib/playpen-plant/playpen || fail "plant's binary"
install -o root -g playpen-users -m 0750 /data/launchbench-plant.sh /usr/local/bin/playpen || fail "plant's wrapper"
mark plant-binary-mode "$(mode /usr/local/lib/playpen-plant/playpen)"
mark plant-binary "$(sha256sum /usr/local/lib/playpen-plant/playpen | cut -d' ' -f1)"
bench plant
rm -r /usr/local/lib/playpen-plant

install -o root -g playpen-users -m 0750 /data/playpen /usr/local/bin/playpen || fail "group-only install again"
bench candidate-2

install -o root -g root -m 0755 /data/playpen /usr/local/bin/playpen || fail "0755 install"
bench control-0755

mark load-end "$(cat /proc/loadavg)"
mark launchbench-end ok
