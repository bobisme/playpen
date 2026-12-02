#!/bin/bash
# Runs as root inside a trial guest, from a boot unit (Arch) or cloud-init
# runcmd (Ubuntu). /data is the read-only input disk, /out the writable
# result disk. Everything is also written to the serial console.
# Usage: trial-root.sh arch|ubuntu
set -u
DISTRO=$1
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1

section() { echo; echo "######## $*"; }

wait_bus() { # UID
    local i
    for i in $(seq 90); do
        [ -S "/run/user/$1/bus" ] && return 0
        sleep 1
    done
    return 1
}

# Runs user-checks.sh as USER under that user's systemd user manager, as a
# transient unit, so the checks start inside user@UID.service the way a
# login session's commands do.
as_managed_user() { # USER CONTEXT
    local u=$1 ctx=$2 uid
    uid=$(id -u "$u")
    mkdir -p "/out/$ctx"
    chown "$u:" "/out/$ctx"
    loginctl enable-linger "$u"
    if ! wait_bus "$uid"; then
        echo "no user bus for $u after 90 s"
        systemctl status "user@$uid.service" --no-pager
        return 1
    fi
    systemctl show "user@$uid.service" -p ActiveState -p Delegate -p DelegateControllers
    cat "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.subtree_control"
    runuser -u "$u" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/user-checks.sh "$ctx" "/out/$ctx"
    echo "systemd-run for $ctx exit=$?"
}

# Runs user-checks.sh as USER with no user manager: started by root with
# setpriv from a system unit. Not runuser or su: their PAM stack includes
# pam_systemd, which opens a logind session and so starts user@UID.service
# (a first version of this script did that and measured a user manager).
as_plain_user() { # USER CONTEXT [XDG_RUNTIME_DIR]
    local u=$1 ctx=$2 rt=${3-} uid
    uid=$(id -u "$u")
    mkdir -p "/out/$ctx"
    chown "$u:" "/out/$ctx"
    local envs=(HOME="/home/$u" USER="$u" LOGNAME="$u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8)
    [ -n "$rt" ] && envs+=(XDG_RUNTIME_DIR="$rt")
    echo "before: user@$uid.service $(systemctl is-active "user@$uid.service"); /run/user/$uid: $(ls -A "/run/user/$uid" 2>&1 | tr '\n' ' ')"
    (cd "/home/$u" && setpriv --reuid="$u" --regid="$u" --init-groups -- \
        env -i "${envs[@]}" /data/user-checks.sh "$ctx" "/out/$ctx")
    echo "user-checks for $ctx exit=$?"
    echo "after: user@$uid.service $(systemctl is-active "user@$uid.service"); /run/user/$uid: $(ls -A "/run/user/$uid" 2>&1 | tr '\n' ' ')"
    loginctl list-sessions --no-legend
}

section "host facts ($DISTRO)"
date -u
uname -a
cat /etc/os-release
cat /proc/cmdline
for f in /proc/sys/kernel/unprivileged_userns_clone \
    /proc/sys/kernel/apparmor_restrict_unprivileged_userns \
    /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined \
    /proc/sys/user/max_user_namespaces /sys/kernel/security/lsm \
    /sys/fs/cgroup/cgroup.controllers /proc/swaps; do
    echo "$f: $(cat "$f" 2>&1 | tr '\n' ' ')"
done
systemctl --version | head -1
ldd --version | head -1
ls -l /usr/bin/newuidmap /usr/bin/newgidmap
getcap /usr/bin/newuidmap /usr/bin/newgidmap
for t in nft pasta busctl; do echo "$t: $(command -v "$t" || echo missing)"; done
nft --version
pasta --version 2>&1 | head -1
grep -E '^SUB_' /etc/login.defs
case $DISTRO in
arch) pacman -Q linux systemd shadow nftables passt ;;
ubuntu) dpkg-query -W linux-image-generic systemd uidmap nftables passt apparmor 2>&1 ;;
esac

section "install playpen"
install -m 0755 /data/playpen /usr/local/bin/playpen
sha256sum /usr/local/bin/playpen

section "users"
useradd -m -s /bin/bash tester
grep -H tester /etc/subuid /etc/subgid || echo "useradd gave tester no subordinate range"

section "trial: tester under a systemd user manager"
as_managed_user tester manager

case $DISTRO in
arch)
    useradd -m -s /bin/bash plain
    grep -H plain /etc/subuid /etc/subgid || echo "useradd gave plain no subordinate range"
    puid=$(id -u plain)
    section "trial: plain, no user manager, no runtime directory"
    systemctl is-active "user@$puid.service"
    as_plain_user plain nomanager-noruntime
    section "trial: plain, no user manager, runtime directory made by root"
    install -d -m 0700 -o plain -g plain "/run/user/$puid"
    as_plain_user plain nomanager-runtime "/run/user/$puid"
    systemctl is-active "user@$puid.service"
    ;;
ubuntu)
    if ls /data/debs/*.deb 2>/dev/null; then
        section "trial: tester again after installing uidmap (newuidmap, newgidmap)"
        dpkg -i /data/debs/*.deb
        echo "dpkg exit=$?"
        ls -l /usr/bin/newuidmap /usr/bin/newgidmap
        getcap /usr/bin/newuidmap /usr/bin/newgidmap
        as_managed_user tester uidmap
    fi
    section "trial: tester again after loading the packaging/apparmor/playpen profile"
    cp /data/apparmor-playpen /etc/apparmor.d/playpen
    apparmor_parser -r /etc/apparmor.d/playpen
    echo "apparmor_parser exit=$?"
    aa-status 2>&1 | grep -n playpen
    as_managed_user tester apparmor
    ;;
esac

section "kernel messages (apparmor, oom, audit)"
dmesg | grep -i -E 'apparmor|oom|killed process|audit' | tail -60

section "trial end"
sync
