#!/bin/bash
# Runs as root inside an AppArmor guest (bn-23ep) from cloud-init runcmd,
# as /data/trial-root.sh. /data is the input disk (this script,
# apparmor-user.sh, the release bundle, the local mirror and the profiles
# to load), /out the result disk.
#
# It installs the bundle as README "Install" says (uidmap, nftables and
# passt from the local mirror, which apt checks with the image's archive
# keyring), makes the test user with a lingering user manager, and then,
# for each profile in /data/profiles in name order, loads it as
# /etc/apparmor.d/playpen, installs /data/binaries/NAME as playpen when
# there is one (else the bundle's), and runs apparmor-user.sh under that
# user manager. The results of profile NAME go to /out/NAME/. The guest has no
# network device; pasta gets a dummy interface with a default route to
# copy, so a run with the network starts, but nothing can leave the guest.
set -u
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1
U=tester

section() { echo; echo "######## $*"; }
fail() {
    echo "APPARMOR-SETUP FAILED: $*"
    echo "setup=failed: $*" >>/out/result.txt
    sync
    exit 1
}

section "guest"
date -u
uname -a
. /etc/os-release
{
    echo "guest: $(cat /data/guest.txt)"
    echo "distro: $PRETTY_NAME"
    echo "kernel: $(uname -r)"
    echo "apparmor: $(dpkg-query -W -f '${Version}' apparmor)"
    echo "restrict_unprivileged_userns: $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
} | tee /out/guest.txt

section "packages from the local mirror"
mkdir -p /etc/apt/sources.list.d/held-back
mv /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/held-back/ 2>&1
cat >/etc/apt/sources.list.d/local.sources <<EOF
Types: deb
URIs: file:/data/mirror
Suites: $(cd /data/mirror/dists && ls | tr '\n' ' ')
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
off=()
for t in CNF DEP-11 DEP-11-icons-small DEP-11-icons DEP-11-icons-hidpi; do
    off+=(-o "Acquire::IndexTargets::deb::$t::DefaultEnabled=false")
done
apt-get -o Acquire::Languages=none "${off[@]}" update || fail "apt-get update"
DEBIAN_FRONTEND=noninteractive apt-get install -y uidmap nftables passt || fail "apt-get install uidmap nftables passt"
dpkg-query -W uidmap nftables passt apparmor

section "install the release bundle (README Install)"
tarball=$(cd /data/bundle && ls playpen-*.tar.gz)
d=$(mktemp -d)
cp "/data/bundle/$tarball" "$d/" &&
    cd "$d" &&
    echo "$(cat /data/bundle/SHA256)  $tarball" | sha256sum -c &&
    tar -xzf "$tarball" &&
    cd "${tarball%.tar.gz}" &&
    sha256sum -c SHA256SUMS &&
    install -m 0755 playpen /usr/local/bin/playpen || fail "the release bundle did not install"
cat REVISION
echo "bundle profile:"
cat apparmor/playpen
sha256sum apparmor/playpen /data/profiles/* | tee /out/profile-sha256.txt
cd /

section "a dummy interface for pasta to copy"
ip link add pp0 type dummy && ip addr add 192.0.2.10/24 dev pp0 && ip link set pp0 up &&
    ip route add default via 192.0.2.1 dev pp0 || fail "the dummy interface"
ip -o addr
ip route

section "test user"
useradd -m -s /bin/bash "$U" || fail "useradd $U"
uid=$(id -u "$U")
loginctl enable-linger "$U" || fail "loginctl enable-linger $U"
for _ in $(seq 90); do
    [ -S "/run/user/$uid/bus" ] && break
    sleep 1
done
[ -S "/run/user/$uid/bus" ] || fail "no user bus for $U after 90 s"
echo "setup=ok" >>/out/result.txt

section "programs with a profile of their own"
for p in zgrep busybox toybox podman buildah crun flatpak rpm opam tup stress-ng; do
    echo "$p: $(command -v "$p" || echo absent); loaded: $(grep -E "^$p " /sys/kernel/security/apparmor/profiles | tr '\n' ' ')"
done | tee /out/profiled-programs.txt
echo "/etc/apparmor.d: $(ls /etc/apparmor.d | tr '\n' ' ')" | tee -a /out/profiled-programs.txt
# None of those programs is both installed and profiled in these images
# (no network to install one), so a program of the same kind: grep at
# /usr/local/bin/pp-profiled under a profile shaped like Ubuntu's for
# them, unconfined mode with userns.
install -m 0755 /usr/bin/grep /usr/local/bin/pp-profiled || fail "pp-profiled"
cat >/etc/apparmor.d/pp-profiled <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile pp-profiled /usr/local/bin/pp-profiled flags=(unconfined) {
  userns,
}
PROFILE
apparmor_parser -r /etc/apparmor.d/pp-profiled || fail "loading pp-profiled"
grep '^pp-profiled ' /sys/kernel/security/apparmor/profiles | sed 's/^/pp-profiled: loaded: /' | tee -a /out/profiled-programs.txt
/usr/local/bin/pp-profiled -a . /proc/self/attr/current
echo

cp /usr/local/bin/playpen /root/playpen-bundle
for f in /data/profiles/*; do
    name=${f##*/}
    section "profile $name"
    cat "$f"
    # A profile may come with the binary of its revision (the planted
    # negatives); the others run the bundle's.
    if [ -e "/data/binaries/$name" ]; then
        install -m 0755 "/data/binaries/$name" /usr/local/bin/playpen
    else
        install -m 0755 /root/playpen-bundle /usr/local/bin/playpen
    fi
    echo "$name binary: $(sha256sum </usr/local/bin/playpen | cut -d' ' -f1)" | tee -a /out/result.txt
    install -m 0644 "$f" /etc/apparmor.d/playpen
    apparmor_parser -r /etc/apparmor.d/playpen
    rc=$?
    echo "$name apparmor-parser=$rc" >>/out/result.txt
    grep '^playpen' /sys/kernel/security/apparmor/profiles | tee "/out/$name.loaded"
    mkdir -p "/out/$name"
    chown "$U:" "/out/$name"
    dmesg -C
    runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/apparmor-user.sh "/out/$name"
    rc=$?
    echo "$name systemd-run=$rc" >>/out/result.txt
    echo "kernel messages (apparmor):"
    dmesg | grep -i apparmor | tee "/out/$name.dmesg"
done
install -m 0755 /root/playpen-bundle /usr/local/bin/playpen
# Loader variables (review cr-ejh1ks): /data/preload.so records, from its
# constructor, the label it runs under and whether it got a user namespace
# with capabilities. Under the last profile loaded, the bundle's static
# playpen must not run it; the dynamic build of the same revision
# (/data/playpen-dynamic, the planted negative) at the same path does.
if [ -e /data/preload.so ] && [ -e /data/playpen-dynamic ]; then
    probe=/tmp/playpen-loader-probe-$(id -u "$U").txt
    loader() { # NAME
        local var
        for var in LD_PRELOAD LD_AUDIT; do
            rm -f "$probe"
            runuser -u "$U" -- env "$var=/data/preload.so" /usr/local/bin/playpen version
            echo "$1 $var exit=$?" >>/out/loader.txt
            if [ -e "$probe" ]; then
                echo "$1 $var probe ran: $(tr '\n' ' ' <"$probe")" >>/out/loader.txt
            else
                echo "$1 $var probe absent" >>/out/loader.txt
            fi
        done
    }
    section "loader variables under $(grep '^playpen ' /sys/kernel/security/apparmor/profiles)"
    cp /usr/local/bin/playpen /root/playpen-static
    loader static
    install -m 0755 /data/playpen-dynamic /usr/local/bin/playpen
    loader dynamic
    install -m 0755 /root/playpen-static /usr/local/bin/playpen
    rm -f "$probe"
    cat /out/loader.txt
fi
# Who may execute playpen (re-review N2): with the binary group-only
# and the test user not in the group, the user cannot run it.
section "group-only playpen"
groupadd pp-users
chgrp pp-users /usr/local/bin/playpen && chmod 0750 /usr/local/bin/playpen
runuser -u "$U" -- /usr/local/bin/playpen version
echo "group-only exit=$?" | tee -a /out/result.txt
chgrp root /usr/local/bin/playpen && chmod 0755 /usr/local/bin/playpen
section "trial end"
sync
