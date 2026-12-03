#!/bin/bash
# Runs as root inside a workload guest (bn-330b), from the boot unit (Arch)
# or cloud-init runcmd (Ubuntu), as /data/trial-root.sh. /data is the
# per-guest input disk (this script, workload-user.sh, guest.txt and the
# distribution's packages), /work the shared read-only disk that
# run.sh's workload-inputs stage made, /out the result disk.
# Usage: trial-root.sh arch|ubuntu
#
# It installs the release bundle as README "Install" says, adds the build
# tools the workload needs from the staged signed packages, makes the test
# user with a subordinate range, a lingering user manager and the inputs
# in its home, and runs workload-user.sh under that user manager. The
# guest has no network device; nothing here needs one.
set -u
DISTRO=$1
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1
U=tester
H=/home/$U

section() { echo; echo "######## $*"; }
# /out/result.txt is what the host checks: apparmor-parser=STATUS and
# apparmor=loaded PROFILE (Ubuntu) or apparmor=not applicable (Arch),
# tools=ok, then workload-setup=ok or =failed, then systemd-run=STATUS. A setup failure ends the script: no qualify runs
# on a guest that is not set up as the README says.
fail() {
    echo "WORKLOAD-SETUP FAILED: $*"
    echo "workload-setup=failed: $*" >>/out/result.txt
    sync
    exit 1
}

section "guest"
mkdir -p /work
mount -o ro LABEL=PPWORK /work || fail "the inputs disk (PPWORK) did not mount"
date -u
uname -a
cat /etc/os-release
nproc
free -m
ip -o link
. /etc/os-release
{
    echo "guest: $(cat /data/guest.txt)"
    echo "distro: $PRETTY_NAME"
    echo "kernel: $(uname -r)"
    echo "cpus: $(nproc), memory: $(free -m | awk '/^Mem:/ {print $2}') MiB"
    echo "network links: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
} | tee /out/guest.txt
cat /work/MANIFEST.txt

section "root file system"
# The Arch system was made on a whole 8G disk; this guest's overlay is
# larger. Ubuntu's cloud-init grows its partition itself.
[ "$DISTRO" = arch ] && resize2fs /dev/vda
df -h /

section "build tools from the staged signed packages"
case $DISTRO in
arch)
    pacman -U --noconfirm --needed --config /data/pacman-local.conf /data/pkgs/*.pkg.tar.zst
    rc=$?
    echo "pacman -U exit=$rc"
    [ $rc = 0 ] || fail "pacman -U of the build tools"
    pacman -Q gcc binutils make pkgconf git rustup python openssl nftables passt
    ;;
ubuntu)
    # The local mirror is the archive's own signed InRelease and indexes;
    # apt checks them with the image's archive keyring, and every package
    # against them.
    mkdir -p /etc/apt/sources.list.d/held-back
    mv /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/held-back/ 2>&1
    cat >/etc/apt/sources.list.d/local.sources <<EOF
Types: deb
URIs: file:/data/mirror
Suites: $(cd /data/mirror/dists && ls | tr '\n' ' ')
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
    cat /etc/apt/sources.list.d/local.sources
    # The mirror holds only the Packages indexes; the image's apt also
    # fetches command-not-found and DEP-11 metadata, turned off here.
    off=()
    for t in CNF DEP-11 DEP-11-icons-small DEP-11-icons DEP-11-icons-hidpi; do
        off+=(-o "Acquire::IndexTargets::deb::$t::DefaultEnabled=false")
    done
    apt-get -o Acquire::Languages=none "${off[@]}" update
    rc=$?
    echo "apt-get update exit=$rc"
    [ $rc = 0 ] || fail "apt-get update"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $(cat /data/tools.txt)
    rc=$?
    echo "apt-get install (tools) exit=$rc"
    [ $rc = 0 ] || fail "apt-get install of the build tools"
    dpkg-query -W gcc g++ make libssl-dev pkgconf git rustup python3
    ;;
esac

section "install the release bundle (README Install)"
tarball=$(cd /work/bundle && ls playpen-*.tar.gz)
sum=$(cat /work/bundle/SHA256)
rev=$(cat /work/git/playpen.rev)
git clone -q /work/git/playpen.bundle /root/playpen-src
echo "root's checkout for verify-release.sh: $(git -C /root/playpen-src rev-parse HEAD)"
d=$(mktemp -d) &&
    cp "/work/bundle/$tarball" "$d/" &&
    cd "$d" &&
    echo "$sum  $tarball" | sha256sum -c &&
    /root/playpen-src/packaging/verify-release.sh "$d/$tarball" "$sum" "$rev" &&
    tar -xzf "$tarball" &&
    cd "${tarball%.tar.gz}" &&
    sha256sum -c SHA256SUMS &&
    install -m 0755 playpen /usr/local/bin/playpen
rc=$?
echo "install exit=$rc"
[ $rc = 0 ] || fail "the release bundle did not install"
case $DISTRO in
ubuntu)
    DEBIAN_FRONTEND=noninteractive apt-get install -y $(cat /data/readme-packages.txt)
    rc=$?
    echo "apt-get install (README packages) exit=$rc"
    [ $rc = 0 ] || fail "apt-get install of the README's packages"
    install -m 0644 apparmor/playpen /etc/apparmor.d/playpen || fail "installing the AppArmor profile"
    apparmor_parser -r /etc/apparmor.d/playpen
    rc=$?
    echo "apparmor_parser exit=$rc"
    echo "apparmor-parser=$rc" >>/out/result.txt
    [ $rc = 0 ] || fail "apparmor_parser -r exited $rc"
    # The kernel's own list of loaded profiles: the profile the package
    # ships is "playpen", in enforce mode (with its userns rule and the
    # child profile playpen//command, bn-23ep).
    loaded=$(grep '^playpen ' /sys/kernel/security/apparmor/profiles)
    echo "loaded profile: ${loaded:-none}"
    aa-status 2>&1 | grep -n playpen
    [ "$loaded" = "playpen (enforce)" ] || fail "the profile playpen is not loaded in enforce mode (${loaded:-not loaded})"
    echo "apparmor=loaded $loaded" >>/out/result.txt
    ;;
arch)
    # README: pacman -S --needed nftables passt; the installed system has both.
    pacman -Q nftables passt || fail "nftables or passt is not installed"
    echo "apparmor=not applicable" >>/out/result.txt
    ;;
esac
cd /
# What the rows need: the build tools, the ID mapping helpers, nft and pasta.
tools="rustup cargo rustc cc git python3 newuidmap newgidmap nft pasta"
for t in $tools; do
    command -v "$t" || fail "required tool $t is missing"
done
echo "tools=ok: $tools" >>/out/result.txt
sha256sum /usr/local/bin/playpen | tee /out/installed-sha256.txt
/usr/local/bin/playpen version
pasta --version 2>&1 | head -1

section "test user"
useradd -m -s /bin/bash "$U" || fail "useradd $U"
grep -H "^$U:" /etc/subuid /etc/subgid
for f in /etc/subuid /etc/subgid; do
    n=$(awk -F: -v u="$U" '$1 == u {print $3; exit}' "$f")
    [ "${n:-0}" -ge 3000 ] || fail "$U has ${n:-no} IDs in $f, fewer than 3000"
done
uid=$(id -u "$U")
loginctl enable-linger "$U" || fail "loginctl enable-linger $U"
for _ in $(seq 90); do
    [ -S "/run/user/$uid/bus" ] && break
    sleep 1
done
[ -S "/run/user/$uid/bus" ] || fail "no user bus for $U after 90 s"
systemctl show "user@$uid.service" -p ActiveState -p Delegate -p DelegateControllers

section "inputs into the test user's home"
run_as() { runuser -u "$U" -- "$@"; }
mkdir -p "$H/src" "$H/.cargo/git" "$H/.cache"
cp -a /work/rustup "$H/.rustup" || fail "copying the toolchain"
cp -a /work/cargo/registry "$H/.cargo/registry" || fail "copying the cargo registry"
# Under another name: workload-user.sh moves it in place for the first
# run and away for the second.
cp -a /work/ort.pyke.io "$H/.cache/ort.pyke.io.held-back" || fail "copying the ONNX Runtime cache"
chown -R "$U:" "$H/src" "$H/.cargo" "$H/.cache" "$H/.rustup" || fail "chown of the inputs"
for name in playpen bones; do
    run_as git bundle list-heads "/work/git/$name.bundle"
    run_as git clone -q "/work/git/$name.bundle" "$H/src/$name" || fail "cloning the $name bundle"
    got=$(run_as git -C "$H/src/$name" rev-parse HEAD)
    want=$(cat "/work/git/$name.rev")
    echo "$name checkout: HEAD $got (want $want); shallow: $(run_as git -C "$H/src/$name" rev-parse --is-shallow-repository)"
    [ "$got" = "$want" ] || fail "$name checkout is at $got, not $want"
done
du -sh "$H/.rustup" "$H/.cargo/registry" "$H/.cache/ort.pyke.io.held-back" "$H/src"/*
df -h "$H"

section "workload-user.sh under $U's user manager"
mkdir -p /out/user
chown "$U:" /out/user
echo "workload-setup=ok" >>/out/result.txt
runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    systemd-run --user --wait --pipe --quiet --collect -- /data/workload-user.sh /out/user
rc=$?
echo "systemd-run exit=$rc"
echo "systemd-run=$rc" >>/out/result.txt

section "kernel messages (apparmor, oom, killed)"
dmesg | grep -i -E 'apparmor="DENIED"|oom|killed process' | tail -40
df -h /
section "trial end"
sync
