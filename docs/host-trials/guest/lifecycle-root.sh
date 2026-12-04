#!/bin/bash
# Runs as root inside a lifecycle guest (bn-7t0), from the boot unit (Arch)
# or cloud-init runcmd (Ubuntu), as /data/trial-root.sh. /data is the
# per-guest disk (this script, lifecycle-user.sh, doctor-warnings.py,
# guest.txt and the distribution's packages), /work the read-only disk of
# run.sh's lifecycle-inputs stage (two release bundles, the trusted source
# of each, the Bones checkout, the toolchain), /out the result disk.
# Usage: trial-root.sh arch|ubuntu
#
# It does what README "Install", "Qualify on Ubuntu", "Upgrade" and
# "Uninstall" say, in this order:
#  1. unrelated files and live processes that the removal must leave;
#  2. the test user (useradd -m) and build A, the trial baseline: the
#     bundle checked with root's own clone's verify-release.sh, installed;
#     on Ubuntu its profile loaded and the binary made group-only;
#  3. the prerequisite refusals: on Ubuntu a native run before uidmap is
#     installed (then the README's packages), on both a native run with no
#     subordinate range for the user; then the ranges back and a run that
#     works;
#  4. qualify with build A's trusted source; a native run whose launcher
#     gets SIGKILL;
#  5. the upgrade to build B, the prospective release: the same checks
#     and install, on Ubuntu its profile and the group-only mode again;
#     B's `playpen cleanup` of A's killed run; qualify with B's source (on
#     Ubuntu under B's apparmor/qualify-with-test-profile.sh); on Ubuntu
#     unshare -Ur in a run and doctor after it;
#  6. the removal: README "Uninstall" stage 1 (as the user), stage 2 (as
#     root; on Ubuntu its Ubuntu block) and stage 3 (as the user), each
#     the block as README.md has it; then what is left;
#  7. the user's manager stopped (loginctl terminate-user): whether
#     systemd removed /run/user/UID with the ID locks.
# Everything the host checks goes to /out/result.txt as NAME=VALUE; the
# user's steps to /out/user. A setup failure ends the script with
# lifecycle-setup=failed: WHY. The guest has no network device.
set -u
U=tester
H=/home/$U
# trial-root.sh --phase PHASE: the command qualify-with-test-profile.sh
# runs: records the kernel's line for the test profile while the script
# has it loaded, runs lifecycle-user.sh PHASE under the user's manager.
# user_phase PHASE: runs lifecycle-user.sh PHASE under the test user's
# manager, at most LIMIT seconds (1800 for a qualify, 900 otherwise).
# Past it, what the user's and the subordinate IDs' processes wait on goes
# to /out/hang-PHASE.txt (each with its state, wait channel, kernel stack,
# system call and AppArmor label, and the qualify cache's newest files);
# then they are killed (the user manager, its bus and the unrelated
# process excepted) and the status is "timeout". Prints the status.
user_phase() {
    local name=$1 limit=900 pid t=0 rc first count p
    case $name in qualify*) limit=1800 ;; esac
    uid=$(id -u "$U")
    runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/lifecycle-user.sh /out/user "$name" >&2 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null && [ "$t" -lt "$limit" ]; do
        sleep 5
        t=$((t + 5))
    done
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid"
        echo $?
        return
    fi
    read -r first count < <(awk -F: -v u="$U" '$1 == u {print $2, $3; exit}' /etc/subuid)
    {
        echo "# phase $name still running after $limit s; $(date -u)"
        ps -eo pid,ppid,uid,stat,etimes,wchan:32,label,args --forest | cut -c1-300
        for p in $(ps -eo pid=,uid= | awk -v u="$uid" -v f="$first" -v c="$count" '$2 == u || ($2 >= f && $2 < f + c) {print $1}'); do
            echo "## $p: $(tr '\0' ' ' <"/proc/$p/cmdline" 2>&1 | cut -c1-300)"
            echo "state: $(awk '{print $3}' "/proc/$p/stat" 2>&1) wchan: $(cat "/proc/$p/wchan" 2>&1) syscall: $(cat "/proc/$p/syscall" 2>&1)"
            cat "/proc/$p/stack" 2>&1
        done
        echo "# newest files under the qualify cache"
        find "$H/.cache/playpen" -type f -printf '%T@ %s %p\n' 2>&1 | sort -n | tail -40
    } >"/out/hang-$name.txt" 2>&1
    for p in $(ps -eo pid=,uid=,args= | awk -v u="$uid" -v f="$first" -v c="$count" \
        '($2 == u || ($2 >= f && $2 < f + c)) && $0 !~ /systemd --user|\(sd-pam\)|dbus-|sleep 8888888/ {print $1}'); do
        kill -KILL "$p" 2>/dev/null
    done
    wait "$pid"
    echo timeout
}
if [ "${1-}" = --phase ]; then
    line=$(grep '^playpen-qualify ' /sys/kernel/security/apparmor/profiles)
    echo "$2-test-profile-inside=${line:-not loaded}" >>/out/result.txt
    rc=$(user_phase "$2")
    echo "systemd-run:$2=$rc" >>/out/result.txt
    [ "$rc" = 0 ]
    exit
fi
DISTRO=$1
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1

section() { echo; echo "######## $*"; }
mark() { echo "$1=$2" >>/out/result.txt; echo "MARK $1=$2"; }
fail() {
    echo "LIFECYCLE-SETUP FAILED: $*"
    mark lifecycle-setup "failed: $*"
    sync
    exit 1
}
phase() { # PHASE
    section "phase $1 (as $U)"
    mark "systemd-run:$1" "$(user_phase "$1")"
}
profiles() { cat /sys/kernel/security/apparmor/profiles; }
# The kernel's line for profile NAME, or "not loaded".
loaded() {
    local l
    l=$(grep "^$1 (" /sys/kernel/security/apparmor/profiles)
    echo "${l:-not loaded}"
}
# A process's start time (field 22 of /proc/PID/stat), or "gone".
started() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null || echo gone; }

# install_bundle A|B: README "Install, From a release bundle", with
# root's own clone of the build's trusted source for verify-release.sh.
# Leaves the shell in the unpacked bundle's directory (B_DIR).
install_bundle() {
    local b=$1 lc tarball sum rev d rc
    lc=$(echo "$b" | tr AB ab)
    tarball=$(cd "/work/bundle-$lc" && ls playpen-*.tar.gz)
    sum=$(cat "/work/bundle-$lc/SHA256")
    rev=$(cat "/work/bundle-$lc/REV")
    [ -d "/root/src-$lc" ] || git clone -q -b "trial-$lc" /work/git/playpen.bundle "/root/src-$lc"
    echo "root's checkout for verify-release.sh: $(git -C "/root/src-$lc" rev-parse HEAD) (want $rev)"
    [ "$(git -C "/root/src-$lc" rev-parse HEAD)" = "$rev" ] || fail "root's clone of build $b is not at $rev"
    d=$(mktemp -d) &&
        cp "/work/bundle-$lc/$tarball" "$d/" &&
        cd "$d" &&
        echo "$sum  $tarball" | sha256sum -c &&
        "/root/src-$lc/packaging/verify-release.sh" "$d/$tarball" "$sum" "$rev" &&
        tar -xzf "$tarball" &&
        cd "${tarball%.tar.gz}" &&
        sha256sum -c SHA256SUMS &&
        if [ "$DISTRO" = ubuntu ]; then
            # README: in the group-only mode, install and upgrade are one
            # command that never makes the binary wider than 0750
            # root:playpen-users (cr-3olfri th-34glvl).
            install -o root -g playpen-users -m 0750 playpen /usr/local/bin/playpen
        else
            install -m 0755 playpen /usr/local/bin/playpen
        fi
    rc=$?
    B_DIR=$(pwd)
    mark "install-$lc" "$rc"
    [ "$rc" = 0 ] || fail "build $b did not install"
    mark "bundle-$lc-sha256" "$sum"
    mark "bundle-$lc-playpen" "$(awk '$2 == "playpen" {print $1}' SHA256SUMS)"
    mark "bundle-$lc-revision" "$(cat REVISION)"
    mark "installed-$lc" "$(sha256sum /usr/local/bin/playpen | cut -d' ' -f1)"
    mark "installed-$lc-mode" "$(stat -c '%a %U:%G' /usr/local/bin/playpen)"
    sha256sum playpen apparmor/* | sed "s/^/build $b: /"
    if [ "$DISTRO" = ubuntu ]; then
        install -m 0644 apparmor/playpen /etc/apparmor.d/playpen || fail "installing build $b's profile"
        apparmor_parser -r /etc/apparmor.d/playpen
        mark "apparmor-parser-$lc" $?
        mark "apparmor-$lc" "$(loaded playpen)"
        mark "profile-$lc" "$(sha256sum /etc/apparmor.d/playpen | cut -d' ' -f1)"
        mark "bundle-$lc-profile" "$(awk '$2 == "apparmor/playpen" {print $1}' SHA256SUMS)"
        # The group-only mode comes from the install command itself; no
        # chgrp/chmod after it. Recorded again after the profile steps.
        mark "group-only-$lc" "$(stat -c '%a %U:%G' /usr/local/bin/playpen)"
        # The same install command, on a scratch copy, under strace: the
        # system calls of Ubuntu's install (uutils), to check that no step
        # gives others execute and that chown comes before chmod. A: to a
        # new file; B: over a 0755 file, as when a plain install is upgraded.
        local s=/root/install-strace-$lc
        mkdir -p "$s"
        [ "$lc" = a ] || install -m 0755 playpen "$s/playpen"
        mark "install-strace-$lc-before" "$(stat -c '%a %U:%G' "$s/playpen" || echo absent)"
        mark "install-implementation" "$(readlink -f "$(command -v install)"): $(install --version | head -1)"
        mark "install-umask" "$(umask)"
        mark "install-strace-tool" "$(command -v strace || echo absent)"
        strace -f -y -o "/out/install-strace-$lc.txt" -e trace=%file,fchown,fchmod,copy_file_range \
            install -o root -g playpen-users -m 0750 playpen "$s/playpen"
        mark "install-strace-$lc" $?
        mark "install-strace-$lc-mode" "$(stat -c '%a %U:%G' "$s/playpen")"
        rm "$s/playpen"
        rmdir "$s"
    fi
}

section "guest"
mkdir -p /work
mount -o ro LABEL=PPWORK /work || fail "the inputs disk (PPWORK) did not mount"
date -u
uname -a
. /etc/os-release
{
    echo "guest: $(cat /data/guest.txt)"
    echo "distro: $PRETTY_NAME"
    echo "kernel: $(uname -r)"
    echo "cpus: $(nproc), memory: $(free -m | awk '/^Mem:/ {print $2}') MiB"
    echo "network links: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
} | tee /out/guest.txt
cat /work/MANIFEST.txt
[ "$DISTRO" = arch ] && resize2fs /dev/vda
df -h /

section "build tools from the staged signed packages (not the README's packages)"
case $DISTRO in
arch)
    pacman -U --noconfirm --needed --config /data/pacman-local.conf /data/pkgs/*.pkg.tar.zst ||
        fail "pacman -U of the build tools"
    ;;
ubuntu)
    mkdir -p /etc/apt/sources.list.d/held-back
    mv /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/held-back/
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
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $(cat /data/tools.txt) ||
        fail "apt-get install of the build tools"
    ;;
esac
for t in rustup cargo rustc cc git python3; do
    command -v "$t" || fail "build tool $t is missing"
done

section "1. unrelated files and processes, which the removal must leave"
mkdir -p /usr/local/share/pp-unrelated
echo unrelated >/usr/local/bin/pp-unrelated-tool
echo unrelated >/etc/pp-unrelated.conf
echo unrelated >/usr/local/share/pp-unrelated/file
useradd -m -s /bin/bash "$U" || fail "useradd $U"
uid=$(id -u "$U")
grep -H "^$U:" /etc/subuid /etc/subgid
for f in /etc/subuid /etc/subgid; do
    n=$(awk -F: -v u="$U" '$1 == u {print $3; exit}' "$f")
    [ "${n:-0}" -ge 3000 ] || fail "$U has ${n:-no} IDs in $f, fewer than 3000"
done
cp /etc/subuid /root/subuid.saved
cp /etc/subgid /root/subgid.saved
setsid sleep 7777777 </dev/null >/dev/null 2>&1 &
ROOT_PROC=$!
mark unrelated-root-process "$ROOT_PROC $(started "$ROOT_PROC")"

section "2. build A (trial baseline), README Install"
case $DISTRO in
ubuntu)
    groupadd playpen-users || fail "groupadd"
    usermod -aG playpen-users "$U" || fail "usermod -aG"
    # The README's packages come after the first refusal (step 3).
    mark newuidmap-before "$(command -v newuidmap || echo absent)"
    ;;
arch)
    pacman -Q nftables passt || fail "nftables or passt is not installed"
    mark newuidmap-before "$(command -v newuidmap || echo absent)"
    ;;
esac
install_bundle A
cd /
loginctl enable-linger "$U" || fail "loginctl enable-linger $U"
for _ in $(seq 90); do
    [ -S "/run/user/$uid/bus" ] && break
    sleep 1
done
[ -S "/run/user/$uid/bus" ] || fail "no user bus for $U after 90 s"
mkdir -p /out/user
chown "$U:" /out/user
runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    systemd-run --user --unit pp-unrelated sleep 8888888
sleep 2
p=$(pgrep -u "$U" -f 'sleep 8888888$')
mark unrelated-user-process "$p $(started "$p")"
runuser -u "$U" -- sh -c "mkdir -p '$H/.cache/pp-unrelated' '$H/.cache/playpen-unrelated' && echo unrelated >'$H/.cache/pp-unrelated/file' && echo unrelated >'$H/.cache/playpen-unrelated/file' && echo unrelated >/run/user/$uid/pp-unrelated"
find /usr/local/bin/pp-unrelated-tool /etc/pp-unrelated.conf /usr/local/share/pp-unrelated \
    "$H/.cache/pp-unrelated" "$H/.cache/playpen-unrelated" "/run/user/$uid/pp-unrelated" -type f |
    sort | xargs sha256sum >/out/unrelated-before.txt
cat /out/unrelated-before.txt

section "3. prerequisite refusals, then the successful setup"
if [ "$DISTRO" = ubuntu ]; then
    if [ "$(command -v newuidmap)" = "" ]; then
        phase refusal-newuidmap
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y $(cat /data/readme-packages.txt)
    mark apt-readme-packages $?
fi
for t in newuidmap newgidmap nft pasta; do
    command -v "$t" || fail "required tool $t is missing"
done
# The other loaded profiles, once the README's packages (passt brings
# pasta's) are in: the removal must leave every one.
profiles | grep -v '^playpen' | sort >/out/profiles-other-before.txt
mark profiles-other-before "$(grep -c . /out/profiles-other-before.txt)"
grep -v "^$U:" /root/subuid.saved >/etc/subuid
grep -v "^$U:" /root/subgid.saved >/etc/subgid
mark range-removed "$(grep -c "^$U:" /etc/subuid /etc/subgid | tr '\n' ' ')"
phase refusal-range
cp /root/subuid.saved /etc/subuid
cp /root/subgid.saved /etc/subgid
mark range-restored "$(grep "^$U:" /etc/subuid)"
phase setup-ok

section "inputs into the test user's home"
mkdir -p "$H/src" "$H/.cargo/git" "$H/.cache"
cp -a /work/rustup "$H/.rustup" || fail "copying the toolchain"
cp -a /work/cargo/registry "$H/.cargo/registry" || fail "copying the cargo registry"
cp -a /work/ort.pyke.io "$H/.cache/ort.pyke.io" || fail "copying the ONNX Runtime cache"
chown -R "$U:" "$H/src" "$H/.cargo" "$H/.cache" "$H/.rustup" || fail "chown of the inputs"
for c in playpen-a:trial-a:playpen-a playpen:trial-b:playpen-b bones:trial:bones; do
    IFS=: read -r dir ref rf <<<"$c"
    bundle=/work/git/playpen.bundle
    [ "$dir" = bones ] && bundle=/work/git/bones.bundle
    runuser -u "$U" -- git clone -q -b "$ref" "$bundle" "$H/src/$dir" || fail "cloning $dir"
    got=$(runuser -u "$U" -- git -C "$H/src/$dir" rev-parse HEAD)
    want=$(cat "/work/git/$rf.rev")
    echo "$dir: HEAD $got (want $want); shallow $(runuser -u "$U" -- git -C "$H/src/$dir" rev-parse --is-shallow-repository)"
    [ "$got" = "$want" ] || fail "$dir is at $got, not $want"
done
mark lifecycle-setup ok

section "4. build A: qualify, then a killed run"
phase qualify-a
phase killed-run

section "5. upgrade to build B (README Upgrade)"
install_bundle B
Q=$B_DIR/apparmor/qualify-with-test-profile.sh
cd /
phase after-upgrade
if [ "$DISTRO" = ubuntu ]; then
    # B qualifies in the group-only mode (bn-2y72): the binary stays 0750
    # root:playpen-users before, during and after. A sampler records every
    # mode seen while the qualify runs.
    mark qualify-b-mode "$(stat -c '%a %U:%G' /usr/local/bin/playpen)"
    (while :; do stat -c '%a %U:%G' /usr/local/bin/playpen; sleep 2; done) >/out/qualify-b-modes.txt 2>&1 &
    sampler=$!
    "$Q" /data/trial-root.sh --phase qualify-b 2>&1 | tee /out/wrapper-qualify-b.log
    mark qualify-b-wrapper "${PIPESTATUS[0]}"
    kill "$sampler"
    wait "$sampler"
    mark qualify-b-mode-samples "$(grep -c . /out/qualify-b-modes.txt)"
    mark qualify-b-modes-seen "$(sort -u /out/qualify-b-modes.txt | paste -sd, -)"
    mark group-only-b-after-qualify "$(stat -c '%a %U:%G' /usr/local/bin/playpen)"
    mark qualify-b-test-profile-after "$(loaded playpen-qualify)"
    phase claims
    python3 -I /data/doctor-warnings.py /out/user/doctor-after-qualify.out doctor-after-qualify >>/out/result.txt
    tail -1 /out/result.txt
else
    phase qualify-b
fi

section "6. README Uninstall: its three stages, as README.md has them"
# run.sh put README's blocks on /data/uninstall with uninstall-blocks.py,
# unchanged; SOURCE.txt holds README.md's SHA-256 and each block's.
cat /data/uninstall/SOURCE.txt
mark uninstall-blocks "$(cat /data/uninstall/SOURCE.txt)"
phase uninstall-stage1
# Stage 2 as root. README's lines call sudo. Ubuntu has it; the Arch guest
# (pacstrap base) has none, so there a shim runs its arguments, as sudo
# does for root.
if command -v sudo >/dev/null; then
    mark uninstall-sudo "$(command -v sudo)"
    stage2_path=$PATH
else
    mkdir -p /root/sudo-shim
    printf '%s\n' '#!/bin/sh' '# No sudo in this guest: root runs the line as it is.' 'exec "$@"' >/root/sudo-shim/sudo
    chmod 0755 /root/sudo-shim/sudo
    mark uninstall-sudo "none installed; a shim that runs its arguments as root"
    stage2_path=/root/sudo-shim:$PATH
fi
s2=/data/uninstall/stage2.sh
[ "$DISTRO" = ubuntu ] && s2=/data/uninstall/stage2-ubuntu.sh
mark uninstall-stage2-block "${s2##*/}"
PATH=$stage2_path bash "$s2" >/out/uninstall-stage2.out 2>/out/uninstall-stage2.err
mark uninstall-stage2 $?
echo "--- stage 2 stdout"
cat /out/uninstall-stage2.out
echo "--- stage 2 stderr"
cat /out/uninstall-stage2.err
if [ "$DISTRO" = ubuntu ]; then
    getent group playpen-users >/out/after-group.txt
    mark after-group "$([ -s /out/after-group.txt ] && echo present || echo absent)"
fi
phase uninstall-stage3

section "what is left"
mark after-binary "$([ -e /usr/local/bin/playpen ] && echo present || echo absent)"
mark after-command "$(runuser -u "$U" -- sh -c 'command -v playpen' || echo none)"
mark after-profile-file "$([ -e /etc/apparmor.d/playpen ] && echo present || echo absent)"
profiles | grep -E '^playpen' >/out/after-profiles-playpen.txt
mark after-profiles-playpen "$(grep -c . /out/after-profiles-playpen.txt)"
profiles | grep -v '^playpen' | sort >/out/profiles-other-after.txt
mark profiles-other-after "$(grep -c . /out/profiles-other-after.txt)"
if cmp /out/profiles-other-before.txt /out/profiles-other-after.txt; then mark profiles-other same; else mark profiles-other changed; fi
# Anything owned by the user's subordinate IDs in the places a run uses.
read -r first count < <(awk -F: -v u="$U" '$1 == u {print $2, $3; exit}' /etc/subuid)
find /home /run/user /tmp /var/tmp -xdev -printf '%U %G %p\n' 2>&1 |
    awk -v f="$first" -v c="$count" '($1 >= f && $1 < f + c) || ($2 >= f && $2 < f + c)' >/out/after-subordinate-files.txt
mark after-subordinate-files "$(grep -c . /out/after-subordinate-files.txt)"
ps -eo uid=,pid=,args= | awk -v f="$first" -v c="$count" '$1 >= f && $1 < f + c' >/out/after-subordinate-processes.txt
mark after-subordinate-processes "$(grep -c . /out/after-subordinate-processes.txt)"
pgrep -a -f '/usr/local/bin/playpen' >/out/after-playpen-processes.txt
mark after-playpen-processes "$(grep -c . /out/after-playpen-processes.txt)"
find "$H/.cache" "/run/user/$uid" -maxdepth 1 -printf '%U:%G %y %p\n' | sort -k3 | tee /out/after-user-dirs.txt
mark after-cache-playpen "$([ -e "$H/.cache/playpen" ] && echo present || echo absent)"
# Uninstall leaves the ID locks (/run/user/UID/playpen) to systemd: list
# what is there, as "OWNER TYPE PATH"; the check allows only the user's
# slots directory and its lock files.
mark tester-uid "$uid"
if [ -e "/run/user/$uid/playpen" ]; then
    find "/run/user/$uid/playpen" -mindepth 1 -printf '%U %y %P\n' | sort -k3 >/out/after-slot-dir.txt
    mark after-slot-dir present
else
    : >/out/after-slot-dir.txt
    mark after-slot-dir absent
fi
mark after-slot-dir-entries "$(grep -c . /out/after-slot-dir.txt)"
head -5 /out/after-slot-dir.txt
find /usr/local/bin/pp-unrelated-tool /etc/pp-unrelated.conf /usr/local/share/pp-unrelated \
    "$H/.cache/pp-unrelated" "$H/.cache/playpen-unrelated" "/run/user/$uid/pp-unrelated" -type f |
    sort | xargs sha256sum >/out/unrelated-after.txt
if cmp /out/unrelated-before.txt /out/unrelated-after.txt; then mark unrelated-files same; else mark unrelated-files changed; fi
read -r p _ <<<"$(grep '^unrelated-root-process=' /out/result.txt | cut -d= -f2)"
mark unrelated-root-process-after "$p $(started "$p")"
read -r p _ <<<"$(grep '^unrelated-user-process=' /out/result.txt | cut -d= -f2)"
mark unrelated-user-process-after "$p $(started "$p")"
case $DISTRO in
ubuntu) dpkg-query -W -f '${Package} ${Status}\n' uidmap nftables passt | tee /out/after-packages.txt ;;
arch) pacman -Q shadow nftables passt | tee /out/after-packages.txt ;;
esac
mark after-packages "$(grep -c -E ' install ok installed$|^(shadow|nftables|passt) ' /out/after-packages.txt)"
for t in newuidmap newgidmap nft pasta; do
    command -v "$t" >/dev/null || mark "after-tool-missing" "$t"
done

section "7. the user's last logout: systemd removes /run/user/UID"
# README says that systemd removes the runtime directory, and with it the
# ID locks, when the user manager stops. First with lingering still on,
# then, if the directory is still there, with lingering off.
gone_within() { # SECONDS
    local t
    for t in $(seq "$1"); do
        [ -e "/run/user/$uid" ] || { echo "gone after ${t} s"; return; }
        sleep 1
    done
    echo present
}
mark linger-before-terminate "$(loginctl show-user "$U" -p Linger --value)"
loginctl terminate-user "$U"
mark terminate-user $?
v=$(gone_within 60)
mark after-terminate-runtime-dir "$v"
mark after-terminate-user-manager "$(systemctl is-active "user@$uid.service")"
final=$v
if [ "$v" = present ]; then
    loginctl disable-linger "$U"
    mark disable-linger $?
    loginctl terminate-user "$U"
    mark terminate-user-unlingered $?
    final=$(gone_within 60)
    mark after-unlinger-runtime-dir "$final"
fi
mark after-runtime-dir "${final%% *}"
ls -la /run/user
mark lifecycle-end ok

section "kernel messages (apparmor, oom, killed)"
dmesg | grep -i -E 'apparmor="DENIED"|oom|killed process' | tail -40
section "trial end"
sync
