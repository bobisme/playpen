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
# in its home, and runs workload-user.sh under that user manager, once for
# each phase: qualify (on Ubuntu under the bundle's
# apparmor/qualify-with-test-profile.sh, which loads the test-only
# AppArmor profile playpen-qualify and unloads it, bn-3r94), negative
# (Ubuntu only, without it), on Ubuntu the fail-closed checks of that
# script, and evidence. The guest has no network device; nothing here
# needs one.
set -u
U=tester
H=/home/$U
# trial-root.sh --phase PHASE: the command qualify-with-test-profile.sh
# runs (below). It records the kernel's line for the test profile while
# the script has it loaded (PREFIXapparmor-test-loaded=, PREFIX "" for
# qualify, "PHASE-" otherwise), runs workload-user.sh PHASE under the
# test user's manager and records its status (systemd-run:PHASE=).
if [ "${1-}" = --phase ]; then
    prefix="$2-"
    [ "$2" = qualify ] && prefix=
    line=$(grep '^playpen-qualify ' /sys/kernel/security/apparmor/profiles)
    echo "${prefix}apparmor-test-loaded=${line:-not loaded}" >>/out/result.txt
    uid=$(id -u "$U")
    runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/workload-user.sh /out/user "$2"
    rc=$?
    echo "systemd-run $2 exit=$rc"
    echo "systemd-run:$2=$rc" >>/out/result.txt
    exit "$rc"
fi
DISTRO=$1
exec > >(tee -a /out/trial.log /dev/ttyS0) 2>&1

section() { echo; echo "######## $*"; }
# /out/result.txt is what the host checks: apparmor-parser=STATUS and
# apparmor=loaded PROFILE (Ubuntu) or apparmor=not applicable (Arch),
# tools=ok, then workload-setup=ok or =failed, then for each phase
# systemd-run:PHASE=STATUS; on Ubuntu also, for the qualify phase under
# qualify-with-test-profile.sh, apparmor-test-loaded=LINE (the kernel's
# list, inside), apparmor-test-wrapper=STATUS (the script's) and
# apparmor-test-unloaded=LINE ("not loaded", after), the failclosed-*
# markers of the fail-closed checks, and the plant's markers if one ran.
# A setup
# failure ends the script: no qualify runs on a guest that is not set up
# as the README says.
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
# The unpacked bundle: qualify-with-test-profile.sh loads the test
# profile from here, as README "Qualify on Ubuntu" says.
B=$(pwd)
Q=$B/apparmor/qualify-with-test-profile.sh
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
    # With kernel.apparmor_restrict_unprivileged_unconfined = 0 any user may
    # enter a loaded profile with aa-exec, the test profile included
    # (bn-3r94 review): record it.
    echo "restrict-unprivileged-unconfined=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined)" >>/out/result.txt
    # The test-only profile is never installed: the bundle's script loads
    # it from the bundle only around a qualify (README "Qualify on
    # Ubuntu").
    [ -x "$Q" ] && [ -r "$B/apparmor/playpen-qualify" ] ||
        fail "the bundle has no apparmor/qualify-with-test-profile.sh or apparmor/playpen-qualify"
    [ ! -e /etc/apparmor.d/playpen-qualify ] || fail "/etc/apparmor.d/playpen-qualify exists"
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
phase() { # PHASE
    section "phase $1"
    runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        systemd-run --user --wait --pipe --quiet --collect -- /data/workload-user.sh /out/user "$1"
    rc=$?
    echo "systemd-run $1 exit=$rc"
    echo "systemd-run:$1=$rc" >>/out/result.txt
}
# The kernel's list of loaded profiles, for the test profile: its line, or
# "not loaded".
test_profile() {
    local line
    line=$(grep '^playpen-qualify ' /sys/kernel/security/apparmor/profiles)
    echo "${line:-not loaded}"
}
# with_test_profile PHASE: runs trial-root.sh --phase PHASE under the
# bundle's qualify-with-test-profile.sh, as README "Qualify on Ubuntu"
# says, its output also in /out/wrapper-PHASE.log; records the script's
# status (PREFIXapparmor-test-wrapper=) and the kernel's line after it
# (PREFIXapparmor-test-unloaded=).
with_test_profile() {
    local prefix="$1-" rc
    [ "$1" = qualify ] && prefix=
    section "phase $1 under qualify-with-test-profile.sh"
    "$Q" /data/trial-root.sh --phase "$1" 2>&1 | tee "/out/wrapper-$1.log"
    rc=${PIPESTATUS[0]}
    echo "qualify-with-test-profile.sh ($1) exit=$rc"
    echo "${prefix}apparmor-test-wrapper=$rc" >>/out/result.txt
    echo "${prefix}apparmor-test-unloaded=$(test_profile)" >>/out/result.txt
    grep '^playpen' /sys/kernel/security/apparmor/profiles
}
# start_qualify WRAPPER NAME: a qualify of the test user's, started by
# WRAPPER as root through runuser (not the user manager: it only has to
# reach cargo test), in the background, output in
# /out/NAME-qualify.{out,err}. Sets QPID to the wrapper's PID.
start_qualify() {
    "$1" runuser -u "$U" -- env HOME="$H" XDG_RUNTIME_DIR="/run/user/$uid" \
        /usr/local/bin/playpen qualify --profile native --source "$H/src/playpen" \
        --bones "$H/src/bones" --format json >"/out/$2-qualify.out" 2>"/out/$2-qualify.err" &
    QPID=$!
}
# await_test_profile_process NAME: waits up to 600 s for a process
# labelled playpen-qualify (cargo test under the test profile), then 20 s
# more; records NAME-running=COUNT.
await_test_profile_process() {
    local n=0
    for _ in $(seq 600); do
        n=$(ps -eo label= | grep -c '^playpen-qualify')
        [ "$n" -gt 0 ] && break
        sleep 1
    done
    sleep 20
    ps -eo pid,pgid,label,args | grep -E 'playpen-qualify|LABEL' | cut -c1-200
    n=$(ps -eo label= | grep -c '^playpen-qualify')
    echo "$1-running=$n" >>/out/result.txt
}
# leftovers NAME: the test user's processes other than its user manager
# and its session bus (dbus-daemon, or dbus-broker on 26.10), with their
# labels, in /out/NAME-leftover.txt; records NAME-leftover=COUNT.
leftovers() {
    local list
    ps -u "$U" -o pid=,pgid=,label=,args= >"/out/$1-all.txt"
    list=$(grep -v -E 'systemd --user|\(sd-pam\)|dbus-daemon|dbus-broker' "/out/$1-all.txt")
    printf '%s\n' "$list" >"/out/$1-leftover.txt"
    cut -c1-200 "/out/$1-all.txt"
    echo "$1-leftover=$(printf '%s' "$list" | grep -c .)" >>/out/result.txt
}
# doctor_warnings NAME: playpen doctor as the test user; records NAME=
# the warnings' names, each marked when it names the unload command, or
# "none".
doctor_warnings() {
    runuser -u "$U" -- env HOME="$H" XDG_RUNTIME_DIR="/run/user/$uid" \
        /usr/local/bin/playpen doctor --mode offline --format json >"/out/$1.json" 2>"/out/$1.err"
    echo "doctor exit=$?"
    python3 -I /data/doctor-warnings.py "/out/$1.json" "$1" >>/out/result.txt
    tail -1 /out/result.txt
}
# await_unloaded NAME TENTHS: polls the kernel's list every 0.1 s, up to
# TENTHS times, until the test profile is not listed; records
# NAME-unloaded-within=SECONDS (rounded up) or "never".
await_unloaded() {
    local n=0
    while [ "$(test_profile)" != "not loaded" ]; do
        if [ "$n" -ge "$2" ]; then
            echo "$1-unloaded-within=never" >>/out/result.txt
            return 1
        fi
        sleep 0.1
        n=$((n + 1))
    done
    echo "$1-unloaded-within=$(((n + 9) / 10))" >>/out/result.txt
}
# sudo_mark NAME: records NAME-sudo=the sudo calls since the last mark,
# and NAME-sudo-args=their arguments (th-3ep0dg: only the keeper's start).
SUDO_SEEN=0
sudo_mark() {
    local n
    n=$(wc -l </out/sudo-calls.log)
    echo "$1-sudo=$((n - SUDO_SEEN))" >>/out/result.txt
    echo "$1-sudo-args=$(tail -n "$((n - SUDO_SEEN))" /out/sudo-calls.log | cut -d' ' -f2- | sed 's,/[^ ]*/,,g' | tr '\n' ';')" >>/out/result.txt
    SUDO_SEEN=$n
}
# stop_leftover_qualify: stops the process group of a qualify left running.
stop_leftover_qualify() {
    local q pg
    q=$(pgrep -o -f '^/usr/local/bin/playpen qualify')
    if [ -n "$q" ]; then
        pg=$(ps -o pgid= -p "$q" | tr -d ' ')
        echo "stopping the leftover qualify, process group $pg"
        kill -TERM "-$pg"
    fi
    sleep 5
}
case $DISTRO in
ubuntu)
    # Every sudo from here on is logged: the scripts' only one must be the
    # keeper's start (th-3ep0dg).
    mkdir -p /root/sudo-shim
    printf '#!/bin/sh\necho "$(date +%%s) $*" >>/out/sudo-calls.log\nexec /usr/bin/sudo "$@"\n' >/root/sudo-shim/sudo
    chmod 0755 /root/sudo-shim/sudo
    : >/out/sudo-calls.log
    export PATH=/root/sudo-shim:$PATH
    with_test_profile qualify
    sudo_mark qualify
    phase negative

    section "fail closed: a forced nonzero exit inside the script"
    "$Q" sh -c 'echo "failclosed-exit7-inside=$(grep "^playpen-qualify " /sys/kernel/security/apparmor/profiles)" >>/out/result.txt; exit 7'
    echo "failclosed-exit7-wrapper=$?" >>/out/result.txt
    echo "failclosed-exit7-after=$(test_profile)" >>/out/result.txt
    sudo_mark failclosed-exit7

    # A command that does not end on TERM (review th-3fgwwg): one that
    # ignores it, and one that has stopped itself and ignores it. The
    # script must unload at once, not after the command ends; it sends
    # KILL 10 s later.
    for kind in stubborn stopped; do
        section "fail closed: TERM to the script while its command is $kind"
        case $kind in
        stubborn) cmd=": pp-$kind; trap '' TERM; while :; do sleep 1; done" ;;
        stopped) cmd=": pp-$kind; trap '' TERM; kill -STOP \$\$; while :; do sleep 1; done" ;;
        esac
        "$Q" sh -c "$cmd" 2>"/out/$kind-wrapper.err" &
        QPID=$!
        sleep 3
        echo "failclosed-$kind-before=$(test_profile)" >>/out/result.txt
        ps -o pid,pgid,stat,label,args -g "$(pgrep -o -f "^sh -c : pp-$kind")" | cut -c1-150
        t0=$SECONDS
        kill -TERM "$QPID"
        # How long the profile stays listed after the TERM, polled each
        # 0.2 s for up to 30 s.
        n=0
        while [ "$(test_profile)" != "not loaded" ] && [ "$n" -lt 150 ]; do
            sleep 0.2
            n=$((n + 1))
        done
        echo "failclosed-$kind-unloaded-within=$(((n + 4) / 5))" >>/out/result.txt
        wait "$QPID"
        echo "failclosed-$kind-wrapper=$?" >>/out/result.txt
        echo "failclosed-$kind-seconds=$((SECONDS - t0))" >>/out/result.txt
        echo "failclosed-$kind-after=$(test_profile)" >>/out/result.txt
        echo "failclosed-$kind-left=$(pgrep -c -f "^sh -c : pp-$kind")" >>/out/result.txt
        cat "/out/$kind-wrapper.err"
        sudo_mark "failclosed-$kind"
    done

    section "fail closed: the script killed (TERM) mid-qualify"
    start_qualify "$Q" kill
    await_test_profile_process failclosed-kill
    t0=$SECONDS
    kill -TERM "$QPID"
    wait "$QPID"
    echo "failclosed-kill-wrapper=$?" >>/out/result.txt
    echo "failclosed-kill-seconds=$((SECONDS - t0))" >>/out/result.txt
    echo "failclosed-kill-after=$(test_profile)" >>/out/result.txt
    sleep 5
    leftovers failclosed-kill
    doctor_warnings failclosed-kill-doctor
    sudo_mark failclosed-kill

    section "fail closed: SIGKILL of the script mid-qualify (th-3ep0dg)"
    start_qualify "$Q" sigkill
    await_test_profile_process failclosed-sigkill
    kill -KILL "$QPID"
    await_unloaded failclosed-sigkill 100
    wait "$QPID"
    echo "failclosed-sigkill-wrapper=$?" >>/out/result.txt
    sudo_mark failclosed-sigkill
    # The command runs on without the profile; stop it.
    stop_leftover_qualify
    leftovers failclosed-sigkill
    doctor_warnings failclosed-sigkill-doctor

    # th-1052hn: a process of the same UID, detached by the command,
    # opens the keeper's FIFO by path and holds a write end. The keeper
    # must unload when the script ends all the same: on its `done`, or
    # when the script's PID has gone.
    cat >/root/pp-reopen.sh <<'EOF'
#!/bin/sh
# pp-reopen: detaches a holder of the newest keeper FIFO, opened by path;
# then exits 0 (exit) or runs on (sigkill).
f=$(ls -td /tmp/playpen-qualify.*/fifo | head -1)
setsid sh -c 'exec 7>"$1"; exec sleep 3000' pp-holder "$f" </dev/null >/dev/null 2>&1 &
sleep 2
[ "$1" = exit ] && exit 0
exec sleep 600
EOF
    chmod 0755 /root/pp-reopen.sh
    # reopen_case NAME WRAPPER: the sigkill case with WRAPPER; records
    # NAME-holds (FIFO descriptors the holder has), NAME-before, and when
    # the profile was unloaded after SIGKILL of WRAPPER (within TENTHS).
    reopen_case() {
        local h
        "$2" /root/pp-reopen.sh sigkill 2>"/out/$1-wrapper.err" &
        QPID=$!
        sleep 4
        h=$(pgrep -n -f '^sleep 3000$')
        echo "$1-holds=$(ls -l "/proc/$h/fd" | grep -c '/fifo$')" >>/out/result.txt
        echo "$1-before=$(test_profile)" >>/out/result.txt
        kill -KILL "$QPID"
        wait "$QPID"
    }

    section "fail closed: a detached process holds the FIFO; the command exits 0"
    t0=$SECONDS
    "$Q" /root/pp-reopen.sh exit 2>/out/reopen-exit-wrapper.err
    echo "failclosed-reopen-exit-wrapper=$?" >>/out/result.txt
    echo "failclosed-reopen-exit-seconds=$((SECONDS - t0))" >>/out/result.txt
    echo "failclosed-reopen-exit-after=$(test_profile)" >>/out/result.txt
    h=$(pgrep -n -f '^sleep 3000$')
    echo "failclosed-reopen-exit-holds=$(ls -l "/proc/$h/fd" | grep -c '/fifo$')" >>/out/result.txt
    cat /out/reopen-exit-wrapper.err
    sudo_mark failclosed-reopen-exit
    pkill -f '^sleep 3000$'

    section "fail closed: a detached process holds the FIFO; SIGKILL of the script"
    reopen_case failclosed-reopen-kill "$Q"
    await_unloaded failclosed-reopen-kill 100
    doctor_warnings failclosed-reopen-kill-doctor
    sudo_mark failclosed-reopen-kill
    pkill -f '^sleep (600|3000)$'

    section "fail closed, plant: the keeper's PID check deleted"
    nolive=$B/apparmor/noliveness.sh
    sed '/if \[ "\$(started "\$wpid")" != "\$wstart" \]; then/,/^        fi$/d' "$Q" >"$nolive"
    chmod 0755 "$nolive"
    echo "failclosed-nolive-checks=$(grep -c 'reason=gone' "$nolive")" >>/out/result.txt
    reopen_case failclosed-nolive "$nolive"
    sleep 15
    echo "failclosed-nolive-after=$(test_profile)" >>/out/result.txt
    doctor_warnings failclosed-nolive-doctor
    # Once the holder has gone, the FIFO reaches end of file.
    pkill -f '^sleep (600|3000)$'
    await_unloaded failclosed-nolive-released 100
    doctor_warnings failclosed-nolive-doctor-after
    sudo_mark failclosed-nolive

    section "fail closed, plant: the keeper killed"
    "$Q" sh -c ': pp-keeper; sleep 600' 2>/out/keeperkill-wrapper.err &
    QPID=$!
    sleep 3
    ps -eo pid,pgid,sid,user,args | grep -E -- '--keeper-run|pp-keeper' | grep -v grep | cut -c1-200
    # The newest keeper is this script's: older ones linger 60 s after
    # their verdict. The newest match is its FIFO reader (th-1052hn), a
    # subshell in the keeper's session: kill the whole session.
    k=$(pgrep -n -f -- '--keeper-run')
    ks=$(ps -o sid= -p "$k" | tr -d ' ')
    pkill -KILL -s "$ks"
    sleep 1
    if pgrep -s "$ks" >/dev/null; then g=alive; else g=gone; fi
    echo "failclosed-keeperkill-keeper=$g" >>/out/result.txt
    kill -TERM "$QPID"
    wait "$QPID"
    echo "failclosed-keeperkill-wrapper=$?" >>/out/result.txt
    sudo_mark failclosed-keeperkill
    cat /out/keeperkill-wrapper.err
    grep -q 'no answer from the keeper' /out/keeperkill-wrapper.err &&
        echo "failclosed-keeperkill-said=no answer" >>/out/result.txt
    echo "failclosed-keeperkill-after=$(test_profile)" >>/out/result.txt
    doctor_warnings failclosed-keeperkill-doctor
    # The unload command doctor names.
    echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove
    echo "failclosed-keeperkill-remove=$?" >>/out/result.txt
    echo "failclosed-keeperkill-removed=$(test_profile)" >>/out/result.txt
    doctor_warnings failclosed-keeperkill-doctor-after

    # th-1haite: root reads nothing the caller can write after the load.
    # A second profile, pp-other, is loaded first: the keeper must neither
    # leave playpen-qualify loaded nor touch pp-other when the bundle's
    # file is replaced by one declaring pp-other, or deleted.
    SUDO_SEEN=$(wc -l </out/sudo-calls.log)
    printf 'profile pp-other {\n}\n' >/root/pp-other
    printf 'profile playpen-qualify {\n}\nprofile pp-other {\n}\n' >/root/pp-two
    apparmor_parser -r /root/pp-other
    other() { grep -c '^pp-other ' /sys/kernel/security/apparmor/profiles; }
    cp "$B/apparmor/playpen-qualify" /root/playpen-qualify.bundle
    for c in replace delete; do
        section "fail closed: the bundle's profile file ${c}d after the load (th-1haite)"
        case $c in
        replace) cmd="cp /root/pp-other $B/apparmor/playpen-qualify" ;;
        delete) cmd="rm -f $B/apparmor/playpen-qualify" ;;
        esac
        "$Q" sh -c ": pp-$c; $cmd; grep -c '^playpen-qualify ' /sys/kernel/security/apparmor/profiles"
        echo "failclosed-file$c-wrapper=$?" >>/out/result.txt
        echo "failclosed-file$c-after=$(test_profile)" >>/out/result.txt
        echo "failclosed-file$c-other=$(other)" >>/out/result.txt
        sudo_mark "failclosed-file$c"
        cp /root/playpen-qualify.bundle "$B/apparmor/playpen-qualify"
    done

    section "fail closed: a profile file that declares another profile too (th-1haite)"
    cp /root/pp-two "$B/apparmor/playpen-qualify"
    "$Q" sh -c ': pp-two; echo ran' 2>/out/two-wrapper.err
    echo "failclosed-two-wrapper=$?" >>/out/result.txt
    cat /out/two-wrapper.err
    grep -q 'refused: .* must declare the one profile playpen-qualify' /out/two-wrapper.err &&
        echo "failclosed-two-said=refused" >>/out/result.txt
    echo "failclosed-two-after=$(test_profile)" >>/out/result.txt
    sudo_mark failclosed-two
    cp /root/playpen-qualify.bundle "$B/apparmor/playpen-qualify"

    # As root the keeper ignores PLAYPEN_QUALIFY_APPARMOR, even when sudo
    # would keep it: started as root directly with it pointing at a fake
    # list (empty) and a fake .remove (a file), it loads, reads the real
    # list (loaded), and unloads through the real .remove once its caller
    # (sh -c, alive 6 s) ends. The plant honours the variable as root.
    mkdir -p /root/fakeaa
    for k in gate nogate; do
        section "the keeper as root with PLAYPEN_QUALIFY_APPARMOR set ($k)"
        w=$Q
        if [ "$k" = nogate ]; then
            w=$B/apparmor/nogate.sh
            # Both gates: the fixed path as root, and the keeper's empty
            # environment (env -i).
            sed -e 's|^    aa=/sys/kernel/security/apparmor$|    aa=${PLAYPEN_QUALIFY_APPARMOR:-/sys/kernel/security/apparmor}|' \
                -e 's|^        set -- env -i PATH="\$PATH" /bin/sh|        set -- /bin/sh|' "$Q" >"$w"
            chmod 0755 "$w"
            echo "failclosed-nogate-fixed=$(grep -c -e '^    aa=/sys/kernel/security/apparmor$' -e 'env -i' "$w")" >>/out/result.txt
        fi
        : >/root/fakeaa/profiles
        rm -f /root/fakeaa/.remove
        PLAYPEN_QUALIFY_APPARMOR=/root/fakeaa sh -c 'd=$(sh "$1" --keeper "$2" $$ 60); echo "$d" >/root/gate-dir; sleep 6' \
            gate "$w" "$B/apparmor/playpen-qualify" &
        gp=$!
        sleep 3
        echo "failclosed-$k-status=$(cat "$(cat /root/gate-dir)/status")" >>/out/result.txt
        echo "failclosed-$k-during=$(test_profile)" >>/out/result.txt
        wait "$gp"
        sleep 4
        echo "failclosed-$k-verdict=$(cat "$(cat /root/gate-dir)/status")" >>/out/result.txt
        echo "failclosed-$k-after=$(test_profile)" >>/out/result.txt
        echo "failclosed-$k-fake-remove=$(cat /root/fakeaa/.remove 2>&1 | head -c 40)" >>/out/result.txt
        # The plant leaves it loaded: the unload command.
        if [ "$(test_profile)" != "not loaded" ]; then
            echo -n playpen-qualify >/sys/kernel/security/apparmor/.remove
        fi
    done
    echo "failclosed-other-end=$(other)" >>/out/result.txt
    echo -n pp-other >/sys/kernel/security/apparmor/.remove

    # The planted negative of the request itself, if run.sh staged one: a
    # playpen that never asks for the test profile, installed in place of
    # the bundle's, qualifying under the script. Then the bundle's binary
    # goes back.
    if [ -x /work/plant/playpen ]; then
        echo "plant=staged" >>/out/result.txt
        section "plant: a playpen that does not ask for playpen-qualify"
        sha256sum /work/plant/playpen /usr/local/bin/playpen
        cp /usr/local/bin/playpen /root/playpen.bundle
        install -m 0755 /work/plant/playpen /usr/local/bin/playpen
        with_test_profile plant
        install -m 0755 /root/playpen.bundle /usr/local/bin/playpen
        sha256sum /usr/local/bin/playpen
        cmp /usr/local/bin/playpen /root/playpen.bundle && echo "plant-restored=ok" >>/out/result.txt
    fi
    ;;
arch)
    phase qualify
    ;;
esac
phase evidence

section "kernel messages (apparmor, oom, killed)"
dmesg | grep -i -E 'apparmor="DENIED"|oom|killed process' | tail -40
df -h /
section "trial end"
sync
