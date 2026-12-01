#!/bin/bash
# --workspace-overlay in the Linux 7.3 guest (bn-16s): the acceptance of
# bn-v45 on btrfs and on xfs, with the subordinate ID and with the caller's
# identity, and the refusals. Runs as root from the guest's boot unit, which
# plays the host; the runs themselves are the user tester's, under its user
# manager. /data is the read-only input disk, /out the result disk.
#
# Every playpen binary in /data (playpen, and playpen-plant-* built with a
# planted defect) runs the same cases; each case ends in one line
#   RESULT BINARY FS IDENTITY [bytes|inodes] PASS|FAIL [failed checks]
# The upper layer is a tmpfs no host path reaches (review cr-1jbt7k), so the
# checks look at it through the run's own view, /proc/PID/root. The killed
# cases (bn-2k6) end the launcher with SIGKILL and then run playpen cleanup.
# The good binary must pass every case and each planted one must fail one.
set -u
exec > >(tee -a /out/overlay.log /dev/ttyS0) 2>&1

section() { echo; echo "######## $*"; }

section facts
date -u
uname -a
pacman -Q linux shadow nftables passt util-linux coreutils 2>&1
pacman -U --noconfirm --config /data/pacman-local.conf /data/pkgs/*.pkg.tar.zst
echo "pacman -U exit=$?"
pacman -Q btrfs-progs xfsprogs
sha256sum /data/playpen*
for b in /data/playpen*; do install -m 0755 "$b" "/usr/local/bin/${b##*/}"; done

useradd -m -s /bin/bash tester
useradd -m -s /bin/bash -u 2000 other
grep -H tester /etc/subuid /etc/subgid
TUID=$(id -u tester)
loginctl enable-linger tester
for _ in $(seq 90); do [ -S "/run/user/$TUID/bus" ] && break; sleep 1; done
ls -l "/run/user/$TUID/bus"

# One loop filesystem of each kind, with a directory tester owns. The tree
# and the cache directory (the run's directory) are on the same one.
for fs in btrfs xfs ext4; do
    truncate -s 2G "/var/lib/pp-$fs.img"
    case $fs in
    btrfs) mkfs.btrfs -q "/var/lib/pp-$fs.img" ;;
    xfs) mkfs.xfs -q "/var/lib/pp-$fs.img" ;;
    ext4) mkfs.ext4 -q "/var/lib/pp-$fs.img" ;;
    esac
    mkdir -p "/mnt/$fs"
    mount -o loop "/var/lib/pp-$fs.img" "/mnt/$fs"
    install -d -m 0755 -o tester -g tester "/mnt/$fs/tester"
done
findmnt -no TARGET,FSTYPE,OPTIONS /mnt/btrfs /mnt/xfs /mnt/ext4

# as_uid UID PROGRAM ARGS...: PROGRAM as host user and group UID. setpriv
# keeps root's capabilities until its own execve, so the path to PROGRAM
# is looked up by a shell that already runs as UID without any.
as_uid() {
    local u=$1
    shift
    setpriv --reuid="$u" --regid="$u" --clear-groups --inh-caps=-all --bounding-set=-all \
        -- /bin/sh -c 'exec "$@"' sh "$@"
}
as_other() { as_uid 2000 "$@"; }
# Host users who are neither the operator nor this run's command: other
# (2000), and two IDs of tester's subordinate range, as another run of
# tester's (the next slot down) or a rootless container might have.
OTHERS="2000 $(($(grep '^tester:' /etc/subuid | cut -d: -f2) + 65534)) $(($(grep '^tester:' /etc/subuid | cut -d: -f2) + 1))"
echo "other host users checked: $OTHERS"
# The same lookup through a directory only root may enter must fail.
install -d -m 0700 /root/closed
cp /usr/bin/id /root/closed/id
if as_other /root/closed/id >/dev/null 2>&1; then
    echo "FATAL: the other user runs a program in a 0700 directory of root's; its checks would mean nothing"
    exit 1
fi
echo "the other user cannot run a program in a 0700 directory of root's: its checks hold"

# as_tester OUT ERR CACHE ARGS...: playpen ARGS as tester, in its user
# manager, with XDG_CACHE_HOME=CACHE.
as_tester() {
    local out=$1 err=$2 cache=$3
    shift 3
    runuser -u tester -- env XDG_RUNTIME_DIR="/run/user/$TUID" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$TUID/bus" \
        systemd-run --user --wait --pipe --quiet --collect -E XDG_CACHE_HOME="$cache" \
        -- "$@" >"$out" 2>"$err" </dev/null
}

# The tree: modes as a project has them, an 8 MiB file to share, a hard link.
make_tree() { # DIR
    mkdir -p "$1/sub" "$1/bin"
    echo public >"$1/pub.txt" && chmod 0644 "$1/pub.txt"
    echo private >"$1/priv.txt" && chmod 0600 "$1/priv.txt"
    echo inner >"$1/sub/inner.txt" && chmod 0600 "$1/sub/inner.txt"
    chmod 0700 "$1/sub"
    printf '#!/bin/sh\necho tool-ran\n' >"$1/bin/tool" && chmod 0700 "$1/bin/tool"
    head -c 8388608 /dev/urandom >"$1/big.bin"
    ln "$1/pub.txt" "$1/pub-link.txt"
    chown -R tester:tester "$1"
}

manifest() { # DIR: path, type, mode, size and content of each entry
    (cd "$1" && find . -printf '%p %y %m %s\n' | sort &&
        find . -type f -exec sha256sum {} + | sort -k2)
}

# The command: each check prints `CHK name ok|FAIL`; then it marks its
# workspace and waits while root looks at it from outside.
INNER='r() { echo "CHK $1 $2"; }
cat priv.txt >/dev/null && r read-0600 ok || r read-0600 FAIL
cat sub/inner.txt >/dev/null && r enter-0700 ok || r enter-0700 FAIL
[ "$(./bin/tool)" = tool-ran ] && r exec-0700 ok || r exec-0700 FAIL
echo changed >>pub.txt && r modify ok || r modify FAIL
echo new >new.txt && r create ok || r create FAIL
rm sub/inner.txt && r delete ok || r delete FAIL
mkdir newdir && echo x >newdir/f && r mkdir ok || r mkdir FAIL
cp /usr/bin/id suid-id && chmod 4755 suid-id && r setuid-made ok || r setuid-made FAIL
case $(./suid-id) in *euid=*) r setuid-inside-ignored FAIL ;; *) r setuid-inside-ignored ok ;; esac
echo "INSIDE id=$(id -u) workspace=$(stat -c "%u:%g %a" .) pwd=$(pwd)"
grep " $(pwd) " /proc/self/mountinfo | sed "s/^/INSIDE mount: /"
touch ready
sleep 12'

# find_run TREE MARKER: the PID of the run's sleep whose view of TREE holds
# MARKER, from the host through /proc/PID/root; empty after 60 s.
find_run() {
    local tree=$1 marker=$2 pid
    for _ in $(seq 240); do
        for pid in $(pgrep -x sleep); do
            if [ -e "/proc/$pid/root$tree/$marker" ]; then
                echo "$pid"
                return
            fi
        done
        sleep 0.25
    done
}

# end_runner PID BINARY: waits up to 90 s for the run, then shows what is
# left and ends it, so one hung case cannot hold the others; sets RC to
# the run's exit status (not in a subshell, which could not wait).
end_runner() {
    local runner=$1 bin=$2 waited=0
    while kill -0 "$runner" 2>/dev/null && [ $waited -lt 360 ]; do
        sleep 0.25
        waited=$((waited + 1))
    done
    if kill -0 "$runner" 2>/dev/null; then
        echo "HUNG: still running after 90 s" >&2
        ps -eo pid,ppid,user,stat,wchan:32,args --forest | grep -v ' \[' | tail -40 >&2
        pkill -KILL -u tester playpen
        pkill -KILL -f "^/usr/local/bin/$bin"
    fi
    wait "$runner"
    RC=$?
}

# case BINARY FS IDENTITY
run_case() {
    local bin=$1 fs=$2 id=$3 n=${1#playpen}-$2-$3
    n=${n#-}
    local base=/mnt/$fs/tester/$n
    local tree=$base/proj cache=$base/cache
    local o=/out/$bin/$fs-$id
    mkdir -p "$o" "$base"
    chown tester: "$base"
    make_tree "$tree"
    install -d -o tester -g tester "$cache"
    manifest "$tree" >"$o/source-before.txt"
    local fail=()
    section "$bin $fs $id"
    as_tester "$o/stdout" "$o/stderr" "$cache" "/usr/local/bin/$bin" run --profile native \
        --identity "$id" --no-network --report "$base/report.json" \
        --workspace-overlay "$tree" -- /bin/sh -c "$INNER" &
    local runner=$!
    local pid run
    pid=$(find_run "$tree" ready)
    run=$(ls -d "$cache"/playpen/runs/run-* 2>/dev/null | head -1)
    if [ -z "$pid" ] || [ -z "$run" ]; then
        fail+=(no-ready-marker)
    else
        local view=/proc/$pid/root$tree
        echo "run directory: $(stat -c '%a %U' "$run") $run: $(ls -A "$run" | tr '\n' ' ')"
        [ "$(stat -c '%a %U' "$run")" = "700 tester" ] || fail+=(run-directory-not-700-tester)
        # The import only: the upper layer is not on disk.
        [ "$(ls -A "$run" | tr '\n' ' ')" = "lock tree " ] || fail+=(run-directory-holds-more-than-the-import)
        manifest "$run/tree" >"$o/lower-during.txt"
        cmp -s "$o/source-before.txt" "$o/lower-during.txt" || fail+=(lower-differs-from-source)
        # No host path reaches what the command made: only the run's view.
        find / /mnt/btrfs /mnt/xfs /mnt/ext4 -xdev \( -name suid-id -o -name new.txt \) 2>/dev/null >"$o/host-paths.txt"
        echo "host paths to the command's new files: $(wc -l <"$o/host-paths.txt") $(cat "$o/host-paths.txt")"
        [ -s "$o/host-paths.txt" ] && fail+=(upper-reachable-by-a-host-path)
        # Owners through the view: the view maps only the operator's stored
        # ID, to the command's; a file stored under another ID would show as
        # the overflow ID.
        local who
        who=$(stat -c %u:%g "/proc/$pid")
        stat -c '%n %u:%g %a' "$view"/new.txt "$view"/suid-id "$view"/pub.txt "$view"/newdir/f 2>&1 | tee "$o/upper-owners.txt"
        echo "the command runs as $who"
        for f in new.txt suid-id pub.txt newdir/f; do
            [ "$(stat -c %u:%g "$view/$f" 2>/dev/null)" = "$who" ] || fail+=("upper-$f-not-the-commands")
        done
        # The set-user-ID file, by a host user other than the operator,
        # through the run's view (the only path there is).
        local u
        for u in $OTHERS; do
            as_uid "$u" cat "$view/suid-id" >/dev/null 2>"$o/open-$u.txt"
            echo "uid $u opens it through /proc/PID/root: exit=$? $(cat "$o/open-$u.txt")"
            grep -q 'Permission denied' "$o/open-$u.txt" || fail+=("uid-$u-not-EACCES-on-open")
            as_uid "$u" "$view/suid-id" >"$o/exec-$u.txt" 2>&1
            echo "uid $u runs it through /proc/PID/root: exit=$? $(cat "$o/exec-$u.txt")"
            grep -q 'euid=' "$o/exec-$u.txt" && fail+=("setuid-honoured-for-uid-$u")
        done
        # Through the run's own mounts, opened by root as the prototype did.
        if exec 9<"$view/suid-id"; then
            as_other /proc/self/fd/9 >"$o/other-runmount.txt" 2>&1
            echo "other user, the run's mount: exit=$? $(cat "$o/other-runmount.txt")"
            grep -q 'euid=' "$o/other-runmount.txt" && fail+=(setuid-honoured-through-run-mount)
            exec 9<&-
        else
            fail+=(run-mount-not-found)
        fi
        # Positive control: the same file on a host filesystem, owner and
        # mode kept, is honoured; so the two checks above can fail.
        cp -a "$view/suid-id" /var/tmp/promoted-suid-id
        as_other /var/tmp/promoted-suid-id >"$o/other-promoted.txt" 2>&1
        echo "other user, a promoted copy (control): $(cat "$o/other-promoted.txt")"
        grep -q 'euid=' "$o/other-promoted.txt" || fail+=(control-not-honoured)
        rm -f /var/tmp/promoted-suid-id
    fi
    local rc
    end_runner "$runner" "$bin"
    rc=$RC
    echo "playpen exit=$rc"
    cat "$o/stderr"
    cat "$o/stdout"
    [ "$rc" = 0 ] || fail+=("exit-$rc")
    for c in read-0600 enter-0700 exec-0700 modify create delete mkdir setuid-made setuid-inside-ignored; do
        grep -q "^CHK $c ok" "$o/stderr" "$o/stdout" || fail+=("$c")
    done
    manifest "$tree" >"$o/source-after.txt"
    cmp -s "$o/source-before.txt" "$o/source-after.txt" || fail+=(source-changed)
    local left
    left=$(ls -A "$cache/playpen/runs" 2>/dev/null)
    [ -z "$left" ] || fail+=(left-in-runs)
    cp "$base/report.json" "$o/report.json" 2>/dev/null
    # The report (pretty-printed JSON; the guest has no JSON tool).
    local want
    for want in '"workspace": "overlay, discarded"' '"mode": "overlay"' \
        '"lower": "reflink import"' '"removed": true' '"files": 5,' \
        '"held_in": "memory"' '"max_bytes": 8589934592' '"max_inodes": 2097152'; do
        grep -qF "$want" "$o/report.json" 2>/dev/null || fail+=("report-lacks-$want")
    done
    grep -E '"(workspace|mode|lower|removed|files|bytes|copy_ms|held_in|max_bytes|max_inodes)"' "$o/report.json" 2>/dev/null
    if [ ${#fail[@]} = 0 ]; then
        echo "RESULT $bin $fs $id PASS"
    else
        echo "RESULT $bin $fs $id FAIL ${fail[*]}"
    fi
}

# The bound, with --overlay-max 64M (16384 inodes) under --memory-max 512M,
# so that what stops the command is the tmpfs, not the memory ceiling.
FILL='out=$(dd if=/dev/zero of=fill bs=1M count=256 2>&1); echo "DD rc=$?: $out" | tr "\n" " "; echo
echo "FILLED $(stat -c %s fill)"
touch full
sleep 8'
# true, not the special builtin :, whose failed redirection ends a POSIX sh.
MANY='mkdir many && cd many || exit 3
i=0
while [ $i -lt 40000 ]; do true 2>/dev/null >"f$i" || break; i=$((i+1)); done
echo "CREATED $i"
echo "LAST $(true 2>&1 >again)"'

# bound_case BINARY FS IDENTITY bytes|inodes
bound_case() {
    local bin=$1 fs=$2 id=$3 what=$4 n=${1#playpen}-$2-$3-$4
    n=${n#-}
    local base=/mnt/$fs/tester/$n
    local tree=$base/proj cache=$base/cache
    local o=/out/$bin/$fs-$id-$what
    mkdir -p "$o" "$base"
    chown tester: "$base"
    make_tree "$tree"
    install -d -o tester -g tester "$cache"
    local fail=() script=$FILL
    [ "$what" = inodes ] && script=$MANY
    section "$bin $fs $id $what"
    sync
    local free_before
    free_before=$(df -B1 --output=avail "/mnt/$fs" | tail -1)
    as_tester "$o/stdout" "$o/stderr" "$cache" "/usr/local/bin/$bin" run --profile native \
        --identity "$id" --no-network --report "$base/report.json" \
        --overlay-max 64M --memory-max 512M \
        --workspace-overlay "$tree" -- /bin/sh -c "$script" &
    local runner=$!
    if [ "$what" = bytes ]; then
        local pid
        pid=$(find_run "$tree" full)
        if [ -z "$pid" ]; then
            fail+=(no-full-marker)
        else
            sync
            local free_during
            free_during=$(df -B1 --output=avail "/mnt/$fs" | tail -1)
            echo "host filesystem free: before $free_before, at the bound $free_during, used $((free_before - free_during)) bytes"
            [ $((free_before - free_during)) -lt 16777216 ] || fail+=(host-filesystem-filled)
        fi
    fi
    local rc
    end_runner "$runner" "$bin"
    rc=$RC
    echo "playpen exit=$rc"
    cat "$o/stderr"
    cat "$o/stdout"
    [ "$rc" = 0 ] || fail+=("exit-$rc")
    local both
    both=$(cat "$o/stdout" "$o/stderr")
    if [ "$what" = bytes ]; then
        echo "$both" | grep -q '^DD rc=1: .*No space left on device' || fail+=(no-ENOSPC)
        local filled
        filled=$(echo "$both" | sed -n 's/^FILLED //p')
        [ -n "$filled" ] && [ "$filled" -le 67108864 ] || fail+=("filled-${filled:-none}-past-64M")
    else
        echo "$both" | grep -q '^LAST .*No space left on device' || fail+=(no-ENOSPC)
        local made
        made=$(echo "$both" | sed -n 's/^CREATED //p')
        [ -n "$made" ] && [ "$made" -le 16384 ] || fail+=("created-${made:-none}-past-16384")
    fi
    grep -q 'out of memory' "$o/stderr" && fail+=(out-of-memory)
    [ -z "$(ls -A "$cache/playpen/runs" 2>/dev/null)" ] || fail+=(left-in-runs)
    cp "$base/report.json" "$o/report.json" 2>/dev/null
    local want
    for want in '"held_in": "memory"' '"max_bytes": 67108864' '"max_inodes": 16384' '"removed": true'; do
        grep -qF "$want" "$o/report.json" 2>/dev/null || fail+=("report-lacks-$want")
    done
    if [ ${#fail[@]} = 0 ]; then
        echo "RESULT $bin $fs $id $what PASS"
    else
        echo "RESULT $bin $fs $id $what FAIL ${fail[*]}"
    fi
}

# A refusal: exit 1, the words, nothing in the runs directory.
refused() { # NAME FS_TREE FS_CACHE IDENTITY WORDS
    local name=$1 tfs=$2 cfs=$3 id=$4 words=$5
    local base=/mnt/$tfs/tester/refuse-$name cache=/mnt/$cfs/tester/cache-$name
    local o=/out/refusals/$name
    mkdir -p "$o" "$base"
    make_tree "$base/proj"
    install -d -o tester -g tester "$cache"
    section "refusal $name"
    as_tester "$o/stdout" "$o/stderr" "$cache" /usr/local/bin/playpen run --profile native \
        --identity "$id" --no-network --workspace-overlay "$base/proj" -- /bin/sh -c 'echo ran-$((6*7))'
    local rc=$?
    cat "$o/stderr"
    local ok=PASS
    [ "$rc" = 1 ] || ok="FAIL exit-$rc"
    grep -q -- "$words" "$o/stderr" || ok="FAIL words"
    grep -q 'ran-42' "$o/stdout" && ok="FAIL ran"
    [ -z "$(ls -A "$cache/playpen/runs" 2>/dev/null)" ] || ok="FAIL left"
    echo "RESULT refusal $name $ok"
}

# A killed run (bn-2k6): the launcher gets SIGKILL while the command runs,
# as tests/acceptance.rs's killing test does. Its processes must end, the
# upper tmpfs must go with them (its memory is given back), the run's
# directory (lock and import) must stay, and `playpen cleanup` must remove
# it and free the run's ID slot; a second cleanup finds nothing.
KILLED='head -c 50331648 /dev/zero >fill && touch ready && sleep 300'

shmem_kib() { awk '/^Shmem:/ {print $2}' /proc/meminfo; }

# killed_case BINARY FS IDENTITY
killed_case() {
    local bin=$1 fs=$2 id=$3 n=${1#playpen}-$2-$3-killed
    n=${n#-}
    local base=/mnt/$fs/tester/$n
    local tree=$base/proj cache=$base/cache
    local o=/out/$bin/$fs-$id-killed
    local unit=pp-killed-$$-$RANDOM
    mkdir -p "$o" "$base"
    chown tester: "$base"
    make_tree "$tree"
    install -d -o tester -g tester "$cache"
    local fail=()
    section "$bin $fs $id killed"
    # KillMode=process: once the launcher is dead, systemd kills nothing
    # else of the unit, so what ends the run is playpen's own design.
    runuser -u tester -- env XDG_RUNTIME_DIR="/run/user/$TUID" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$TUID/bus" \
        systemd-run --user --wait --pipe --quiet --collect --unit="$unit" \
        -p KillMode=process -E XDG_CACHE_HOME="$cache" \
        -- "/usr/local/bin/$bin" run --profile native --identity "$id" --no-network \
        --overlay-max 64M --memory-max 512M \
        --workspace-overlay "$tree" -- /bin/sh -c "$KILLED" \
        >"$o/stdout" 2>"$o/stderr" </dev/null &
    local runner=$!
    local pid
    pid=$(find_run "$tree" ready)
    if [ -z "$pid" ]; then
        fail+=(no-ready-marker)
        cat "$o/stderr"
    else
        local launcher shmem_during cg run slot uid
        launcher=$(runuser -u tester -- env XDG_RUNTIME_DIR="/run/user/$TUID" \
            DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$TUID/bus" \
            systemctl --user show -P MainPID "$unit")
        uid=$(stat -c %u "/proc/$pid")
        cg=/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$pid/cgroup")
        run=$(ls -d "$cache"/playpen/runs/run-* 2>/dev/null | head -1)
        shmem_during=$(shmem_kib)
        # Every process of the run: those in the command's cgroup, and the
        # launcher's descendants.
        local procs
        procs=$( (cat "$cg/cgroup.procs" 2>/dev/null; pgrep -P "$launcher"; echo "$launcher") | sort -u | tr '\n' ' ')
        echo "launcher $launcher ($(cat "/proc/$launcher/comm" 2>/dev/null)), command uid $uid, cgroup $cg, Shmem ${shmem_during} KiB, processes: $procs"
        # Signal only a positive PID that is the launcher: MainPID reads 0
        # once the unit's main process is gone, and kill 0 would signal this
        # script's own process group (review cr-3hjwkv). comm is the binary's
        # name cut to 15 bytes (playpen-plant-k...).
        local signalled=no
        case $launcher in
        '' | *[!0-9]* | 0 | 1) fail+=(launcher-not-found) ;;
        *)
            case $(cat "/proc/$launcher/comm" 2>/dev/null) in
            playpen*) kill -KILL "$launcher" && signalled=yes ;;
            *) fail+=(launcher-not-found) ;;
            esac
            ;;
        esac
        # A trial that never delivered SIGKILL tests nothing about a killed
        # run, whatever the later checks find (review cr-3hjwkv).
        if [ $signalled != yes ]; then
            echo "no launcher killed (MainPID '$launcher'); not signalled"
            fail+=(kill-not-delivered)
        fi
        local gone=no
        for _ in $(seq 120); do
            local alive=
            for p in $procs; do [ -d "/proc/$p" ] && alive="$alive $p"; done
            if [ -z "$alive" ] && [ ! -d "$cg" ]; then gone=yes; break; fi
            sleep 0.25
        done
        if [ $gone = yes ]; then
            echo "30 s after SIGKILL: no process of the run, its cgroup gone"
        else
            echo "30 s after SIGKILL: alive:$alive; cgroup $cg exists: $([ -d "$cg" ] && echo yes || echo no)"
            ps -eo pid,ppid,user,stat,args --forest | grep -v ' \[' | tail -30
            fail+=(processes-left)
        fi
        # No process left with the overlay mounted, so nothing holds the
        # upper tmpfs; its 48 MiB of pages must be given back.
        grep -l " $tree " /proc/[0-9]*/mountinfo 2>/dev/null >"$o/mounted-in.txt"
        echo "processes with the workspace mounted: $(wc -l <"$o/mounted-in.txt")"
        [ -s "$o/mounted-in.txt" ] && fail+=(overlay-still-mounted)
        local shmem_after
        for _ in $(seq 40); do
            shmem_after=$(shmem_kib)
            [ $((shmem_during - shmem_after)) -ge 40960 ] && break
            sleep 0.25
        done
        echo "Shmem: ${shmem_during} KiB during, ${shmem_after} KiB after, given back $((shmem_during - shmem_after)) KiB"
        [ $((shmem_during - shmem_after)) -ge 40960 ] || fail+=(tmpfs-memory-not-given-back)
        echo "run directory after the kill: $(ls -A "$run" 2>/dev/null | tr '\n' ' ')"
        [ "$(ls -A "$run" 2>/dev/null | tr '\n' ' ')" = "lock tree " ] || fail+=(run-directory-not-lock-and-tree)
        slot=/run/user/$TUID/playpen/slots/$uid
        if [ "$id" = subordinate ]; then
            echo "slot $uid before cleanup: $(tr '\n' ' ' <"$slot" 2>/dev/null)"
            grep -q '^busy' "$slot" 2>/dev/null || fail+=(slot-not-busy-before-cleanup)
        fi
        as_tester "$o/cleanup1.out" "$o/cleanup1.err" "$cache" "/usr/local/bin/$bin" cleanup
        local rc1=$?
        echo "first cleanup exit=$rc1: $(cat "$o/cleanup1.out" "$o/cleanup1.err" | tr '\n' ' ')"
        [ "$rc1" = 0 ] || fail+=("cleanup-exit-$rc1")
        grep -q 'removed 1 directory(ies) that killed runs left' "$o/cleanup1.out" "$o/cleanup1.err" ||
            fail+=(cleanup-removed-nothing)
        [ -z "$(ls -A "$cache/playpen/runs" 2>/dev/null)" ] || fail+=(left-in-runs)
        if [ "$id" = subordinate ]; then
            echo "slot $uid after cleanup: $(tr '\n' ' ' <"$slot" 2>/dev/null)"
            grep -q "freed 1 ID(s) that killed runs held: $uid" "$o/cleanup1.out" "$o/cleanup1.err" ||
                fail+=(slot-not-freed-by-cleanup)
            grep -q '^free' "$slot" 2>/dev/null || fail+=(slot-not-free-after-cleanup)
        fi
        as_tester "$o/cleanup2.out" "$o/cleanup2.err" "$cache" "/usr/local/bin/$bin" cleanup
        local rc2=$?
        echo "second cleanup exit=$rc2: $(cat "$o/cleanup2.out" "$o/cleanup2.err" | tr '\n' ' ')"
        [ "$rc2" = 0 ] || fail+=("second-cleanup-exit-$rc2")
        grep -q 'nothing left by killed runs' "$o/cleanup2.out" "$o/cleanup2.err" || fail+=(second-cleanup-found-something)
        grep -q 'freed' "$o/cleanup2.out" "$o/cleanup2.err" && fail+=(second-cleanup-freed-an-id)
    fi
    # How the launcher ended, as systemd-run reports it: a launcher that
    # was killed cannot have exited 0.
    wait "$runner"
    local runner_rc=$?
    echo "systemd-run (the killed launcher's unit) exit=$runner_rc"
    [ "$runner_rc" != 0 ] || fail+=(launcher-exited-0)
    if [ ${#fail[@]} = 0 ]; then
        echo "RESULT $bin $fs $id killed PASS"
    else
        echo "RESULT $bin $fs $id killed FAIL ${fail[*]}"
    fi
}

section "the kernel check"
runuser -u tester -- /usr/local/bin/playpen probe overlay-idmap

section "refusals"
refused ext4 ext4 ext4 caller "can share file data (btrfs or xfs)"
refused ext4-sub ext4 ext4 subordinate "can share file data (btrfs or xfs)"
refused across btrfs xfs caller "could not be made (EXDEV"

# Plants named playpen-plant-kill-* break only what a killed run needs, so
# they run only the killed cases.
for bin in playpen $(cd /data && ls playpen-plant-* 2>/dev/null); do
    case $bin in
    playpen-plant-kill-*) ;;
    *)
        for fs in btrfs xfs; do
            for id in subordinate caller; do
                run_case "$bin" "$fs" "$id"
                bound_case "$bin" "$fs" "$id" bytes
                bound_case "$bin" "$fs" "$id" inodes
            done
        done
        ;;
    esac
    case $bin in
    playpen | playpen-plant-kill-*)
        for id in subordinate caller; do
            killed_case "$bin" btrfs "$id"
        done
        ;;
    esac
done

section summary
grep -h '^RESULT' /out/overlay.log
section "kernel messages"
dmesg | grep -i -E 'overlay|btrfs|xfs' | tail -40
section "overlay checks end"
sync
