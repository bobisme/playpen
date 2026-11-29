#!/bin/sh
# usage (from run.sh only): stage2.sh <operator-home> <repo> <out-dir> <layers> <mode> [cargo args]
# Runs as namespace root (the operator's host UID) in private user, mount and PID namespaces, as
# process 1 of the PID namespace. Builds a minimal root on a tmpfs, pivots into it, then starts
# the workload under a subordinate ID with the layers asked for. Nothing here touches a host
# mount: every mount is made in this process's own mount namespace. Throwaway spike code.
set -u
OPHOME=$1; REPO=$2; OUT=$3; LAYERS=$4; MODE=$5; shift 5
has() { case ",$LAYERS," in *",$1,"*) return 0 ;; esac; return 1; }
die() { echo "stage2: FAILED: $*" >&2; exit 70; }
R=/mnt

echo "stage2: uid=$(id -u) pid=$$ uid_map: $(tr -s ' ' < /proc/self/uid_map | tr '\n' ';')"
mount --make-rprivate / || die "make-rprivate"
mount -t tmpfs -o size=8g,mode=755 tmpfs $R || die "tmpfs for the new root"
cd $R || die "cd"
mkdir -p usr etc proc dev tmp open ws home/w opt/cargo/registry opt/cargo/git opt/rustup opt/spike live .old || die "mkdir"
ln -s usr/bin bin && ln -s usr/lib lib && ln -s usr/lib lib64 && ln -s usr/bin sbin || die "symlinks"
chmod 1777 tmp open

robind() { mount --bind "$1" "$2" || die "bind $1"; mount -o remount,bind,ro "$2" || die "read-only remount of $2"; }
robind /usr $R/usr
robind "$OPHOME/.cargo/registry" $R/opt/cargo/registry
robind "$OPHOME/.cargo/git" $R/opt/cargo/git
robind "$OPHOME/.rustup" $R/opt/rustup
robind "$REPO" $R/live

# /etc: only what turned out to be needed. Nothing is copied from the host's /etc.
printf 'root:x:0:0:root:/:/usr/bin/sh\nw:x:1000:1000:workload:/home/w:/usr/bin/sh\n' > etc/passwd
printf 'root:x:0:\nw:x:1000:\n' > etc/group

# /dev: five host device nodes bound in, because a user namespace cannot create device nodes.
mount -t tmpfs -o mode=755,size=1m tmpfs $R/dev || die "tmpfs for /dev"
for n in null zero full random urandom; do
    : > dev/$n; mount --bind /dev/$n $R/dev/$n || die "bind /dev/$n"
done
ln -s /proc/self/fd dev/fd; ln -s /proc/self/fd/0 dev/stdin; ln -s /proc/self/fd/1 dev/stdout; ln -s /proc/self/fd/2 dev/stderr
mkdir dev/shm && mount -t tmpfs -o mode=1777,size=64m tmpfs $R/dev/shm || die "tmpfs for /dev/shm"

# /proc of the new PID namespace, mounted while the host's /proc is still visible.
mount -t proc -o nosuid,nodev,noexec proc $R/proc || die "proc"

# The workspace: a private copy, handed to the workload's ID.
tar -C "$REPO" --exclude=./target --exclude=./.maw -cf - . | tar -C $R/ws -xf - || die "copy of the tree"
chown -R 1000:1000 $R/ws || die "chown of the copy"
chown 1000:1000 $R/home/w $R/opt/cargo || die "chown"
cp "$OUT/probe" "$OUT/filter.bpf" $R/opt/spike/ || die "copy of the probe and filter"

if has net; then ip link set lo up || die "loopback up in the empty network namespace"; fi

pivot_root . .old || die "pivot_root"
cd / || die "cd /"
umount -l /.old || die "detach of the old root"
rmdir /.old
echo "stage2: pivoted. mounts now visible: $(wc -l < /proc/self/mounts); root entries: $(ls / | tr '\n' ' ')"

LL=""
if has landlock; then
    RX=execute,read-file,read-dir
    ALL=execute,write-file,read-file,read-dir,remove-dir,remove-file,make-dir,make-reg,make-sock,make-fifo,make-sym,refer,truncate
    LL="--landlock-access fs
        --landlock-rule path-beneath:$RX:/usr
        --landlock-rule path-beneath:read-file,read-dir:/etc
        --landlock-rule path-beneath:read-file,read-dir:/proc
        --landlock-rule path-beneath:read-file,write-file,read-dir,ioctl-dev:/dev
        --landlock-rule path-beneath:$RX:/opt/rustup
        --landlock-rule path-beneath:$RX:/opt/spike
        --landlock-rule path-beneath:read-file,read-dir:/live
        --landlock-rule path-beneath:$ALL:/opt/cargo
        --landlock-rule path-beneath:$ALL:/home/w
        --landlock-rule path-beneath:$ALL:/tmp
        --landlock-rule path-beneath:$ALL:/ws"
fi
SC=""; has seccomp && SC="--seccomp-filter /opt/spike/filter.bpf"
as_workload() {
    setpriv --reuid 1000 --regid 1000 --clear-groups --bounding-set -all --inh-caps -all --no-new-privs $LL $SC -- \
        env -i HOME=/home/w CARGO_HOME=/opt/cargo RUSTUP_HOME=/opt/rustup PATH=/usr/bin TERM=dumb "$@"
}
cd /ws || die "cd /ws"

case "$MODE" in
probes)
    as_workload /opt/spike/probe all "$OPHOME"; echo "stage2: probe exit: $?"
    echo "--- git in the copy (lines of status output)"; as_workload git status --short | wc -l
    echo "--- git in a read-only bind of the operator's checkout"; as_workload git -C /live status --short | wc -l
    echo "--- the same with safe.directory set for the workload"
    as_workload env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/live git -C /live status --short | wc -l
    ;;
alloc)
    as_workload /opt/spike/probe alloc "$1"; echo "stage2: alloc exit: $? (137 = killed)"
    ;;
hold)
    echo "stage2: workload holding three processes"
    as_workload sh -c 'sleep 300 & sleep 300 & wait'
    ;;
cargo)
    T0=$(date +%s.%N)
    as_workload cargo "$@"; RC=$?
    T1=$(date +%s.%N)
    echo "stage2: cargo exit: $RC  wall: $(echo "$T1 - $T0" | bc) s"
    echo "stage2: left behind: /home/w: $(ls -A /home/w | tr '\n' ' ') | /opt/cargo: $(ls -A /opt/cargo | tr '\n' ' ') | /tmp: $(ls -A /tmp | wc -l) entries | target: $(du -sh /ws/target 2>&1 | cut -f1)"
    ;;
*) die "unknown mode $MODE" ;;
esac
