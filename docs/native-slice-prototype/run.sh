#!/bin/sh
# usage: run.sh <repo> <out-dir> <layers> <mode> [args]
#   layers: comma list of  net landlock seccomp cgroup   ("none" for none of them)
#   mode:   probes | cargo <cargo args> | cmd <command...> | alloc <MiB> | hold
#   CG_MEM, CG_PIDS: limits for the cgroup layer (default 12G, 4096)
#   KILL_AFTER=<s>: with the cgroup layer, SIGKILL the launcher after that many seconds
#   EXTRA_RO="<host path>:<path in the root> ...": further read-only binds (a build script's
#       download cache; a toolchain directory, which must keep its host path)
#   ROOT_SIZE: size of the tmpfs that holds the root, the copy and its build output (default 8g)
#   SPIKE_FILES="<file> ...": files to place in /opt/spike, for cmd to run
#   REGISTRY_AS_IS=1: do not replace registry crates that hold files the workload cannot read
# The exit status is the workload's.
# Question: does the launch sequence proposed for the rootless `native` profile (sandbox-plan.md
# 7.1 to 7.5) carry a real toolchain, and what does each layer refuse? Always on: a user namespace
# mapped 0 -> operator, 1.. -> subordinate IDs (through newuidmap), private mount and PID
# namespaces, a minimal root (stage2.sh), and a workload under a subordinate ID with no
# capabilities. Each layer can be left out, which gives the control for that layer.
# Unprivileged. The cgroup layer needs a systemd user manager. Throwaway spike code.
set -u
REPO=$1; OUT=$2; LAYERS=$3; MODE=$4; shift 4
HERE=$(cd "$(dirname "$0")" && pwd)
ME=$(id -u); MG=$(id -g); NAME=$(id -un)
SUB=$(awk -F: -v u="$NAME" '$1==u{print $2; exit}' /etc/subuid)
CNT=$(awk -F: -v u="$NAME" '$1==u{print $3; exit}' /etc/subuid)
GSUB=$(awk -F: -v u="$NAME" '$1==u{print $2; exit}' /etc/subgid)
GCNT=$(awk -F: -v u="$NAME" '$1==u{print $3; exit}' /etc/subgid)
has() { case ",$LAYERS," in *",$1,"*) return 0 ;; esac; return 1; }

mkdir -p "$OUT" || exit 2
cc -O2 -Wall -o "$OUT/probe" "$HERE/probe.c" -pthread || exit 2
cc -O2 -Wall -o "$OUT/mkfilter" "$HERE/mkfilter.c" || exit 2
"$OUT/mkfilter" "$OUT/filter.bpf" || exit 2
echo "run: kernel $(uname -r), layers: $LAYERS, mode: $MODE $*"

NETFLAG=""; has net && NETFLAG="--net"
set -- unshare --user --mount --pid --fork --kill-child $NETFLAG \
    --map-users=0:$ME:1 --map-users=1:$SUB:$CNT --map-groups=0:$MG:1 --map-groups=1:$GSUB:$GCNT \
    --setuid 0 --setgid 0 sh "$HERE/stage2.sh" "$HOME" "$REPO" "$OUT" "$LAYERS" "$MODE" "$@"

if ! has cgroup; then "$@"; exit $?; fi

# A scope of our own from the user manager, for this running process, without re-executing.
UNIT="playpen-spike-$$.scope"
echo "run: cgroup before: $(cut -d: -f3- /proc/self/cgroup)"
busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager \
    StartTransientUnit 'ssa(sv)a(sa(sv))' "$UNIT" fail 2 PIDs au 1 $$ Delegate b true 0 \
    || { echo "run: FAILED: the user manager gave no scope" >&2; exit 3; }
i=0
while ! grep -q -F "$UNIT" /proc/self/cgroup; do
    i=$((i + 1)); [ $i -gt 100 ] && { echo "run: FAILED: not moved into $UNIT" >&2; exit 3; }
    sleep 0.05
done
CG=/sys/fs/cgroup$(cut -d: -f3- /proc/self/cgroup)
echo "run: cgroup after $i waits of 50 ms: ${CG#/sys/fs/cgroup}"
echo "run: delegated controllers: $(cat "$CG/cgroup.controllers"); owner of the group: $(stat -c %U "$CG")"
mkdir "$CG/sup" "$CG/run" || exit 3
echo $$ > "$CG/sup/cgroup.procs" || exit 3
echo "+memory +pids" > "$CG/cgroup.subtree_control" || { echo "run: FAILED: cannot enable controllers" >&2; exit 3; }
echo "${CG_MEM:-12G}" > "$CG/run/memory.max" || exit 3
if [ -e "$CG/run/memory.swap.max" ]; then echo 0 > "$CG/run/memory.swap.max" || exit 3; fi
echo "${CG_PIDS:-4096}" > "$CG/run/pids.max" || exit 3

# The whole run starts inside the limited group; this shell stays in the supervisor's group.
sh -c 'echo $$ > "$1/run/cgroup.procs" || exit 3; shift; exec "$@"' sh "$CG" "$@" &
CHILD=$!
if [ -n "${KILL_AFTER:-}" ]; then
    ( sleep "$KILL_AFTER"
      echo "run: tasks in the run's group before the kill: $(wc -l < "$CG/run/cgroup.procs"); SIGKILL to the launcher, pid $CHILD"
      kill -9 $CHILD ) &
fi
MAXSHM=0
while kill -0 $CHILD 2> /dev/null; do
    s=$(awk '$1=="shmem"{print $2}' "$CG/run/memory.stat")
    [ "${s:-0}" -gt "$MAXSHM" ] && MAXSHM=$s
    sleep 0.5
done
wait $CHILD; RC=$?
echo "run: exit $RC"
echo "run: memory.peak $(cat "$CG/run/memory.peak") bytes of memory.max $(cat "$CG/run/memory.max"); largest tmpfs share sampled: $MAXSHM bytes"
echo "run: memory.events: $(tr '\n' ' ' < "$CG/run/memory.events")"
echo "run: pids.peak $(cat "$CG/run/pids.peak") of pids.max $(cat "$CG/run/pids.max"); pids.events: $(tr '\n' ' ' < "$CG/run/pids.events")"
j=0
while grep -q "populated 1" "$CG/run/cgroup.events" && [ $j -lt 200 ]; do j=$((j + 1)); sleep 0.01; done
echo "run: cgroup.events $j waits of 10 ms after the launcher ended: $(tr '\n' ' ' < "$CG/run/cgroup.events")"
echo 1 > "$CG/run/cgroup.kill" || echo "run: cgroup.kill refused" >&2
rmdir "$CG/run" && echo "run: the run's group is empty and removed"
exit $RC
