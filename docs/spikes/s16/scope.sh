#!/usr/bin/env bash
# S16 (bn-3ccv): runs inside the run's transient user scope (Delegate=yes). Usage: scope.sh D RD MODE PLANTS SUB SUBG
# Makes the leaves `sup` (this script), `vmm` (memory.max 768M, no swap, pids.max 128) and `rcv` (the
# supervisor's receivers of guest output, ctl.py and serial.py: memory.max 128M, no swap, pids.max 32), creates the user
# namespace that maps 0 to the operator and 1..65536 onto the subordinate range (newuidmap/newgidmap through
# util-linux unshare) with network, mount and PID namespaces, attaches pasta to it as Playpen does, waits for
# the supervisor stage, then ends pasta and kills and removes the vmm leaf.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=$1; RD=$2; MODE=$3; PLANTS=$4; SUB=$5; SUBG=$6
CG=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
echo "$CG" > "$RD/cgroup.txt"
mkdir "$CG/sup" "$CG/vmm" "$CG/rcv"
echo $$ > "$CG/sup/cgroup.procs"
echo "+memory +pids" > "$CG/cgroup.subtree_control"
echo 768M > "$CG/vmm/memory.max"
echo 0 > "$CG/vmm/memory.swap.max"
echo 128 > "$CG/vmm/pids.max"
echo 128M > "$CG/rcv/memory.max"
echo 0 > "$CG/rcv/memory.swap.max"
echo 32 > "$CG/rcv/pids.max"
unshare --map-users=0:"$(id -u)":1 --map-users=1:"$SUB":65536 --map-groups=0:"$(id -g)":1 --map-groups=1:"$SUBG":65536 \
	--setgroups=allow --net --mount --pid --fork --mount-proc --kill-child -- bash "$HERE/super.sh" "$D" "$RD" "$MODE" "$PLANTS" "$CG/vmm" "$CG/rcv" &
UPID=$!
SPID=
for _ in $(seq 200); do SPID=$(pgrep -P "$UPID") && break; sleep 0.02; done
[ -n "$SPID" ] || { echo "no supervisor stage" >&2; kill "$UPID"; exit 1; }
# Playpen's own pasta options (src/pasta.rs) map nothing from the host's loopback; here the gateway address
# maps to the host's loopback (pasta's default), where the ground-truth listeners are.
pasta --config-net --quiet -t none -u none -T none -U none --pid "$RD/pasta.pid" "$SPID"
echo $? > "$RD/pasta.rc"
wait "$UPID"
echo $? > "$RD/super.rc"
pp=$(cat "$RD/pasta.pid" 2>/dev/null || echo 0)
for _ in $(seq 40); do [ "$pp" -gt 0 ] && [ -d "/proc/$pp" ] || break; sleep 0.05; done
if [ "$pp" -gt 0 ] && [ -d "/proc/$pp" ]; then kill "$pp"; echo "pasta killed" >> "$RD/scope.log"; fi
echo "vmm_leaf_procs_before_kill $(wc -l < "$CG/vmm/cgroup.procs")" >> "$RD/scope.log"
echo 1 > "$CG/vmm/cgroup.kill"
for _ in $(seq 40); do [ -s "$CG/vmm/cgroup.procs" ] || break; sleep 0.05; done
grep -E '^(oom|oom_kill) ' "$CG/vmm/memory.events" >> "$RD/scope.log"
echo "vmm_memory_peak $(cat "$CG/vmm/memory.peak")" >> "$RD/scope.log"
echo "vmm_pids_peak $(cat "$CG/vmm/pids.peak")" >> "$RD/scope.log"
rmdir "$CG/vmm" && echo "vmm_leaf removed" >> "$RD/scope.log"
echo "rcv_leaf_procs_before_kill $(wc -l < "$CG/rcv/cgroup.procs")" >> "$RD/scope.log"
echo 1 > "$CG/rcv/cgroup.kill"
for _ in $(seq 40); do [ -s "$CG/rcv/cgroup.procs" ] || break; sleep 0.05; done
grep -E '^(oom|oom_kill|max) ' "$CG/rcv/memory.events" "$CG/rcv/pids.events" | sed 's|.*/rcv/|rcv |' >> "$RD/scope.log"
echo "rcv_memory_peak $(cat "$CG/rcv/memory.peak")" >> "$RD/scope.log"
echo "rcv_pids_peak $(cat "$CG/rcv/pids.peak")" >> "$RD/scope.log"
rmdir "$CG/rcv" && echo "rcv_leaf removed" >> "$RD/scope.log"
