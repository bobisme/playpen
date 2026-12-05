#!/usr/bin/env bash
# S16 (bn-3ccv): one boot of the microVM under the launcher-built arrangement, rootless. Host side.
# Usage: launch.sh RUN MODE PLANTS     (S16_DIR and S16_CYCLE from cycle.sh; PLANTS is "none" or a comma list)
# MODE is main or expiry. Writes everything to $S16_DIR/runs/RUN. In order: the boot check (no QEMU, more than
# 40 GiB available, no process under the VMM's host UID), image hashes, the ground-truth listeners on the
# host's loopback, then scope.sh in a transient user scope with delegation; after it, the cleanup evidence:
# processes under the VMM's host UID, holders of the run's network namespace, the scope, pasta, the vsock
# directory, host mounts naming the scratch directory, and the image hashes again.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/guard.sh"
s16_guard || exit 2
D=$S16_DIR
RUN=${1:?RUN}; MODE=${2:?MODE}; PLANTS=${3:-none}
[[ $RUN =~ ^[A-Za-z0-9_-]+$ ]] || { echo "bad RUN" >&2; exit 2; }
[[ $MODE =~ ^(main|expiry)$ ]] || { echo "bad MODE" >&2; exit 2; }
[[ $PLANTS =~ ^[a-z,-]+$ ]] || { echo "bad PLANTS" >&2; exit 2; }
RD=$D/runs/$RUN
mkdir -p "$D/runs"
mkdir "$RD"
echo "MODE=$MODE PLANTS=$PLANTS" > "$RD/params"
s16_bootcheck > "$RD/bootcheck.txt" || { cat "$RD/bootcheck.txt"; exit 3; }
SUB=$(awk -F: -v u="$(id -un)" '$1==u{print $2; exit}' /etc/subuid)
SUBG=$(awk -F: -v u="$(id -un)" '$1==u{print $2; exit}' /etc/subgid)
VMM_UID=$((SUB + 65000 - 1))
if pgrep -u "$VMM_UID" -a; then echo "processes already run under $VMM_UID; not booting" >&2; exit 3; fi
echo "VMM_HOST_UID=$VMM_UID SUB=$SUB SUBG=$SUBG" >> "$RD/params"
cp "$D/build/input.ext4" "$RD/input.ext4"
chmod 0644 "$RD/input.ext4"
sha256sum "$D/art/rootfs.squashfs" "$D/art/vmlinux" "$D/build/initrd.cpio" "$D/art/firecracker" "$RD/input.ext4" \
	| sed "s|$D/||" > "$RD/images-before.txt"

# The listeners receive what the guest sends through the gate, so they run bounded: a transient scope of their
# own (memory and tasks) and at most 64 open files.
LENV=()
case ",$PLANTS," in *,tcp-flood-nocap,*) LENV=(S16_PLANT_LISTEN_NOCAP=1) ;; esac
LUNIT=s16-$RUN-listen-$$
systemd-run --user --scope --quiet --unit="$LUNIT" -p MemoryMax=64M -p MemorySwapMax=0 -p TasksMax=8 -- \
	env "${LENV[@]}" prlimit --nofile=64:64 -- python3 -I "$HERE/host/listen.py" "$RD/ports" "$RD/listener.log" 180 \
	"$RD/listener.json" &
LPID=$!
for _ in $(seq 100); do [ -s "$RD/ports" ] && break; sleep 0.05; done
[ -s "$RD/ports" ] || { echo "listener did not start" >&2; kill "$LPID"; exit 1; }

# The host's view of the VMM's identity, once the supervisor stage has taken its snapshot.
(
	for _ in $(seq 600); do [ -e "$RD/snap.done" ] && break; sleep 0.1; done
	ps -o uid=,gid=,pid=,comm= -u "$VMM_UID" > "$RD/host-ps.txt" 2>&1 || true
	ps -o uid=,pid=,comm= -C firecracker >> "$RD/host-ps.txt" 2>&1 || true
) &
WPID=$!

# A host baseline for the guest's block read: the same image read on the host, through its page cache.
python3 -I "$HERE/host/readrate.py" "$D/art/rootfs.squashfs" > "$RD/host-read.txt"
date +%s.%N > "$RD/t_launch"
UNIT=s16-$RUN-$$
echo "$UNIT" > "$RD/unit"
set +e
systemd-run --user --scope --quiet --unit="$UNIT" -p Delegate=yes -- \
	bash "$HERE/scope.sh" "$D" "$RD" "$MODE" "$PLANTS" "$SUB" "$SUBG"
echo $? > "$RD/scope.rc"
set -e
date +%s.%N > "$RD/t_done"
LCG=/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$LPID/cgroup" 2>/dev/null)
{
	echo "listener_unit $LUNIT"
	echo "listener_memory_peak $(cat "$LCG/memory.peak" 2>/dev/null || echo none)"
	echo "listener_pids_peak $(cat "$LCG/pids.peak" 2>/dev/null || echo none)"
	grep -E '^(oom_kill|max) ' "$LCG/memory.events" 2>/dev/null | sed 's/^/listener_memory_event /'
} > "$RD/listener-scope.txt"
kill "$LPID" 2>/dev/null || true
wait "$LPID" || true
kill "$WPID" 2>/dev/null || true
wait "$WPID" 2>/dev/null || true

{
	echo "POST vmm_uid_processes $(pgrep -u "$VMM_UID" -c || true)"
	echo "POST scope $(systemctl --user is-active "$UNIT.scope" || true)"
	cg=$(cat "$RD/cgroup.txt" 2>/dev/null || echo none)
	echo "POST scope_cgroup_dir $([ -d "$cg" ] && echo present || echo absent)"
	pp=$(cat "$RD/pasta.pid" 2>/dev/null || echo 0)
	echo "POST pasta $([ "$pp" -gt 0 ] && [ -d /proc/$pp ] && [ "$(cat /proc/$pp/comm 2>/dev/null)" = pasta ] && echo running || echo gone)"
	ns=$(cat "$RD/netns" 2>/dev/null || echo none)
	holders=0
	for p in /proc/[0-9]*; do
		[ "$(readlink "$p/ns/net" 2>/dev/null)" = "$ns" ] && holders=$((holders + 1))
	done
	echo "POST netns_holders $holders ($ns)"
	echo "POST listener_scope $(systemctl --user is-active "$LUNIT.scope" || true)"
	echo "POST vsock_dir $([ -e "$RD/vsock" ] && echo present || echo absent)"
	echo "POST host_mounts_naming_scratch $(grep -c -F "$D" /proc/self/mountinfo || true)"
} > "$RD/post.txt"
sha256sum "$D/art/rootfs.squashfs" "$D/art/vmlinux" "$D/build/initrd.cpio" "$D/art/firecracker" "$RD/input.ext4" \
	| sed "s|$D/||" > "$RD/images-after.txt"
echo "run $RUN mode=$MODE plants=$PLANTS scope_rc=$(cat "$RD/scope.rc") vmm_rc=$(cat "$RD/vmm.rc" 2>/dev/null || echo none)"
