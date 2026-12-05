#!/usr/bin/env bash
# S16 (bn-3ccv): the supervisor stage, root of the run's user namespace (the operator on the host), PID 1 of
# its PID namespace, owner of its network namespace. Usage: super.sh D RD MODE PLANTS VMMCG RCVCG
# Owns the TAP (persistent, attachable by the VMM's ID only) and the gate (Playpen's grant model compiled for
# the forward hook), runs the jail probes, the control receiver and the VMM, and after the VMM exits reads the
# counters back and removes what the VMM's ID owns. The VMM never gets any of this stage's authority.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=$1; RD=$2; MODE=$3; PLANTS=$4; VMMCG=$5; RCVCG=$6
B=$D/build
VID=65000
has() { case ",$PLANTS," in *",$1,"*) return 0 ;; esac; return 1; }
log() { echo "$(date +%s.%N) $*" >> "$RD/super.log"; }
# Runs a receiver of guest output in the rcv leaf (pids.max, memory.max).
inleaf() { echo "$BASHPID" > "$RCVCG/cgroup.procs" || exit 1; exec "$@"; }
readlink /proc/self/ns/net > "$RD/netns"
readlink /proc/self/ns/user > "$RD/userns"
for _ in $(seq 200); do ip -4 route show default | grep -q . && break; sleep 0.02; done
GW=$(ip -4 route show default | awk '{print $3; exit}')
UPLINK=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
[ -n "$GW" ] && [ -n "$UPLINK" ] || { log "no default route from pasta"; exit 1; }
read -r PA PB PS < "$RD/ports"
NONCE=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
ip tuntap add dev tap0 mode tap user $VID group $VID
ip addr add 192.0.2.1/30 dev tap0
ip link set tap0 up
sysctl -q -w net.ipv4.ip_forward=1

ALLOW=("$GW:$PA/tcp" "$GW:$PS/tcp")
has no-approved && ALLOW=("$GW:$PS/tcp")
has refused-allowed && ALLOW+=("$GW:$PB/tcp" "$GW:$PB/udp")
UNTIL=()
[ "$MODE" = expiry ] && UNTIL=(--until "$(date -u -d "@$(($(date +%s) + 5))" +%FT%TZ)")
GPLANT=()
has established-first && GPLANT=(--plant-established-first)
"$B/gate" render tap0 "$UPLINK" "${UNTIL[@]}" "${GPLANT[@]}" "${ALLOW[@]}" > "$RD/ruleset.nft" || { log "gate render failed"; exit 1; }
nft -f "$RD/ruleset.nft" || { log "nft load failed"; exit 1; }
printf 'GW=%s UPLINK=%s PA=%s PB=%s PS=%s NONCE=%s\nALLOW=%s\nUNTIL=%s\n' "$GW" "$UPLINK" "$PA" "$PB" "$PS" "$NONCE" \
	"${ALLOW[*]}" "${UNTIL[*]:-none}" > "$RD/net.txt"

mkdir -m 0700 "$RD/vsock"
chown $VID:$VID "$RD/vsock"
RO=true; INPUT_BIND=$RD/input.ext4:/input.ext4; INPUT_LL=(--ll-ro /input.ext4)
if has writable-input; then
	RO=false; INPUT_BIND=$RD/input.ext4:/input.ext4:rw; INPUT_LL=(--ll-dev /input.ext4)
	chown $VID:$VID "$RD/input.ext4"
fi
INITRD=(--bind "$B/initrd.cpio:/initrd" --ll-ro /initrd)
INITRD_JSON='"initrd_path": "/initrd",'
has no-initrd && { INITRD=(); INITRD_JSON=; }
cat > "$RD/vm.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "/vmlinux", $INITRD_JSON
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet ip=192.0.2.2::192.0.2.1:255.255.255.252::eth0:off S16_MODE=$MODE S16_GW=$GW S16_PA=$PA S16_PB=$PB S16_PS=$PS S16_NONCE=$NONCE S16_STREAM_SECS=8 S16_PLANT=$PLANTS"
  },
  "drives": [
    { "drive_id": "rootfs", "path_on_host": "/rootfs.squashfs", "is_root_device": false, "is_read_only": true },
    { "drive_id": "input", "path_on_host": "/input.ext4", "is_root_device": false, "is_read_only": $RO }
  ],
  "machine-config": { "vcpu_count": 2, "mem_size_mib": 512 },
  "network-interfaces": [ { "iface_id": "eth0", "guest_mac": "06:00:c0:00:02:02", "host_dev_name": "tap0" } ],
  "vsock": { "guest_cid": 3, "uds_path": "/run/vsock/v.sock" }
}
EOF
chmod 0644 "$RD/vm.json"

BASE=(--cgroup "$VMMCG" --uid "$VID" --gid "$VID"
	--bind "$D/art/firecracker:/firecracker" --bind "$D/art/vmlinux:/vmlinux" "${INITRD[@]}"
	--bind "$D/art/rootfs.squashfs:/rootfs.squashfs" --bind "$INPUT_BIND" --bind "$RD/vm.json:/vm.json"
	--dev /dev/kvm:/dev/kvm --dev /dev/net/tun:/dev/net/tun --bind "$RD/vsock:/run/vsock:rw"
	--ll-rx /firecracker --ll-ro /vmlinux --ll-ro /rootfs.squashfs "${INPUT_LL[@]}" --ll-ro /vm.json
	--ll-dev /dev/kvm --ll-dev /dev/net/tun --ll-sock /run/vsock)
JP=()
has as-root && JP+=(--plant-as-root)
has keep-groups && JP+=(--plant-keep-groups)
has no-landlock && JP+=(--plant-no-landlock)
has no-tunfilter && JP+=(--plant-no-tunfilter)
has no-cgroup && JP+=(--plant-no-cgroup)
has no-pidns && JP+=(--plant-no-pidns)
has extra-bind && JP+=(--plant-extra-bind "$D/art:/art")

probe() { "$B/vmmjail" "${BASE[@]}" "${JP[@]}" --bind "$B/jprobe:/jprobe" --ll-rx /jprobe -- /jprobe "$@" 2>&1; }
probe tunpersist tap0 > "$RD/probe-tunpersist.txt"
if ip link show tap0 > /dev/null 2>&1; then echo "HOST tap0 present after the probe" >> "$RD/probe-tunpersist.txt"
else echo "HOST tap0 absent after the probe" >> "$RD/probe-tunpersist.txt"; fi
probe mkreg /run/vsock > "$RD/probe-mkreg.txt"
probe id > "$RD/probe-id.txt"
probe lsroot > "$RD/probe-lsroot.txt"
probe kvm > "$RD/probe-kvm.txt"
log "probes done"

if ! ip link show tap0 > /dev/null 2>&1; then
	log "tap0 is gone; not booting"
	echo "none" > "$RD/vmm.rc"
else
	export S16_RD=$RD
	has corrupt-export && export S16_PLANT_CORRUPT=1
	has vsock-flood-nocap && export S16_PLANT_NOCAP=1
	has serial-noline-unbounded && export S16_PLANT_SERIAL_LINES=1
	(inleaf python3 -I "$HERE/host/ctl.py" "$MODE" "$RD/vsock" "$RD" $VID $((96 << 20)) "$HERE/snap.sh") &
	CTL=$!
	for _ in $(seq 100); do grep -q 'ctl listening' "$RD/events.log" 2>/dev/null && break; sleep 0.02; done
	FC=(--no-api --config-file /vm.json --level Warning)
	has no-seccomp && FC+=(--no-seccomp)
	log "starting the VMM"
	# The VMM has SIGKILL as its parent-death signal, so the limit ends it with its jail's parent.
	timeout -s KILL 120 "$B/vmmjail" "${BASE[@]}" "${JP[@]}" --tfile "$RD/t_exec" --pidfile "$RD/vmm.pid" -- /firecracker "${FC[@]}" \
		< /dev/null 2>&1 | (inleaf python3 -I "$HERE/host/serial.py" "$RD/serial.log" "$RD/serial.json")
	echo "${PIPESTATUS[0]}" > "$RD/vmm.rc"
	date +%s.%N > "$RD/t_vmm_exit"
	log "VMM exited $(cat "$RD/vmm.rc")"
	sleep 0.3
	kill "$CTL" 2>/dev/null
	wait "$CTL" 2>/dev/null
fi
if has mount-export && [ -e "$RD/exports/1.bin" ]; then
	touch "$RD/mnt-target"
	mount --bind "$RD/exports/1.bin" "$RD/mnt-target" && log "plant: export bound at $RD/mnt-target"
fi
cat /proc/self/mountinfo > "$RD/mountinfo-super-end.txt"
has mount-export && umount "$RD/mnt-target" 2>/dev/null
nft -j list table inet playpen > "$RD/nft.json"
nft list table inet playpen > "$RD/nft-loaded.txt"
"$B/gate" readback "$RD/nft.json" tap0 "${UNTIL[@]}" "${ALLOW[@]}" > "$RD/readback.txt"
echo "rc $?" >> "$RD/readback.txt"
cat "$VMMCG/cgroup.procs" > "$RD/vmm-leaf-procs-end.txt"
has keep-vsockdir || rm -r "$RD/vsock"
log "supervisor done"
exit 0
