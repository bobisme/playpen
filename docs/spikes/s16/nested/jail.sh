#!/bin/bash
# S16 (bn-3ccv) nested guest: inside the candidate's user namespace. Usage: jail.sh DIR KIND
# Runs jprobe (identity, /dev/kvm) and then Firecracker in vmmjail's jail, with the same binds and Landlock rules
# as the host half less the network, vsock and drives. Reports whether the microVM reached its init.
W=$1; K=$2; L=${3:-$2}
B=/opt/s16
COMMON=(--stage /mnt --bind "$B/firecracker:/firecracker" --bind "$B/vmlinux:/vmlinux" --bind "$B/initrd.cpio:/initrd"
	--bind "$W/vm.json:/vm.json" --dev /dev/kvm:/dev/kvm
	--ll-rx /firecracker --ll-ro /vmlinux --ll-ro /initrd --ll-ro /vm.json --ll-dev /dev/kvm)
case $K in
caller) ID=(--uid 0 --gid 0 --keep-groups) ;;
*) ID=(--uid 65000 --gid 65000) ;;
esac
echo "S16N $L launcher in namespace: $(id) uid_map: $(tr -s ' \n' ' ' < /proc/self/uid_map)"
KVMPROBE=(kvm)
if [ "$K" = fd ]; then
	if exec 3<> /dev/kvm; then echo "S16N fd launcher opened /dev/kvm as fd 3"; else echo "S16N fd launcher could not open /dev/kvm"; fi
	KVMPROBE=(kvmfd 3)
fi
"$B/vmmjail" "${COMMON[@]}" "${ID[@]}" --bind "$B/jprobe:/jprobe" --ll-rx /jprobe -- /jprobe id 2>&1 | sed "s/^/S16N $L /"
"$B/vmmjail" "${COMMON[@]}" "${ID[@]}" --bind "$B/jprobe:/jprobe" --ll-rx /jprobe -- /jprobe "${KVMPROBE[@]}" 2>&1 \
	| sed "s/^/S16N $L /"
t0=$(date +%s%N)
timeout -s KILL 60 "$B/vmmjail" "${COMMON[@]}" "${ID[@]}" -- /firecracker --no-api --config-file /vm.json --level Warning \
	< /dev/null > "$W/serial.txt" 2>&1 &
P=$!
sleep 0.3
echo "S16N $L VMM as the namespace sees it (UID PID COMM): $(ps -o uid=,pid=,comm= -C firecracker | tr -s ' \n' ' ')"
wait $P
rc=$?
t1=$(date +%s%N)
if grep -q 'S16 INIT' "$W/serial.txt"; then
	echo "S16N $L boot: reached guest init ($(grep -m1 'S16 INIT' "$W/serial.txt")), VMM exit $rc, $(((t1 - t0) / 1000000)) ms"
else
	echo "S16N $L boot: FAILED, VMM exit $rc; last lines: $(grep -v '^$' "$W/serial.txt" | tail -3 | tr '\n' ' ' | cut -c1-400)"
fi
