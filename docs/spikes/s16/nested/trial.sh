#!/bin/bash
# S16 (bn-3ccv) nested guest: one candidate, run as the operator. Usage: trial.sh CANDIDATE
# sub, sub-acl, sub-0666, fd: the user namespace of the host half (0 -> op, 1.. -> op's subordinate range,
# through newuidmap); caller: a namespace that maps op alone, to root (setgroups denied, groups kept).
C=$1
W=$(mktemp -d /tmp/s16-XXXXXX)
chmod 0755 "$W"
cat > "$W/vm.json" << EOF
{
  "boot-source": { "kernel_image_path": "/vmlinux", "initrd_path": "/initrd",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet S16_MODE=boot" },
  "drives": [],
  "machine-config": { "vcpu_count": 1, "mem_size_mib": 128 }
}
EOF
chmod 0644 "$W/vm.json"
echo "S16N $C operator: $(id)"
case $C in
caller) unshare --map-root-user --mount --pid --fork --mount-proc -- bash /opt/s16/jail.sh "$W" caller ;;
fd) unshare --map-users=0:1000:1 --map-users=1:100000:65536 --map-groups=0:1000:1 --map-groups=1:100000:65536 \
	--setgroups=allow --mount --pid --fork --mount-proc -- bash /opt/s16/jail.sh "$W" fd ;;
*) unshare --map-users=0:1000:1 --map-users=1:100000:65536 --map-groups=0:1000:1 --map-groups=1:100000:65536 \
	--setgroups=allow --mount --pid --fork --mount-proc -- bash /opt/s16/jail.sh "$W" sub "$C" ;;
esac
echo "S16N $C unshare exit $?"
