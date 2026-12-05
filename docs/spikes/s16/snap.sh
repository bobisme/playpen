#!/usr/bin/env bash
# S16 (bn-3ccv): the identity snapshot of the running VMM, taken by the supervisor stage (it holds
# CAP_SYS_PTRACE over the VMM's user namespace) when the guest reports READY. Reads S16_RD.
# What it reads is shaped by the VMM, so each part is bounded: tasks by the vmm leaf's pids.max (128), and the
# listings of descriptors and directories the VMM can add to by `head` (256 entries, 64 KiB in all).
set -u
RD=$S16_RD
P=$(cat "$RD/vmm.pid")
{
	for t in /proc/"$P"/task/*; do
		echo "TASK ${t##*/} $(cat "$t/comm")"
		grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp|Seccomp_filters|NSpid):' "$t/status"
	done
	echo "CGROUP $(cat /proc/"$P"/cgroup)"
	echo "ROOT $(ls -A /proc/"$P"/root/ | tr '\n' ' ')"
	echo "ROOTDEV $(ls -AR /proc/"$P"/root/dev | tr '\n' ' ')"
	echo "ROOTRUN $(ls -A /proc/"$P"/root/run/vsock | head -n 256 | tr '\n' ' ')"
	ls /proc/"$P"/fd | head -n 256 | while read -r f; do echo "FD $f $(readlink "/proc/$P/fd/$f")"; done
	echo "FDCOUNT $(ls /proc/"$P"/fd | wc -l)"
	echo "UIDMAP $(tr -s ' \n' ' ' < /proc/"$P"/uid_map)"
} 2>&1 | head -c 65536 > "$RD/snap.txt"
head -c 65536 /proc/"$P"/mountinfo > "$RD/mountinfo-vmm.txt"
cp /proc/self/mountinfo "$RD/mountinfo-super-ready.txt"
touch "$RD/snap.done"
