#!/bin/bash
# Guest init for the S07 spike (bn-24im). Root disk read-only; /work, /out, /tiny and /eio are ext4
# disks, found by label.
# Kernel command line s07=STEPS (comma list of: paths, overlay, bench).
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t securityfs sec /sys/kernel/security
mount -t bpf bpf /sys/fs/bpf
mount -t tracefs trace /sys/kernel/tracing 2>/dev/null
mount -o rw LABEL=s07work /work
mount -o rw LABEL=s07out /out
mount -o rw LABEL=s07tiny /tiny
mount -o rw LABEL=s07eio /eio
mkdir /dev/shm && mount -t tmpfs shm /dev/shm
ln -s /proc/self/fd /dev/fd
main() {
steps=$(sed -n 's/.*s07=\([^ ]*\).*/\1/p' /proc/cmdline)
echo "=== S07 guest $(date -u +%FT%TZ) steps=$steps"
echo "KERNEL $(uname -r) $(uname -v)"
echo "CMDLINE $(cat /proc/cmdline)"
echo "LSM $(cat /sys/kernel/security/lsm)"
echo "CPUS $(nproc) MEM $(grep MemTotal /proc/meminfo)"
echo "SHA sensor $(sha256sum /bpf/sensor.bpf.o | cut -c1-16) driver $(sha256sum /usr/bin/driver | cut -c1-16) loader $(sha256sum /usr/bin/loader | cut -c1-16)"
driver lo-up && echo "lo up"
driver recv-tcp >/dev/null 2>&1 & driver recv-udp >/dev/null 2>&1 & driver recv-udp 7003 >/dev/null 2>&1 &
sleep 0.3
driver setup
mount -t cgroup2 cg /sys/fs/cgroup && mkdir /sys/fs/cgroup/s07 && echo "cgroup s07 id=$(stat -c %i /sys/fs/cgroup/s07)"
echo "ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope)"
echo "mounts: $(grep -E ' /(work|out|tiny|eio) ' /proc/mounts | cut -d' ' -f1,2 | tr '\n' ' ')"
# cooperative existing processes, not enrolled, uid 1000: t1 lets any process trace it, t2 does not
driver target t1 open > /dev/null 2>&1 &
driver target t2 closed > /dev/null 2>&1 &
# overlays for mapped stores: upper on tmpfs (/merged1) and upper on ext4 (/merged2)
insmod /bpf/overlay.ko && echo "overlay module loaded"
mkdir -p /work/ovl1/lower /tmp/ovl1/upper /tmp/ovl1/work /work/ovl2/lower /work/ovl2/upper /work/ovl2/work
mount -t overlay ovl1 -o lowerdir=/work/ovl1/lower,upperdir=/tmp/ovl1/upper,workdir=/tmp/ovl1/work /merged1
mount -t overlay ovl2 -o lowerdir=/work/ovl2/lower,upperdir=/work/ovl2/upper,workdir=/work/ovl2/work /merged2
sleep 0.5
echo "targets: $(cat /tmp/t1.info) | $(cat /tmp/t2.info)"
IFS=, read -ra S <<< "$steps"
for s in "${S[@]}"; do
	case $s in
	paths)
		echo "=== paths"
		(echo $BASHPID > /sys/fs/cgroup/s07/cgroup.procs && exec loader paths /usr/bin/driver $(driver list)) > /out/paths.txt 2>&1
		echo "paths exit=$? lines=$(wc -l < /out/paths.txt)"
		cp /tmp/t1.log /out/target-t1.log; cp /tmp/t2.log /out/target-t2.log
		echo "overlay uppers: m on tmpfs upper $(stat -c '%s' /tmp/ovl1/upper/m), on ext4 upper $(stat -c '%s' /work/ovl2/upper/m)"
		grep -E '^(RESULT|ATTACH|STATS)' /out/paths.txt | grep -v '^ATTACHED'
		;;
	overlay)
		echo "=== overlay"
		mkdir -p /work/ovl/lower /tmp/ovl/upper /tmp/ovl/work
		printf 'LOWER-CONTENT' > /work/ovl/lower/f
		sync
		mount -t overlay ovl -o lowerdir=/work/ovl/lower,upperdir=/tmp/ovl/upper,workdir=/tmp/ovl/work /merged
		echo "dev lower=$(stat -c %d /work/ovl/lower/f) merged=$(stat -c %d /merged/f) upper-dir=$(stat -c %d /tmp/ovl/upper)"
		(echo $BASHPID > /sys/fs/cgroup/s07/cgroup.procs && exec loader overlay /usr/bin/driver ovl) > /out/overlay.txt 2>&1
		grep -E '^(RESULT|EV|EXIT|STATS)' /out/overlay.txt
		echo "lower now: $(cat /work/ovl/lower/f)  upper now: $(cat /tmp/ovl/upper/f)"
		echo "dev upper-file=$(stat -c '%d %i' /tmp/ovl/upper/f) lower-file=$(stat -c '%d %i' /work/ovl/lower/f) merged-file=$(stat -c '%d %i' /merged/f)"
		umount /merged
		;;
	bench)
		echo "=== bench"
		printf '#!/bin/bash\nrm -rf /tmp/bo\nexec make -s -C /build -j4 O=/tmp/bo\n' > /tmp/buildonce
		:
		bash /tmp/buildonce > /dev/null && echo "build warm-up ok: $(/tmp/bo/prog)"
		/usr/bin/sysloop 20000 && echo "sysloop warm-up ok"
		# three program sets: all, all but the raw sys_exit tracepoint, and the set recommended in plan 14.12
		REC=t_sys_exit,x_io_write,x_gpw,t_dirty_folio,x_page_mkwrite,x_filemap_fault,x_shmem_fault,x_do_page_mkwrite,t_iou_submit,x_do_sendfile,bprm_committed,x_mem_rw,x_ptrace_access_vm,x_pokedata,x_ptrace_request,x_vfs_fsync,x_iomap_dio_complete
		for set in all nosysexit recommended; do
			case $set in all) skip= ;; nosysexit) skip=t_sys_exit ;; recommended) skip=$REC ;; esac
			S07_SKIP=$skip loader bench 15 /usr/bin/sysloop 200000 > /out/bench-sysloop-$set.txt 2>&1
			S07_SKIP=$skip loader bench 10 /usr/bin/bash /tmp/buildonce > /out/bench-build-$set.txt 2>&1
			S07_SKIP=$skip loader bench-enrolled 10 /usr/bin/sysloop 50000 > /out/bench-sysloop-enrolled-$set.txt 2>&1
			S07_SKIP=$skip loader bench-enrolled 10 /usr/bin/bash /tmp/buildonce > /out/bench-build-enrolled-$set.txt 2>&1
		done
		for f in /out/bench-*.txt; do echo "$f: $(grep -c BENCH $f) samples; $(grep STATS $f)"; grep -v BENCH $f | grep -v STATS | head -5; done
		;;
	esac
done
echo "=== done $(date -u +%FT%TZ)"
}
main 2>&1 | tee -a /out/log.txt
sync
umount /merged1 /merged2
umount /out /work /tiny /eio
echo o > /proc/sysrq-trigger
sleep 5
