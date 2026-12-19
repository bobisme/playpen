#!/usr/bin/env bash
# cargo's runner for guest_ test targets (bn-2yrb); run.sh sets it, see there.
# Usage: runner.sh TEST-BINARY [LIBTEST-ARGS...]
#
# One guest per test binary. In a new run directory under the scratch base: stage a read-only root
# disk with init.sh as /init, the binary (and target/PROFILE/playpen) at their host paths and their
# shared-library closure; a results disk; a 4 MiB disk (/tiny, for ENOSPC); and a 16 MiB disk (/eio)
# without a jbd2 journal, whose target.bin has its block 2 on a sector QEMU's blkdebug fails with EIO on
# every write, as does the start of one inode-table block (/etc/guest/eio-meta-inode). Boot the
# host's kernel image: KVM, no network device, no host share, lsm=capability,landlock,lockdown,yama,bpf
# (apparmor before bpf with PLAYPEN_GUEST_APPARMOR=1; the list PLAYPEN_GUEST_LSM names instead). Read
# the results disk back with debugfs, print the test binary's output, and exit with verify.sh's
# decision, failed as well by the target's host-side check (tests/guest/host/TARGET.sh) when it has one.
# The running kernel's overlay module is staged at /etc/guest/overlay.ko when the host has it. A target
# with a staging script of its own, tests/guest/stage/TARGET.sh, has it sourced here before the root disk
# is made, with put, copy, die, $R (the root), $D and $kernel; no other target is changed by it.
# A staging script may also set guest_root_rw=1, for a root disk the guest can write, 2 GiB larger (tests that
# boot systemd and install into /etc and /usr/local, tests/guest/stage/systemd.sh), and guest_boots=N
# (1 to 9): when the guest prints the line "=== playpen-guest reboot TOKEN" on its console and resets
# itself, the runner keeps that boot's serial log (serial.bootK.log), checks that QEMU exited 0, waits
# as before each boot, and boots the same disks again, at most N boots in all. init.sh then copies
# the previous boot's test output to the results disk as test.bootK.log, which is printed before the
# last boot's output.
#
# Before each boot: wait (PLAYPEN_GUEST_WAIT seconds, default 900) until fewer qemu processes run than
# PLAYPEN_GUEST_MAX (1 to 99, default 1: none) and `free -g` shows more than 40 GiB available plus 8 GiB
# for each qemu running (each guest is -m 8G), then boot, or refuse with exit 1 (bn-w666). Runners
# sharing a scratch base also take turns on a lock, for the whole run, so two guests at once need two
# scratch bases. The count and the boot hold one lock for every runner on the host, of every user,
# whatever its scratch base or environment: an flock on /dev/kvm, until QEMU has written its pidfile, so
# two runners never both count the same free place.
#
# Without /dev/kvm, the kernel image or a tool, the run fails, naming what is missing. Only with
# PLAYPEN_GUEST_ALLOW_SKIP=1 does the binary run on the host instead, with the arguments given, so its
# tests are reported as ignored after a "guest: SKIP" line on stderr.
#
# The scratch base and every directory above it must be writable by no one but the caller, except a
# root-owned directory with the sticky bit (/var/tmp, /tmp); the base itself must be the caller's. Files
# are staged only to destinations that do not exist yet, under directories the runner made.
#
# A run's images go at its exit: the staging trees always, and root.img when the guest's root was
# read-only (DIR/root.ro), since it then holds only copies of host files; the disks the guest wrote,
# out.img, tiny.img, eio.img and a writable root.img, only when the run passed (verify.sh and the host
# check, after which DIR/passed is written) or no guest booted on them. Otherwise they are kept
# (out.kept or readback.failed says why): they hold what result/ does not, such as /var/log/playpen and
# what a host check reads, and after a failed read-back the only copy of the results. Logs, serial
# captures, result/ and the mark stay. A run holds an flock on its directory's .run.lock for its whole
# life, children included, and each start clears the images of runs whose lock it can take (killed
# before their exit) by the same rule, reading back the results of a run that booted first; a directory
# from before this lock only when it has result/ and is over a day old. A start also clears the kept
# disks of a run whose lock it can take once they have been kept for over PLAYPEN_GUEST_KEEP_DAYS days
# (default 7; 0 to 99999), counted from out.kept or readback.failed; out.kept, readback.failed, logs,
# result/ and the mark stay. See sweep below for the exact rule.
#
# The serial console is captured up to PLAYPEN_GUEST_SERIAL_MAX bytes (default 8 MiB). Past that, the
# capture stops, QEMU is killed, and the run fails, whatever the guest wrote later.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
say() { printf 'guest: %s\n' "$*" >&2; }
die() {
	say "$1"
	exit "${2:-1}"
}

bin=${1:?usage: runner.sh TEST-BINARY [LIBTEST-ARGS...]}
shift
case $bin in /*) ;; *) die "test binary $bin is not an absolute path" 2 ;; esac
[ -f "$bin" ] && [ -x "$bin" ] || die "test binary $bin is not an executable file" 2
name=$(basename -- "$bin")
[[ $name =~ ^guest_[a-z0-9_]+-[0-9a-f]+$ ]] || die "$name is not a guest_ test target; this runner runs only those (use tests/guest/run.sh)" 2

args=()
for a in "$@"; do
	case $a in
	--ignored | --include-ignored) ;; # the guest runs every selected test, ignored or not
	-q | --quiet | --format | --format=* | --logfile | --logfile=* | --list | -Z* | --nocapture | --no-capture | --show-output)
		die "libtest option $a is not supported: the runner reads libtest's default result lines" 2
		;;
	*$'\n'*) die "an argument holds a newline" 2 ;;
	*) args+=("$a") ;;
	esac
done

# Every test of a guest target is #[ignore]d, so the host never runs one by mistake.
all=$("$bin" --list --format terse) || die "$name --list failed"
ignored=$("$bin" --list --format terse --ignored) || die "$name --list --ignored failed"
[ "$all" = "$ignored" ] || die "every test in $name must be #[ignore]d; these are not: $(comm -23 <(echo "$all" | sort) <(echo "$ignored" | sort) | tr '\n' ' ')" 2

kernel=${PLAYPEN_GUEST_KERNEL:-/boot/vmlinuz-linux}
why=
for t in qemu-system-x86_64 mkfs.ext4 debugfs ldd flock timeout pgrep free; do
	command -v "$t" > /dev/null || why="$t is not installed"
done
[ -r "$kernel" ] || why="kernel image $kernel is not readable"
[ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] || why="/dev/kvm is not readable and writable"
if [ -n "$why" ]; then
	[ "${PLAYPEN_GUEST_ALLOW_SKIP:-}" = 1 ] || die "cannot boot a guest for $name: $why (PLAYPEN_GUEST_ALLOW_SKIP=1 reports its tests as ignored instead)"
	say "SKIP $name: $why; its tests run on the host and are reported as ignored (PLAYPEN_GUEST_ALLOW_SKIP=1)"
	exec "$bin" "${args[@]}"
fi

# The tests the guest must report, one result line each.
expected=$("$bin" --list --format terse --include-ignored "${args[@]}" | sed -n 's/: test$//p') || die "$name --list failed"
[ -n "$expected" ] || die "no test of $name is selected by: ${args[*]}"

# A new run directory under a canonical scratch base outside the repository.
base=${PLAYPEN_GUEST_SCRATCH:-/var/tmp/playpen-guest-$(id -u)}
case $base in /*) ;; *) die "PLAYPEN_GUEST_SCRATCH=$base is not an absolute path" 2 ;; esac
[ "$(realpath -m -- "$base")" = "$base" ] || die "scratch base $base is not canonical" 2
case $(dirname -- "$base") in /) die "scratch base $base is a top-level directory" 2 ;; esac
if [ -n "${HOME:-}" ]; then
	home=$(realpath -e -- "$HOME")
	case $home/ in "$base"/*) die "scratch base $base is or contains \$HOME" 2 ;; esac
	[ "$(dirname -- "$base")" != "$home" ] || die "scratch base $base is at the top level of \$HOME" 2
fi
for r in "$(git -C "$HERE" rev-parse --show-toplevel)" "$(dirname "$(git -C "$HERE" rev-parse --path-format=absolute --git-common-dir)")"; do
	r=$(realpath -e -- "$r")
	case $base/ in "$r"/*) die "scratch base $base is inside the repository $r" 2 ;; esac
	case $r/ in "$base"/*) die "scratch base $base contains the repository $r" 2 ;; esac
done
me=$(id -u)
# safe DIR: refuse DIR unless it is a real directory owned by the caller or root that no one else can
# write, or a root-owned directory with the sticky bit, in which no one else can rename the caller's
# entries.
safe() {
	local st owner mode
	[ ! -L "$1" ] && [ -d "$1" ] || die "scratch base: $1 is not a directory" 2
	st=$(stat -c '%u %a' -- "$1") || die "scratch base: cannot stat $1" 2
	owner=${st% *} mode=$((8#${st#* }))
	[ "$owner" = "$me" ] || [ "$owner" = 0 ] || die "scratch base: $1 is owned by UID $owner" 2
	[ $((mode & 8#022)) -eq 0 ] || { [ "$owner" = 0 ] && [ $((mode & 8#1000)) -ne 0 ]; } ||
		die "scratch base: $1 (mode ${st#* }, UID $owner) can be written by others" 2
}
parent=$(dirname -- "$base")
mkdir -p -- "$parent"
a=$parent
while :; do
	safe "$a"
	[ "$a" != / ] || break
	a=$(dirname -- "$a")
done
[ -e "$base" ] || [ -L "$base" ] || mkdir -m 700 -- "$base"
safe "$base"
[ "$(stat -c %u -- "$base")" = "$me" ] || die "scratch base $base is not a directory of mine" 2
[ "$(realpath -e -- "$base")" = "$base" ] || die "scratch base $base is not canonical" 2
# The boot admission lock: an flock on /dev/kvm itself. Every runner of every user on this host opens
# it (it must be readable and writable to boot at all), whatever the runner's scratch base or
# environment, and no user can make, replace or remove it: it is root's, in root's /dev. A user who can
# use KVM can hold it, and so delay boots until they refuse, as they could by running a qemu.
admit=/dev/kvm
ast=$(stat -c '%u %a' -- /dev) || die "boot admission: cannot stat /dev" 2
[ "${ast% *}" = 0 ] && [ $((8#${ast#* } & 8#022)) -eq 0 ] ||
	die "boot admission: /dev (mode ${ast#* }, UID ${ast% *}) is not root's alone" 2
[ ! -L "$admit" ] && [ -c "$admit" ] && [ "$(stat -c %u -- "$admit")" = 0 ] ||
	die "boot admission: $admit is not root's character device" 2

MARK=.playpen-guest-run
MARK_LINE='tests/guest run directory; images here are deleted at exit'
# Each run holds an exclusive flock on its directory's .run.lock from before it writes the mark until
# its last process exits: QEMU and every other child inherit the descriptor. A lock another start can
# take proves that no process of that run is left, whatever happened to its PIDs.
LOCK=.run.lock

# read_results DIR: copy the results disk's test logs, status and end record into DIR/result/ with
# debugfs (no mount), then write DIR/readback.done. debugfs exits 0 even when it cannot open the image,
# so the read counts only when the listing shows the root directory and each file copied has the size
# the listing gives. Each file is read to FILE.part and replaces FILE only once its size is right, so a
# failed read never truncates a copy an earlier read-back made. Returns 1 otherwise, with the reason on
# stdout; out.img is left as it is.
read_results() {
	local d=$1 list f size got
	{ [ -d "$d/result" ] && [ ! -L "$d/result" ]; } || mkdir -- "$d/result" || { echo "cannot make $d/result"; return 1; }
	list=$(debugfs -R 'ls -p /' "$d/out.img" 2>> "$d/debugfs-ls.err") || { echo "debugfs ls of $d/out.img failed; see $d/debugfs-ls.err"; return 1; }
	awk -F/ '$2 == 2 && $6 == "." {found = 1} END {exit !found}' <<< "$list" ||
		{ echo "debugfs could not list the results disk $d/out.img; see $d/debugfs-ls.err"; return 1; }
	for f in test.boot1.log test.boot2.log test.boot3.log test.log status end; do
		size=$(awk -F/ -v f="$f" '$6 == f {print $7; exit}' <<< "$list")
		[ -n "$size" ] || continue
		debugfs -R "cat /$f" "$d/out.img" > "$d/result/$f.part" 2>> "$d/debugfs-cat.err" || { echo "debugfs cat /$f failed; see $d/debugfs-cat.err"; return 1; }
		got=$(stat -c %s -- "$d/result/$f.part") || { echo "cannot stat $d/result/$f.part"; return 1; }
		[ "$got" = "$size" ] || { echo "debugfs cat /$f gave $got bytes, not $size; see $d/debugfs-cat.err"; return 1; }
		mv -f -- "$d/result/$f.part" "$d/result/$f" || { echo "cannot move $d/result/$f.part into place"; return 1; }
	done
	: > "$d/readback.done"
}

# clear_images DIR: delete what the runner built in DIR for one guest. The staging trees root/ and
# eiotree/ always go, and root.img when no guest booted on it (neither boot.started nor serial.log
# exists) or its guest's root was read-only (DIR/root.ro, which a runner from before bn-1o5f never
# wrote). The disks the guest wrote (out.img, tiny.img, eio.img and a writable root.img, which holds
# what a systemd guest wrote under /etc and /var) go only when the run passed (DIR/passed, written after
# verify.sh and the host check) or no guest booted on them. Otherwise they stay for good, with
# DIR/out.kept saying why: no check gave a verdict, and they hold what result/ lacks, such as
# /var/log/playpen and what a host check reads. The results are read back into DIR/result/ first if no
# read-back finished; after a failed read-back (DIR/readback.failed) out.img holds their only copy.
# With a second argument, expired (which only sweep passes, for a run proved gone whose disks were kept
# over PLAYPEN_GUEST_KEEP_DAYS days), disks kept earlier go too; out.kept and readback.failed stay.
# Never logs, serial captures, result/, the mark or the lock. Prints a line for kept disks (starting
# "kept", expired ones it could not remove among them) and for expired disks it clears (starting
# "cleared").
clear_images() {
	local d=$1 expired=${2:-} f why booted=1
	for f in root eiotree; do
		[ -L "$d/$f" ] || [ ! -d "$d/$f" ] || rm -r -- "${d:?}/$f"
	done
	[ -e "$d/boot.started" ] || [ -e "$d/serial.log" ] || booted=
	if [ -z "$booted" ] || [ -f "$d/root.ro" ]; then
		rm -f -- "$d/root.img"
	fi
	[ -e "$d/out.img" ] || [ -e "$d/tiny.img" ] || [ -e "$d/eio.img" ] || [ -e "$d/root.img" ] || return 0
	if [ -f "$d/readback.failed" ] || [ -f "$d/out.kept" ]; then
		if [ "$expired" != expired ]; then
			echo "kept the disk images in $d: kept earlier"
		elif rm -f -- "$d/out.img" "$d/tiny.img" "$d/eio.img" "$d/root.img"; then
			echo "cleared the disk images in $d: kept over $keep_days days"
		else
			echo "kept the disk images in $d: kept over $keep_days days, but they could not all be removed"
		fi
	elif [ -f "$d/passed" ] || [ -z "$booted" ]; then
		rm -f -- "$d/out.img" "$d/tiny.img" "$d/eio.img" "$d/root.img"
	elif [ ! -f "$d/readback.done" ] && ! why=$(read_results "$d"); then
		: > "$d/readback.failed"
		echo "kept the disk images in $d: $why"
	else
		echo "the run ended before its checks gave a verdict" > "$d/out.kept"
		echo "kept the disk images in $d: the run ended before its checks gave a verdict"
	fi
}

# kept_over DIR: DIR's disks were kept over keep_days days ago: out.kept or readback.failed is there, and
# each of them that is there is a regular file (not a symlink) last changed over keep_days days before
# this start (now). Its age is that of the decision to keep the disks, not of the run: a run killed
# between its boot and its read-back is kept only by the start that reads it back.
kept_over() {
	local f mt n=0
	for f in out.kept readback.failed; do
		[ -e "$1/$f" ] || [ -L "$1/$f" ] || continue
		[ -f "$1/$f" ] && [ ! -L "$1/$f" ] || return 1
		mt=$(stat -c %Y -- "$1/$f") || return 1
		case $mt in "" | *[!0-9]*) return 1 ;; esac
		[ $((now - mt)) -gt "$keep_s" ] || return 1
		n=$((n + 1))
	done
	[ "$n" -gt 0 ]
}

# Clear the images of runs under the base that have ended, killed before their own cleanup ran. A run
# directory is touched only if it is a real directory of the caller's (not a symlink) named run.XXXXXX
# directly under the base, holding a regular-file mark whose first line is the runner's; no process may
# name the directory on its command line; and its run must be proved gone:
#   - with a .run.lock: it is a regular file (not a symlink) and this start takes its flock, which the
#     run and every child of it (QEMU too) held from before the mark was written until they all exited.
#     The flock stays held while the images are cleared, so two starts never clear one directory at once;
#   - without one, the directory was made by a runner from before bn-1o5f: it must hold result/, which
#     that runner made only after its QEMU had exited, and its mark must be over a day old (a runner
#     that far along only reads the results disk and exits). A directory without result/ is never
#     touched, since its runner may still be waiting, for as long as PLAYPEN_GUEST_WAIT says.
# Disks kept earlier (out.kept or readback.failed) go only from a directory with a .run.lock whose flock
# this start holds, as above, and only when kept_over finds them kept over PLAYPEN_GUEST_KEEP_DAYS days:
# never from a live run, whatever its age, nor from a directory without a lock file.
# This runner makes the lock file and takes its flock before it writes the mark, so the directory of a
# live run of this runner never shows the mark without the lock. One start sweeps at a time, holding
# the base's .sweep.lock (a directory without a lock file has nothing else to keep two starts from
# reading it back at once); a start that finds it held skips the sweep. Logs and result/ always stay.
sweep() {
	local d fd sl procs="" mt old n=0 kept=0 cleared=0 line ex now keep_s
	now=$(date +%s)
	keep_s=$((keep_days * 86400))
	exec {sl}>> "$base/.sweep.lock" || return 1
	if ! flock -n "$sl"; then
		exec {sl}>&-
		say "another start is clearing the images of ended runs under $base; not clearing here"
		return 0
	fi
	for d in "$base"/run.??????; do
		# Builtins only, so directories without images cost no process. One whose only images are
		# disks kept earlier has nothing to clear unless it has a lock file and kept_over (one stat)
		# finds them kept long enough; the decision is made again below, under the lock.
		[ -d "$d/root" ] || [ -d "$d/eiotree" ] || { [ -e "$d/root.img" ] && [ -e "$d/root.ro" ]; } ||
			{ { [ -e "$d/out.img" ] || [ -e "$d/tiny.img" ] || [ -e "$d/eio.img" ] || [ -e "$d/root.img" ]; } &&
				{ { [ ! -e "$d/readback.failed" ] && [ ! -e "$d/out.kept" ]; } ||
					{ [ -e "$d/$LOCK" ] && kept_over "$d"; }; }; } || continue
		[ ! -L "$d" ] && [ -d "$d" ] || continue
		[ "$(stat -c %u -- "$d")" = "$me" ] || continue
		[ -f "$d/$MARK" ] && [ ! -L "$d/$MARK" ] && [ "$(head -n 1 -- "$d/$MARK")" = "$MARK_LINE" ] || continue
		[ -n "$procs" ] || procs=$(ps -ww -eo args=) || { exec {sl}>&-; return 1; }
		case $procs in *"$d/"*) continue ;; esac
		fd="" ex=""
		if [ -e "$d/$LOCK" ] || [ -L "$d/$LOCK" ]; then
			[ -f "$d/$LOCK" ] && [ ! -L "$d/$LOCK" ] || continue
			exec {fd}< "$d/$LOCK" || continue
			if ! flock -n "$fd"; then
				exec {fd}<&-
				continue
			fi
			! kept_over "$d" || ex=expired
		else
			[ -d "$d/result" ] && [ ! -L "$d/result" ] || continue
			mt=$(stat -c %Y -- "$d/$MARK") || continue
			case $mt in "" | *[!0-9]*) continue ;; esac
			old=$(($(date +%s) - mt))
			[ "$old" -gt 86400 ] || continue
		fi
		line=$(clear_images "$d" "$ex")
		[ -z "$fd" ] || exec {fd}<&-
		n=$((n + 1))
		[ -z "$line" ] || say "$line"
		case $line in
		kept*) kept=$((kept + 1)) ;;
		cleared*) cleared=$((cleared + 1)) ;;
		esac
	done
	exec {sl}>&-
	[ "$n" = 0 ] || say "cleared the images of $n ended runs under $base ($kept kept out.img, $cleared had kept their disks over $keep_days days)"
}
# Kept disks of ended runs go after this many days (see kept_over).
keep_days=${PLAYPEN_GUEST_KEEP_DAYS:-7}
[[ $keep_days =~ ^(0|[1-9][0-9]{0,4})$ ]] || die "PLAYPEN_GUEST_KEEP_DAYS=$keep_days is not a whole number of days from 0 to 99999" 2
sweep || say "clearing the images of ended runs under $base failed; continuing"

D=$(mktemp -d -- "$base/run.XXXXXX")
[ "$(stat -c '%u %a' -- "$D")" = "$me 700" ] || die "run directory $D is not mine with mode 700"
exec 7> "$D/$LOCK"
flock -n 7 || die "cannot lock the new run directory $D"
token=$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')
printf '%s\n%s\n' "$MARK_LINE" "$token" > "$D/$MARK"
mine() { [ -f "$D/$MARK" ] && [ ! -L "$D/$MARK" ] && [ "$(sed -n 2p "$D/$MARK")" = "$token" ]; }
# At exit: the staging trees go, and root.img when the guest's root was read-only (root.ro). The guest's
# disks, a writable root.img among them, go too when the run passed (verify.sh and the host check), or
# when no guest booted on them (no boot.started). A run that failed after its
# read-back keeps them for good (out.kept); one that died between the boot and the read-back keeps them
# for a later start to read back and keep; after a failed read-back they stay for good. cleanup never
# reads back itself: a QEMU of this run may outlive it (timeout runs QEMU in a process group of its own,
# which a Ctrl-C does not reach), and only the lock proves it gone.
passed=
cleanup() {
	mine || return 0
	[ ! -d "$D/root" ] || rm -r -- "${D:?}/root"
	[ ! -d "$D/eiotree" ] || rm -r -- "$D/eiotree"
	[ ! -f "$D/root.ro" ] || rm -f -- "$D/root.img"
	if [ -n "$passed" ] || [ ! -e "$D/boot.started" ]; then
		rm -f -- "$D/out.img" "$D/tiny.img" "$D/eio.img" "$D/root.img"
	elif [ -e "$D/readback.failed" ]; then
		:
	elif [ -f "$D/readback.done" ]; then
		echo "the run failed" > "$D/out.kept"
		say "kept the disk images in $D: the run failed"
	else
		say "kept the disk images in $D: the run ended before its results were read back; a later start reads them back"
	fi
}
trap cleanup EXIT
printf '%s\n' "$token" > "$D/token"
printf '%s\n' "$expected" > "$D/expected.txt"

# The read-only root.
R=$D/root
mkdir "$R"
mkdir -p "$R"/{usr/bin,usr/lib,proc,sys,dev,tmp,run,out,tiny,eio,root,etc/guest}
# put SRC DST: copy the file SRC (following a symlink in SRC) to DST under the root, which must not
# exist yet, so the copy cannot follow a symlink at the destination.
put() {
	[ ! -e "$2" ] && [ ! -L "$2" ] || die "staging: $2 exists already"
	cp -L -T -- "$1" "$2"
}
ln -s usr/bin "$R/bin"
ln -s usr/bin "$R/sbin"
ln -s usr/lib "$R/lib"
ln -s usr/lib "$R/lib64"
ln -s lib "$R/usr/lib64"
copy() { # copy host files to the same paths in the root, with their shared-library closure
	local f l libs
	for f in "$@"; do
		mkdir -p -- "$R$(dirname -- "$f")"
		put "$f" "$R$f"
		libs=$(ldd -- "$f") || die "ldd $f failed"
		! grep -q 'not found' <<< "$libs" || die "ldd $f: a library is not found"
		for l in $(awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}' <<< "$libs"); do
			[ -e "$R$l" ] || { mkdir -p -- "$R$(dirname -- "$l")"; put "$l" "$R$l"; }
		done
	done
}
copy /usr/bin/bash /usr/bin/mount /usr/bin/umount /usr/bin/cat /usr/bin/sync /usr/bin/env /usr/bin/sleep \
	/usr/bin/mkdir /usr/bin/uname
ln -s bash "$R/usr/bin/sh"
copy "$bin"
# The playpen binary the tests name with env!("CARGO_BIN_EXE_playpen"): TARGET-DIR/PROFILE/playpen.
target=$("${CARGO:-cargo}" metadata --offline --no-deps --format-version 1 ${CARGO_MANIFEST_PATH:+--manifest-path "$CARGO_MANIFEST_PATH"} |
	grep -o '"target_directory":"[^"]*"' | cut -d'"' -f4) || die "cargo metadata failed"
rel=${bin#"$target"/}
if [ -n "$target" ] && [ "$rel" != "$bin" ] && [ -x "$target/${rel%%/*}/playpen" ]; then
	copy "$target/${rel%%/*}/playpen"
fi
put "$HERE/init.sh" "$R/init"
chmod 755 "$R/init"
# The overlay module of the running kernel, decompressed, at /etc/guest/overlay.ko, for tests that mount an
# overlay (guest_effects). The guest has no other module. A guest booted from another kernel image cannot
# load it, and such a test fails naming the module.
ovl=/usr/lib/modules/$(uname -r)/kernel/fs/overlayfs/overlay.ko.zst
if [ -r "$ovl" ] && command -v zstd > /dev/null; then
	zstd -dq -o "$R/etc/guest/overlay.ko" -- "$ovl" || die "cannot decompress $ovl"
fi
# The running kernel's modules.builtin, at its path: the sensor's load reads it to know which packet drivers are
# built into the kernel (bn-1bh9), and fails without it. A guest booted from another kernel image looks for its
# own release's file, and a test that loads the sensor fails naming it.
mb=/usr/lib/modules/$(uname -r)/modules.builtin
if [ -r "$mb" ]; then
	mkdir -p -- "$R/usr/lib/modules/$(uname -r)"
	put "$mb" "$R$mb"
fi
stage=$HERE/stage/${name%-*}.sh
if [ -f "$stage" ]; then
	# shellcheck source=/dev/null
	. "$stage"
fi
printf '%s\n' "$bin" > "$R/etc/guest/bin"
if [ ${#args[@]} -gt 0 ]; then printf '%s\n' "${args[@]}" > "$R/etc/guest/args"; else : > "$R/etc/guest/args"; fi
put "$D/token" "$R/etc/guest/token"
printf 'root:x:0:0:root:/root:/bin/bash\n' > "$R/etc/passwd"
printf 'root:x:0:\n' > "$R/etc/group"

# The eio disk comes before the root disk, so the root can carry the failing inode's number. It has no
# jbd2 journal: with one, a metadata block reaches its home location only at a checkpoint after fsync
# returned, so no fsync could see a metadata EIO; without one, fsync writes the file's inode itself.
# Two sectors fail every write: target.bin's block 2 (data), and the start of the inode-table block
# after the one holding the first free inode (metadata). That block's first inode number goes to
# /etc/guest/eio-meta-inode; at least two free inodes come before it. The empty file spare has an inode
# below that block, for a test that needs a file of its own after the inodes there were taken.
mkdir "$D/eiotree" "$D/eiotree/meta"
head -c 65536 /dev/zero | tr '\0' '\356' > "$D/eiotree/target.bin"
: > "$D/eiotree/spare"
mkfs.ext4 -q -L pgeio -b 4096 -I 256 -O ^has_journal -d "$D/eiotree" "$D/eio.img" 16M
blk=$(debugfs -R 'bmap /target.bin 2' "$D/eio.img" 2> "$D/debugfs-bmap.err")
case $blk in "" | *[!0-9]*) die "debugfs bmap of target.bin gave '$blk'; see $D/debugfs-bmap.err" ;; esac
sector=$((blk * 8))
ffi=$(debugfs -R ffi "$D/eio.img" 2> "$D/debugfs-ffi.err" | sed -n 's/^Free inode found: //p')
case $ffi in "" | *[!0-9]*) die "debugfs ffi gave '$ffi'; see $D/debugfs-ffi.err" ;; esac
mino=$((((ffi - 1) / 16 + 1) * 16 + 1)) # 16 inodes of 256 bytes per 4 KiB block
[ $((mino - ffi)) -ge 3 ] || mino=$((mino + 16))
imap=$(debugfs -R "imap <$mino>" "$D/eio.img" 2> "$D/debugfs-imap.err")
mblk=$(sed -n 's/^.*located at block \([0-9]*\), offset 0x0000$/\1/p' <<< "$imap")
case $mblk in "" | *[!0-9]*) die "inode $mino does not start an inode-table block: '$imap'" ;; esac
msector=$((mblk * 8))
printf '%s\n' "$mino" > "$R/etc/guest/eio-meta-inode"

# A writable root disk has 2 GiB more room, for what the guest installs (copies of the binary).
spare=64
[ "${guest_root_rw:-}" != 1 ] || spare=2112
size=$(($(du -sm -- "$R" | cut -f1) * 5 / 4 + spare))
mkfs.ext4 -q -L pgroot -d "$R" "$D/root.img" "${size}M"
mkfs.ext4 -q -L pgout "$D/out.img" 256M
mkfs.ext4 -q -L pgtiny -b 4096 -O ^has_journal "$D/tiny.img" 4M

lsm=capability,landlock,lockdown,yama,bpf
[ "${PLAYPEN_GUEST_APPARMOR:-}" != 1 ] || lsm=capability,landlock,lockdown,yama,apparmor,bpf
if [ -n "${PLAYPEN_GUEST_LSM:-}" ]; then
	[ -z "${PLAYPEN_GUEST_APPARMOR:-}" ] || die "set PLAYPEN_GUEST_LSM or PLAYPEN_GUEST_APPARMOR, not both" 2
	[[ $PLAYPEN_GUEST_LSM =~ ^[a-z]+(,[a-z]+)*$ ]] || die "PLAYPEN_GUEST_LSM=$PLAYPEN_GUEST_LSM is not a comma-separated list of LSM names" 2
	lsm=$PLAYPEN_GUEST_LSM
fi
eio='{"driver":"raw","node-name":"eio","file":{"driver":"blkdebug","inject-error":[{"event":"write_aio","iotype":"write","errno":5,"sector":'$sector',"immediately":true},{"event":"write_aio","iotype":"write","errno":5,"sector":'$msector',"immediately":true}],"image":{"driver":"file","filename":"'$D/eio.img'"}}}'

# At most PLAYPEN_GUEST_MAX guests at a time on this host (default 1).
wait_s=${PLAYPEN_GUEST_WAIT:-900}
case $wait_s in "" | *[!0-9]*) die "PLAYPEN_GUEST_WAIT=$wait_s is not a number of seconds" 2 ;; esac
max=${PLAYPEN_GUEST_MAX:-1}
[[ $max =~ ^[1-9][0-9]?$ ]] || die "PLAYPEN_GUEST_MAX=$max is not a number of guests from 1 to 99" 2
exec 9>> "$base/.boot.lock"
flock -w "$wait_s" 9 || die "refusing to boot: another runner held $base/.boot.lock for $wait_s s"
deadline=$((SECONDS + wait_s))
need=40     # GiB available with no qemu running, at least this plus one
per_guest=8 # GiB more for each qemu running (-m 8G)
# Waits until fewer than $max qemu run and more than $need GiB plus $per_guest for each are available,
# until the deadline. Returns holding the admission lock on descriptor 8 (when there is one); the boot
# hands it to a watcher that drops it once QEMU has written its pidfile.
wait_for_host() {
	local others busy room rem
	while :; do
		rem=$((deadline - SECONDS))
		[ "$rem" -gt 0 ] || rem=1
		exec 8< "$admit" || die "cannot open the boot admission lock $admit"
		flock -w "$rem" 8 || die "refusing to boot after waiting $wait_s s: another runner held the boot admission lock $admit"
		others=$(pgrep -a qemu || true)
		running=$(grep -c . <<< "$others" || true)
		avail=$(free -g | awk '/^Mem:/{print $7}')
		case $avail in "" | *[!0-9]*) die "cannot read available memory from free -g" ;; esac
		room=$((need + per_guest * running))
		[ "$running" -ge "$max" ] || [ "$avail" -le "$room" ] || break
		exec 8>&-
		busy=
		[ "$running" -lt "$max" ] || busy="$running qemu running, PLAYPEN_GUEST_MAX=$max: $(tr '\n' ' ' <<< "$others")"
		[ "$avail" -gt "$room" ] || busy="${busy:+$busy; }available memory $avail GiB, not over $room ($need + $per_guest for each of $running qemu running)"
		[ "$SECONDS" -lt "$deadline" ] || die "refusing to boot after waiting $wait_s s: $busy"
		say "waiting: $busy"
		sleep 15
	done
}
wait_for_host
tmo=${PLAYPEN_GUEST_TIMEOUT:-1800}
case $tmo in "" | *[!0-9]* | 0*) die "PLAYPEN_GUEST_TIMEOUT=$tmo is not a positive number of seconds" 2 ;; esac
smax=${PLAYPEN_GUEST_SERIAL_MAX:-8388608}
case $smax in "" | *[!0-9]* | 0*) die "PLAYPEN_GUEST_SERIAL_MAX=$smax is not a positive number of bytes" 2 ;; esac
echo "$smax" > "$D/serial.max"
# A staging script may set guest_root_rw=1 (the root disk writable, for a guest that boots systemd and
# installs into its own root) and guest_boots=N (up to N boots on the same disks: a boot whose serial
# console shows the reboot marker with this run's token, which a test prints just before it resets the
# guest, is followed by another; the last boot's results are verified).
root_ro=on root_mode=ro
[ "${guest_root_rw:-}" != 1 ] || root_ro=off root_mode=rw
boots=${guest_boots:-1}
case $boots in [1-9]) ;; *) die "guest_boots=$boots is not 1 to 9" 2 ;; esac
boot=1
# root.ro before boot.started: a start that finds the boot started without it keeps root.img.
[ "$root_mode" = rw ] || : > "$D/root.ro"
: > "$D/boot.started"
while :; do
	others="no other qemu"
	[ "$running" = 0 ] || others="$running other qemu running, PLAYPEN_GUEST_MAX=$max"
	say "booting $name in $D (boot $boot of at most $boots, lsm=$lsm, root $root_mode, $avail GiB available, $others)"
	# This boot's pidfile and status only: a stale pidfile names a process that may not be this
	# boot's QEMU.
	rm -f -- "$D/qemu.pid" "$D/boot.status"
	# The watcher holds the admission lock until QEMU, which then counts in pgrep, has written its
	# pidfile, or the boot ended, for at most 60 s; QEMU itself does not hold it.
	(
		exec 9>&- # not the base's boot lock: a runner killed here must not leave it held 60 s
		for ((i = 0; i < 600; i++)); do
			[ ! -s "$D/qemu.pid" ] && [ ! -e "$D/boot.status" ] || break
			sleep 0.1
		done
	) < /dev/null > /dev/null 2>&1 &
	exec 8>&-
	# QEMU writes the serial console to its stdout. The reader keeps at most smax + 1 bytes; one more
	# than smax means the bound was hit: it then kills QEMU and discards the rest.
	{
		st=0
		timeout "$tmo" qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8G -no-reboot -nodefaults \
		-display none -nic none -serial stdio -pidfile "$D/qemu.pid" \
		-kernel "$kernel" \
		-append "console=ttyS0 root=/dev/vda $root_mode rootfstype=ext4 init=/init lsm=$lsm panic=-1" \
		-drive file="$D/root.img",format=raw,if=none,id=root,readonly=$root_ro -device virtio-blk-pci,drive=root \
		-drive file="$D/out.img",format=raw,if=none,id=out -device virtio-blk-pci,drive=out \
		-drive file="$D/tiny.img",format=raw,if=none,id=tiny -device virtio-blk-pci,drive=tiny \
		-blockdev "$eio" -device virtio-blk-pci,drive=eio \
		2> "$D/qemu.log" < /dev/null || st=$?
		echo "$st" > "$D/boot.status"
	} | {
		head -c "$((smax + 1))" > "$D/serial.log"
		if [ "$(stat -c %s -- "$D/serial.log")" -gt "$smax" ]; then
			say "the guest wrote over $smax bytes to its serial console; stopping it"
			[ ! -s "$D/qemu.pid" ] || kill "$(cat -- "$D/qemu.pid")" || true
		fi
		cat > /dev/null
	} || true
	[ "$boot" -lt "$boots" ] || break
	# Not tr | grep -q: under pipefail, tr killed by SIGPIPE once grep has found the marker and left
	# would fail the pipe, as if the marker were not there (bn-16eg).
	grep -qxF "=== playpen-guest reboot $token" < <(tr -d '\r' < "$D/serial.log") || break
	# The guest reset itself mid-test, as a crash: boot it again on the same disks. Each earlier boot
	# keeps its serial log and QEMU status, and must have ended with status 0.
	cp -- "$D/serial.log" "$D/serial.boot$boot.log"
	cp -- "$D/boot.status" "$D/boot$boot.status"
	[ "$(cat -- "$D/boot$boot.status")" = 0 ] || die "boot $boot ended with QEMU status $(cat -- "$D/boot$boot.status"); see $D/serial.boot$boot.log"
	say "the guest reset itself (boot $boot); booting it again on the same disks"
	boot=$((boot + 1))
	wait_for_host
done
exec 9>&-

# Fetch what reached the results disk (debugfs, no mount). When that fails, out.img holds the only copy
# of the results, and it is kept: readback.failed tells cleanup and every later start to leave it.
why=$(read_results "$D") || { : > "$D/readback.failed"; die "reading the results disk back failed: $why; $D/out.img and the other disks are kept"; }

for b in 1 2 3; do
	[ ! -f "$D/result/test.boot$b.log" ] || { echo "=== the test's output in boot $b, before the guest reset itself"; cat -- "$D/result/test.boot$b.log"; }
done
[ ! -f "$D/result/test.log" ] || cat -- "$D/result/test.log"
v=0
bash "$HERE/verify.sh" "$D" || v=$?
# A target's own host-side check, tests/guest/host/TARGET.sh, when there is one: it reads the results disk
# and the small disk with debugfs, after the guest powered off, before they are deleted.
host=$HERE/host/${name%-*}.sh
if [ -f "$host" ]; then
	bash "$host" "$D" || v=1
fi
if [ "$v" -ne 0 ]; then
	say "the guest run failed; the serial log's last lines ($D/serial.log):"
	tr -d '\r' < "$D/serial.log" | tail -n 30 | tail -c 4096 >&2
	echo >&2
fi
say "run directory $D"
if [ "$v" -eq 0 ]; then
	: > "$D/passed"
	passed=1
fi
exit "$v"
