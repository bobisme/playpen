#!/usr/bin/env bash
# Tests of the guest runner's image handling (bn-1o5f), without a guest. Usage: tests/guest/runner-images.sh
# (tests/runner_images.rs runs it under cargo test).
#
# runner.sh runs here as it is, on a fake test binary, with fakes first on its PATH for
# qemu-system-x86_64 (it writes the test's results into out.img with debugfs -w and prints the end
# marker, with the test's status FAKE_STATUS, default 0; FAKE_QEMU=corrupt then zeroes out.img's superblock, FAKE_QEMU=hold waits for a release file),
# pgrep and free (a free host, whatever else runs on it), ldd (for the fake binary only), cargo and
# debugfs (the real one; FAKE_DEBUGFS=short truncates `cat /test.log`). It still needs /dev/kvm, which
# it only checks, and mkfs.ext4, debugfs, flock and timeout. The scratch base is a new directory under
# /tmp, removed at the end when every check passed.
#
# Checks, each on the run directories' files:
#   1. a passing run leaves no image or staging tree, and keeps its logs, mark and result/;
#   2. a run whose results disk cannot be read back keeps out.img (and readback.failed), and only it;
#      so does a run whose read-back gives a short file, and a run whose test fails (out.kept);
#   3. a run SIGKILLed while its QEMU runs keeps everything while that QEMU (holding the run's lock)
#      lives; once it is gone, the next start reads its results back and clears its images;
#   4. a run in its guest keeps its images through another start;
#   5. a run waiting for the boot lock (no process names its directory; only its lock shows it lives)
#      keeps its images through another start;
#   6. a start leaves alone: a symlink to a run directory elsewhere, a directory without the mark, with
#      another mark, with a symlinked mark or lock, one a process names, one not named run.XXXXXX, a
#      run directory from before bn-1o5f (no lock) under a day old or that a process names, and an
#      out.img whose read-back failed before; it clears an ended run's directory and one from before
#      bn-1o5f over a day old with result/, reading their results back first, keeps the out.img of an
#      ended run it cannot read back without truncating an earlier copy in result/, keeps it (out.kept)
#      when the results lack the run's end record or the test failed, leaves a directory from before
#      bn-1o5f without result/ alone, and clears the out.img of a run killed before its guest booted
#      without reading it;
#   7. a start whose read-back of an ended run gives a short file keeps that run's out.img and leaves
#      the copy an earlier read-back put in result/ as it was;
#   8. a start while another holds the base's sweep lock clears nothing; the next one does;
#   9. a writable root (guest_root_rw=1, through a copy of tests/guest with a staging script): a passing
#      run leaves no image, and a failing one keeps root.img with its disks;
#  10. kept disks (bn-y01t): a start clears those of an ended run kept over 7 days (out.kept or
#      readback.failed 8 days old, as steps 2 and 6 left them, or with staging trees left too) and keeps
#      its logs, mark, lock, result/ and kept-reason file; it keeps those kept 6 days, those kept 1 day
#      in a run started 30 days ago, those of a run whose lock is held (30 days), that a process names,
#      without the mark, from before bn-1o5f (no lock), whose out.kept is a symlink, or whose
#      readback.failed is new beside an old out.kept, and says so when it cannot remove them (a
#      directory it cannot write), clearing them at a later start; PLAYPEN_GUEST_KEEP_DAYS=2 clears 3 days and keeps
#      1 day, and a start with a bad PLAYPEN_GUEST_KEEP_DAYS refuses to run and clears nothing.
#  11. guests at once (bn-w666), with pgrep counting the qemu processes of this script's session only
#      (real processes: a copy of sleep named qemu-system-x86_64, and the fake QEMU of a held run) and
#      free giving the available memory a file says: with one qemu running, a runner waits and refuses
#      with PLAYPEN_GUEST_MAX unset or 1, naming the count, and boots with 2; with 1 running and
#      PLAYPEN_GUEST_MAX=2 it refuses at 48 GiB available (40 + 8) and boots at 49; with 2 running it
#      refuses at PLAYPEN_GUEST_MAX=2, and at 3 refuses at 56 GiB and boots at 57; with none it refuses
#      at 40 and boots at 41, as before; with PLAYPEN_GUEST_MAX unset it waits while a qemu runs and
#      boots once it ends; a second runner under another scratch base boots while a held run's QEMU
#      runs (the admission lock is dropped once QEMU has written its pidfile), and one under the same
#      base waits for that base's boot lock; the admission lock, an flock on /dev/kvm (the host's real
#      one, which this step holds for a few seconds: real runners on the host wait for it meanwhile),
#      held makes a runner refuse, naming it, whatever its XDG_RUNTIME_DIR (two private ones, none),
#      and held by another UID (root of a user namespace, where one can be made), until it is dropped;
#      a bad PLAYPEN_GUEST_MAX refuses to run.
#  12. readers that stop early under pipefail (bn-16eg, bn-9g2v): a guest that prints a MiB after its
#      end marker passes; one that prints a MiB after its reboot marker (a target with guest_boots=2) is
#      booted again and passes; with 600 sources newer than the release binary, guest_service's and
#      guest_lifecycle's staging refuse with their message, not exit 141; with 1000 builds of the suite,
#      guest_qualify's staging takes the newest.
# The last line counts the failed checks; exit 0 only if none failed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
# Step 11 counts only the qemu processes of this script's session, so it leads one.
if [ "$(ps -o sid= -p $$ | tr -d ' ')" != "$$" ]; then
	command -v setsid > /dev/null || { echo "runner-images: setsid is not installed" >&2; exit 2; }
	exec setsid --wait bash "$0" "$@"
fi
RUNNER=$HERE/runner.sh
MARK_LINE='tests/guest run directory; images here are deleted at exit'
for t in mkfs.ext4 debugfs flock timeout ps pgrep; do
	command -v "$t" > /dev/null || { echo "runner-images: $t is not installed" >&2; exit 2; }
done
[ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "runner-images: runner.sh needs a readable and writable /dev/kvm (it only checks it)" >&2; exit 2; }
REAL_DEBUGFS=$(command -v debugfs)
T=$(mktemp -d /tmp/runner-images.XXXXXX) || exit 2
[[ $T =~ ^/tmp/runner-images\.[A-Za-z0-9]{6}$ ]] && [ -d "$T" ] || { echo "runner-images: mktemp made no directory: '$T'" >&2; exit 2; }
base=$T/base
F=$T/fake
mkdir "$F" "$T/bin" "$T/outside"
# A runtime directory for the runners, which the boot admission lock must not depend on (step 11).
mkdir -m 700 "$T/xdg" "$T/xdg2"
export REAL_DEBUGFS

# The fakes.
cat > "$F/qemu-system-x86_64" << 'EOF'
#!/usr/bin/env bash
# The test's results on out.img, as init.sh writes them, then the end marker on the serial console.
out= pidf= prev=
for a; do
	case $a in file=*/out.img,*) out=${a#file=} out=${out%%,*} ;; esac
	[ "$prev" != -pidfile ] || pidf=$a
	prev=$a
done
[ -n "$out" ] || { echo "fake qemu: no out.img drive" >&2; exit 1; }
D=$(dirname -- "$out")
[ -z "$pidf" ] || echo $$ > "$pidf"
token=$(cat -- "$D/token")
w=$(mktemp -d "$D/fake-qemu.XXXXXX")
printf 'running 1 test\ntest one ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\n' > "$w/test.log"
echo "${FAKE_STATUS:-0}" > "$w/status"
echo "$token" > "$w/end"
for f in test.log status end; do
	"$REAL_DEBUGFS" -w -R "write $w/$f $f" "$out" > /dev/null 2>&1 || { echo "fake qemu: cannot write $f" >&2; exit 1; }
done
rm -r -- "$w"
# A MiB of console output after a marker, more than a pipe and a grep's read hold (step 12).
noise() { yes 'console output after the marker' | head -c 1048576; echo; }
case ${FAKE_QEMU:-pass} in
reboot-noise)
	# The first boot resets the guest: its reboot marker, then more output, and no end marker.
	if [ ! -e "$D/serial.boot1.log" ]; then
		echo "=== playpen-guest reboot $token"
		noise
		exit 0
	fi
	;;
corrupt) dd if=/dev/zero of="$out" bs=1024 seek=1 count=1 conv=notrunc status=none ;;
hold)
	: > "$D/fake-qemu.ready"
	# $D/../../ended: the script has given up (die), maybe before it knew this directory.
	while [ ! -e "$D/fake-qemu.release" ] && [ ! -e "$D/../../ended" ]; do sleep 0.1; done
	;;
esac
echo "=== playpen-guest done $token"
[ "${FAKE_QEMU:-}" != done-noise ] || noise
EOF
cat > "$F/debugfs" << 'EOF'
#!/usr/bin/env bash
if [ "${FAKE_DEBUGFS:-}" = short ] && [ "$1 $2" = "-R cat /test.log" ]; then
	"$REAL_DEBUGFS" "$@" | head -c 10
	exit 0
fi
exec "$REAL_DEBUGFS" "$@"
EOF
# Bash directly, not through env, so the fake runs as a process named qemu-system-x86_64 (step 11).
sed -i "1s|.*|#!$(command -v bash)|" "$F/qemu-system-x86_64"
printf '#!/bin/sh\nexit 1\n' > "$F/pgrep"
printf '#!/bin/sh\necho "              total        used        free      shared  buff/cache   available"\necho "Mem:             62           1          60           0           1          60"\n' > "$F/free"
cat > "$F/ldd" << EOF
#!/bin/sh
for f; do :; done
case \$f in $T/bin/*) exit 0 ;; esac
exec ldd "\$@"
EOF
sed -i "s|^exec ldd|exec $(command -v ldd)|" "$F/ldd"
printf '#!/bin/sh\necho '\''{"target_directory":"/nonexistent-target"}'\''\n' > "$F/cargo"
chmod 755 "$F"/*
BIN=$T/bin/guest_fake-0123abcd
printf '#!/bin/sh\necho "one: test"\n' > "$BIN"
chmod 755 "$BIN"
: > "$T/vmlinuz"

fails=0 checks=0
check() { # DESCRIPTION COMMAND...: one check
	local d=$1
	shift
	checks=$((checks + 1))
	if "$@"; then echo "ok    $d"; else
		echo "FAIL  $d"
		fails=$((fails + 1))
	fi
}
has() { [ -e "$1" ]; }
hasnt() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
staging_cleared() { # DIR: no root.img or staging tree left
	[ ! -e "$1/root.img" ] && [ ! -e "$1/root" ] && [ ! -e "$1/eiotree" ]
}
trees_cleared() { # DIR: no staging tree left
	[ ! -e "$1/root" ] && [ ! -e "$1/eiotree" ]
}
disks_kept() { # DIR: the guest's disks all still there
	[ -e "$1/out.img" ] && [ -e "$1/tiny.img" ] && [ -e "$1/eio.img" ]
}
no_images() { # DIR: no image or staging tree left
	[ -z "$(find "$1" -maxdepth 1 \( -name '*.img' -o -name root -o -name eiotree \) -print -quit)" ]
}
all_images() { # DIR: every image and staging tree still there
	local f
	for f in root.img out.img tiny.img eio.img root eiotree; do [ -e "$1/$f" ] || return 1; done
}
logs_kept() { # DIR: the logs, mark and lock a runner leaves
	local f
	for f in .playpen-guest-run .run.lock serial.log qemu.log expected.txt token; do [ -f "$1/$f" ] || return 1; done
}
read_back() { # DIR: result/ holds the test's output
	grep -qx 'test one ... ok' "$1/result/test.log" && [ "$(cat "$1/result/status")" = 0 ]
}
status_is() { [ "$1" = "$2" ]; }
# renv VAR=VALUE... COMMAND...: the command in the runner's environment: the fakes first on PATH, the
# scratch base, no guest settings from the caller's environment.
renv() {
	env -u PLAYPEN_GUEST_MAX -u PLAYPEN_GUEST_KEEP_DAYS -u PLAYPEN_GUEST_LSM -u PLAYPEN_GUEST_APPARMOR -u PLAYPEN_GUEST_ALLOW_SKIP -u PLAYPEN_GUEST_SERIAL_MAX \
		-u PLAYPEN_GUEST_TIMEOUT -u PLAYPEN_GUEST_WAIT PATH="$F:$PATH" CARGO="$F/cargo" PLAYPEN_GUEST_SCRATCH="$base" \
		PLAYPEN_GUEST_KERNEL="$T/vmlinuz" XDG_RUNTIME_DIR="$T/xdg" "$@"
}
# runner NAME [VAR=VALUE...]: runs runner.sh in the foreground, output in $T/NAME.log; sets st.
runner() {
	local n=$1
	shift
	st=0
	renv PLAYPEN_GUEST_WAIT=60 "$@" bash "$RUNNER" "$BIN" > "$T/$n.log" 2>&1 || st=$?
	grep -E '^guest: ' "$T/$n.log" | sed "s|^|  $n: |"
}
# die WHY: ends this script at once, for what no later step can do without. It signals nothing: a
# held fake QEMU ends by itself on $T/ended, a tail with this script, a sleep after its 600 s.
die() {
	echo "runner-images: $1; stopped after $checks checks, $fails failed; logs in $T" >&2
	touch -- "$T/ended"
	exit 1
}
# A run directory's name goes into rm, pgrep and the check before a kill, and an empty one makes each
# of them reach too far (bn-2ntg: a pkill -f here had "$D3/" as its pattern, "/" on a slow host). So
# newdir and rundir fail unless they have a run directory of this script, and each caller dies then:
# they run in $(...), where an exit ends only the subshell.
is_run() { # DIR: a run directory under this script's bases
	[[ $1 =~ ^"$T"/(base|base11)/run\.[A-Za-z0-9]{6}$ ]] && [ -d "$1" ] && [ ! -L "$1" ]
}
rundir() { # NAME: the run's directory
	local d
	d=$(sed -n 's/^guest: booting .* in \(.*\) (boot 1 of .*/\1/p' "$T/$1.log")
	is_run "$d" && printf '%s\n' "$d"
}
# wait_for FILE: until FILE exists, for up to 60 s.
wait_for() {
	local _
	for _ in $(seq 600); do
		[ ! -e "$1" ] || return 0
		sleep 0.1
	done
	echo "timed out waiting for $1" >&2
	return 1
}
newdir() { # [BASE]: the run directory that is not in $before, waited for up to 60 s
	local d _
	for _ in $(seq 600); do
		d=$(comm -13 <(printf '%s\n' "$before") <(ls -d "${1:-$base}"/run.?????? 2> /dev/null | sort) | head -1)
		is_run "$d" && printf '%s\n' "$d" && return 0
		sleep 0.1
	done
	return 1
}
# is_pid PID: a number that names one process: not 0, 1, empty or negative.
is_pid() { [[ $1 =~ ^[1-9][0-9]*$ ]] && [ "$1" -gt 1 ]; }
# kill_child SIGNAL PID [group]: signals a background process of this script, or the process group it
# leads: PID must be a number over 1, and still a child of this shell.
kill_child() {
	local ppid pgid
	is_pid "$2" || die "not a PID to signal: '$2'"
	read -r ppid pgid < <(ps -o ppid=,pgid= -p "$2")
	[ "${ppid:-}" = "$$" ] || die "PID $2 is not a child of this script"
	if [ "${3:-}" = group ]; then
		[ "$pgid" = "$2" ] || die "PID $2 leads no process group"
		kill -"$1" -- "-$2"
	else
		kill -"$1" "$2"
	fi
}
# kill_qemu DIR: SIGKILLs the held fake QEMU of the run in DIR, by the PID it wrote to DIR/qemu.pid;
# only if that process is in this script's session and names DIR in its command line. The fake does
# not end by itself while it is held, so its PID is still its own; only if something else killed it
# between the check and the signal could the PID have passed to another process.
kill_qemu() {
	local pid sid
	is_run "$1" || die "not a run directory of this script: '$1'"
	pid=$(cat -- "$1/qemu.pid") || die "no PID of the QEMU in $1"
	is_pid "$pid" || die "$1/qemu.pid holds no PID: '$pid'"
	sid=$(ps -o sid= -p "$pid" | tr -d ' ')
	[ "$sid" = "$$" ] || die "PID $pid is not in this script's session"
	tr '\0' '\n' < "/proc/$pid/cmdline" | grep -F -- "$1/" > /dev/null || die "PID $pid does not name $1/"
	kill -KILL "$pid"
}
set -m # each background runner in its own process group

echo "--- 1. a passing run"
runner pass
D1=$(rundir pass) || die "the run pass has no run directory"
check "1. the passing run exits 0" status_is "$st" 0
check "1. it leaves no image or staging tree" no_images "$D1"
check "1. it keeps its logs, mark and lock" logs_kept "$D1"
check "1. it read its results back" read_back "$D1"
check "1. it writes the passed mark" has "$D1/passed"
check "1. it marks its root read-only" has "$D1/root.ro"

echo "--- 2. a read-back that fails"
runner corrupt FAKE_QEMU=corrupt
D2=$(rundir corrupt) || die "the run corrupt has no run directory"
check "2. the run fails" eval '[ "$st" != 0 ]'
check "2. it keeps out.img" has "$D2/out.img"
check "2. it records the failed read-back" has "$D2/readback.failed"
check "2. it keeps tiny.img and eio.img too" eval '[ -e "$D2/tiny.img" ] && [ -e "$D2/eio.img" ]'
check "2. it deletes root.img and the staging trees" staging_cleared "$D2"
check "2. it keeps its logs" logs_kept "$D2"
check "2. it says the disks are kept" grep -q "out.img and the other disks are kept" "$T/corrupt.log"
runner short FAKE_DEBUGFS=short
D2s=$(rundir short) || die "the run short has no run directory"
check "2. a read-back that gives a short test.log fails the run" eval '[ "$st" != 0 ] && grep -q "gave 10 bytes" "$T/short.log"'
check "2. that run keeps out.img" has "$D2s/out.img"
runner testfail FAKE_STATUS=1
D2f=$(rundir testfail) || die "the run testfail has no run directory"
check "2. a run whose test fails fails" eval '[ "$st" != 0 ]'
check "2. it read its results back" eval '[ "$(cat "$D2f/result/status")" = 1 ]'
check "2. it keeps out.img, and says why in out.kept" eval '[ -e "$D2f/out.img" ] && grep -qx "the run failed" "$D2f/out.kept"'
check "2. it keeps tiny.img and eio.img too" eval '[ -e "$D2f/tiny.img" ] && [ -e "$D2f/eio.img" ]'
check "2. it deletes root.img and the staging trees" staging_cleared "$D2f"
check "2. it writes no passed mark" hasnt "$D2f/passed"

echo "--- 3. a run SIGKILLed in its guest"
before=$(ls -d "$base"/run.?????? | sort)
renv FAKE_QEMU=hold bash "$RUNNER" "$BIN" > "$T/killed.log" 2>&1 &
kpid=$!
D3=$(newdir) || die "the runner of killed.log made no run directory"
wait_for "$D3/fake-qemu.ready" || die "the QEMU of killed.log did not start"
kill_child KILL "$kpid" group
wait "$kpid" 2> /dev/null
check "3. the runner is gone" eval '! kill -0 "$kpid" 2> /dev/null'
check "3. its QEMU still runs (timeout keeps a process group of its own)" pgrep -f -- "$D3/out.img" > /dev/null
check "3. the killed run's images are all there" all_images "$D3"
runner afterkill PLAYPEN_GUEST_WAIT=1
check "3. a start while the killed run's QEMU lives leaves its images" all_images "$D3"
# Its timeout, whose command line names the directory too, ends with it.
kill_qemu "$D3"
for _ in $(seq 100); do pgrep -f -- "$D3/" > /dev/null || break; sleep 0.1; done
# The fake QEMU's last sleep, which names no run directory, may hold the run's lock a moment longer.
check "3. its QEMU is gone and its lock free" eval '! pgrep -f -- "$D3/" > /dev/null && flock -w 30 "$D3/.run.lock" true'
runner afterqemu
check "3. the next start passes" status_is "$st" 0
check "3. it cleared the killed run's root.img and staging trees" staging_cleared "$D3"
check "3. it kept the killed run's disks, with no verdict on them" eval 'disks_kept "$D3" && grep -q "before its checks gave a verdict" "$D3/out.kept"'
check "3. it read the killed run's results back" read_back "$D3"
check "3. the killed run keeps its logs, mark and lock" logs_kept "$D3"
check "3. the start says what it cleared and kept" grep -q 'cleared the images of 1 ended runs under .* (1 kept' "$T/afterqemu.log"

echo "--- 4. a run in its guest during another start"
before=$(ls -d "$base"/run.?????? | sort)
renv FAKE_QEMU=hold bash "$RUNNER" "$BIN" > "$T/live.log" 2>&1 &
lpid=$!
D4=$(newdir) || die "the runner of live.log made no run directory"
wait_for "$D4/fake-qemu.ready"
runner duringlive PLAYPEN_GUEST_WAIT=1
check "4. the other start refuses to boot while the live run holds the boot lock" eval '[ "$st" = 1 ] && grep -q "refusing to boot" "$T/duringlive.log"'
check "4. the live run's images are all there" all_images "$D4"
: > "$D4/fake-qemu.release"
lst=0
wait "$lpid" || lst=$?
check "4. the live run then passes" status_is "$lst" 0
check "4. and leaves no image" no_images "$D4"

echo "--- 5. a run waiting for the boot lock during another start"
(
	exec 3>> "$base/.boot.lock"
	flock 3
	: > "$T/held"
	exec sleep 600
) &
hpid=$!
wait_for "$T/held"
before=$(ls -d "$base"/run.?????? | sort)
renv PLAYPEN_GUEST_WAIT=120 bash "$RUNNER" "$BIN" > "$T/waiting.log" 2>&1 &
wpid=$!
D5=$(newdir) || die "the runner of waiting.log made no run directory"
wait_for "$D5/tiny.img"
sleep 1
check "5. the waiting run names its directory in no process" eval '! pgrep -f -- "$D5/" > /dev/null'
runner duringwait PLAYPEN_GUEST_WAIT=1
check "5. the waiting run's images are all there" all_images "$D5"
kill_child TERM "$hpid"
wst=0
wait "$wpid" || wst=$?
check "5. the waiting run then passes" status_is "$wst" 0
check "5. and leaves no image" no_images "$D5"

echo "--- 6. directories a start must leave alone, and ended ones it clears"
proto=$T/proto-out.img
mkfs.ext4 -q -F "$proto" 8M
printf 'test one ... ok\n' > "$T/p.log"
echo 0 > "$T/p.status"
"$REAL_DEBUGFS" -w -R "write $T/p.log test.log" "$proto" > /dev/null 2>&1
"$REAL_DEBUGFS" -w -R "write $T/p.status status" "$proto" > /dev/null 2>&1
echo 0123456789abcdef > "$T/p.end"
"$REAL_DEBUGFS" -w -R "write $T/p.end end" "$proto" > /dev/null 2>&1
# fill DIR [lock|nolock|nolock-noresult|staging]: a run directory's images (a readable out.img of a
# passing test, with the run's token as its end record) and logs, the runner's mark and token, a lock
# file no one holds unless nolock (a runner from before bn-1o5f, which also made result/ unless
# nolock-noresult). staging: a run killed before its guest booted (a lock, no serial.log, no
# boot.started).
fill() {
	mkdir -p "$1/root/usr" "$1/eiotree"
	: > "$1/root/usr/f"
	for f in root.img tiny.img eio.img; do echo x > "$1/$f"; done
	cp "$proto" "$1/out.img"
	[ "${2:-lock}" = staging ] || printf 'serial\n' > "$1/serial.log"
	printf '%s\n%s\n' "$MARK_LINE" 0123456789abcdef > "$1/.playpen-guest-run"
	echo 0123456789abcdef > "$1/token"
	case ${2:-lock} in
	nolock) mkdir "$1/result" ;;
	nolock-noresult) ;;
	*)
		: > "$1/.run.lock"
		[ "${2:-lock}" != staging ] || return 0
		: > "$1/root.ro"
		;;
	esac
}
mkd() { mkdir -m 700 "$base/$1" && fill "$base/$1" "${2:-lock}"; }
fill "$T/outside/victim"
ln -s "$T/outside/victim" "$base/run.Symlnk"
mkd run.NoMark && rm "$base/run.NoMark/.playpen-guest-run"
mkd run.BadMrk && printf 'some other directory\n0\n' > "$base/run.BadMrk/.playpen-guest-run"
mkd run.LnkMrk && rm "$base/run.LnkMrk/.playpen-guest-run" && printf '%s\n0\n' "$MARK_LINE" > "$T/outside/mark" &&
	ln -s "$T/outside/mark" "$base/run.LnkMrk/.playpen-guest-run"
mkd run.LnkLck && rm "$base/run.LnkLck/.run.lock" && : > "$T/outside/lock" && ln -s "$T/outside/lock" "$base/run.LnkLck/.run.lock"
mkd run.Named1
tail --pid=$$ -f "$base/run.Named1/serial.log" > /dev/null &
tail1=$!
mkdir -m 700 "$base/other" && fill "$base/other"
mkd run.Legcy1 nolock && touch -d '2 days ago' "$base/run.Legcy1/.playpen-guest-run"
mkd run.Legcy2 nolock && touch -d '20 hours ago' "$base/run.Legcy2/.playpen-guest-run"
mkd run.Legcy3 nolock && touch -d '2 days ago' "$base/run.Legcy3/.playpen-guest-run"
tail --pid=$$ -f "$base/run.Legcy3/serial.log" > /dev/null &
tail3=$!
mkd run.Dead01
mkd run.Fail01 && dd if=/dev/zero of="$base/run.Fail01/out.img" bs=1024 seek=1 count=1 conv=notrunc status=none
mkd run.Fail02 && : > "$base/run.Fail02/readback.failed"
mkd run.Pass01 && : > "$base/run.Pass01/passed"
mkd run.Done01 && : > "$base/run.Done01/readback.done"
mkd run.Kept01 && echo "the run failed" > "$base/run.Kept01/out.kept"
mkd run.RwRt01 && rm "$base/run.RwRt01/root.ro"
mkd run.RwRt02 && rm "$base/run.RwRt02/root.ro" && : > "$base/run.RwRt02/passed"
mkd run.Legcy7 nolock-noresult && touch -d '2 days ago' "$base/run.Legcy7/.playpen-guest-run"
mkd run.Stage1 staging && dd if=/dev/zero of="$base/run.Stage1/out.img" bs=1024 seek=1 count=1 conv=notrunc status=none
mkd run.Legcy4 nolock && touch -d '2 days ago' "$base/run.Legcy4/.playpen-guest-run" &&
	dd if=/dev/zero of="$base/run.Legcy4/out.img" bs=1024 seek=1 count=1 conv=notrunc status=none &&
	printf 'read back by the old runner\n' > "$base/run.Legcy4/result/test.log"
runner synthetic
check "6. the start passes" status_is "$st" 0
check "6. a symlink to a run directory outside the base: its target untouched" all_images "$T/outside/victim"
check "6. a symlink to a run directory: the link stays" eval '[ -L "$base/run.Symlnk" ]'
check "6. a directory without the mark: untouched" all_images "$base/run.NoMark"
check "6. a directory with another mark: untouched" all_images "$base/run.BadMrk"
check "6. a directory whose mark is a symlink: untouched" all_images "$base/run.LnkMrk"
check "6. a directory whose lock is a symlink: untouched" all_images "$base/run.LnkLck"
check "6. a directory a process names: untouched" all_images "$base/run.Named1"
check "6. a directory not named run.XXXXXX: untouched" all_images "$base/other"
check "6. a directory from before bn-1o5f, 20 hours old: untouched" all_images "$base/run.Legcy2"
check "6. a directory from before bn-1o5f, 2 days old, that a process names: untouched" all_images "$base/run.Legcy3"
check "6. an out.img whose read-back failed before: kept" has "$base/run.Fail02/out.img"
check "6. an ended run without a verdict: root.img and staging trees cleared" staging_cleared "$base/run.Dead01"
check "6. an ended run without a verdict: disks kept, with the reason" eval 'disks_kept "$base/run.Dead01" && grep -q "before its checks gave a verdict" "$base/run.Dead01/out.kept"'
check "6. an ended run without a verdict: results read back" grep -qx 'test one ... ok' "$base/run.Dead01/result/test.log"
check "6. an ended run that passed before it was killed: images cleared" no_images "$base/run.Pass01"
check "6. an ended run read back but with no verdict: disks kept" eval 'disks_kept "$base/run.Done01" && staging_cleared "$base/run.Done01"'
check "6. an ended run: serial log, mark and lock kept" eval '[ -f "$base/run.Dead01/serial.log" ] && [ -f "$base/run.Dead01/.playpen-guest-run" ] && [ -f "$base/run.Dead01/.run.lock" ]'
check "6. a directory from before bn-1o5f, 2 days old: staging trees cleared, disks and root.img (maybe writable) kept" eval 'trees_cleared "$base/run.Legcy1" && disks_kept "$base/run.Legcy1" && [ -e "$base/run.Legcy1/root.img" ]'
check "6. an ended run of a writable root without a verdict: root.img kept with its disks" eval 'trees_cleared "$base/run.RwRt01" && disks_kept "$base/run.RwRt01" && [ -e "$base/run.RwRt01/root.img" ]'
check "6. an ended run of a writable root that passed: images cleared" no_images "$base/run.RwRt02"
check "6. a directory from before bn-1o5f, 2 days old: results read back" grep -qx 'test one ... ok' "$base/run.Legcy1/result/test.log"
check "6. an ended run whose out.img cannot be read: out.img kept" has "$base/run.Fail01/out.img"
check "6. an ended run whose out.img cannot be read: readback.failed written" has "$base/run.Fail01/readback.failed"
check "6. an ended run whose out.img cannot be read: root.img and staging trees cleared, disks kept" eval 'staging_cleared "$base/run.Fail01" && disks_kept "$base/run.Fail01"'
check "6. the read-back failure of step 2 still keeps its out.img" has "$D2/out.img"
check "6. disks kept earlier (readback.failed, out.kept) are left as they were: not read again" eval '[ ! -e "$base/run.Fail02/result" ] && [ ! -e "$base/run.Fail02/out.kept" ] && [ ! -e "$base/run.Kept01/result" ]'
check "6. an ended run that kept its disks earlier (out.kept): disks kept, root.img cleared" eval 'disks_kept "$base/run.Kept01" && staging_cleared "$base/run.Kept01"'
check "6. a directory from before bn-1o5f without result/, 2 days old: untouched" all_images "$base/run.Legcy7"
check "6. the failed test of step 2 still keeps its out.img" has "$D2f/out.img"
check "6. a run killed before its guest booted: out.img cleared unread" eval '[ ! -e "$base/run.Stage1/out.img" ] && [ ! -e "$base/run.Stage1/readback.failed" ]'
check "6. a run killed before its guest booted: its other images cleared" no_images "$base/run.Stage1"
check "6. a run from before bn-1o5f whose out.img cannot be read: out.img kept" has "$base/run.Legcy4/out.img"
check "6. a run from before bn-1o5f whose out.img cannot be read: its earlier result/ copy intact" grep -qx 'read back by the old runner' "$base/run.Legcy4/result/test.log"
kill_child TERM "$tail1"
kill_child TERM "$tail3"
wait "$tail1" "$tail3" 2> /dev/null

echo "--- 7. a read-back by a start that gives a short file"
mkd run.Legcy5 nolock && touch -d '2 days ago' "$base/run.Legcy5/.playpen-guest-run" &&
	printf 'read back by the old runner\n' > "$base/run.Legcy5/result/test.log"
runner shortsweep FAKE_DEBUGFS=short
check "7. the start's sweep keeps that run's out.img" has "$base/run.Legcy5/out.img"
check "7. and writes readback.failed" has "$base/run.Legcy5/readback.failed"
check "7. and leaves its earlier result/ copy intact" grep -qx 'read back by the old runner' "$base/run.Legcy5/result/test.log"
check "7. and clears its staging trees, keeping its disks" eval 'trees_cleared "$base/run.Legcy5" && disks_kept "$base/run.Legcy5"'

echo "--- 8. a start while another start sweeps"
mkd run.Legcy6 nolock && touch -d '2 days ago' "$base/run.Legcy6/.playpen-guest-run"
(
	exec 3>> "$base/.sweep.lock"
	flock 3
	: > "$T/sweeping"
	exec sleep 600
) &
spid=$!
wait_for "$T/sweeping"
runner duringsweep
check "8. the start passes" status_is "$st" 0
check "8. it leaves the ended run to the other sweep" all_images "$base/run.Legcy6"
check "8. it says so" grep -q 'another start is clearing the images' "$T/duringsweep.log"
kill_child TERM "$spid"
wait "$spid" 2> /dev/null
runner aftersweep
check "8. the next start clears it" trees_cleared "$base/run.Legcy6"

echo "--- 9. a writable root (guest_root_rw=1, as the systemd targets stage it)"
# A copy of tests/guest in a repository of its own, with a staging script for a target guest_fakerw.
mkdir -p "$T/repo/tests/guest/stage"
cp -- "$HERE"/*.sh "$T/repo/tests/guest/"
printf 'guest_root_rw=1\n' > "$T/repo/tests/guest/stage/guest_fakerw.sh"
git -C "$T/repo" init -q
BINRW=$T/bin/guest_fakerw-0123abcd
cp -- "$BIN" "$BINRW"
rw() { # NAME [VAR=VALUE...]: runner.sh of the copy on the writable-root target
	local n=$1
	shift
	st=0
	renv PLAYPEN_GUEST_WAIT=60 "$@" bash "$T/repo/tests/guest/runner.sh" "$BINRW" > "$T/$n.log" 2>&1 || st=$?
	grep -E '^guest: ' "$T/$n.log" | sed "s|^|  $n: |"
}
rw rwpass
D9p=$(rundir rwpass) || die "the run rwpass has no run directory"
check "9. a passing run of a writable root passes, booted writable" eval '[ "$st" = 0 ] && grep -q "root rw" "$T/rwpass.log"'
check "9. it marks no read-only root" hasnt "$D9p/root.ro"
check "9. it leaves no image" no_images "$D9p"
rw rwfail FAKE_STATUS=1
D9f=$(rundir rwfail) || die "the run rwfail has no run directory"
check "9. a failing run of a writable root fails" eval '[ "$st" != 0 ]'
check "9. it says why in out.kept" has "$D9f/out.kept"
check "9. it keeps its writable root.img with its disks" eval 'disks_kept "$D9f" && [ -e "$D9f/root.img" ] && trees_cleared "$D9f"'

echo "--- 10. kept disks of ended runs, cleared after PLAYPEN_GUEST_KEEP_DAYS (7) days"
# kept NAME DAYS [FILE] [lock|nolock|staging-left]: an ended run that kept its disks DAYS days ago:
# FILE (out.kept by default) DAYS days old, its staging trees and read-only root.img gone (left with
# staging-left), result/ read back, its mark as old.
kept() {
	local n=run.$1 kf=${3:-out.kept} how=${4:-lock} # not f: fill sets it
	mkd "$n" "$([ "$how" = nolock ] && echo nolock || echo lock)" || return 1
	[ "$how" = staging-left ] || rm -r -- "${base:?}/$n/root" "$base/$n/eiotree" "$base/$n/root.img"
	mkdir -p "$base/$n/result"
	printf 'test one ... ok\n' > "$base/$n/result/test.log"
	echo "the run failed" > "$base/$n/$kf"
	touch -d "$2 days ago" "$base/$n/$kf" "$base/$n/.playpen-guest-run"
}
kept_cleared() { # DIR: the kept disks gone; logs, mark, lock, result/ and the kept-reason file stay
	no_images "$1" && [ -f "$1/serial.log" ] && [ -f "$1/.playpen-guest-run" ] && [ -f "$1/.run.lock" ] &&
		grep -qx 'test one ... ok' "$1/result/test.log" && { [ -f "$1/out.kept" ] || [ -f "$1/readback.failed" ]; }
}
kept Kpt8dA 8
kept Kpt6dA 6
kept Rbf8dA 8 readback.failed
kept Stg8dA 8 out.kept staging-left
kept Mrk30d 1 && touch -d '30 days ago' "$base/run.Mrk30d/.playpen-guest-run"
kept Live30 30
kept Name30 30
kept NoMk30 30 && rm "$base/run.NoMk30/.playpen-guest-run"
kept Lgcy30 30 out.kept nolock && mkdir -p "$base/run.Lgcy30/root" # a staging tree, so the start looks at it
kept Lnk30d 30 && rm "$base/run.Lnk30d/out.kept" && echo "the run failed" > "$T/outside/out.kept" &&
	touch -d '30 days ago' "$T/outside/out.kept" && ln -s "$T/outside/out.kept" "$base/run.Lnk30d/out.kept" && touch -h -d '30 days ago' "$base/run.Lnk30d/out.kept"
kept Both8d 8 && echo "no read-back" > "$base/run.Both8d/readback.failed"
kept RoDr8d 8 && chmod 500 "$base/run.RoDr8d" # its disks cannot be removed
# The runs of step 2 that kept their disks (a failed read-back, a failed test), 8 days on.
touch -d '8 days ago' "$D2/readback.failed" "$D2f/out.kept"
(
	exec 3< "$base/run.Live30/.run.lock"
	flock 3
	: > "$T/liveheld"
	exec sleep 600
) &
lvpid=$!
wait_for "$T/liveheld"
tail --pid=$$ -f "$base/run.Name30/serial.log" > /dev/null &
tail10=$!
runner keepdays
check "10. the start passes" status_is "$st" 0
check "10. kept 8 days (out.kept): disks cleared; logs, mark, lock, result/ and out.kept stay" kept_cleared "$base/run.Kpt8dA"
check "10. kept 8 days (readback.failed): disks cleared; readback.failed stays" eval 'kept_cleared "$base/run.Rbf8dA" && [ -f "$base/run.Rbf8dA/readback.failed" ]'
check "10. kept 8 days with its staging trees left: all cleared" kept_cleared "$base/run.Stg8dA"
check "10. step 2's failed read-back, kept 8 days: disks cleared, its logs stay" eval 'no_images "$D2" && logs_kept "$D2" && [ -f "$D2/readback.failed" ]'
check "10. step 2's failed test, kept 8 days: disks cleared, its logs and result/ stay" eval 'no_images "$D2f" && logs_kept "$D2f" && grep -qx "test one ... ok" "$D2f/result/test.log" && [ -f "$D2f/out.kept" ]'
check "10. kept 6 days: disks kept" disks_kept "$base/run.Kpt6dA"
check "10. kept 1 day by a run started 30 days ago: disks kept" disks_kept "$base/run.Mrk30d"
check "10. a run whose lock is held, kept 30 days: disks kept" disks_kept "$base/run.Live30"
check "10. a run a process names, kept 30 days: disks kept" disks_kept "$base/run.Name30"
check "10. a directory without the mark, kept 30 days: disks kept" disks_kept "$base/run.NoMk30"
check "10. a directory from before bn-1o5f, kept 30 days: staging tree cleared, disks kept" eval 'trees_cleared "$base/run.Lgcy30" && disks_kept "$base/run.Lgcy30"'
check "10. an out.kept that is a symlink, 30 days old: disks kept" disks_kept "$base/run.Lnk30d"
check "10. an old out.kept beside a new readback.failed: disks kept" disks_kept "$base/run.Both8d"
check "10. the start says what it cleared" grep -q 'cleared the disk images in .*/run.Kpt8dA: kept over 7 days' "$T/keepdays.log"
check "10. and counts it" grep -q 'had kept their disks over 7 days' "$T/keepdays.log"
check "10. kept 8 days in a directory it cannot write: disks kept, and it says they could not be removed" eval 'disks_kept "$base/run.RoDr8d" &&
	grep -q "run.RoDr8d: kept over 7 days, but they could not all be removed" "$T/keepdays.log" && ! grep -q "cleared the disk images in .*/run.RoDr8d" "$T/keepdays.log"'
chmod 700 "$base/run.RoDr8d"
kill_child TERM "$tail10"
wait "$tail10" 2> /dev/null
kill_child TERM "$lvpid"
wait "$lvpid" 2> /dev/null
runner afterlive
check "10. once the run of the held lock is gone, the next start clears its disks" kept_cleared "$base/run.Live30"
check "10. and those it could not remove before, once it can" kept_cleared "$base/run.RoDr8d"
kept Kpt3dB 3
kept Kpt1dB 1
for bad in 7d -1 007 100000 ' 7'; do
	runner badkeep PLAYPEN_GUEST_KEEP_DAYS="$bad"
	check "10. PLAYPEN_GUEST_KEEP_DAYS='$bad': the start refuses" eval '[ "$st" = 2 ] && grep -q "PLAYPEN_GUEST_KEEP_DAYS=.* is not a whole number of days" "$T/badkeep.log"'
done
check "10. and clears nothing" eval 'disks_kept "$base/run.Kpt3dB" && disks_kept "$base/run.Kpt6dA"'
runner keep2 PLAYPEN_GUEST_KEEP_DAYS=2
check "10. PLAYPEN_GUEST_KEEP_DAYS=2: kept 3 days, disks cleared" kept_cleared "$base/run.Kpt3dB"
check "10. PLAYPEN_GUEST_KEEP_DAYS=2: kept 1 day, disks kept" disks_kept "$base/run.Kpt1dB"
check "10. PLAYPEN_GUEST_KEEP_DAYS=2: it says so" grep -q 'run.Kpt3dB: kept over 2 days' "$T/keep2.log"

echo "--- 11. guests at once: PLAYPEN_GUEST_MAX, the memory bound per guest, the admission lock (bn-w666)"
# pgrep for the runners: the real one, over this session's processes only, so the host's own qemu
# processes do not count; free: the available memory in $T/avail.
F11=$T/fake11
mkdir "$F11"
printf '#!/bin/sh\nexec %s -s %s "$@"\n' "$(command -v pgrep)" "$$" > "$F11/pgrep"
printf '#!/bin/sh\necho "              total        used        free      shared  buff/cache   available"\necho "Mem:            125           1          60           0           1          $(cat %s)"\n' "$T/avail" > "$F11/free"
chmod 755 "$F11"/*
cp -- "$(command -v sleep)" "$T/qemu-system-x86_64"
avail() { echo "$1" > "$T/avail"; }
r11() { # NAME [VAR=VALUE...]: runner, with the step's pgrep and free
	local n=$1
	shift
	runner "$n" PATH="$F11:$F:$PATH" "$@"
}
booted() { grep -q '^guest: booting ' "$T/$1.log"; } # NAME: the runner booted
qemus() { pgrep -c -s $$ qemu || true; }              # this session's qemu processes
# A runner that must say "waiting:" before it refuses gets PLAYPEN_GUEST_WAIT=5, not 1: bash counts
# SECONDS in whole seconds, so with 1 its first check can already be at the deadline.
check "11. no qemu of this session runs before the step" status_is "$(qemus)" 0
avail 60
"$T/qemu-system-x86_64" 600 &
q1=$!
for _ in $(seq 50); do [ "$(qemus)" = 1 ] && break; sleep 0.1; done
check "11. the fake qemu runs, and pgrep counts it" status_is "$(qemus)" 1
r11 max-unset PLAYPEN_GUEST_WAIT=5
check "11. one qemu running, PLAYPEN_GUEST_MAX unset: the runner waits, naming the count" grep -q '^guest: waiting: 1 qemu running, PLAYPEN_GUEST_MAX=1: ' "$T/max-unset.log"
check "11. and refuses without booting" eval '[ "$st" = 1 ] && grep -q "refusing to boot after waiting 5 s: 1 qemu running" "$T/max-unset.log" && ! booted max-unset'
r11 max1 PLAYPEN_GUEST_WAIT=5 PLAYPEN_GUEST_MAX=1
check "11. one qemu running, PLAYPEN_GUEST_MAX=1: waits and refuses without booting" eval '[ "$st" = 1 ] && grep -q "^guest: waiting: 1 qemu running, PLAYPEN_GUEST_MAX=1" "$T/max1.log" && ! booted max1'
r11 max2 PLAYPEN_GUEST_MAX=2
check "11. one qemu running, PLAYPEN_GUEST_MAX=2, 60 GiB: boots, naming the count, and passes" eval '[ "$st" = 0 ] && grep -q "^guest: booting .*, 60 GiB available, 1 other qemu running, PLAYPEN_GUEST_MAX=2)" "$T/max2.log" && ! grep -q "^guest: waiting" "$T/max2.log"'
avail 48
r11 mem48 PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=5
check "11. one qemu running, PLAYPEN_GUEST_MAX=2, 48 GiB: refuses (40 + 8 for it), without booting" eval '[ "$st" = 1 ] && grep -q "^guest: waiting: available memory 48 GiB, not over 48 (40 + 8 for each of 1 qemu running)" "$T/mem48.log" && ! booted mem48'
avail 49
r11 mem49 PLAYPEN_GUEST_MAX=2
check "11. one qemu running, PLAYPEN_GUEST_MAX=2, 49 GiB: boots" eval '[ "$st" = 0 ] && booted mem49'
avail 60
"$T/qemu-system-x86_64" 600 &
q2=$!
for _ in $(seq 50); do [ "$(qemus)" = 2 ] && break; sleep 0.1; done
r11 two-max2 PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=5
check "11. two qemu running, PLAYPEN_GUEST_MAX=2: refuses, naming the count" eval '[ "$st" = 1 ] && grep -q "^guest: waiting: 2 qemu running, PLAYPEN_GUEST_MAX=2" "$T/two-max2.log" && ! booted two-max2'
avail 56
r11 two-mem56 PLAYPEN_GUEST_MAX=3 PLAYPEN_GUEST_WAIT=5
check "11. two qemu running, PLAYPEN_GUEST_MAX=3, 56 GiB: refuses (40 + 2 x 8)" eval '[ "$st" = 1 ] && grep -q "^guest: waiting: available memory 56 GiB, not over 56 (40 + 8 for each of 2 qemu running)" "$T/two-mem56.log" && ! booted two-mem56'
avail 57
r11 two-mem57 PLAYPEN_GUEST_MAX=3
check "11. two qemu running, PLAYPEN_GUEST_MAX=3, 57 GiB: boots" eval '[ "$st" = 0 ] && grep -q "^guest: booting .*, 57 GiB available, 2 other qemu running, PLAYPEN_GUEST_MAX=3)" "$T/two-mem57.log"'
kill_child TERM "$q2"
wait "$q2" 2> /dev/null
# PLAYPEN_GUEST_MAX unset: waits while the qemu runs, boots once it ends.
avail 60
renv PLAYPEN_GUEST_WAIT=60 PATH="$F11:$F:$PATH" bash "$RUNNER" "$BIN" > "$T/wait-then-boot.log" 2>&1 &
wpid=$!
for _ in $(seq 300); do grep -q '^guest: waiting: 1 qemu running' "$T/wait-then-boot.log" && break; sleep 0.1; done
check "11. PLAYPEN_GUEST_MAX unset, one qemu running: the runner waits" eval 'grep -q "^guest: waiting: 1 qemu running, PLAYPEN_GUEST_MAX=1" "$T/wait-then-boot.log" && ! booted wait-then-boot'
kill_child TERM "$q1"
wait "$q1" 2> /dev/null
st=0
wait "$wpid" || st=$?
check "11. and boots once it ends, with no other qemu, and passes" eval '[ "$st" = 0 ] && grep -q "^guest: booting .*, 60 GiB available, no other qemu)" "$T/wait-then-boot.log"'
avail 40
r11 none-mem40 PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=5
check "11. no qemu running, 40 GiB: refuses, as before" eval '[ "$st" = 1 ] && grep -q "^guest: waiting: available memory 40 GiB, not over 40 (40 + 8 for each of 0 qemu running)" "$T/none-mem40.log" && ! booted none-mem40'
avail 41
r11 none-mem41 PLAYPEN_GUEST_MAX=2
check "11. no qemu running, 41 GiB: boots" eval '[ "$st" = 0 ] && booted none-mem41'
# A run held in its guest (the runner's own fake QEMU) under another scratch base.
avail 60
mkdir -m 700 "$T/base11"
before=
renv PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_SCRATCH="$T/base11" PATH="$F11:$F:$PATH" FAKE_QEMU=hold bash "$RUNNER" "$BIN" > "$T/held11.log" 2>&1 &
hpid=$!
D11=$(newdir "$T/base11") || die "the runner of held11.log made no run directory"
wait_for "$D11/fake-qemu.ready"
check "11. the held run's QEMU runs, and pgrep counts it" status_is "$(qemus)" 1
r11 beside-held PLAYPEN_GUEST_MAX=2
check "11. a runner under another scratch base, PLAYPEN_GUEST_MAX=2, boots while the held run's QEMU runs" eval '[ "$st" = 0 ] && grep -q "^guest: booting .*, 1 other qemu running, PLAYPEN_GUEST_MAX=2)" "$T/beside-held.log"'
r11 same-base-held PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_SCRATCH="$T/base11" PLAYPEN_GUEST_WAIT=5
check "11. one under the held run's scratch base waits for its boot lock and refuses" eval '[ "$st" = 1 ] && grep -q "refusing to boot: another runner held $T/base11/.boot.lock for 5 s" "$T/same-base-held.log" && ! booted same-base-held'
: > "$D11/fake-qemu.release"
st=0
wait "$hpid" || st=$?
check "11. the held run passes once released" status_is "$st" 0
# The admission lock, held as a runner holds it between its check and its QEMU's pidfile: an flock on
# /dev/kvm, the same for every runner on the host whatever its user or environment.
AL=/dev/kvm
exec {al}< "$AL"
flock "$al"
r11 admit-held PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=2
check "11. while the admission lock is held, a runner refuses, naming it, without booting" eval '[ "$st" = 1 ] && grep -q "refusing to boot after waiting 2 s: another runner held the boot admission lock $AL" "$T/admit-held.log" && ! booted admit-held'
r11 admit-held-xdg2 PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=2 XDG_RUNTIME_DIR="$T/xdg2"
check "11. so does one with another private XDG_RUNTIME_DIR" eval '[ "$st" = 1 ] && grep -q "another runner held the boot admission lock $AL" "$T/admit-held-xdg2.log" && ! booted admit-held-xdg2'
st=0
renv PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=2 PATH="$F11:$F:$PATH" env -u XDG_RUNTIME_DIR bash "$RUNNER" "$BIN" > "$T/admit-held-noxdg.log" 2>&1 || st=$?
check "11. and one with no XDG_RUNTIME_DIR" eval '[ "$st" = 1 ] && grep -q "another runner held the boot admission lock $AL" "$T/admit-held-noxdg.log" && ! booted admit-held-noxdg'
exec {al}>&-
# Held by another UID: root of a new user namespace (when unprivileged ones can be made).
if unshare -r true 2> /dev/null; then
	unshare -r flock "$AL" sh -c ': > "$1/ns.held"; while [ ! -e "$1/ns.release" ]; do sleep 0.1; done' sh "$T" &
	nspid=$!
	wait_for "$T/ns.held"
	r11 admit-held-userns PLAYPEN_GUEST_MAX=2 PLAYPEN_GUEST_WAIT=2
	check "11. held by another UID (root of a user namespace), the lock makes a runner refuse too" eval '[ "$st" = 1 ] && grep -q "another runner held the boot admission lock $AL" "$T/admit-held-userns.log" && ! booted admit-held-userns'
	: > "$T/ns.release"
	wait "$nspid"
else
	echo "skip  11. held by another UID: no unprivileged user namespace here"
fi
r11 admit-free PLAYPEN_GUEST_MAX=2
check "11. once it is dropped, the runner boots" eval '[ "$st" = 0 ] && booted admit-free'
for bad in 0 100 01 2x -1 ' 2'; do
	r11 badmax PLAYPEN_GUEST_MAX="$bad"
	check "11. PLAYPEN_GUEST_MAX='$bad': the runner refuses to run" eval '[ "$st" = 2 ] && grep -q "PLAYPEN_GUEST_MAX=.* is not a number of guests from 1 to 99" "$T/badmax.log" && ! booted badmax'
done

echo "--- 12. readers that stop early, under pipefail (bn-16eg, bn-9g2v)"
# A pipe into grep -q or head under pipefail fails with 141 when its writer still writes after the
# reader has left: the marker was printed, or more lines are there than are read.
runner donenoise FAKE_QEMU=done-noise
check "12. a run whose guest prints a MiB after its end marker passes" eval '[ "$st" = 0 ] && grep -q "ok    guest reached its end marker" "$T/donenoise.log"'
# In the copy of step 9: a target that boots twice, and guest_service's staging script as it is.
rrepo() { # NAME BIN [VAR=VALUE...]: runner.sh of the copy on BIN
	local n=$1 b=$2
	shift 2
	st=0
	renv PLAYPEN_GUEST_WAIT=60 "$@" bash "$T/repo/tests/guest/runner.sh" "$b" > "$T/$n.log" 2>&1 || st=$?
	grep -E '^guest: ' "$T/$n.log" | sed "s|^|  $n: |"
}
printf 'guest_boots=2\n' > "$T/repo/tests/guest/stage/guest_fakeboots.sh"
cp -- "$BIN" "$T/bin/guest_fakeboots-0123abcd"
rrepo reboots "$T/bin/guest_fakeboots-0123abcd" FAKE_QEMU=reboot-noise
check "12. a guest that prints a MiB after its reboot marker is booted again, and passes" eval '[ "$st" = 0 ] && grep -q "(boot 2 of at most 2" "$T/reboots.log" && grep -q "the guest reset itself (boot 1)" "$T/reboots.log"'
cp -- "$HERE/stage/guest_service.sh" "$T/repo/tests/guest/stage/"
mkdir -p "$T/repo/target/x86_64-unknown-linux-musl/release" "$T/repo/src" "$T/repo/build" "$T/repo/packaging/systemd" "$T/repo/tests"
# The other sources the staging scripts look at, older than the release.
: > "$T/repo/build.rs"
: > "$T/repo/Cargo.toml"
: > "$T/repo/Cargo.lock"
: > "$T/repo/tests/observed_qualify.rs"
touch -d "3 days ago" "$T/repo/build.rs" "$T/repo/Cargo.toml" "$T/repo/Cargo.lock" "$T/repo/tests/observed_qualify.rs"
printf '#!/bin/sh\n' > "$T/repo/target/x86_64-unknown-linux-musl/release/playpen"
chmod 755 "$T/repo/target/x86_64-unknown-linux-musl/release/playpen"
touch -d '1 day ago' "$T/repo/target/x86_64-unknown-linux-musl/release/playpen"
# 600 sources newer than the release, as after a rebase: more paths than find writes at once.
for i in $(seq 600); do : > "$T/repo/src/a_source_file_newer_than_the_release_binary_$i.rs"; done
cp -- "$BIN" "$T/bin/guest_service-0123abcd"
rrepo stale "$T/bin/guest_service-0123abcd"
check "12. with 600 sources newer than the release binary, guest_service's staging refuses, saying so" eval '[ "$st" = 1 ] && grep -q "is older than its sources (.*a_source_file_newer_than_the_release_binary_.*); build it again" "$T/stale.log"'
# guest_lifecycle's and guest_qualify's staging scripts as they are, with what they source before
# their checks (systemd.sh, guest_observed.sh) empty, and cargo naming the copy's target directory.
cp -- "$HERE/stage/guest_lifecycle.sh" "$HERE/stage/guest_qualify.sh" "$T/repo/tests/guest/stage/"
: > "$T/repo/tests/guest/stage/systemd.sh"
: > "$T/repo/tests/guest/stage/guest_observed.sh"
printf '#!/bin/sh\necho '\''{"target_directory":"%s"}'\''\n' "$T/repo/target" > "$T/fake-cargo12"
chmod 755 "$T/fake-cargo12"
cp -- "$BIN" "$T/bin/guest_lifecycle-0123abcd"
rrepo stalelc "$T/bin/guest_lifecycle-0123abcd" CARGO="$T/fake-cargo12"
check "12. with 600 sources newer than the release binary, guest_lifecycle's staging refuses, saying so" eval '[ "$st" = 1 ] && grep -q "is older than its sources (.*a_source_file_newer_than_the_release_binary_.*); build it again" "$T/stalelc.log"'
# 1000 builds of the suite (more lines than sort writes at once to head), the newest older than
# tests/observed_qualify.rs (the release newer than its sources): the newest is found, and named in the
# refusal.
mkdir -p "$T/repo/target/debug/deps"
for i in $(seq 1000); do
	q=$T/repo/target/debug/deps/observed_qualify-$(printf '%016x' "$i")
	printf '#!/bin/sh\n' > "$q"
	chmod 755 "$q"
	touch -d "$((5000 - i)) minutes ago" "$q"
done
touch -d '50 hours ago' "$T/repo/tests/observed_qualify.rs"
touch -d '60 hours ago' "$T/repo/src"/*.rs
touch -d '10 hours ago' "$T/repo/target/x86_64-unknown-linux-musl/release/playpen"
cp -- "$BIN" "$T/bin/guest_qualify-0123abcd"
rrepo suites "$T/bin/guest_qualify-0123abcd" CARGO="$T/fake-cargo12"
check "12. with 1000 builds of the suite, guest_qualify's staging takes the newest, and refuses it as older than its source" eval '[ "$st" = 1 ] && grep -q "the suite $T/repo/target/debug/deps/observed_qualify-00000000000003e8 is older than tests/observed_qualify.rs" "$T/suites.log"'

echo "runner-images: $fails failed of $checks; logs in $T"
if [ "$fails" = 0 ]; then
	rm -rf -- "${T:?}"
	exit 0
fi
exit 1
