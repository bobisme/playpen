#!/usr/bin/env bash
# Planted negatives for the guest runner (bn-2yrb). Usage: tests/guest/selftest.sh
#
# Boots six guests, one after another, in a new directory under the scratch base: the canary
# (guest_canary), which must pass; the canary's LSM test in a guest booted by PLAYPEN_GUEST_LSM
# without bpf, which must fail; and each planted failure of tests/guest_plants.rs alone, each of
# which must make the cargo run fail with verify.sh's line for it (the serial flood runs with a 1 MiB
# bound, to keep it short). Then it checks copies of the canary's run directory with one thing changed
# each (QEMU's exit status 1; the serial end marker removed; a serial bound below the log's size),
# which verify.sh must fail, and an unchanged copy, which it must pass. Last, without booting: a missing
# kernel image, a PLAYPEN_GUEST_LSM that is not a list of names, a scratch base others can write
# (mode 0777), a base under a directory of the caller's with mode 1777, and /var/tmp itself (root's,
# 1777) as the base must each be refused. The last line
# counts the plants caught; exit 0 only if all were and the controls passed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
base=${PLAYPEN_GUEST_SCRATCH:-/var/tmp/playpen-guest-$(id -u)}
mkdir -p -- "$(dirname -- "$base")" || exit 2
[ -d "$base" ] || mkdir -m 700 -- "$base" || exit 2
S=$(mktemp -d -- "$base/selftest.XXXXXX") || exit 2
export PLAYPEN_GUEST_SCRATCH=$S
unset PLAYPEN_GUEST_ALLOW_SKIP PLAYPEN_GUEST_KERNEL PLAYPEN_GUEST_SERIAL_MAX PLAYPEN_GUEST_LSM PLAYPEN_GUEST_APPARMOR
caught=0 total=0 ctl=1

# guest NAME TARGET [-- ARGS]: run.sh with the arguments, its output in $S/NAME.log; prints the
# result, verify and runner lines and the exit status; returns run.sh's status.
guest() {
	local n=$1 st=0
	shift
	echo "--- $n: tests/guest/run.sh $*"
	"$HERE/run.sh" "$@" > "$S/$n.log" 2>&1 || st=$?
	grep -E '^(ok    |FAIL  |test |verify: |guest: )' "$S/$n.log"
	echo "exit status $st"
	return "$st"
}
# plant DESCRIPTION LOG PATTERN STATUS: caught if STATUS is not 0 and LOG has a line matching PATTERN.
plant() {
	total=$((total + 1))
	if [ "$4" != 0 ] && grep -qE "$3" "$2"; then
		echo "caught: $1"
		caught=$((caught + 1))
	else echo "NOT CAUGHT: $1"; fi
}

guest control guest_canary && grep -qx 'verify: 0 failed' "$S/control.log" || ctl=0
guest fails guest_plants -- --exact plant_fails
plant "a failing test" "$S/fails.log" '^FAIL  plant_fails: 1 result lines: FAILED' $?
guest noresult guest_plants -- --exact plant_no_result
plant "a test that prints no result (the binary exits 0 mid-run)" "$S/noresult.log" '^FAIL  plant_no_result: 0 result lines' $?
guest noend guest_plants -- --exact plant_no_end_marker
plant "a guest that powers off before its end marker" "$S/noend.log" '^FAIL  guest end marker missing' $?
PLAYPEN_GUEST_LSM=capability,landlock,lockdown,yama guest nobpf guest_canary -- --exact runs_as_root_with_the_bpf_lsm
plant "a guest booted by PLAYPEN_GUEST_LSM without bpf" "$S/nobpf.log" '^FAIL  runs_as_root_with_the_bpf_lsm: 1 result lines: FAILED' $?
PLAYPEN_GUEST_SERIAL_MAX=1048576 guest flood guest_plants -- --exact plant_floods_serial
st=$?
fsize=$(stat -c %s -- "$(sed -n 's/^guest: run directory //p' "$S/flood.log")/serial.log")
echo "captured serial log: $fsize bytes"
[ "$fsize" = 1048577 ] || { echo "the capture did not stop at the bound"; st=0; }
plant "a guest that floods its serial console" "$S/flood.log" '^FAIL  serial output over its bound of 1048576 bytes' "$st"

# Copies of the canary's run directory, checked by verify.sh alone.
run=$(sed -n 's/^guest: run directory //p' "$S/control.log")
if [ "$ctl" = 1 ] && [ -d "$run" ]; then
	copy() { # NAME: the canary's results as $S/NAME
		mkdir "$S/$1" "$S/$1/result"
		cp -- "$run"/{boot.status,serial.log,serial.max,token,expected.txt} "$S/$1/"
		cp -- "$run"/result/* "$S/$1/result/"
	}
	check() { # NAME DESCRIPTION PATTERN
		local st=0
		echo "--- $2"
		bash "$HERE/verify.sh" "$S/$1" > "$S/$1.verify" || st=$?
		grep -E '^(FAIL|verify)' "$S/$1.verify"
		plant "$2" "$S/$1.verify" "$3" "$st"
	}
	copy c0
	echo "--- the canary's results, unchanged"
	if bash "$HERE/verify.sh" "$S/c0" > "$S/c0.verify"; then echo "unchanged copy passes"; else
		echo "UNCHANGED COPY FAILS"
		ctl=0
	fi
	copy c1
	echo 1 > "$S/c1/boot.status"
	check c1 "QEMU exit status 1" "^FAIL  qemu exit status: got '1'"
	copy c2
	sed -i '/=== playpen-guest done /d' "$S/c2/serial.log"
	check c2 "the serial end marker removed" '^FAIL  guest end marker missing'
	copy c3
	echo 100 > "$S/c3/serial.max"
	check c3 "a serial bound below the log's size, with the end marker present" '^FAIL  serial output over its bound of 100 bytes'
else
	echo "CONTROL FAILS: the canary did not pass, so its results cannot be copied"
	ctl=0
fi
# Refusals before any boot: guest REASON PATTERN TARGET, with the environment given.
refused() { # NAME DESCRIPTION PATTERN [VAR=VALUE...]
	local n=$1 d=$2 p=$3 st=0
	shift 3
	echo "--- $d"
	env "$@" "$HERE/run.sh" guest_canary > "$S/$n.log" 2>&1 || st=$?
	grep -E '^guest: ' "$S/$n.log"
	echo "exit status $st"
	! grep -q '^guest: booting' "$S/$n.log" || st=0
	plant "$d" "$S/$n.log" "$p" "$st"
}
refused nokernel "a missing kernel image fails" '^guest: cannot boot a guest .*kernel image /nonexistent/vmlinuz' \
	PLAYPEN_GUEST_KERNEL=/nonexistent/vmlinuz
refused badlsm "a PLAYPEN_GUEST_LSM that is not a list of names" '^guest: PLAYPEN_GUEST_LSM=bpf;x is not a comma-separated list' \
	'PLAYPEN_GUEST_LSM=bpf;x'
mkdir -m 700 "$S/open" && chmod 0777 "$S/open"
refused open "a scratch base with mode 0777" "^guest: scratch base: $S/open \(mode 777" PLAYPEN_GUEST_SCRATCH="$S/open"
mkdir -m 700 "$S/sticky" && chmod 1777 "$S/sticky"
refused sticky "a scratch base under a 1777 directory not owned by root" "^guest: scratch base: $S/sticky \(mode 1777" \
	PLAYPEN_GUEST_SCRATCH="$S/sticky/base"
refused vartmp "/var/tmp itself (root's, 1777) as the scratch base" '^guest: scratch base /var/tmp is not a directory of mine' \
	PLAYPEN_GUEST_SCRATCH=/var/tmp
echo "--- control: a missing kernel image with PLAYPEN_GUEST_ALLOW_SKIP=1 reports the tests as ignored"
if PLAYPEN_GUEST_ALLOW_SKIP=1 PLAYPEN_GUEST_KERNEL=/nonexistent/vmlinuz "$HERE/run.sh" guest_canary > "$S/skip.log" 2>&1 &&
	grep -q '^guest: SKIP ' "$S/skip.log" && grep -q '^test result: ok\. 0 passed; 0 failed; 4 ignored;' "$S/skip.log"; then
	grep -E '^(guest: SKIP|test result)' "$S/skip.log"
else
	echo "ALLOW_SKIP CONTROL FAILS"
	ctl=0
fi
echo "plants: $caught caught of $total; controls $([ "$ctl" = 1 ] && echo pass || echo FAIL); logs in $S"
[ "$caught" = "$total" ] && [ "$ctl" = 1 ]
