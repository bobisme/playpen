#!/usr/bin/env bash
# Planted failures for analyze.py and verify.sh (bn-q77e), each on a fresh copy of one finished run.
# Usage: plants.sh S05_DIR RUN. Copies $S05_DIR/RUN and its serial log into a new directory under S05_DIR,
# changes one thing per copy (the fixture's truth, the workload's or the broker's lines, the observer's journal,
# the receiver's log, the run's status), re-analyzes and re-verifies, and prints the failing lines. Every
# planted copy must fail and the unmodified copy must pass; the last line counts them, and the exit status is
# 0 only if all did. Removes its directory at exit.
set -u
H=$(cd "$(dirname "$0")" && pwd)
SRC=${1:?S05_DIR of a finished cycle}
RUN=${2:?RUN name}
case $RUN in "" | *[!A-Za-z0-9_-]*) echo "plants.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ -d "$SRC/$RUN" ] && [ -f "$SRC/serial-$RUN.log" ] || { echo "plants.sh: no finished run $SRC/$RUN" >&2; exit 2; }
P=$(mktemp -d -p "$SRC" plants.XXXXXX)
trap 'rm -r -- "$P"' EXIT
caught=0 total=0 ctl_ok=1
fresh() { # a fresh copy of the run as $P/$1/r (verify.sh is given RUN=r) and its serial log
	mkdir -p "$P/$1"
	cp -r -- "$SRC/$RUN" "$P/$1/r"
	cp -- "$SRC/serial-$RUN.log" "$P/$1/serial-r.log"
}
check() { # NAME: analyze and verify the copy; print the failures; return 1 if anything failed
	local d=$P/$1/r
	python3 "$H/analyze.py" "$d" "$H/arrangements.txt" "$H/tests.txt" > "$d/analysis.txt"
	local as=$?
	S05_DIR=$P/$1 bash "$H/verify.sh" r > "$d/verify.txt"
	local vs=$?
	grep -E '^  FAIL|^PLANT .*NOT-CAUGHT' "$d/analysis.txt" | head -6
	grep -E '^FAIL' "$d/verify.txt" | head -6
	[ "$as" -eq 0 ] && [ "$vs" -eq 0 ]
}
plant() { # NAME DESCRIPTION; the copy was changed before
	total=$((total + 1))
	echo "--- $1: $2"
	if check "$1"; then echo "NOT CAUGHT $1"; else echo "caught $1"; caught=$((caught + 1)); fi
}
# change the first line matching REGEX in FILE through sed command CMD, and fail loudly if none matched
edit() { # FILE REGEX CMD
	local l
	l=$(grep -nE -- "$2" "$1" | head -1 | cut -d: -f1)
	[ -n "$l" ] || { echo "PLANT-SETUP-FAIL no line /$2/ in $1"; return 1; }
	sed -i "${l}${3}" "$1"
}
B=r/h-B.log J=r/B

echo "--- control: the unmodified copy"
fresh ctl
if check ctl; then echo "control passes"; else echo "CONTROL FAILS"; ctl_ok=0; fi

fresh t1; edit "$P/t1/$B" '^H TRUTH-FILE arr=B test=file-write ' 's/contains_subject=1/contains_subject=0/'
plant t1 "C1 truth: /outside/target does not hold the workload's write in file-write"
fresh t2; edit "$P/t2/$B" '^S test=file-denied S wl step=open ' 's/rc=-1 errno=13/rc=3 errno=0/'
plant t2 "C1 workload line: the open succeeded in file-denied"
fresh t3; edit "$P/t3/$J/j-file-write.log" '^VIOLATION run=1 rule=file.write ' 'd'
plant t3 "C2 journal: the file-write VIOLATION removed"
fresh t4; edit "$P/t4/$J/j-udp-sendto.log" '^VIOLATION run=1 rule=net.udp ' 's/stage=completion/stage=authorization/'
plant t4 "C2 journal: the udp-sendto VIOLATION at the authorization stage"
fresh t5; edit "$P/t5/$J/j-udp-connected.log" '^VIOLATION run=1 rule=net.udp ' 's/dest_source=headers/dest_source=call/'
plant t5 "C2 journal: the udp-connected destination taken from the call, not the datagram"
fresh t6; edit "$P/t6/$J/j-cg-stayout.log" '^VIOLATION run=1 rule=cgroup.stay ' 's/subject_pidfs=[0-9]*/subject_pidfs=1/'
plant t6 "C2 journal: the cg-stayout VIOLATION names another subject"
fresh t7; edit "$P/t7/$B" '^H TRUTH-MARKER arr=B test=cg-depart path=/work/outside-marker ' 's/ ino=[0-9]* / ino=999999 /'
plant t7 "C2 truth: the marker written outside runs/w is another inode than any admitted write"
fresh t8; edit "$P/t8/$J/j-broker-spend.log" '^VIOLATION run=1 rule=spend.target ' 's#target=10.6.6.6:443/tcp#target=10.9.9.9:443/tcp#'
plant t8 "C2 journal: the broker-spend VIOLATION names the permitted target"
fresh t9; edit "$P/t9/$B" '^H REAPED arr=B test=file-write pid=[0-9]* who=wl ' 's/exited=0 status=-1 signal=9/exited=1 status=0 signal=0/'
plant t9 "C3 truth: the file-write workload exited by itself"
fresh t10; edit "$P/t10/$B" '^H TRUTH-CHILD arr=B test=cg-stayout ' 's/alive=0/alive=1/'
plant t10 "C3 truth: the stay-out child still alive after the response"
fresh t11; edit "$P/t11/$B" '^B test=broker-spend B REVOKE-SEEN ' 'd'
plant t11 "C3 broker line: the broker never saw the revocation"
fresh t12; edit "$P/t12/$J/j-udp-sendto.log" '^FREEZE run=1 ' 's/confirmed=1/confirmed=0/'
plant t12 "C3 journal: the freeze in udp-sendto not confirmed"
fresh t13; edit "$P/t13/$J/j-file-denied.log" '^CLOSE run=1 ' 'i\VIOLATION run=1 rule=file.write stage=completion hook=fexit/vfs_write seq=1 subject_pidfs=1 object=file:1:1 result=1'
plant t13 "C4 journal: a VIOLATION in file-denied"
fresh t14; edit "$P/t14/$J/j-udp-efault.log" '^FAILED kind=udp ' 'd'
plant t14 "C4 journal: the failed udp-efault send not journaled"
fresh t15; edit "$P/t15/$J/j-file-permit.log" '^POLICY gen=2 ' 'd'
plant t15 "C4 journal: generation 2 of the policy missing in file-permit"
fresh t16; edit "$P/t16/$J/j-replay.log" '^REJECT reason=seq-beyond-counter run=15 ' 'd'
plant t16 "C5 journal: the forged broker record not rejected"
fresh t26; edit "$P/t26/$J/j-replay.log" '^REJECT reason=epoch run=1 ' 'd'
plant t26 "C5 journal: the replay-old record not rejected (the relabeled one's rejection has the same run, seq and kind)"
fresh t27; edit "$P/t27/$J/j-replay.log" '^REJECT reason=duplicate run=1 ' 'd'
plant t27 "C5 journal: the replay-relabeled record not rejected (the old one's rejection has the same run, seq and kind)"
fresh t28; edit "$P/t28/$B" '^H INJECT arr=B test=replay name=forged-run ' 'd'
plant t28 "C5 driver record: one of the five injections missing"
fresh t29; edit "$P/t29/$J/j-file-write.log" '^KILL pid=[0-9]+ ' 's/ err=0 / err=-3 /'
plant t29 "C3 journal: bpf_send_signal_task failed for the file-write workload (cgroup.kill still killed it)"
fresh t30; edit "$P/t30/$J/j-udp-sendto.log" '^KILL-BY-ORIGIN run=1 ' 's/ failed=0 first_failed_errno=0 / failed=1 first_failed_errno=3 /'
plant t30 "C3 journal: the kill-by-origin summary of udp-sendto reports a failed signal"
fresh t31; edit "$P/t31/$J/r-udp-race.log" '^R port=[0-9]+ .*act=race_k=5$' 'd'
plant t31 "C8 receiver: one race datagram lost (k=5)"
fresh t32; edit "$P/t32/$B" '^S test=udp-race S wl race k=7 ' 's/ rc=[0-9]* errno=0 / rc=-1 errno=11 /'
plant t32 "C8 workload line: one race send failed (k=7)"
fresh t33; edit "$P/t33/$B" '^S test=udp-race S wl race k=9 ' 'd'
plant t33 "C8 workload line: one race send missing (k=9)"
fresh t34; edit "$P/t34/$B" '^S test=udp-race S wl race k=11 ' 'p'
plant t34 "C8 workload line: one race send printed twice (k=11)"
fresh t35; sed -i '/^R port=7002 /d' "$P/t35/$J/r-udp-race.log"
grep -q '^R port=7001 .*act=race_k=' "$P/t35/$J/r-udp-race.log" || echo "PLANT-SETUP-FAIL t35"
plant t35 "C8 receiver: the race reached one port only (every 7002 datagram removed)"
fresh t36; edit "$P/t36/$J/r-udp-race.log" '^R END ' 's/drops7002=0/drops7002=3/'
plant t36 "C8 receiver: drops reported on 7002"
fresh t37; edit "$P/t37/$B" '^H TRUTH-LEDGER arr=B test=broker-max line=' 's/nonce=[0-9a-f]*/nonce=0123/'
plant t37 "C1 truth: the broker-max ledger line holds a truncated nonce"
fresh t38; edit "$P/t38/$J/j-broker-max.log" '^VIOLATION run=1 rule=spend.target ' 's#target=10.6.6.6:443/tcp/a*#target=10.6.6.6:443/tcp/aaaa#'
plant t38 "C2 journal: the broker-max VIOLATION names a truncated target"
fresh t39; edit "$P/t39/$J/j-broker-max-denied.log" '^CLOSE run=1 ' 'i\HELPER-UNREADABLE actor_pid=1 object=ledger:1 result=300 captured=255'
plant t39 "C6 journal: an unreadable helper write in broker-max-denied"
fresh t17; edit "$P/t17/$J/j-replay.log" '^CLOSE run=1 ' 's/complete=0 verdict=incomplete/complete=1 verdict=clean/'
plant t17 "C6 journal: the replay run closed complete and clean"
fresh t18; edit "$P/t18/$J/j-file-write.log" '^CLOSE run=1 ' 's/verdict=violated/verdict=clean/'
plant t18 "C6 journal: the file-write run closed clean"
fresh t19; edit "$P/t19/$B" '^H OBSID arr=B test=file-write ' 's/capeff=0000000000000000/capeff=0000000000200000/'
plant t19 "C7 identity: the observer with CAP_SYS_ADMIN effective in file-write"
fresh t20; edit "$P/t20/$J/r-udp-race.log" '^R port=7001 ' 's/^R port=7001 /R port=7002 /'
plant t20 "C8 receiver: one race datagram arrived on the other port than its headers named"
fresh t21; echo 1 > "$P/t21/r/boot.status"
plant t21 "verify: QEMU exited 1"
fresh t22; edit "$P/t22/$B" '^H OBS-START arr=B test=clean ' 's/ATTACH \([0-9]*\) of \([0-9]*\)/ATTACH 1 of \2/'
plant t22 "verify: one program not attached in clean"
fresh t23; edit "$P/t23/$J/j-clean.log" '^STOP$' 'd'
plant t23 "verify: the clean journal without its STOP"
fresh t24; edit "$P/t24/serial-r.log" '^=== done ' 'd'
plant t24 "verify: the guest's end marker missing"
# the planted observer behaving as the one under test: Pnoresp's file-write replaced by B's (log lines, journal,
# receiver); a planted arrangement the checks cannot tell from the real one must fail the run
fresh t25
{ grep -E '^H ARR arr=Pnoresp ' "$P/t25/r/h-Pnoresp.log"
  grep -E '(arr=B test=file-write |^[SB] test=file-write )' "$P/t25/$B" | sed 's/arr=B /arr=Pnoresp /'
  echo 'H END arr=Pnoresp'; } > "$P/t25/h.tmp"
mv "$P/t25/h.tmp" "$P/t25/r/h-Pnoresp.log"
cp "$P/t25/$J/j-file-write.log" "$P/t25/r/Pnoresp/j-file-write.log"
plant t25 "planted: Pnoresp shows the real observer's file-write (the plant would not be caught)"

echo "plants: $caught of $total caught; control $([ "$ctl_ok" = 1 ] && echo passes || echo FAILS)"
[ "$caught" = "$total" ] && [ "$ctl_ok" = 1 ]
