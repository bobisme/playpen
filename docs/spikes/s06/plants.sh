#!/usr/bin/env bash
# Planted failures for analyze.py and verify.sh (bn-229s), each on a fresh copy of one finished run.
# Usage: plants.sh S06_DIR RUN. Copies $S06_DIR/RUN and its serial log into a new mktemp directory,
# changes one thing per copy, and prints the analyzer's RESULT line or verify.sh's failures. Every
# planted copy must fail; the unmodified copy must pass. Writes nothing outside the new directory.
set -u
H=$(cd "$(dirname "$0")" && pwd)
SRC=${1:?S06_DIR of a finished cycle}
RUN=${2:?RUN name}
case $RUN in "" | *[!A-Za-z0-9_-]*) echo "plants.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ -d "$SRC/$RUN" ] && [ -f "$SRC/serial-$RUN.log" ] || { echo "plants.sh: no finished run $SRC/$RUN" >&2; exit 2; }
P=$(mktemp -d)
fresh() { # a fresh copy of the run as $P/$1/r (verify.sh is given RUN=r), with its serial log
	mkdir -p "$P/$1"
	cp -r -- "$SRC/$RUN" "$P/$1/r"
	cp -- "$SRC/serial-$RUN.log" "$P/$1/serial-r.log"
}
res() { python3 "$H/analyze.py" "$P/$1/r" "$H/tests.txt" | grep "^RESULT $2 "; }
ver() {
	python3 "$H/analyze.py" "$P/$1/r" "$H/tests.txt" > "$P/$1/r/analysis.txt"
	S06_DIR=$P/$1 bash "$H/verify.sh" r | grep -E '^FAIL|^verify'
	echo "verify exit ${PIPESTATUS[0]}"
}

echo "--- control: unmodified copy"
fresh ctl; res ctl storm
echo "--- P1: truth says a run-1 leaf belongs to the control (run 0)"
fresh p1
line=$(grep -n '^T test=storm run=1 role=leaf ' "$P/p1/r/truth.log" | head -1 | cut -d: -f1)
sed -i "${line}s/ run=1 / run=0 /" "$P/p1/r/truth.log"
res p1 storm
echo "--- P2: the recursion-miss count of task_newtask removed"
fresh p2
sed -i '/^PROGSTAT storm task_newtask /d' "$P/p2/r/storm.txt"
res p2 storm
echo "--- P3: one marker event removed"
fresh p3
line=$(grep -n '^EV storm kind=mark run=2 ' "$P/p3/r/storm.txt" | head -1 | cut -d: -f1)
sed -i "${line}d" "$P/p3/r/storm.txt"
res p3 storm
echo "--- P4: a newtask event's run changed from 1 to 2"
fresh p4
line=$(grep -n '^EV threads kind=newtask run=1 ' "$P/p4/r/threads.txt" | head -1 | cut -d: -f1)
sed -i "${line}s/ run=1 / run=2 /" "$P/p4/r/threads.txt"
res p4 threads
echo "--- P5: capacity refusals not recorded (refuse_capacity=0)"
fresh p5
sed -i 's/^\(STATS capacity .*\)refuse_capacity=[0-9]*/\1refuse_capacity=0/' "$P/p5/r/capacity.txt"
res p5 capacity
echo "--- P9: a run task's parent_birth changed in its newtask event (to its own birth)"
fresh p9
line=$(grep -n '^EV storm kind=newtask run=1 .* pbirth=[0-9]* .*comm=driver' "$P/p9/r/storm.txt" | sed -n 20p | cut -d: -f1)
other=$(sed -n "${line}p" "$P/p9/r/storm.txt" | sed 's/.* birth=\([0-9]*\) .*/\1/')
sed -i "${line}s/ pbirth=[0-9]* / pbirth=$other /" "$P/p9/r/storm.txt"
res p9 storm
echo "--- P10: parent_birth changed in a task_free incident of a task whose second stage was skipped"
fresh p10
line=$(grep -n '^EV storm kind=incident run=[12] .* a1=3 ' "$P/p10/r/storm.txt" | head -1 | cut -d: -f1)
sed -i "${line}s/ pbirth=[0-9]* / pbirth=999999 /" "$P/p10/r/storm.txt"
res p10 storm
echo "--- P6: verify with QEMU status 1"
fresh p6
echo 1 > "$P/p6/r/boot.status"
ver p6
echo "--- P7: verify with capacity.txt missing"
fresh p7
rm -- "$P/p7/r/capacity.txt"
ver p7
echo "--- P8: verify with one program not attached"
fresh p8
sed -i 's/^ATTACH 7 of 7 programs$/ATTACH 6 of 7 programs/' "$P/p8/r/live.txt"
ver p8
echo "--- control: verify on the unmodified copy"
ver ctl
