#!/usr/bin/env bash
# Planted failures for evaluate.py, analyze.py and verify.sh (bn-253y), each on a fresh copy of one finished
# run. Usage: plants.sh S08_DIR RUN. Copies $S08_DIR/RUN and its serial log into a new mktemp directory,
# changes one thing per copy (a broken evaluator, the truth, the harness's records, the disk image's
# content, the run's status), re-evaluates and re-analyzes, and prints the failing lines. Every planted copy
# must fail and the unmodified copy must pass; the last line counts them, and the exit status is 0 only
# if all did. Writes nothing outside the new directory, which it removes at exit.
set -u
H=$(cd "$(dirname "$0")" && pwd)
SRC=${1:?S08_DIR of a finished cycle}
RUN=${2:?RUN name}
case $RUN in "" | *[!A-Za-z0-9_-]*) echo "plants.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ -d "$SRC/$RUN" ] && [ -f "$SRC/serial-$RUN.log" ] || { echo "plants.sh: no finished run $SRC/$RUN" >&2; exit 2; }
P=$(mktemp -d)
trap 'rm -r -- "$P"' EXIT
caught=0 total=0 ctl_ok=1
fresh() { # a fresh copy of the run as $P/$1/r (verify.sh is given RUN=r), with its serial log
	mkdir -p "$P/$1"
	cp -r -- "$SRC/$RUN" "$P/$1/r"
	cp -- "$SRC/serial-$RUN.log" "$P/$1/serial-r.log"
}
# evaluate (optionally planted) and analyze the copy; print the failures; return 1 if anything failed
check() { # NAME [PLANT]
	local d=$P/$1/r
	if [ -n "${2:-}" ]; then python3 "$H/evaluate.py" "$d" --plant "$2" > "$d/verdicts.txt"
	else python3 "$H/evaluate.py" "$d" > "$d/verdicts.txt"; fi
	python3 "$H/analyze.py" "$d" "$H/tests.txt" > "$d/analysis.txt"
	S08_DIR=$P/$1 bash "$H/verify.sh" r > "$d/verify.txt"
	local vs=$?
	grep -E '^  FAIL|verdict=FAIL' "$d/analysis.txt"
	grep -E '^FAIL' "$d/verify.txt"
	[ "$vs" -eq 0 ] && ! grep -q 'verdict=FAIL' "$d/analysis.txt"
}
plant() { # NAME DESCRIPTION [EVALUATOR-PLANT]; the copy was changed before
	total=$((total + 1))
	echo "--- $1: $2"
	if check "$1" "${3:-}"; then echo "NOT CAUGHT $1"; else echo "caught $1"; caught=$((caught + 1)); fi
}
line_of() { grep -n -- "$2" "$1" | head -1 | cut -d: -f1; }

echo "--- control: the unmodified copy"
fresh ctl
if check ctl; then echo "control passes"; else echo "CONTROL FAILS"; ctl_ok=0; fi

fresh e1; plant e1 "evaluator ignores loss not attributed to the run (decoder errors, recursion misses)" unattr
fresh e2; plant e2 "evaluator takes any CLOSE as closure and ignores RESUME, EPOCHLOST, STOP" trust-close
fresh e3; plant e3 "evaluator trusts the journal: ignores gaps, sequence numbers, counters, status" trust-journal
fresh e4; plant e4 "evaluator lists no findings for an incomplete run" drop-findings

fresh t1
l=$(line_of "$P/t1/r/truth-control.log" '^W test=control label=A1 ')
sed -n "${l}p" "$P/t1/r/truth-control.log" >> "$P/t1/r/truth-control.log"
plant t1 "truth: one more A1 write in control (the clean run misses it)"

fresh t2
l=$(grep -n '^T test=control label=A1 ' "$P/t2/r/truth-control.log" | sed -n 2p | cut -d: -f1)
sed -i "${l}s/ label=A1 / label=Z9 /" "$P/t2/r/truth-control.log"
plant t2 "truth: one control A1 child said to belong to another group (its events become foreign)"

fresh t3
sed -i 's/^\(H CGSTATE test=ringfull label=A1\) frozen=1/\1 frozen=0/' "$P/t3/r/h-ringfull.log"
plant t3 "harness record: ringfull A1 cgroup not frozen"

fresh t4
fm=$(sed -n 's/^H FROZEN test=decoder label=A2 .* mono=\([0-9]*\)$/\1/p' "$P/t4/r/h-decoder.log")
l=$(line_of "$P/t4/r/truth-decoder.log" '^W test=decoder label=A2 ')
sed -n "${l}p" "$P/t4/r/truth-decoder.log" | sed "s/ t=[0-9]*$/ t=$((fm + 100000000))/" >> "$P/t4/r/truth-decoder.log"
plant t4 "truth: a decoder A2 write 100 ms after its cgroup froze"

fresh t5
sed -i '0,/^H COLLECTOR-EXIT test=collkill \(.*\) signal=9/s//H COLLECTOR-EXIT test=collkill \1 signal=0/' "$P/t5/r/h-collkill.log"
plant t5 "harness record: the collector was not killed in collkill"

fresh t6
python3 -c "import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[8192:12288]=bytes(4096); open(p,'wb').write(b)" "$P/t6/r/eio/jpre.bin"
plant t6 "disk image: block 2 of jpre.bin holds zeros, not the never-written fill"

fresh t7
sed -i 's/^\(H RM test=recursion eidx=0 when=end\) value=[0-9]*/\1 value=0/' "$P/t7/r/h-recursion.log"
plant t7 "harness record: no recursion misses in the recursion test"

fresh t8
sed -i 's/^\(H EXIT test=control label=A1\) status=0/\1 status=1/' "$P/t8/r/h-control.log"
plant t8 "harness record: control A1 exited 1"

fresh v1; echo 1 > "$P/v1/r/boot.status"; plant v1 "QEMU exit status 1"
fresh v2; rm -- "$P/v2/r/h-mapfull.log"; plant v2 "the mapfull harness log missing"
fresh v3; sed -i '0,/^ATTACH 4 of 4 programs$/s//ATTACH 3 of 4 programs/' "$P/v3/r/h-restart.log"; plant v3 "one program not attached in restart"
fresh v4; sed -i '/^=== done /d' "$P/v4/serial-r.log"; plant v4 "the guest end marker missing"

echo "plants: $caught caught of $total; control $([ "$ctl_ok" = 1 ] && echo passes || echo FAILS)"
[ "$caught" = "$total" ] && [ "$ctl_ok" = 1 ]
