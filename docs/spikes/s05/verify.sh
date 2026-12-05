#!/usr/bin/env bash
# Decide whether one guest run succeeded. Usage: verify.sh RUN (S05_DIR set).
# Reads $S05_DIR/RUN/boot.status, the serial log, the fetched harness logs, journals and analysis.txt. Prints
# one line per check and exits 1 if any failed: QEMU's exit status 0; the guest's end marker; Landlock and bpf
# in the LSM list; for every arrangement of arrangements.txt its harness log, its END record, one observer start
# per test with every program attached (ATTACH n of n), and none of SETUP-FAIL, OBS-FAIL, OBS-NO-EXIT,
# WL-TIMEOUT, UNKNOWN-TEST, INJECT-FAIL, SH-FAIL, CG-NOT-EMPTY, CG-RMDIR-FAIL, UNPIN-FAIL, UMOUNT-FAIL or
# ATTACH-FAIL; per test a journal that begins with START, has one CLOSE for run 1 and ends with STOP, and an
# observer that exited 0; for the observer under test exactly one analyzer RESULT per test, each ok, and none
# for a test not in the list; for each planted arrangement "PLANT NAME ... verdict=caught"; "analysis: 0 failed".
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S05_DIR:?set S05_DIR}
run=$1 O=$D/$1
ARRS=${S05_ARRANGEMENTS:-$HERE/arrangements.txt}
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }

expect "qemu exit status" "$(cat "$O/boot.status" 2>/dev/null || echo missing)" 0
S=$D/serial-$run.log
grep -aq '^=== done ' "$S" 2>/dev/null && ok "guest reached its end marker" || bad "guest end marker missing in serial-$run.log"
grep -aqE '^LSM .*landlock.*bpf' "$S" 2>/dev/null && ok "LSM list has landlock and bpf" || bad "LSM list lacks landlock or bpf"
A=$O/analysis.txt
[ -s "$A" ] || bad "analysis.txt missing or empty"
declare -A lists
total=0 pairs=""
while IFS= read -r line; do
	case $line in "#"* | "") continue ;; @*=*) lists[${line%%=*}]=${line#*=}; continue ;; esac
	IFS='|' read -r name envs tests <<< "$line"
	case $tests in @*) tests=${lists[$tests]} ;; esac
	h=$O/h-$name.log
	if [ ! -s "$h" ]; then bad "$name: harness log missing"; continue; fi
	grep -q "^H END arr=$name\$" "$h" && ok "$name: harness reached its end" || bad "$name: no H END record"
	n=$(echo $tests | wc -w)
	starts=$(grep -c "^H OBS-START arr=$name " "$h")
	full=$(grep -cE "^H OBS-START arr=$name .* ATTACH ([0-9]+) of \\1 programs\$" "$h")
	if [ "$starts" = "$n" ] && [ "$full" = "$n" ]; then ok "$name: $n tests, every program attached in each"
	else bad "$name: $n tests, $starts observer starts, $full with every program attached"; fi
	e=$(grep -E '^H (SETUP-FAIL|OBS-FAIL|OBS-NO-EXIT|WL-TIMEOUT|UNKNOWN-TEST|INJECT-FAIL|SH-FAIL|CG-NOT-EMPTY|CG-RMDIR-FAIL|UNPIN-FAIL|UMOUNT-FAIL) |^ATTACH-FAIL' "$h" | head -1)
	[ -z "$e" ] && ok "$name: no setup, teardown or start failure" || bad "$name: $e"
	planted=0
	case " $envs " in *" S05_PLANT="*) planted=1 ;; esac
	for t in $tests; do
		j=$O/$name/j-$t.log
		if [ ! -s "$j" ]; then bad "$name $t: journal missing or empty"; continue; fi
		[ "$(head -1 "$j" | cut -c1-12)" = "START epoch=" ] || bad "$name $t: journal does not begin with START"
		[ "$(grep -c '^CLOSE run=1 ' "$j")" = 1 ] && [ "$(tail -1 "$j")" = STOP ] ||
			bad "$name $t: journal lacks the one CLOSE of run 1 or the final STOP"
		grep -q "^H OBSEXIT arr=$name test=$t exited=1 status=0 " "$h" || bad "$name $t: the observer did not exit 0"
		[ "$planted" = 1 ] && continue
		total=$((total + 1))
		pairs="$pairs$name $t"$'\n'
		r=$(grep -c "^RESULT $name $t " "$A" 2>/dev/null)
		v=$(sed -n "s/^RESULT $name $t verdict=\([A-Za-z]*\)\$/\1/p" "$A" 2>/dev/null)
		[ "$r" = 1 ] && [ "$v" = ok ] || bad "$name $t: $r RESULT lines, verdict '$v'"
	done
	if [ "$planted" = 1 ]; then
		grep -qE "^PLANT $name plant=[a-z]+ verdict=caught " "$A" && ok "$name: planted observer caught" || bad "$name: planted observer not caught"
	else
		grep -q "^ARRANGEMENT $name verdict=ok\$" "$A" && ok "$name: arrangement checks" || bad "$name: arrangement checks"
	fi
done < "$ARRS"
expect "analyzer RESULT lines" "$(grep -c '^RESULT ' "$A" 2>/dev/null)" "$total"
expect "analyzer RESULT lines ok" "$(grep -c '^RESULT .* verdict=ok$' "$A" 2>/dev/null)" "$total"
extra=$(grep '^RESULT ' "$A" 2>/dev/null | awk '{print $2" "$3}' | grep -vxF "$pairs" | head -1)
[ -z "$extra" ] || bad "analyzer RESULT for a test not in arrangements.txt: $extra"
grep -q '^analysis: 0 failed$' "$A" && ok "analysis: 0 failed" || bad "analysis summary"
echo "verify $run: $fails failed"
[ "$fails" -eq 0 ]
