#!/usr/bin/env bash
# Decide whether one guest run succeeded. Usage: verify.sh RUN (S08_DIR set).
# Reads $S08_DIR/RUN/boot.status, the serial log, the fetched results, verdicts.txt and analysis.txt. Prints
# one line per check and exits 1 if any failed: QEMU's exit status 0, the guest's end marker, for every
# test in tests.txt its harness log and truth file, the harness's END record, every program attached in
# every sensor load (one ATTACH line per LOADER-START, each n of n), no TIMEOUT, LOAD-FAIL, SETUP-FAIL or
# ATTACH-FAIL, verdicts from the unplanted evaluator, and exactly one analyzer RESULT per test, each ok,
# and none for a test not in the list.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S08_DIR:?set S08_DIR}
run=$1 O=$D/$1
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }

expect "qemu exit status" "$(cat "$O/boot.status" 2>/dev/null || echo missing)" 0
grep -q '^=== done ' "$D/serial-$run.log" 2>/dev/null && ok "guest reached its end marker" || bad "guest end marker missing in serial-$run.log"
A=$O/analysis.txt
V=$O/verdicts.txt
[ -s "$A" ] || bad "analysis.txt missing or empty"
[ -s "$V" ] || bad "verdicts.txt missing or empty"
! grep -q '^PLANT' "$V" 2>/dev/null || bad "verdicts.txt is from a planted evaluator"
names=$(grep -v '^#' "$HERE/tests.txt" | cut -d'|' -f1 | grep .)
ntests=$(echo "$names" | wc -l)
expect "analyzer RESULT lines" "$(grep -c '^RESULT ' "$A" 2>/dev/null)" "$ntests"
for n in $names; do
	h=$O/h-$n.log
	if [ ! -s "$h" ]; then bad "$n: harness log missing"; continue; fi
	[ -s "$O/truth-$n.log" ] && ok "$n: truth present ($(wc -l < "$O/truth-$n.log") lines)" || bad "$n: truth missing or empty"
	grep -q "^H END test=$n " "$h" && ok "$n: harness reached its end" || bad "$n: no H END record"
	loads=$(grep -c "^H LOADER-START test=$n " "$h")
	full=$(grep -cE '^ATTACH ([0-9]+) of \1 programs$' "$h")
	att=$(grep -c '^ATTACH ' "$h")
	if [ "$loads" -ge 1 ] && [ "$att" = "$loads" ] && [ "$full" = "$loads" ]; then ok "$n: $loads sensor loads, every program attached in each"
	else bad "$n: $loads loads, $att ATTACH lines, $full with every program"; fi
	e=$(grep -E '^(H TIMEOUT|H SETUP-FAIL|LOAD-FAIL|SETUP-FAIL|ATTACH-FAIL)' "$h" | head -1)
	[ -z "$e" ] || bad "$n: $e"
	r=$(grep -c "^RESULT $n " "$A" 2>/dev/null)
	v=$(sed -n "s/^RESULT $n .* verdict=\([A-Za-z-]*\)$/\1/p" "$A" 2>/dev/null)
	[ "$r" = 1 ] && [ "$v" = ok ] && ok "$n: analysis $v" || bad "$n: $r RESULT lines, verdict '$v'"
done
extra=$(grep '^RESULT ' "$A" 2>/dev/null | awk '{print $2}' | grep -vxF "$names" | head -1)
[ -z "$extra" ] || bad "analyzer RESULT for a test not in tests.txt: $extra"
echo "verify $run: $fails failed"
[ "$fails" -eq 0 ]
