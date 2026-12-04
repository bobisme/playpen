#!/usr/bin/env bash
# Decide whether one guest run succeeded. Usage: verify.sh RUN (S06_DIR set).
# Reads $S06_DIR/RUN/boot.status, the serial log, the fetched results and analysis.txt. Prints one line
# per check and exits 1 if any failed: QEMU's exit status, the guest's end marker, for every test in
# tests.txt its output file, every program attached, every group's exit status 0, no timeout, and
# exactly one analyzer RESULT with the expected verdict (ok; planted-detected for the planted sensor),
# and no analyzer RESULT for a test that is not in the list.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S06_DIR:?set S06_DIR}
run=$1 O=$D/$1
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }

expect "qemu exit status" "$(cat "$O/boot.status" 2>/dev/null || echo missing)" 0
grep -q '^=== done ' "$D/serial-$run.log" 2>/dev/null && ok "guest reached its end marker" || bad "guest end marker missing in serial-$run.log"
[ -s "$O/truth.log" ] && ok "truth.log present ($(wc -l < "$O/truth.log") lines)" || bad "truth.log missing or empty"
A=$O/analysis.txt
[ -s "$A" ] || bad "analysis.txt missing or empty"
names=$(grep -v '^#' "$HERE/tests.txt" | cut -d'|' -f1 | grep .)
ntests=$(echo "$names" | wc -l)
expect "analyzer RESULT lines" "$(grep -c '^RESULT ' "$A" 2>/dev/null)" "$ntests"
for n in $names; do
	f=$O/$n.txt
	if [ ! -s "$f" ]; then bad "$n: output missing"; continue; fi
	att=$(sed -n 's/^ATTACH \([0-9]*\) of \([0-9]*\) programs$/\1 \2/p' "$f")
	if [ -n "$att" ] && [ "${att% *}" = "${att#* }" ] && ! grep -q '^ATTACH-FAIL' "$f"; then ok "$n: $att programs attached"
	else bad "$n: attach '${att:-none}'"; fi
	ng=$(grep -c "^GROUP $n " "$f")
	n0=$(grep -c "^EXIT $n g=[0-9]* status=0 signal=0$" "$f")
	[ "$ng" -gt 0 ] && [ "$ng" = "$n0" ] && ok "$n: $ng groups, all exit 0" || bad "$n: $ng groups, $n0 exited 0"
	! grep -qE '^(TIMEOUT|LOAD-FAIL|ENROLL-FAIL|SETUP-FAIL)' "$f" || bad "$n: $(grep -E '^(TIMEOUT|LOAD-FAIL|ENROLL-FAIL|SETUP-FAIL)' "$f" | head -1)"
	want=ok
	[ "$n" = plant ] && want=planted-detected
	r=$(grep -c "^RESULT $n " "$A" 2>/dev/null)
	v=$(sed -n "s/^RESULT $n .* verdict=\([A-Za-z-]*\)$/\1/p" "$A" 2>/dev/null)
	[ "$r" = 1 ] && [ "$v" = "$want" ] && ok "$n: verdict $v" || bad "$n: $r RESULT lines, verdict '$v', want '$want'"
done
extra=$(grep '^RESULT ' "$A" 2>/dev/null | awk '{print $2}' | grep -vxF "$names" | head -1)
[ -z "$extra" ] || bad "analyzer RESULT for a test not in tests.txt: $extra"
echo "verify $run: $fails failed"
[ "$fails" -eq 0 ]
