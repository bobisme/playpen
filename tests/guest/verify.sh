#!/usr/bin/env bash
# Decide whether one guest run succeeded (bn-2yrb; the rules of the S06/S08 spikes' verify.sh).
# Usage: verify.sh RUN-DIR. Reads RUN-DIR/{boot.status,serial.log,token,expected.txt} and what
# runner.sh fetched from the results disk into RUN-DIR/result/{test.log,status,end}. Prints one line
# per check and exits 1 if any failed:
#   - QEMU's exit status is 0;
#   - the serial log holds the guest's end marker with this run's token, and the results disk its end
#     record (init.sh writes both only after the results disk was unmounted cleanly);
#   - the test binary's exit status is 0;
#   - every test in expected.txt (the binary's --list on the host) has exactly one result line, and
#     it is ok; no result line names a test not in expected.txt; libtest's summary is ok with that
#     many passed, none failed and none ignored. At least one test was selected.
set -uo pipefail
D=${1:?usage: verify.sh RUN-DIR}
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() {
	printf 'FAIL  %s\n' "$1"
	fails=$((fails + 1))
}
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }
val() { if [ -f "$1" ]; then tr -d '\n' < "$1"; else echo missing; fi; }

# A missing file reads as empty; the checks below then fail and say so.
S=$D/serial.log L=$D/result/test.log E=$D/expected.txt
[ -f "$S" ] || { bad "serial log missing"; S=/dev/null; }
[ -f "$L" ] || { bad "test output missing on the results disk"; L=/dev/null; }
[ -f "$E" ] || { bad "expected.txt missing"; E=/dev/null; }
token=$(val "$D/token")
expect "qemu exit status" "$(val "$D/boot.status")" 0
smax=$(val "$D/serial.max")
ssize=$(stat -c %s -- "$S")
case $smax in "" | *[!0-9]*) bad "serial bound missing" ;; *)
	if [ "$ssize" -gt "$smax" ]; then bad "serial output over its bound of $smax bytes: capture stopped, the guest was killed"
	else ok "serial output $ssize bytes, within $smax"; fi ;;
esac
# Not tr | grep -q: under pipefail, tr killed by SIGPIPE once grep has found the marker would fail the
# pipe, as if the marker were not there (bn-16eg).
if grep -qxF "=== playpen-guest done $token" < <(tr -d '\r' < "$S"); then
	ok "guest reached its end marker"
else
	bad "guest end marker missing in $D/serial.log"
fi
expect "end record on the results disk" "$(val "$D/result/end")" "$token"
expect "test binary exit status" "$(val "$D/result/status")" 0

mapfile -t names < <(grep . "$E")
[ "${#names[@]}" -gt 0 ] || bad "no test was selected"
# Result lines: "test NAME ... OUTCOME" or "test NAME - should panic ... OUTCOME", as NAME<TAB>OUTCOME.
results=$(sed -n 's/^test \(.*\) \.\.\. \(.*\)$/\1\t\2/p' "$L" | sed 's/ - should panic\t/\t/')
for n in "${names[@]}"; do
	lines=$(awk -F'\t' -v n="$n" '$1 == n' <<< "$results")
	count=$(grep -c . <<< "$lines")
	if [ "$count" = 1 ] && [ "$(cut -f2 <<< "$lines")" = ok ]; then
		ok "$n: ok"
	else
		bad "$n: $count result lines: $(cut -f2 <<< "$lines" | tr '\n' ' ')"
	fi
done
extra=$(cut -f1 <<< "$results" | grep . | grep -vxF -f "$E" | head -1)
[ -z "$extra" ] || bad "a result line for a test not selected: $extra"
summary="test result: ok. ${#names[@]} passed; 0 failed; 0 ignored;"
if awk -v s="$summary" 'index($0, s) == 1 {found = 1} END {exit !found}' "$L"; then
	ok "summary: ${#names[@]} passed, 0 failed, 0 ignored"
else
	bad "summary '$summary' missing; got '$(grep '^test result:' "$L" | head -1)'"
fi
echo "verify: $fails failed"
[ "$fails" -eq 0 ]
