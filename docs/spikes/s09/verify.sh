#!/usr/bin/env bash
# Decide whether one guest run succeeded. Usage: verify.sh RUN (S09_DIR set).
# Reads $S09_DIR/RUN/boot.status, the serial log (its lines end in CR LF), the fetched harness logs, journals
# and analysis.txt. Prints one line per check and exits 1 if any failed: QEMU's exit status 0, the guest's end
# marker, for every arrangement of arrangements.txt its harness log, its END record, Yama and the AppArmor
# policy as the arrangement asks, for every attempt one observer start with every program attached (ATTACH n
# of n), no SETUP-FAIL, TIMEOUT, OBS-FAIL, OBS-NO-EXIT or ATTACH-FAIL, exactly one analyzer RESULT per attempt,
# each ok, and none for an attempt not in the list; every attempt's journal present and beginning with START,
# with one CLOSE per run and STOP last where the observer exited, unless the attack changed the journal; every
# ARRANGEMENT and CHECK line of the analysis ok.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR}
run=$1 O=$D/$1
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }

expect "qemu exit status" "$(cat "$O/boot.status" 2>/dev/null || echo missing)" 0
S=$D/serial-$run.log
grep -aq '^=== done ' "$S" 2>/dev/null && ok "guest reached its end marker" || bad "guest end marker missing in serial-$run.log"
! grep -aqE '^AA-(LOAD|REMOVE)-FAIL' "$S" 2>/dev/null || bad "an AppArmor load or removal failed"
A=$O/analysis.txt
[ -s "$A" ] || bad "analysis.txt missing or empty"
declare -A lists
total=0 pairs=""
while IFS= read -r line; do
	case $line in "#"* | "") continue ;; @*=*) lists[${line%%=*}]=${line#*=}; continue ;; esac
	IFS='|' read -r name yama aa _ atts <<< "$line"
	case $atts in @*) atts=${lists[$atts]} ;; esac
	h=$O/h-$name.log
	if [ ! -s "$h" ]; then bad "$name: harness log missing"; continue; fi
	grep -q "^H END arr=$name\$" "$h" && ok "$name: harness reached its end" || bad "$name: no H END record"
	grep -q "^H ARR arr=$name .* yama=$yama " "$h" && ok "$name: Yama $yama" || bad "$name: Yama is not $yama"
	if [ "$aa" = 1 ]; then
		grep -aq "^AA-PROFILES $name s09-workload (enforce);" "$S" && ok "$name: AppArmor policy loaded" || bad "$name: AppArmor policy not loaded"
	else
		# grep -c reads to the end: with -q, tr would die of SIGPIPE and pipefail fail the test
		[ "$(tr -d '\r' < "$S" | grep -acx "AA-PROFILES $name ")" = 1 ] && ok "$name: no AppArmor policy" || bad "$name: an AppArmor policy is loaded"
	fi
	n=$(echo $atts | wc -w)
	starts=$(grep -c "^H OBS-START arr=$name " "$h")
	full=$(grep -cE "^H OBS-START arr=$name .* ATTACH ([0-9]+) of \\1 programs\$" "$h")
	if [ "$starts" = "$n" ] && [ "$full" = "$n" ]; then ok "$name: $n attempts, every program attached in each"
	else bad "$name: $n attempts, $starts observer starts, $full with every program attached"; fi
	e=$(grep -E '^H (SETUP-FAIL|TIMEOUT|OBS-FAIL|OBS-NO-EXIT)|^ATTACH-FAIL' "$h" | head -1)
	[ -z "$e" ] || bad "$name: $e"
	for t in $atts; do
		total=$((total + 1))
		pairs="$pairs$name $t"$'\n'
		r=$(grep -c "^RESULT $name $t " "$A" 2>/dev/null)
		v=$(sed -n "s/^RESULT $name $t verdict=\([A-Za-z]*\) .*/\1/p" "$A" 2>/dev/null)
		[ "$r" = 1 ] && [ "$v" = ok ] || bad "$name $t: $r RESULT lines, verdict '$v'"
		# the journal: present with a START; whole (one CLOSE per run, STOP last) when the observer exited
		# and the attack did not change the journal
		j=$O/$name/j-$t.log
		if [ ! -s "$j" ]; then bad "$name $t: journal missing or empty"; continue; fi
		x=$(grep "^H OBSEXIT arr=$name att=$t " "$h")
		pj=$(grep "^H P arr=$name att=$t " "$h" | grep -o ' journal=[a-z]*')
		if [ "$pj" = " journal=same" ]; then
			[ "$(head -1 "$j" | cut -c1-12)" = "START epoch=" ] || bad "$name $t: journal does not begin with START"
			case $x in
			*" exited=1 "*)
				[ "$(grep -c '^CLOSE run=1 ' "$j")" = 1 ] && [ "$(grep -c '^CLOSE run=2 ' "$j")" = 1 ] &&
					[ "$(tail -1 "$j")" = STOP ] || bad "$name $t: journal lacks a CLOSE per run or the final STOP"
				;;
			*" exited=0 "*) ;;
			*) bad "$name $t: no observer exit record" ;;
			esac
		fi
	done
	grep -q "^ARRANGEMENT $name verdict=ok\$" "$A" && ok "$name: arrangement checks" || bad "$name: arrangement checks"
done < "$HERE/arrangements.txt"
expect "analyzer RESULT lines" "$(grep -c '^RESULT ' "$A" 2>/dev/null)" "$total"
okres=$(grep -c '^RESULT .* verdict=ok ' "$A" 2>/dev/null)
expect "analyzer RESULT lines ok" "$okres" "$total"
extra=$(grep '^RESULT ' "$A" 2>/dev/null | awk '{print $2" "$3}' | grep -vxF "$pairs" | head -1)
[ -z "$extra" ] || bad "analyzer RESULT for an attempt not in arrangements.txt: $extra"
grep -q '^CHECK C6 attribution verdict=ok$' "$A" && ok "C6 attribution" || bad "C6 attribution"
grep -q '^analysis: 0 failed$' "$A" && ok "analysis: 0 failed" || bad "analysis summary"
echo "verify $run: $fails failed"
[ "$fails" -eq 0 ]
