#!/usr/bin/env bash
# Decide whether one guest run succeeded. Usage: verify.sh STEPS RUN (S07_DIR set).
# Reads $S07_DIR/RUN/boot.status, the serial log and the fetched results. Prints one line per check
# and exits 1 if any failed: QEMU's exit status, the guest's end marker, every step's output present,
# for paths the expected RESULT count with every result ok and every program attached, for overlay
# its result, for bench every run's status and program count, and the host's read of the disks.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S07_DIR:?set S07_DIR}
steps=$1 run=$2 O=$D/$2
fails=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
expect() { if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi; }
has() { case ",$steps," in *",$1,"*) return 0 ;; esac; return 1; }

expect "qemu exit status" "$(cat "$O/boot.status" 2>/dev/null || echo missing)" 0
grep -q '^=== done ' "$D/serial-$run.log" 2>/dev/null && ok "guest reached its end marker" || bad "guest end marker missing in serial-$run.log"
total=
if has paths; then
	P=$O/paths.txt
	if [ -s "$P" ]; then
		want=$("$D/build/driver" list | wc -l)
		expect "paths RESULT lines" "$(grep -c '^RESULT ' "$P")" "$want"
		expect "paths results not ok" "$(grep '^RESULT ' "$P" | grep -vc ' truth=ok ')" 0
		expect "paths ATTACH-FAIL lines" "$(grep -c '^ATTACH-FAIL' "$P")" 0
		att=$(sed -n 's/^ATTACH \([0-9]*\) of \([0-9]*\) programs$/\1 \2/p' "$P")
		total=${att#* }
		expect "paths programs attached of total" "${att% *}" "${total:-none}"
		expect "paths ring-buffer reservation failures" "$(sed -n 's/^STATS .*reserve_fail=\([0-9]*\)$/\1/p' "$P")" 0
		[ -s "$O/summary.txt" ] && ok "summary.txt written" || bad "summary.txt missing or empty"
		if python3 "$HERE/bindcheck.py" "$P" > "$O/bindcheck.txt" 2>&1; then ok "bindcheck: $(tail -1 "$O/bindcheck.txt")"
		else bad "bindcheck: $(tail -1 "$O/bindcheck.txt") (see $O/bindcheck.txt)"; fi
	else
		bad "paths.txt missing or empty"
	fi
	if bash "$HERE/hostcheck.sh" > "$O/hostcheck.txt" 2>&1; then ok "hostcheck: $(tail -1 "$O/hostcheck.txt")"
	else bad "hostcheck: $(tail -1 "$O/hostcheck.txt") (see $O/hostcheck.txt)"; fi
fi
if has overlay; then
	V=$O/overlay.txt
	expect "overlay result" "$(grep -c '^RESULT ovl .* truth=ok ' "$V" 2>/dev/null)" 1
	expect "overlay exit" "$(grep -c '^EXIT overlay status=0$' "$V" 2>/dev/null)" 1
fi
if has bench; then
	nskip=$(sed -n 's/^\t*REC=//p' "$HERE/init.sh" | tr ',' '\n' | grep -c .)
	for set in all nosysexit recommended; do
		case $set in all) wantp=$total ;; nosysexit) wantp=$((total - 1)) ;; recommended) wantp=$((total - nskip)) ;; esac
		for w in sysloop build sysloop-enrolled build-enrolled; do
			f=$O/bench-$w-$set.txt
			[ -s "$f" ] || { bad "bench $w $set: file missing"; continue; }
			n=$(grep -c '^BENCH ' "$f")
			nz=$(grep '^BENCH ' "$f" | grep -vc ' status=0 ')
			progs=$(grep '^BENCH .* probes=on ' "$f" | sed -n 's/.* programs=\([0-9]*\)$/\1/p' | sort -u | tr '\n' ' ')
			[ "$n" -ge 20 ] && [ "$nz" -eq 0 ] && [ "$progs" = "$wantp " ] \
				&& ok "bench $w $set: $n runs, all status 0, $progs programs" \
				|| bad "bench $w $set: $n runs, $nz nonzero status, programs '$progs' want '$wantp'"
		done
	done
	[ -s "$O/bench-summary.txt" ] && ok "bench-summary.txt written" || bad "bench-summary.txt missing"
fi
echo "verify $run: $fails failed"
[ "$fails" -eq 0 ]
