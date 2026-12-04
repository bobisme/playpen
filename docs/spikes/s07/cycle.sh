#!/usr/bin/env bash
# Build, stage, boot once with STEPS, fetch the results into $S07_DIR/RUN, summarize, and verify
# (verify.sh: QEMU status, guest end marker, result counts, attachment, host read of the disks).
# Exits non-zero if any stage or check failed. Usage: S07_DIR=/scratch/dir cycle.sh STEPS RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S07_DIR:?set S07_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s07_guard new || exit 2
steps=$1 run=$2
case $run in "" | *[!A-Za-z0-9_-]*) echo "cycle.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ ! -e "$D/$run" ] || { echo "cycle.sh: $D/$run exists; give a new RUN name" >&2; exit 2; }
bash "$HERE/build.sh"
bash "$HERE/stage.sh" > "$D/stage.log" 2>&1 || { echo "stage failed; see $D/stage.log" >&2; exit 1; }
status=0 pre=0
bash "$HERE/boot.sh" "$steps" > "$D/serial-$run.log" 2>&1 || status=$?
mkdir -p "$D/$run"
echo "$status" > "$D/$run/boot.status"
bash "$HERE/fetch.sh" "$run" > /dev/null || { echo "fetch failed" >&2; pre=1; }
if [ -s "$D/$run/paths.txt" ]; then
	python3 "$HERE/analyze.py" "$D/$run/paths.txt" > "$D/$run/summary.txt" || { echo "analyze failed" >&2; pre=1; }
fi
if ls "$D/$run"/bench-*.txt > /dev/null 2>&1; then
	python3 "$HERE/bench.py" "$D/$run"/bench-*.txt > "$D/$run/bench-summary.txt" || { echo "bench summary failed" >&2; pre=1; }
fi
grep -vE '^\[|SeaBIOS|Booting|Probing|^EV ' "$D/serial-$run.log" | tail -30 || true  # display only
v=0
bash "$HERE/verify.sh" "$steps" "$run" | tee "$D/$run/verify.txt" || v=$?
[ "$pre" -eq 0 ] || { echo "cycle $run: a fetch or summary step failed" >&2; exit 1; }
exit "$v"
