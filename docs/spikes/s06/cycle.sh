#!/usr/bin/env bash
# Build, stage, boot once, fetch the results into $S06_DIR/RUN, analyze, and verify (verify.sh: QEMU
# status, guest end marker, one analyzer result per test in tests.txt, every verdict as expected,
# every program attached). Exits non-zero if any stage or check failed.
# Usage: S06_DIR=/scratch/dir cycle.sh RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S06_DIR:?set S06_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s06_guard new || exit 2
run=${1:-}
case $run in "" | *[!A-Za-z0-9_-]*) echo "cycle.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ ! -e "$D/$run" ] || { echo "cycle.sh: $D/$run exists; give a new RUN name" >&2; exit 2; }
bash "$HERE/build.sh"
bash "$HERE/stage.sh" > "$D/stage.log" 2>&1 || { echo "stage failed; see $D/stage.log" >&2; exit 1; }
status=0 pre=0
bash "$HERE/boot.sh" > "$D/serial-$run.log" 2>&1 || status=$?
mkdir -p "$D/$run"
echo "$status" > "$D/$run/boot.status"
bash "$HERE/fetch.sh" "$run" > /dev/null || { echo "fetch failed" >&2; pre=1; }
python3 "$HERE/analyze.py" "$D/$run" "$HERE/tests.txt" > "$D/$run/analysis.txt" || { echo "analyze failed" >&2; pre=1; }
grep -vE '^\[|SeaBIOS|Booting|Probing' "$D/serial-$run.log" | tail -40 || true # display only
v=0
bash "$HERE/verify.sh" "$run" | tee "$D/$run/verify.txt" || v=$?
[ "$pre" -eq 0 ] || { echo "cycle $run: a fetch or analysis step failed" >&2; exit 1; }
exit "$v"
