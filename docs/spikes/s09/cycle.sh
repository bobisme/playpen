#!/usr/bin/env bash
# Build, fetch and check the apparmor package, stage, boot once, fetch the results into $S09_DIR/RUN, analyze
# against the ground truth and verify (verify.sh); records the SHA-256 of the images, the serial log and the
# fetched files in RUN/sha256.txt and deletes the images. Exits non-zero if any stage or check failed.
# Usage: S09_DIR=/scratch/dir cycle.sh RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR to an empty scratch directory outside the repository}
. "$HERE/guard.sh"
s09_guard new || exit 2
run=${1:-}
case $run in "" | *[!A-Za-z0-9_-]*) echo "cycle.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ ! -e "$D/$run" ] || { echo "cycle.sh: $D/$run exists; give a new RUN name" >&2; exit 2; }
bash "$HERE/build.sh"
bash "$HERE/fetch-apparmor.sh" | tee "$D/apparmor-package.txt"
bash "$HERE/stage.sh" > "$D/stage.log" 2>&1 || { echo "stage failed; see $D/stage.log" >&2; exit 1; }
status=0 pre=0
bash "$HERE/boot.sh" > "$D/serial-$run.log" 2>&1 || status=$?
mkdir -p "$D/$run"
echo "$status" > "$D/$run/boot.status"
bash "$HERE/fetch.sh" "$run" > /dev/null || { echo "fetch failed" >&2; pre=1; }
python3 "$HERE/analyze.py" "$D/$run" "$HERE/arrangements.txt" "$HERE/expect.txt" > "$D/$run/analysis.txt" || {
	echo "analyze reported failures" >&2
	pre=1
}
# hashes of the images, the serial log and every fetched file, then the images go (they stay out of the repository)
(cd "$D" && sha256sum root.img out.img "serial-$run.log" && cd "$run" && find . -type f ! -name analysis.txt ! -name verify.txt | sort | xargs sha256sum) > "$D/$run/sha256.txt"
rm -f -- "$D/root.img" "$D/out.img"
grep -vE '^\[|SeaBIOS|Booting|Probing' "$D/serial-$run.log" | grep -E '^(===|AA-|YAMA|harness exit|LSM|KERNEL)' || true # display only
v=0
bash "$HERE/verify.sh" "$run" | tee "$D/$run/verify.txt" || v=$?
[ "$pre" -eq 0 ] || { echo "cycle $run: a fetch or analysis step failed" >&2; exit 1; }
exit "$v"
