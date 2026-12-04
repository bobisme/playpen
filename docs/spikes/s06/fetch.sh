#!/usr/bin/env bash
# Copy every file from the results disk into $S06_DIR/RUN (debugfs, no mount). Usage: fetch.sh RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S06_DIR:?set S06_DIR}
. "$HERE/guard.sh"
s06_guard || exit 2
case ${1:-} in "" | *[!A-Za-z0-9_-]*) echo "fetch.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
O=$D/$1
# A real directory of its own per run: not a symlink, and holding nothing but the boot status
# cycle.sh writes first, so a reused RUN name cannot mix in an earlier run's files.
if [ -L "$O" ] || { [ -e "$O" ] && [ ! -d "$O" ]; }; then
	echo "fetch.sh: $O is not a directory of its own; give a new RUN name" >&2
	exit 1
fi
if [ -e "$O" ] && [ -n "$(ls -A -- "$O" | grep -vx boot.status)" ]; then
	echo "fetch.sh: $O holds an earlier run's files; give a new RUN name" >&2
	exit 1
fi
mkdir -p "$O"
[ "$(realpath -e -- "$O")" = "$D/$1" ] || { echo "fetch.sh: $O resolves outside $D" >&2; exit 1; }
for f in $(debugfs -R 'ls -p /' "$D/out.img" 2>/dev/null | awk -F/ '$6!="" && $6!="." && $6!=".." && $6!="lost+found"{print $6}'); do
	case $f in *[!A-Za-z0-9._-]* | .*) echo "fetch.sh: skipping result name '$f'" >&2; continue ;; esac
	[ ! -L "$O/$f" ] || { echo "fetch.sh: $O/$f is a symlink" >&2; exit 1; }
	debugfs -R "cat /$f" "$D/out.img" > "$O/$f" 2>/dev/null
done
ls "$O"
