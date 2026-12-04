#!/usr/bin/env bash
# Copy every top-level file from the results disk into $S08_DIR/RUN, and from the tiny and eio disks into
# RUN/tiny and RUN/eio (debugfs, no mount: what reached the disk, not a page cache). Usage: fetch.sh RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S08_DIR:?set S08_DIR}
. "$HERE/guard.sh"
s08_guard || exit 2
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
fetch_img() { # IMAGE DESTDIR
	local img=$1 dst=$2 f list
	mkdir -p "$dst"
	[ ! -L "$dst" ] || { echo "fetch.sh: $dst is a symlink" >&2; exit 1; }
	list=$(debugfs -R 'ls -p /' "$img") || { echo "fetch.sh: debugfs ls of $img failed" >&2; exit 1; }
	for f in $(echo "$list" | awk -F/ '$6!="" && $6!="." && $6!=".." && $6!="lost+found"{print $6}'); do
		case $f in *[!A-Za-z0-9._-]* | .*) echo "fetch.sh: skipping result name '$f'" >&2; continue ;; esac
		[ ! -L "$dst/$f" ] || { echo "fetch.sh: $dst/$f is a symlink" >&2; exit 1; }
		debugfs -R "cat /$f" "$img" > "$dst/$f" 2> "$D/debugfs.err" || { echo "fetch.sh: debugfs cat $f failed" >&2; exit 1; }
	done
}
fetch_img "$D/out.img" "$O"
fetch_img "$D/tiny.img" "$O/tiny"
fetch_img "$D/eio.img" "$O/eio"
ls "$O" "$O/tiny" "$O/eio"
