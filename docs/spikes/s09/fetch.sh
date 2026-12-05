#!/usr/bin/env bash
# Copy the results disk into $S09_DIR/RUN with debugfs, no mount: the top-level files and the files of each
# arrangement directory, regular files only, names checked. Usage: fetch.sh RUN
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR}
. "$HERE/guard.sh"
s09_guard || exit 2
case ${1:-} in "" | *[!A-Za-z0-9_-]*) echo "fetch.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
O=$D/$1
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
img=$D/out.img
# debugfs ls -p: /inode/mode/uid/gid/name/size/; mode 100xxx is a regular file, 40xxx a directory
fetch_dir() { # IMAGE-DIR DESTDIR
	local src=$1 dst=$2 list mode name size path
	mkdir -p "$dst"
	[ ! -L "$dst" ] || { echo "fetch.sh: $dst is a symlink" >&2; exit 1; }
	list=$(debugfs -R "ls -p $src" "$img") || { echo "fetch.sh: debugfs ls $src failed" >&2; exit 1; }
	while IFS=/ read -r _ _ mode _ _ name size _; do
		case $name in "" | . | .. | lost+found) continue ;; esac
		case $name in *[!A-Za-z0-9._-]* | .*) echo "fetch.sh: skipping result name '$name'" >&2; continue ;; esac
		if [ "$src" = / ]; then path=/$name; else path=$src/$name; fi
		case $mode in
		100* | 0100*)
			[ ! -L "$dst/$name" ] || { echo "fetch.sh: $dst/$name is a symlink" >&2; exit 1; }
			debugfs -R "cat $path" "$img" > "$dst/$name" 2> "$D/debugfs.err" ||
				{ echo "fetch.sh: debugfs cat $path failed" >&2; exit 1; }
			# debugfs exits 0 when it cannot read the file: compare with the size the listing gave
			[ "$(stat -c %s "$dst/$name")" = "$size" ] ||
				{ echo "fetch.sh: $path: got $(stat -c %s "$dst/$name") bytes, the image lists $size" >&2; exit 1; }
			;;
		40* | 040*)
			if [ "$src" = / ]; then fetch_dir "$path" "$dst/$name"; fi
			;;
		esac
	done <<< "$list"
}
fetch_dir / "$O"
ls "$O" | head -40
