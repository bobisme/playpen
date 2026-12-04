#!/usr/bin/env bash
# Sourced by build.sh, stage.sh and cycle.sh before they write to or delete under $S06_DIR.
# s06_guard: refuse unless S06_DIR is an existing directory, given in canonical form, not / or a
# direct child of /, not $HOME or a direct child of $HOME, outside the repository, and either empty
# (it then gets the marker) or holding the marker of the cycle now running. Prints the reason and returns 1.
# A scratch directory serves one cycle only: `s06_guard new` (cycle.sh) requires it empty, writes the
# marker with a token of this cycle and exports S06_CYCLE; `s06_guard` (build.sh, stage.sh, fetch.sh)
# accepts only that marker with that token. An earlier cycle's directory, whatever it now holds, is
# refused, so nothing left or planted in it (a symlink at build/, gen/, eiotree, root) is followed.
S06_MARKER=.s06-scratch
S06_MARKER_TEXT="docs/spikes/s06 scratch directory; everything here may be deleted by stage.sh"
s06_guard() {
	local d=${S06_DIR:-} here repo canon parent
	here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
	[ -n "$d" ] || { echo "S06_DIR is not set" >&2; return 1; }
	[ -d "$d" ] && [ ! -L "$d" ] || { echo "S06_DIR=$d is not an existing directory" >&2; return 1; }
	canon=$(realpath -e -- "$d") || return 1
	[ "$canon" = "$d" ] || { echo "S06_DIR=$d is not canonical (it resolves to $canon)" >&2; return 1; }
	parent=$(dirname -- "$canon")
	case "$canon" in /) echo "S06_DIR is /" >&2; return 1 ;; esac
	[ "$parent" != / ] || { echo "S06_DIR=$canon is a top-level directory" >&2; return 1; }
	if [ -n "${HOME:-}" ]; then
		local home
		home=$(realpath -e -- "$HOME")
		[ "$canon" != "$home" ] || { echo "S06_DIR is \$HOME" >&2; return 1; }
		[ "$parent" != "$home" ] || { echo "S06_DIR=$canon is at the top level of \$HOME" >&2; return 1; }
		case "$home/" in "$canon"/*) echo "S06_DIR=$canon contains \$HOME" >&2; return 1 ;; esac
	fi
	repo=$(git -C "$here" rev-parse --show-toplevel) || { echo "cannot find the repository" >&2; return 1; }
	local r
	for r in "$repo" "$(git -C "$here" rev-parse --path-format=absolute --git-common-dir | xargs dirname)"; do
		r=$(realpath -e -- "$r")
		case "$canon/" in "$r"/*) echo "S06_DIR=$canon is inside the repository $r" >&2; return 1 ;; esac
		case "$r/" in "$canon"/*) echo "S06_DIR=$canon contains the repository $r" >&2; return 1 ;; esac
	done
	if [ "${1:-}" = new ]; then
		[ -z "$(ls -A -- "$canon")" ] || { echo "S06_DIR=$canon is not empty; each cycle needs a new, empty directory" >&2; return 1; }
		S06_CYCLE=$$-$(date +%s%N)
		export S06_CYCLE
		printf '%s\n%s\n' "$S06_MARKER_TEXT" "$S06_CYCLE" > "$canon/$S06_MARKER"
		return 0
	fi
	local want="$S06_MARKER_TEXT"$'\n'"${S06_CYCLE:-}"
	[ -n "${S06_CYCLE:-}" ] && [ -f "$canon/$S06_MARKER" ] && [ ! -L "$canon/$S06_MARKER" ] \
		&& [ "$(cat -- "$canon/$S06_MARKER")" = "$want" ] || {
		echo "S06_DIR=$canon was not made by the cycle now running; run cycle.sh in a new, empty directory" >&2
		return 1
	}
}
