#!/usr/bin/env bash
# Sourced by the S16 scripts before they write to or delete under $S16_DIR (bn-3ccv).
# s16_guard new: S16_DIR must be a new, empty directory, given in canonical form, directly under
#   /var/tmp/playpen-s16; it gets the marker with a token of this cycle, exported as S16_CYCLE.
# s16_guard: S16_DIR must hold the marker with the token in S16_CYCLE. A directory of an earlier cycle is
#   refused, so nothing left or planted in it is followed.
S16_TOP=/var/tmp/playpen-s16
S16_MARKER=.s16-scratch
s16_guard() {
	local d=${S16_DIR:-} canon
	[ -n "$d" ] || { echo "S16_DIR is not set" >&2; return 1; }
	[ -d "$d" ] && [ ! -L "$d" ] || { echo "S16_DIR=$d is not an existing directory" >&2; return 1; }
	canon=$(realpath -e -- "$d") || return 1
	[ "$canon" = "$d" ] || { echo "S16_DIR=$d is not canonical ($canon)" >&2; return 1; }
	[ "$(dirname -- "$canon")" = "$S16_TOP" ] || { echo "S16_DIR=$canon is not directly under $S16_TOP" >&2; return 1; }
	case "$(basename -- "$canon")" in cycle-*) ;; *) echo "S16_DIR=$canon is not named cycle-*" >&2; return 1 ;; esac
	if [ "${1:-}" = new ]; then
		[ -z "$(ls -A -- "$canon")" ] || { echo "S16_DIR=$canon is not empty" >&2; return 1; }
		S16_CYCLE=$$-$(date +%s%N)
		export S16_CYCLE
		printf 'docs/spikes/s16 scratch\n%s\n' "$S16_CYCLE" > "$canon/$S16_MARKER"
		return 0
	fi
	[ -n "${S16_CYCLE:-}" ] && [ -f "$canon/$S16_MARKER" ] && [ ! -L "$canon/$S16_MARKER" ] \
		&& [ "$(cat -- "$canon/$S16_MARKER")" = "docs/spikes/s16 scratch"$'\n'"$S16_CYCLE" ] || {
		echo "S16_DIR=$canon was not made by the cycle now running" >&2
		return 1
	}
}
# s16_bootcheck: refuse a boot beside a QEMU guest, beside another Firecracker (another cycle's microVM; it would
# also hold the VMM's host UID), or with 40 GiB or less available (one guest at a time).
s16_bootcheck() {
	local q f avail
	q=$(pgrep -a qemu || true)
	[ -z "$q" ] || { echo "a qemu process is running; not booting: $q" >&2; return 3; }
	f=$(pgrep -a firecracker || true)
	[ -z "$f" ] || { echo "a firecracker process is running; not booting: $f" >&2; return 3; }
	avail=$(free -g | awk '/^Mem:/{print $7}')
	[ "$avail" -gt 40 ] || { echo "available memory ${avail} GiB <= 40; not booting" >&2; return 3; }
	echo "bootcheck: no qemu, no firecracker, available ${avail} GiB"
}
