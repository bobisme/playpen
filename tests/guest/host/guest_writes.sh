#!/usr/bin/env bash
# The host's read for tests/guest_writes.rs (bn-28xt; S07's hostcheck.sh for content writes). runner.sh
# runs it after the guest powered off: it reads the results disk (out.img), the small disk (tiny.img) and
# the failing disk (eio.img) of RUN-DIR with debugfs, without mounting them, and checks each expectation
# the guest tests left in /wr-expect on the results disk, one per line:
#   DISK sha PATH HEX    the file's whole content has SHA-256 HEX; DISK is out, tiny or eio
# Prints one line per check and exits 1 if any failed, if a line does not parse, or if no expectation is
# there though a test that leaves them was selected.
#
# debugfs exits 0 whatever happens and reports a missing image, a failed lookup or any other error on
# stderr only (review th-qd3mqm). So every debugfs call here must succeed: exit 0 and nothing on stderr
# but its version banner; otherwise the check fails and shows debugfs's stderr.
set -uo pipefail
D=${1:?usage: guest_writes.sh RUN-DIR}
export DEBUGFS_PAGER=__none__
fails=0 checks=0
errf=$D/host-debugfs.err
dumpf=$D/host-dump.bin
ok() { printf 'ok    host: %s\n' "$1"; }
bad() {
	printf 'FAIL  host: %s\n' "$1"
	fails=$((fails + 1))
}
# dbg IMG REQUEST: debugfs's stdout, and status 0, only when debugfs succeeded; else status 1, with
# its stderr kept in $errf.
dbg() {
	local out rc
	out=$(debugfs -R "$2" "$1" 2> "$errf")
	rc=$?
	if [ "$rc" -ne 0 ] || grep -qv '^debugfs [0-9][0-9.]* (' "$errf"; then
		return 1
	fi
	printf '%s\n' "$out"
}
failed() {
	checks=$((checks + 1))
	bad "$1: debugfs failed: $(grep -v '^debugfs [0-9][0-9.]* (' "$errf" | tr '\n' ' ')"
}

if ! exp=$(dbg "$D/out.img" "cat /wr-expect"); then
	exp=
	if grep -qE '^(s07_content_rows|enospc_|eio_|successful_truncate|async_direct)' "$D/expected.txt"; then
		failed "the expectations in /wr-expect on the results disk"
	else
		ok "no test that leaves expectations was selected"
	fi
elif [ -z "$exp" ]; then
	bad "no expectations in /wr-expect on the results disk"
fi
while read -r disk what path want extra; do
	[ -n "$disk" ] || continue
	case $disk in out | tiny | eio) img=$D/$disk.img ;; *) bad "unparsed line: $disk $what $path $want $extra"; continue ;; esac
	[ -f "$img" ] || { bad "$img is missing"; continue; }
	case $what in
	sha)
		case $path$want in *[[:space:]]* | "") bad "unparsed line: $disk $what $path $want"; continue ;; esac
		rm -f -- "$dumpf"
		if ! dbg "$img" "dump $path $dumpf" > /dev/null || [ ! -f "$dumpf" ]; then
			failed "$disk $path content"
			continue
		fi
		checks=$((checks + 1))
		got=$(sha256sum < "$dumpf" | cut -d' ' -f1)
		if [ "$got" = "$want" ]; then
			ok "$disk $path content: sha256 $got ($(stat -c %s -- "$dumpf") bytes)"
		else
			bad "$disk $path content: sha256 $got ($(stat -c %s -- "$dumpf") bytes), want $want"
		fi
		;;
	*) bad "unparsed line: $disk $what $path $want $extra" ;;
	esac
done <<< "$exp"
rm -f -- "$dumpf"
echo "host: $checks checks, $fails failed"
[ "$fails" -eq 0 ]
