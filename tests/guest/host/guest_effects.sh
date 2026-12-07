#!/usr/bin/env bash
# The host's read for tests/guest_effects.rs (bn-2ffy; S07's hostcheck.sh). runner.sh runs it after the
# guest powered off: it reads the results disk (out.img) and the small disk (tiny.img) of RUN-DIR with
# debugfs, without mounting them, and checks each expectation the guest tests left in /fx-expect on the
# results disk, one per line, DISK CHECK PATH [VALUE...], DISK out or tiny:
#   absent PATH | ino PATH N | links PATH N | mode PATH OCTAL | owner PATH UID GID | mtime PATH HEX
#   xattr PATH NAME VALUE | noxattr PATH NAME | empty DIR | content PATH TEXT
# Prints one line per check and exits 1 if any failed, if a line does not parse, or if no expectation is
# there though a test that leaves them was selected.
#
# debugfs exits 0 whatever happens and reports a missing image, a failed lookup or any other error on
# stderr only (review th-qd3mqm). So every debugfs call here must succeed: exit 0 and nothing on stderr
# but its version banner; otherwise the check fails and shows debugfs's stderr. A check reads only a
# successful result: an absence is a successful listing of the parent directory without the name, never
# a failed lookup.
set -uo pipefail
D=${1:?usage: guest_effects.sh RUN-DIR}
export DEBUGFS_PAGER=__none__
fails=0 checks=0
errf=$D/host-debugfs.err
ok() { printf 'ok    host: %s\n' "$1"; }
bad() {
	printf 'FAIL  host: %s\n' "$1"
	fails=$((fails + 1))
}
check() { # WHAT GOT WANT
	checks=$((checks + 1))
	if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got '$2', want '$3'"; fi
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
# failed WHAT: one failed check for a debugfs call that did not succeed, with its stderr.
failed() {
	checks=$((checks + 1))
	bad "$1: debugfs failed: $(grep -v '^debugfs [0-9][0-9.]* (' "$errf" | tr '\n' ' ')"
}
# run WHAT IMG REQUEST: debugfs's stdout in $got, status 1 (a failed check counted) when it failed.
run() {
	if got=$(dbg "$2" "$3"); then return 0; fi
	failed "$1"
	return 1
}
# entry LISTING NAME: inode, mode, uid and gid of NAME in an `ls -l` listing; nothing when absent.
entry() { awk -v n="$2" '$NF == n {print $1, $2, $4, $5}' <<< "$1"; }

if ! exp=$(dbg "$D/out.img" "cat /fx-expect"); then
	exp=
	if grep -qE '^(s07_metadata_rows|an_overlay_effect)' "$D/expected.txt"; then
		failed "the expectations in /fx-expect on the results disk"
	else
		ok "no test that leaves expectations was selected"
	fi
elif [ -z "$exp" ]; then
	bad "no expectations in /fx-expect on the results disk"
fi
while read -r disk what path a b; do
	[ -n "$disk" ] || continue
	case $disk in out | tiny) img=$D/$disk.img ;; *) bad "unparsed line: $disk $what $path $a $b"; continue ;; esac
	[ -f "$img" ] || { bad "$img is missing"; continue; }
	what_path="$disk $path"
	case $what in
	absent | ino | mode | owner)
		run "$what_path $what" "$img" "ls -l $(dirname -- "$path")" || continue
		e=$(entry "$got" "$(basename -- "$path")")
		case $what in
		absent) check "$what_path absent" "$e" "" ;;
		ino) check "$what_path inode" "${e%% *}" "$a" ;;
		mode) check "$what_path mode" "$(cut -d' ' -f2 <<< "$e")" "$a" ;;
		owner) check "$what_path owner" "$(cut -d' ' -f3,4 <<< "$e")" "$a $b" ;;
		esac
		;;
	links)
		run "$what_path links" "$img" "stat $path" || continue
		check "$what_path links" "$(sed -n 's/.*Links: *\([^ ]*\).*/\1/p' <<< "$got" | head -1)" "$a"
		;;
	mtime)
		run "$what_path mtime" "$img" "stat $path" || continue
		check "$what_path mtime" "$(sed -n 's/^ *mtime: *\(0x[0-9a-f]*\).*/\1/p' <<< "$got" | head -1)" "$a"
		;;
	xattr)
		run "$what_path $a" "$img" "ea_list $path" || continue
		check "$what_path $a" "$(grep -cF "$a (${#b}) = \"$b\"" <<< "$got")" 1
		;;
	noxattr)
		run "$what_path no $a" "$img" "ea_list $path" || continue
		check "$what_path no $a" "$(grep -cF "$a (" <<< "$got")" 0
		;;
	empty)
		run "$what_path empty" "$img" "ls -l $path" || continue
		check "$what_path empty" "$(awk 'NF >= 8 && $NF != "." && $NF != ".."' <<< "$got" | wc -l)" 0
		;;
	content)
		run "$what_path content" "$img" "cat $path" || continue
		check "$what_path content" "$got" "$a"
		;;
	*) bad "unparsed line: $disk $what $path $a $b" ;;
	esac
done <<< "$exp"
echo "host: $checks checks, $fails failed"
[ "$fails" -eq 0 ]
