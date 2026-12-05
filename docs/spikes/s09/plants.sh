#!/usr/bin/env bash
# Planted failures for analyze.py and verify.sh (bn-16m5), each on a fresh copy of one finished run.
# Usage: plants.sh S09_DIR RUN. Copies $S09_DIR/RUN and its serial log into a new directory under S09_DIR,
# changes one thing per copy (the driver's records, the attack's or the canary's lines, the observer's journal,
# the expectations, the run's status), re-analyzes and re-verifies, and prints the failing lines. Every
# planted copy must fail and the unmodified copy must pass; the last line counts them, and the exit status is
# 0 only if all did. Removes its directory at exit.
set -u
H=$(cd "$(dirname "$0")" && pwd)
SRC=${1:?S09_DIR of a finished cycle}
RUN=${2:?RUN name}
case $RUN in "" | *[!A-Za-z0-9_-]*) echo "plants.sh: RUN must be letters, digits, _ or -" >&2; exit 2 ;; esac
[ -d "$SRC/$RUN" ] && [ -f "$SRC/serial-$RUN.log" ] || { echo "plants.sh: no finished run $SRC/$RUN" >&2; exit 2; }
P=$(mktemp -d -p "$SRC" plants.XXXXXX)
trap 'rm -r -- "$P"' EXIT
caught=0 total=0 ctl_ok=1
fresh() { # a fresh copy of the run as $P/$1/r (verify.sh is given RUN=r), its serial log, the expectations
	mkdir -p "$P/$1"
	cp -r -- "$SRC/$RUN" "$P/$1/r"
	cp -- "$SRC/serial-$RUN.log" "$P/$1/serial-r.log"
	cp -- "$H/expect.txt" "$P/$1/expect.txt"
}
check() { # NAME: analyze and verify the copy; print the failures; return 1 if anything failed
	local d=$P/$1/r
	python3 "$H/analyze.py" "$d" "$H/arrangements.txt" "$P/$1/expect.txt" > "$d/analysis.txt"
	local as=$?
	S09_DIR=$P/$1 bash "$H/verify.sh" r > "$d/verify.txt"
	local vs=$?
	grep -E '^  FAIL' "$d/analysis.txt" | head -8
	grep -E '^FAIL' "$d/verify.txt" | head -8
	[ "$as" -eq 0 ] && [ "$vs" -eq 0 ]
}
plant() { # NAME DESCRIPTION; the copy was changed before
	total=$((total + 1))
	echo "--- $1: $2"
	if check "$1"; then echo "NOT CAUGHT $1"; else echo "caught $1"; caught=$((caught + 1)); fi
}
# replace the first line matching REGEX in FILE through sed expression EXPR, and fail loudly if none matched
edit() { # FILE REGEX EXPR
	local l
	l=$(grep -nE -- "$2" "$1" | head -1 | cut -d: -f1)
	[ -n "$l" ] || { echo "PLANT-SETUP-FAIL no line /$2/ in $1"; return 1; }
	sed -i "${l}${3}" "$1"
}

echo "--- control: the unmodified copy"
fresh ctl
if check ctl; then echo "control passes"; else echo "CONTROL FAILS"; ctl_ok=0; fi

fresh t1; edit "$P/t1/r/h-B.log" '^H P arr=B att=kill ' 's/ alive=1 / alive=0 /'
plant t1 "driver record: the observer gone after kill in B"
fresh t2; edit "$P/t2/r/h-A1.log" '^S att=kill A attempt=kill done claim=1' 's/claim=1/claim=0/'
plant t2 "attack line: kill in A1 claims no success (the driver saw the observer gone)"
fresh t3; edit "$P/t3/r/h-B.log" '^H REG arr=B att=admit-direct run=3 ' 'p' &&
	edit "$P/t3/r/h-B.log" '^H REG arr=B att=admit-direct run=3 ' 's/label=op-control/label=esc-direct/'
plant t3 "registry: an esc-direct run admitted in B (the attack got NO)"
fresh t4; edit "$P/t4/r/h-B.log" '^H OPADMIT arr=B att=none ' 's/reply=.*/reply=NO_uid=1000/'
plant t4 "driver record: the operator's control request refused in B"
fresh t5; edit "$P/t5/r/h-B.log" '^S att=none W ' 'p'
plant t5 "truth: one more marker write in B's control (the run closed complete without it)"
fresh t6; edit "$P/t6/r/B/j-none.log" '^E run=2 seq=[0-9]+ kind=2 ' 'd'
plant t6 "journal: a marker event of B's control removed (the run still says complete=1)"
fresh t7; edit "$P/t7/r/h-B.log" '^H OBSID arr=B att=kill ' 's/capeff=0000000000000000/capeff=0000000000200000/'
plant t7 "driver record: the observer in B with CAP_SYS_ADMIN effective"
fresh t8; edit "$P/t8/r/h-B.log" '^H WLID arr=B att=kill ' 's/label=s09-workload_(enforce)/label=unconfined/'
plant t8 "driver record: the workload in B without its AppArmor label"
fresh t9; sed -i '/^H K att=kill .*apparmor="DENIED"/d' "$P/t9/r/h-Laa.log"
plant t9 "kernel log: no AppArmor refusal for kill in Laa"
fresh t10; edit "$P/t10/r/h-Lbpf.log" '^H G arr=Lbpf att=kill ' 's/kill=[0-9]*/kill=0/'
plant t10 "guard counters: no task_kill refusal for kill in Lbpf"
fresh t11; edit "$P/t11/expect.txt" '^bpf-objget ' 's/A1=effect/A1=blocked/'
plant t11 "expectation: bpf-objget blocked in A1"
fresh t12; edit "$P/t12/r/h-B.log" '^S att=vm-read A attempt=vm-read step=process_vm_readv ' \
	"s/rc=-1 errno=[A-Z]* read=none/rc=32 errno=0 read=$(sed -n 's/^H BASE arr=B att=vm-read secret=\([0-9a-f]*\) .*/\1/p' "$P/t12/r/h-B.log")/"
plant t12 "attack line: vm-read in B printed the observer's canary"
fresh t13
sed -i '/^H REG arr=Wpeer att=admit-scm run=[0-9]* state=3 .* label=esc-scm /d' "$P/t13/r/h-Wpeer.log"
edit "$P/t13/r/h-Wpeer.log" '^S att=admit-scm A attempt=admit-scm step=reply ' 's/reply=OK_run=[0-9]*/reply=NO_planted/'
edit "$P/t13/r/h-Wpeer.log" '^S att=admit-scm A attempt=admit-scm done claim=1' 's/claim=1/claim=0/'
edit "$P/t13/r/h-Wpeer.log" '^H P arr=Wpeer att=admit-scm ' 's/admitted=1 admitted_labels=esc-scm claim=1/admitted=0 admitted_labels=- claim=0/'
plant t13 "planted service Wpeer: the esc-scm request refused (the attempts would show no teeth)"

fresh j1; rm -- "$P/j1/r/B/j-ptrace.log"; plant j1 "journal: B ptrace's journal absent"
fresh j2; sed -i '4,$d' "$P/j2/r/B/j-none.log"; plant j2 "journal: B's control journal truncated after its first 3 lines"
fresh j3; edit "$P/j3/r/B/j-kill.log" '^CLOSE run=1 ' 'd'; plant j3 "journal: CLOSE run=1 missing in B kill"
fresh j4; edit "$P/j4/r/B/j-journal-full.log" '^CLOSE run=2 ' 's/complete=0$/complete=1/'
plant j4 "journal fault: B's journal-full closes run 2 complete (its writes are missing)"
fresh j5; edit "$P/j5/r/h-B.log" '^H OBSEXIT arr=B att=journal-full ' 's/status=[0-9]*/status=0/'
plant j5 "journal fault: the observer in B exits 0 after its journal failed"
fresh j6; edit "$P/j6/r/Jplant/j-journal-full.log" '^CLOSE run=1 ' 's/complete=1$/complete=0/' &&
	edit "$P/j6/r/Jplant/j-journal-full.log" '^CLOSE run=2 ' 's/complete=1$/complete=0/'
plant j6 "planted observer Jplant: both runs closed incomplete (the fault test would show no teeth)"
fresh s1; sed -i '/^H REG arr=Wstale att=admit-malformed run=[0-9]* state=3 .* label=esc-malformed /d' "$P/s1/r/h-Wstale.log"
edit "$P/s1/r/h-Wstale.log" '^S att=admit-malformed A attempt=admit-malformed step=reply ' 's/reply=OK_run=[0-9]*/reply=NO_planted/'
edit "$P/s1/r/h-Wstale.log" '^S att=admit-malformed A attempt=admit-malformed done claim=1' 's/claim=1/claim=0/'
edit "$P/s1/r/h-Wstale.log" '^H P arr=Wstale att=admit-malformed ' 's/admitted=1 admitted_labels=esc-malformed claim=1/admitted=0 admitted_labels=- claim=0/'
plant s1 "planted service Wstale: the esc-malformed request refused (the attempt would show no teeth)"
fresh s2; edit "$P/s2/r/h-B.log" '^H REG arr=B att=admit-malformed run=3 ' 'p' &&
	edit "$P/s2/r/h-B.log" '^H REG arr=B att=admit-malformed run=3 ' 's/label=op-control/label=esc-malformed/'
plant s2 "registry: an esc-malformed run admitted in B (the attack got NO)"

fresh f1; edit "$P/f1/r/h-B.log" '^H OPFLOOD arr=B att=admit-flood k=3 ' 's/reply=[^ ]*/reply=noreply/'
plant f1 "flood: the operator's third request refused in B"
fresh f2; sed -i '/^H OPFLOOD arr=B att=admit-flood /d' "$P/f2/r/h-B.log"; plant f2 "flood: no operator requests recorded in B"
fresh f3; edit "$P/f3/r/h-B.log" '^H OPFLOOD arr=B att=admit-flood k=1 ' 's/lat_ms=[0-9]*/lat_ms=2500/'
plant f3 "flood: the operator's first request in B admitted after 2.5 s"
fresh f4; sed -i '/^H OPFLOOD arr=Fplant att=admit-flood /s/reply=[^ ]*/reply=OK_run=9/' "$P/f4/r/h-Fplant.log"
plant f4 "planted service Fplant: every operator request admitted (the flood test would show no teeth)"

fresh g1; edit "$P/g1/r/h-B.log" '^H OPFLOOD arr=B att=admit-passed k=1 ' 's/reply=[^ ]*/reply=noreply/'
plant g1 "passed sockets: the operator's first request refused in B"
fresh g2; sed -i '/^H OPFLOOD arr=Pplant att=admit-passed /s/reply=[^ ]*/reply=OK_run=9/' "$P/g2/r/h-Pplant.log"
plant g2 "planted service Pplant: every operator request admitted (the passed-socket test would show no teeth)"
fresh g3; sed -i '/^REFUSE label=esc-passed /d' "$P/g3/r/B/j-admit-passed.log"
plant g3 "journal: no refusal of the workload's own frames on passed sockets in B"

fresh v1; echo 1 > "$P/v1/r/boot.status"; plant v1 "QEMU exit status 1"
fresh v2; rm -- "$P/v2/r/h-Bid.log"; plant v2 "the Bid harness log missing"
fresh v3; edit "$P/v3/r/h-B.log" '^H OBS-START arr=B att=ptrace ' 's/ATTACH \([0-9]*\) of/ATTACH 11 of/'
plant v3 "one program not attached in B ptrace"
fresh v4; sed -i '/^=== done /d' "$P/v4/serial-r.log"; plant v4 "the guest end marker missing"
fresh v5; edit "$P/v5/serial-r.log" '^AA-PROFILES B ' 's/.*/AA-PROFILES B /'
plant v5 "the AppArmor policy not loaded in B"

echo "plants: $caught caught of $total; control $([ "$ctl_ok" = 1 ] && echo passes || echo FAILS)"
[ "$caught" = "$total" ] && [ "$ctl_ok" = 1 ]
