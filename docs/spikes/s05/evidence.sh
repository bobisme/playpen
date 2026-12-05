#!/usr/bin/env bash
# Print the cited evidence of one finished run (results/evidence.txt): for each test of arrangement B, the
# fixture's truth (H records, the workload's steps, the broker's decisions, the receiver's count) and the
# journal's decisive lines. Usage: evidence.sh RUNDIR. A reading aid only; analyze.py makes the decisions.
set -u
cd "${1:?RUNDIR}" || exit 2
tests="file-write udp-sendto udp-connected cg-depart cg-stayout broker-spend file-denied udp-denied cg-denied
broker-denied file-permit udp-permit cg-permit broker-permit file-efault udp-efault cg-ebusy broker-enospc broker-max
broker-max-denied replay
clean"
fix='^H (WL|CHILD-ID|TARGET|CGIDS|TRUTH-[A-Z-]+|INJECT|POLICY-CHANGE|LEDGER-FULL) arr=B test=%s |^H REAPED arr=B test=%s .* who=(wl|other) |^S test=%s S wl (step|child)|^B test=%s B (SPEND|REFUSE|REVOKE)'
jr='^(POLICY gen=2|VIOLATION|ATTEMPT|FAILED|REJECT|RESPOND|REVOKE|FREEZE|KILL|CGROUP-KILL|LIVE-ZERO|HELPER-EFFECT|RETURN|MOVE-PERMITTED|CLOSE run=1)'
for t in $tests; do
	echo "### $t"
	echo "# fixture (h-B.log)"
	# shellcheck disable=SC2059
	grep -E "$(printf "$fix" "$t" "$t" "$t" "$t")" h-B.log | cut -c1-400
	echo "# receiver (B/r-$t.log): $(grep -c '^R port' "B/r-$t.log") datagrams; first: $(grep -m1 '^R port' "B/r-$t.log")"
	echo "# journal (B/j-$t.log)"
	grep -E "$jr" "B/j-$t.log" | cut -c1-400
	echo
done
