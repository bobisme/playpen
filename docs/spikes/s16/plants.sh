#!/usr/bin/env bash
# S16 (bn-3ccv): planted negatives. Each plant removes one control (or feeds the wrong input) in one boot and
# must make its checks FAIL. Usage: plants.sh      (S16_DIR and S16_CYCLE from cycle.sh; build.sh done)
# A plant that attacks a bound (vsock-flood, serial-*, tcp-flood) must also leave the bound's own check passing: the run
# is marked failed and the receiver stayed bounded. Prints one PLANT line per plant and exits 1 unless every
# plant is caught. The unmodified runs are cycle.sh's.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/guard.sh"
s16_guard || exit 2
D=$S16_DIR
# plant | mode | the checks it must fail | the checks it must pass
PLANTS="
refused-allowed|main|C05
no-approved|main|C04
established-first|main|C06
established-first|expiry|C07
no-tunfilter|main|C09
writable-input|main|C03 C10
mount-export|main|C10
corrupt-export|main|C02 C08
as-root|main|C11
keep-groups|main|C11
no-seccomp|main|C11
extra-bind|main|C11
no-cgroup|main|C11
no-landlock|main|C12
no-pidns|main|C13
keep-vsockdir|main|C14
no-initrd|main|C01
foreign-archive|main|C02
vsock-flood|main|C15|C16
vsock-flood-nocap|main|C16
serial-noline|main|C17|C18
serial-flood|main|C17|C18
serial-noline-unbounded|main|C18
tcp-flood|main|C19|C20
tcp-flood-nocap|main|C20
"
missed=0
while IFS='|' read -r plant mode want keep; do
	[ -n "$plant" ] || continue
	run=plant-$plant-$mode
	until s16_bootcheck > /dev/null; do echo "waiting for the host to be free" >&2; sleep 30; done
	timeout 300 bash "$HERE/launch.sh" "$run" "$mode" "$plant" > "$D/runs/$run.launch.txt" 2>&1
	out=$(python3 -I "$HERE/verify.py" "--$mode" "$D/runs/$run")
	echo "$out" > "$D/runs/$run.verify.txt"
	caught=1
	for c in $want; do
		echo "$out" | grep -qE "^FAIL ${c}e? " || caught=0
	done
	for c in $keep; do
		echo "$out" | grep -qE "^PASS ${c}e? " || caught=0
	done
	failing=$(echo "$out" | awk '/^FAIL/{print $2}' | tr '\n' ' ')
	if [ $caught = 1 ]; then
		echo "PLANT $plant ($mode): caught; failing: $failing"
	else
		echo "PLANT $plant ($mode): MISSED, expected to fail $want${keep:+ and pass $keep}; failing: ${failing:-none}"
		missed=$((missed + 1))
	fi
	for c in $want $keep; do echo "$out" | grep -E "^(FAIL|PASS) ${c}e? " | cut -c1-400 | sed 's/^/    /'; done
done <<< "$PLANTS"
echo "plants: $missed missed"
[ $missed = 0 ]
