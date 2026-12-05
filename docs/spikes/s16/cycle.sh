#!/usr/bin/env bash
# S16 (bn-3ccv): one full cycle on this host. Usage: cycle.sh NAME ARTS
# Makes /var/tmp/playpen-s16/cycle-NAME (new, empty), builds, runs three pairs of boots (main and expiry; pair 1
# is the cited run, 2 and 3 repeats), verifies each pair, runs the plants and the nested guest (group-restricted
# /dev/kvm, nested/), and writes the results and the
# SHA-256 of every evidence file to cycle-NAME/results. Waits while another QEMU runs or memory is short.
# Exits non-zero if a build, a check or a plant failed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/guard.sh"
NAME=${1:?NAME}; ARTS=${2:?ARTS}
[[ $NAME =~ ^[A-Za-z0-9_-]+$ ]] || { echo "bad NAME" >&2; exit 2; }
export S16_DIR=$S16_TOP/cycle-$NAME
mkdir "$S16_DIR" || exit 2
s16_guard new || exit 2
D=$S16_DIR
mkdir "$D/results"
{
	echo "cycle $NAME $(date -u +%FT%TZ) host $(uname -r) $(uname -m)"
	echo "repository $(git -C "$HERE" rev-parse HEAD) $(git -C "$HERE" status --porcelain -- . | wc -l) uncommitted paths under docs/spikes/s16"
	echo "lsm $(cat /sys/kernel/security/lsm)"
	ls -l /dev/kvm /dev/net/tun
	echo "kvm_amd nested $(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || echo n/a)"
	echo "firecracker $("$(awk '$2=="firecracker"{print $3}' "$ARTS")" --version 2>&1 | head -1)"
	unshare --version; pasta --version | head -1; nft --version
} > "$D/results/env.txt" 2>&1
bash "$HERE/build.sh" "$ARTS" > "$D/results/build.txt" 2>&1 || { cat "$D/results/build.txt"; exit 1; }
fail=0
for i in 1 2 3; do
	for mode in main expiry; do
		until s16_bootcheck > /dev/null; do echo "waiting for the host to be free" >&2; sleep 30; done
		timeout 300 bash "$HERE/launch.sh" "$mode-$i" "$mode" none >> "$D/results/launch.txt" 2>&1
	done
	python3 -I "$HERE/verify.py" --main "$D/runs/main-$i" --expiry "$D/runs/expiry-$i" > "$D/results/verify-$i.txt" || fail=1
	tail -1 "$D/results/verify-$i.txt"
done
bash "$HERE/plants.sh" > "$D/results/plants.txt" 2>&1 || fail=1
grep -E '^PLANT|^plants:' "$D/results/plants.txt"
# The group-restricted half, in a nested guest; waits like the boots above.
until s16_bootcheck > /dev/null; do echo "waiting for the host to be free" >&2; sleep 30; done
bash "$HERE/nested/run.sh" cycle > "$D/results/nested.txt" 2>&1 || fail=1
tail -1 "$D/results/nested.txt"
(cd "$D" && find runs build art nested -type f -print0 | sort -z | xargs -0 sha256sum) > "$D/results/sha256.txt"
exit $fail
