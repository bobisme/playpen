#!/bin/sh
# usage: spike.sh <repo> <out-dir>
# Question: does a real toolchain command run as a subordinate-ID workload, in the namespace
# arrangement of sandbox-plan.md 7.4, over a private copy of the tree, with the operator's cargo
# registry, git dependencies and rustup toolchains bound read-only? Control: the same command as
# the operator on an identical copy. Unprivileged; needs newuidmap/newgidmap and a subuid range.
set -u
REPO=$1; OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
ME=$(id -u); MG=$(id -g)
SUB=$(awk -F: -v u="$(id -un)" '$1==u{print $2; exit}' /etc/subuid)
CNT=$(awk -F: -v u="$(id -un)" '$1==u{print $3; exit}' /etc/subuid)
ARGS="test --offline --locked --lib --bins --test cli_help"
mkdir -p "$OUT/control-ws" "$OUT/control-target"

echo "=== control: operator, private copy, own HOME: cargo $ARGS"
tar -C "$REPO" --exclude=./target --exclude=./.maw -cf - . | tar -C "$OUT/control-ws" -xf -
( cd "$OUT/control-ws" && CARGO_TARGET_DIR="$OUT/control-target" cargo $ARGS 2>&1 ) | tee "$OUT/control.log" | grep -E '^(test result|error|warning: unused)|FAILED|failed|Running|Compiling hallpass|Finished' | cut -c1-200
echo "=== experiment: subordinate-ID workload (kernel $(uname -r))"
unshare --user --mount --map-users=0:$ME:1 --map-users=1:$SUB:$CNT --map-groups=0:$MG:1 --map-groups=1:$SUB:$CNT \
    --setuid 0 --setgid 0 sh "$HERE/inner.sh" "$HOME" "$REPO" $ARGS 2>&1 | tee "$OUT/experiment.log" \
    | grep -v -E '^\s+(Compiling|Checking|Fresh|Downloaded)|^test .* \.\.\. ok$|^$|^running [0-9]+ tests?$' | cut -c1-220
echo "=== comparison of test results"
for f in control experiment; do
    printf '%-11s passed=%s failed=%s result-lines=%s\n' "$f" \
        "$(grep -c -E '^test .* \.\.\. ok$' "$OUT/$f.log")" \
        "$(grep -c -E '^test .* \.\.\. FAILED$' "$OUT/$f.log")" \
        "$(grep -c -E '^test result:' "$OUT/$f.log")"
done
