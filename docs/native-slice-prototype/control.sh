#!/bin/sh
# usage: control.sh <repo> <out-dir> <cargo args>
# The control for run.sh: the same cargo command run by the operator, unconfined, on an identical
# copy of the tree with a fresh build directory. Throwaway spike code.
set -u
REPO=$1; OUT=$2; shift 2
mkdir -p "$OUT" || exit 2
D=$(mktemp -d "$OUT/control.XXXXXX") || exit 2
mkdir "$D/ws" "$D/target" || exit 2
tar -C "$REPO" --exclude=./target --exclude=./.maw -cf - . | tar -C "$D/ws" -xf - || exit 2
cd "$D/ws" || exit 2
T0=$(date +%s.%N)
CARGO_TARGET_DIR="$D/target" cargo "$@"; RC=$?
T1=$(date +%s.%N)
echo "control: cargo exit: $RC  wall: $(echo "$T1 - $T0" | bc) s"
