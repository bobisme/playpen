#!/bin/bash
# Runs as the test user under its systemd user manager in a workload guest
# (bn-330b). Usage: workload-user.sh OUTDIR
#
# Runs `playpen qualify --profile native` with the staged trusted source and
# the pinned Bones checkout twice: first with every input in place, then
# with the ONNX Runtime download cache moved away, a planted missing input
# that the workload row must name and not pass. Each run's JSON goes to
# OUTDIR/NAME.out, its stderr to OUTDIR/NAME.err, its exit status to
# OUTDIR/exit-codes.txt. Nothing is silenced.
set -u
OUT=$1
export PATH=/usr/local/bin:/usr/bin:/bin
P=/usr/local/bin/playpen
ORT=$HOME/.cache/ort.pyke.io
cd "$HOME" || exit 1

step() {
    local name=$1
    shift
    echo "### $name: $*"
    local start=$SECONDS
    "$@" >"$OUT/$name.out" 2>"$OUT/$name.err"
    local rc=$?
    echo "### $name exit=$rc after $((SECONDS - start)) s"
    echo "--- stderr (last 40 lines)"
    tail -40 "$OUT/$name.err"
    echo "$name $rc" >>"$OUT/exit-codes.txt"
}

facts() {
    id
    echo "HOME=$HOME XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR-unset} DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS-unset}"
    echo "cgroup: $(cat /proc/self/cgroup)"
    grep "^$(id -un):" /etc/subuid /etc/subgid
    df -h "$HOME"
    command -v cargo rustc rustup cc git nft pasta newuidmap
    rustup which rustc
    rustc -vV
    cargo -V
    git --version
    "$P" version
    git -C "$HOME/src/playpen" rev-parse HEAD
    git -C "$HOME/src/bones" rev-parse HEAD
    ls -d "$HOME/.cargo/registry" "$HOME/.cargo/git" "$HOME/.rustup" "$HOME/.cache"/ort.pyke.io*
}

# The cache's state before a run, checked and recorded in
# OUTDIR/cache-state.txt as "NAME present|absent".
cache_state() { # NAME WANT
    local got=absent
    [ -d "$ORT" ] && got=present
    echo "$1 $got" >>"$OUT/cache-state.txt"
    [ "$got" = "$2" ] || { echo "### the ONNX Runtime cache is $got before $1, not $2"; exit 1; }
}

step facts facts
mv "$ORT.held-back" "$ORT" || { echo "### cannot put the ONNX Runtime cache in place"; exit 1; }
cache_state qualify present
step qualify "$P" qualify --profile native --source "$HOME/src/playpen" --bones "$HOME/src/bones" --format json
# The planted missing input: the ONNX Runtime cache is gone.
mv "$ORT" "$ORT.held-back" || { echo "### cannot move the ONNX Runtime cache away"; exit 1; }
cache_state qualify-without-onnx-cache absent
step qualify-without-onnx-cache "$P" qualify --profile native --source "$HOME/src/playpen" --bones "$HOME/src/bones" --format json
mv "$ORT.held-back" "$ORT" || { echo "### cannot put the ONNX Runtime cache back"; exit 1; }
df -h "$HOME"
# A nonzero qualify is evidence, not a failure of this script; a run that
# left no exit status is.
for name in qualify qualify-without-onnx-cache; do
    grep -q "^$name [0-9]*\$" "$OUT/exit-codes.txt" || { echo "### $name left no exit status"; exit 1; }
done
echo "### done"
