#!/bin/sh
# Runs as root of an operator-rooted user namespace (0 -> operator, 1.. -> subordinate IDs) in a
# private mount namespace. Builds the view, then runs the real toolchain as inner uid 1000.
# usage: inner.sh <operator-home> <repo> <cargo-args...>
set -eu
OPHOME=$1; REPO=$2; shift 2
echo "ns root: uid=$(id -u) map: $(tr -s ' ' < /proc/self/uid_map | paste -sd';' -)"

mount -t tmpfs -o size=6g,mode=0755 tmpfs /mnt
mkdir -p /mnt/ws /mnt/home /mnt/target /mnt/cargo/registry /mnt/cargo/git /mnt/rustup /mnt/live
for pair in "$OPHOME/.cargo/registry:/mnt/cargo/registry" "$OPHOME/.cargo/git:/mnt/cargo/git" "$OPHOME/.rustup:/mnt/rustup" "$REPO:/mnt/live"; do
    src=${pair%%:*}; dst=${pair#*:}
    mount --bind "$src" "$dst"
    mount -o remount,bind,ro "$dst"
done
# the `copy` workspace: a private import owned by the workload
tar -C "$REPO" --exclude=./target --exclude=./.maw -cf - . | tar -C /mnt/ws -xf -
chown -R 1000:1000 /mnt/ws
chown 1000:1000 /mnt/home /mnt/target /mnt/cargo

run_as_workload() {
    setpriv --reuid 1000 --regid 1000 --clear-groups --bounding-set -all --inh-caps -all --no-new-privs -- \
        env -i HOME=/mnt/home CARGO_HOME=/mnt/cargo RUSTUP_HOME=/mnt/rustup CARGO_TARGET_DIR=/mnt/target \
        PATH=/usr/bin:/bin TERM=dumb "$@"
}
echo "workload: $(run_as_workload sh -c 'echo uid=$(id -u) gid=$(id -g) groups=$(id -G); grep -E "^(CapEff|NoNewPrivs)" /proc/self/status | paste -sd" " -')"
echo "--- can the workload reach the operator's home?"
run_as_workload sh -c "ls $OPHOME/.cargo >/dev/null" 2>&1 | head -1 || true
echo "--- write into the read-only toolchain closure"
run_as_workload sh -c 'touch /mnt/cargo/registry/x' 2>&1 | head -1 || true
echo "--- git in the copy (owned by the workload)"
run_as_workload git -C /mnt/ws status --short 2>&1 | head -3; echo "git exit in copy: $?"
echo "--- git in a read-only bind of the operator's checkout"
run_as_workload git -C /mnt/live status --short 2>&1 | head -3 || true
echo "--- cargo, as the workload, in the copy: cargo $*"
cd /mnt/ws
set +e
run_as_workload cargo "$@" 2>&1
echo "cargo exit: $?"
echo "--- what the workload left in its private CARGO_HOME and HOME"
ls -A /mnt/cargo /mnt/home 2>&1 | paste -sd' ' -
