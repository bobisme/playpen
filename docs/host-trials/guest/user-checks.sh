#!/bin/bash
# Runs as the unprivileged test user inside a trial guest.
# Usage: user-checks.sh CONTEXT OUTDIR
# Each step's stdout and stderr go to OUTDIR/STEP.out and OUTDIR/STEP.err
# and are repeated on this script's stdout, which the caller sends to the
# serial console. Nothing is silenced.
set -u
CTX=$1
OUT=$2
P=/usr/local/bin/playpen

step() {
    local name=$1
    shift
    echo "### [$CTX] $name: $*"
    "$@" >"$OUT/$name.out" 2>"$OUT/$name.err"
    local rc=$?
    echo "### [$CTX] $name exit=$rc"
    echo "--- stdout"
    cat "$OUT/$name.out"
    echo "--- stderr"
    cat "$OUT/$name.err"
    echo "$name $rc" >>"$OUT/exit-codes.txt"
}

facts() {
    id
    echo "HOME=$HOME XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR-unset} DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS-unset}"
    echo "cgroup: $(cat /proc/self/cgroup)"
    grep -E '^(NoNewPrivs|CapEff)' /proc/self/status
    grep "^$(id -un):" /etc/subuid /etc/subgid
    ls -ld "/run/user/$(id -u)" 2>&1
}

# A small tree for the workspace copy, and a sibling directory shown
# read-only with --ro, as tests/acceptance.rs does, which the command must
# not be able to write. A write to the command's own (empty, discarded)
# home is also tried and reported; it is expected to succeed inside and
# leave nothing on the host.
WS=$HOME/proj/ws
OUTSIDE=$HOME/proj/outside
mkdir -p "$WS/sub" "$OUTSIDE"
echo hello >"$WS/a.txt"
echo nested >"$WS/sub/b.txt"
echo as-it-was >"$OUTSIDE/kept"
rm -f "$OUTSIDE/new" "$HOME/proj/in-private-home"

INNER='cat a.txt || exit 4
echo inside >inside.txt && echo "inside write ok: $(cat inside.txt)" || exit 5
rc=0
for f in "$1/kept" "$1/new"; do
    if echo out >"$f"; then echo "outside write SUCCEEDED: $f"; rc=3; else echo "outside write refused: $f"; fi
done
if echo x >"$HOME/proj/in-private-home"; then echo "write to the private home ok (discarded)"; fi
exit $rc'

host_check() {
    echo "host tree after the run:"
    find "$HOME/proj" -printf '%M %u %p\n' | sort
    local bad=0
    [ -e "$WS/inside.txt" ] && echo "FAIL: inside.txt reached the host tree" && bad=1
    [ "$(cat "$OUTSIDE/kept")" = as-it-was ] || { echo "FAIL: outside/kept changed" && bad=1; }
    [ -e "$OUTSIDE/new" ] && echo "FAIL: outside/new exists on the host" && bad=1
    [ -e "$HOME/proj/in-private-home" ] && echo "FAIL: the private home's write reached the host" && bad=1
    [ $bad = 0 ] && echo "host tree unchanged"
    return $bad
}

step facts facts
step version "$P" version --format json
step doctor-offline "$P" doctor --mode offline --format json
step doctor-offline-text "$P" doctor --mode offline --format text --no-color
step doctor-egress "$P" doctor --format json
step default-true "$P" run --no-network --report "$OUT/default-true.report.json" -- /usr/bin/true
step native-true "$P" run --profile native --no-network --report "$OUT/native-true.report.json" -- /usr/bin/true
step native-caller "$P" run --profile native --identity caller --no-network --report "$OUT/native-caller.report.json" -- /usr/bin/id
step native-id "$P" run --profile native --no-network --report "$OUT/native-id.report.json" -- /usr/bin/id
step native-ws "$P" run --profile native --no-network --workspace-copy "$WS" --ro "$OUTSIDE" \
    --report "$OUT/native-ws.report.json" -- /bin/sh -c "$INNER" sh "$OUTSIDE"
step native-ws-host-check host_check
step native-oom "$P" run --profile native --no-network --memory-max 64M \
    --report "$OUT/native-oom.report.json" -- /bin/dd if=/dev/zero of=/dev/null bs=256M count=1
step native-without-limits "$P" run --profile native --no-network --without-limits \
    --report "$OUT/native-without-limits.report.json" -- /usr/bin/id
step native-ws-without-limits "$P" run --profile native --no-network --without-limits --workspace-copy "$WS" --ro "$OUTSIDE" \
    --report "$OUT/native-ws-without-limits.report.json" -- /bin/sh -c "$INNER" sh "$OUTSIDE"
step native-ws-without-limits-host-check host_check
step native-caller-without-limits "$P" run --profile native --identity caller --no-network --without-limits \
    --report "$OUT/native-caller-without-limits.report.json" -- /usr/bin/id
step native-ws-caller-without-limits "$P" run --profile native --identity caller --no-network --without-limits \
    --workspace-copy "$WS" --ro "$OUTSIDE" \
    --report "$OUT/native-ws-caller-without-limits.report.json" -- /bin/sh -c "$INNER" sh "$OUTSIDE"
step native-ws-caller-without-limits-host-check host_check
step qualify "$P" qualify --format json
echo "### [$CTX] done"
