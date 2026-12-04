#!/bin/bash
# Runs as the test user under its systemd user manager in a lifecycle
# guest (bn-7t0). Usage: lifecycle-user.sh OUTDIR PHASE
#
# Phases, in the order lifecycle-root.sh runs them:
#   refusal-newuidmap  (Ubuntu, before uidmap is installed) a native run
#                      and doctor: the run must be refused, naming newuidmap
#   refusal-range      (the user's subordinate ranges taken away) the same
#   setup-ok           (every prerequisite in place) a native run of true
#   qualify-a          qualify --profile native with build A's trusted
#                      source (~/src/playpen-a) and the Bones checkout
#   killed-run         a native --workspace-copy run whose launcher gets
#                      SIGKILL once its command runs; what it left
#   after-upgrade      build B's `playpen cleanup` and what is left after it
#   qualify-b          qualify --profile native with build B's source
#   claims             (Ubuntu, after the test profile is unloaded) unshare
#                      -Ur in a run, the command's label, doctor
#   uninstall-stage1   README "Uninstall" stage 1, as written in README.md
#   uninstall-stage3   README "Uninstall" stage 3, after root's stage 2
#
# Each step's stdout goes to OUTDIR/NAME.out, its stderr to OUTDIR/NAME.err,
# its exit status to OUTDIR/exit-codes.txt. Nothing is silenced.
set -u
OUT=$1
PHASE=$2
export PATH=/usr/local/bin:/usr/bin:/bin
P=/usr/local/bin/playpen
RUNS=$HOME/.cache/playpen/runs
RT=/run/user/$(id -u)
cd "$HOME" || exit 1

step() {
    local name=$1
    shift
    echo "### $name: $*"
    local start=$SECONDS
    "$@" >"$OUT/$name.out" 2>"$OUT/$name.err"
    local rc=$?
    echo "### $name exit=$rc after $((SECONDS - start)) s"
    echo "--- stderr (last 30 lines)"
    tail -30 "$OUT/$name.err"
    echo "$name $rc" >>"$OUT/exit-codes.txt"
}

# The processes of the user's subordinate user IDs, as "UID PID ARGS".
subordinate_processes() {
    local first count
    read -r first count < <(awk -F: -v u="$(id -un)" '$1 == u {print $2, $3; exit}' /etc/subuid)
    ps -eo uid=,pid=,args= | awk -v f="${first:-0}" -v c="${count:-0}" '$1 >= f && $1 < f + c'
}

# What playpen keeps for the user: the cache and the runtime directory,
# every entry with its owner (numeric) and type.
listing() { # NAME
    {
        echo "# $HOME/.cache"
        find "$HOME/.cache" -maxdepth 1 -printf '%U:%G %y %p\n' | sort -k3
        echo "# $HOME/.cache/playpen"
        find "$HOME/.cache/playpen" -maxdepth 2 -printf '%U:%G %y %p\n' 2>&1 | sort -k3
        echo "# $RT"
        find "$RT" -maxdepth 1 -printf '%U:%G %y %p\n' | sort -k3
        echo "# $RT/playpen"
        find "$RT/playpen" -maxdepth 2 -printf '%U:%G %y %p\n' 2>&1 | sort -k3
    } >"$OUT/$1.txt"
    cat "$OUT/$1.txt"
}

qualify() { # NAME SOURCE
    step "$1" "$P" qualify --profile native --source "$2" --bones "$HOME/src/bones" --format json
}

case $PHASE in
refusal-newuidmap | refusal-range)
    step "$PHASE-run" "$P" run --profile native --no-network -- true
    step "$PHASE-doctor" "$P" doctor --mode offline
    ;;
setup-ok)
    step setup-ok-run "$P" run --profile native --no-network -- true
    step setup-ok-doctor "$P" doctor --mode offline
    ;;
qualify-a | qualify-b)
    step "$PHASE-version" "$P" version
    step "$PHASE-label" cat /proc/self/attr/current
    src=$HOME/src/playpen
    [ "$PHASE" = qualify-a ] && src=$HOME/src/playpen-a
    git -C "$src" rev-parse HEAD >"$OUT/$PHASE-source-rev.txt"
    qualify "$PHASE" "$src"
    ;;
killed-run)
    # A run the launcher of which is killed while its command runs: it
    # leaves its workspace copy, owned by a subordinate ID, and the lock of
    # that ID. No other native run of this build may start after it: each
    # sweeps what killed runs left as it starts.
    mkdir -p "$HOME/work-tree/sub"
    echo kept >"$HOME/work-tree/file"
    echo kept >"$HOME/work-tree/sub/file"
    "$P" run --profile native --workspace-copy "$HOME/work-tree" --no-network \
        -- sh -c 'echo written >file; exec sleep 600' >"$OUT/killed-run.out" 2>"$OUT/killed-run.err" &
    pid=$!
    started=no
    for _ in $(seq 120); do
        if subordinate_processes | grep -q 'sleep 600'; then started=yes; break; fi
        sleep 1
    done
    echo "killed-run-started=$started" >>"$OUT/markers.txt"
    echo "### the run's processes before the kill"
    subordinate_processes | tee "$OUT/killed-run-processes-before.txt"
    ls -ln "$RUNS" | tee "$OUT/killed-run-runs-before.txt"
    kill -KILL "$pid"
    wait "$pid"
    echo "killed-run $?" >>"$OUT/exit-codes.txt"
    sleep 10
    echo "### what the killed run left"
    subordinate_processes | tee "$OUT/killed-run-processes-after.txt"
    echo "killed-run-processes-after=$(grep -c . "$OUT/killed-run-processes-after.txt")" >>"$OUT/markers.txt"
    ls -ln "$RUNS" | tee "$OUT/killed-run-runs-after.txt"
    find "$RUNS" -mindepth 1 -maxdepth 1 -name 'run-*' -printf '%f\n' | sort >"$OUT/killed-run-left.txt"
    echo "killed-run-left=$(grep -c . "$OUT/killed-run-left.txt")" >>"$OUT/markers.txt"
    # The copy is the subordinate ID's, which rm cannot remove (README
    # "Uninstall"): the entries below the runs directory that are not ours.
    find "$RUNS" -mindepth 2 ! -uid "$(id -u)" -printf '%U %p\n' >"$OUT/killed-run-foreign.txt" 2>&1
    echo "killed-run-foreign-entries=$(grep -c . "$OUT/killed-run-foreign.txt")" >>"$OUT/markers.txt"
    ls -ln "$RT/playpen/slots" | tee "$OUT/killed-run-slots.txt"
    listing killed-run-listing
    ;;
after-upgrade)
    step after-upgrade-version "$P" version
    # The new build, before any native run of its own: what the killed run
    # of build A left must be removed by `playpen cleanup`.
    step cleanup-b "$P" cleanup --format json
    subordinate_processes >"$OUT/after-upgrade-processes.txt"
    echo "after-upgrade-processes=$(grep -c . "$OUT/after-upgrade-processes.txt")" >>"$OUT/markers.txt"
    find "$RUNS" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort >"$OUT/after-upgrade-runs.txt"
    echo "after-upgrade-runs=$(grep -c . "$OUT/after-upgrade-runs.txt")" >>"$OUT/markers.txt"
    listing after-upgrade-listing
    ;;
claims)
    step run-unshare "$P" run --no-network -- unshare -Ur grep CapEff /proc/self/status
    step run-label "$P" run --no-network -- sh -c 'cat /proc/self/attr/current'
    step doctor-after-qualify "$P" doctor --mode offline --format json
    ;;
uninstall-stage1)
    # README "Uninstall", stage 1, as README.md has it (run.sh extracts
    # the block with uninstall-blocks.py onto /data/uninstall).
    listing before-removal-listing
    step uninstall-stage1 bash /data/uninstall/stage1.sh
    ;;
uninstall-stage3)
    # README "Uninstall", stage 3, after root's stage 2.
    step uninstall-stage3 bash /data/uninstall/stage3.sh
    listing after-removal-listing
    ;;
*)
    echo "### unknown phase $PHASE"
    exit 1
    ;;
esac
echo "### done $PHASE"
