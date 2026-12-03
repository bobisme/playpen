#!/bin/bash
# Runs as the test user under its systemd user manager in a workload guest
# (bn-330b, bn-3r94). Usage: workload-user.sh OUTDIR PHASE
#
# PHASE qualify runs `playpen qualify --profile native` with the staged
# trusted source and the pinned Bones checkout twice: first with every
# input in place, then with the ONNX Runtime download cache moved away, a
# planted missing input that the workload row must name and not pass.
# Then the release claim while the test profile is loaded (bn-3r94):
# `unshare -Ur` in a run, and the user's own `unshare -Ur` outside
# Playpen. On Ubuntu workload-root.sh runs this phase under the bundle's
# qualify-with-test-profile.sh, which loads playpen-qualify and unloads it.
#
# PHASE negative (Ubuntu, with the test profile unloaded) runs qualify once
# more, a planted missing prerequisite: the cases must name playpen-qualify
# and none may pass; and the fake-host bind-alias test of tests/native.rs
# with a plain cargo test, which must print SKIPPED naming it.
#
# PHASE plant (Ubuntu, when run.sh staged a planted binary) runs qualify
# with a playpen that never asks for the test profile, which is loaded.
#
# PHASE evidence runs the system tools and a build of the workload under
# the native profile with their whole output, and the alternatives test.
#
# Each step's stdout goes to OUTDIR/NAME.out, its stderr to OUTDIR/NAME.err,
# its exit status to OUTDIR/exit-codes.txt. Nothing is silenced.
set -u
OUT=$1
PHASE=$2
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

# This shell's AppArmor label, as the kernel shows it.
label() { cat /proc/self/attr/current; echo; }

# A run that left no exit status fails the phase; a nonzero one is
# evidence.
ran() {
    local name
    for name in "$@"; do
        grep -q "^$name [0-9]*\$" "$OUT/exit-codes.txt" || { echo "### $name left no exit status"; exit 1; }
    done
}

qualify() { # NAME
    step "$1" "$P" qualify --profile native --source "$HOME/src/playpen" --bones "$HOME/src/bones" --format json
}

case $PHASE in
qualify)
    step facts facts
    step label-outside label
    mv "$ORT.held-back" "$ORT" || { echo "### cannot put the ONNX Runtime cache in place"; exit 1; }
    cache_state qualify present
    qualify qualify
    # The planted missing input: the ONNX Runtime cache is gone.
    mv "$ORT" "$ORT.held-back" || { echo "### cannot move the ONNX Runtime cache away"; exit 1; }
    cache_state qualify-without-onnx-cache absent
    qualify qualify-without-onnx-cache
    mv "$ORT.held-back" "$ORT" || { echo "### cannot put the ONNX Runtime cache back"; exit 1; }
    # The release claim holds while the test profile is loaded: the command
    # of a run may not create a user namespace, and the user's own unshare
    # gets what the distribution allows, no more (bn-3r94).
    step run-unshare "$P" run --no-network -- unshare -Ur grep CapEff /proc/self/status
    step run-label "$P" run --no-network -- sh -c 'cat /proc/self/attr/current'
    step outside-unshare unshare -Ur grep CapEff /proc/self/status
    step outside-unshare-label unshare --user cat /proc/self/attr/current
    ran qualify qualify-without-onnx-cache
    ;;
negative)
    step label-outside label
    qualify qualify-without-test-profile
    # A plain cargo test is unconfined: the fake host's namespace gets
    # unprivileged_userns, and the test says what it needs.
    step fake-host-test env PLAYPEN_BIN="$P" cargo test \
        --manifest-path "$HOME/src/playpen/Cargo.toml" --offline --locked --test native -- \
        --exact native_refuses_a_bind_alias_in_a_grant_and_leaves_one_out_of_a_copy --nocapture
    ran qualify-without-test-profile
    ;;
plant)
    step label-outside label
    qualify qualify-plant
    ran qualify-plant
    ;;
evidence)
    # What the native root shows of the system's tools, and a confined
    # build of the workload with its whole output: qualify keeps only the
    # last lines of a failed case (bn-10hk). Evidence only; neither changes
    # the result check.
    # shellcheck disable=SC2016
    step native-tools "$P" run --profile native --no-network -- sh -c '
for t in awk cc c++ ld make pkg-config python3 perl git; do
    printf "%s: %s -> %s\n" "$t" "$(command -v "$t" || echo missing)" "$(readlink -f "$(command -v "$t")")"
done
awk "BEGIN { print \"awk=ok\" }"
printf "int main(void) { return 0; }\n" >/tmp/h.c && cc -o /tmp/h /tmp/h.c && /tmp/h && echo cc=ok
printf "int main() { return 0; }\n" >/tmp/h.cc && c++ -o /tmp/hh /tmp/h.cc && /tmp/hh && echo c++=ok
python3 -I -c "print(\"python3=ok\")"
perl -e "print qq(perl=ok\n)"
ls -A /etc
'
    step native-build "$P" run --profile native --workspace-copy "$HOME/src/bones" --no-network \
        --ro "$HOME/.cargo/registry" --ro "$HOME/.cargo/git" --ro "$HOME/.rustup" --ro "$ORT" \
        -- cargo build --offline --locked
    # The alternatives test of tests/native.rs in the trusted source, with
    # the installed playpen (bn-10hk). A planted binary elsewhere would not
    # do: on Ubuntu the AppArmor profile lets only /usr/local/bin/playpen
    # make user namespaces.
    if grep -q native_runs_a_command_reached_through_etc_alternatives "$HOME/src/playpen/tests/native.rs"; then
        step alternatives-test env PLAYPEN_BIN="$P" cargo test \
            --manifest-path "$HOME/src/playpen/Cargo.toml" --offline --locked --test native -- \
            --exact native_runs_a_command_reached_through_etc_alternatives --nocapture
    fi
    ;;
*)
    echo "### unknown phase $PHASE"
    exit 1
    ;;
esac
df -h "$HOME"
echo "### done $PHASE"
