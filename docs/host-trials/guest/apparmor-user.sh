#!/bin/bash
# Runs as the test user under its user manager in an AppArmor guest
# (bn-23ep), once for each profile apparmor-root.sh loads.
# Usage: apparmor-user.sh OUTDIR
# Each step's stdout and stderr go to OUTDIR/STEP.out and OUTDIR/STEP.err,
# its exit status to OUTDIR/exit-codes.txt, and all of it to this script's
# stdout. Nothing is silenced.
set -u
OUT=$1
P=/usr/local/bin/playpen

step() {
    local name=$1
    shift
    echo "### $name: $*"
    "$@" >"$OUT/$name.out" 2>"$OUT/$name.err"
    local rc=$?
    echo "### $name exit=$rc"
    echo "--- stdout"
    cat "$OUT/$name.out"
    echo "--- stderr"
    cat "$OUT/$name.err"
    echo "$name $rc" >>"$OUT/exit-codes.txt"
}

step facts sh -c 'id; cat /proc/self/attr/current; echo; grep -E "^(NoNewPrivs|CapEff)" /proc/self/status'
# The check of bn-23ep: can the command create a user namespace that holds
# capabilities? Outside Playpen the restriction refuses it.
step outside-unshare unshare -Ur grep CapEff /proc/self/status
step default-unshare "$P" run --no-network -- unshare -Ur grep CapEff /proc/self/status
step native-unshare "$P" run --profile native --no-network -- unshare -Ur grep CapEff /proc/self/status
# The label the command runs under, and that of a program it starts.
step default-label "$P" run --no-network -- cat /proc/self/attr/current
step default-label-child "$P" run --no-network -- sh -c 'cat /proc/self/attr/current'
# A program with a profile of its own (pp-profiled: grep under a profile
# shaped like Ubuntu's for podman, busybox and the like, which
# apparmor-root.sh loads) and one without (grep), run by X and by the
# command's shell (re-review of f2a3403, NEW-1): the command starts with
# no_new_privs, and AppArmor refuses an exec whose label leaves out
# playpen. pp-profiled prints its own label.
step default-profiled "$P" run --no-network -- /usr/local/bin/pp-profiled -a . /proc/self/attr/current
step default-profiled-child "$P" run --no-network -- sh -c '/usr/local/bin/pp-profiled -a . /proc/self/attr/current'
step native-profiled "$P" run --profile native --no-network -- /usr/local/bin/pp-profiled -a . /proc/self/attr/current
step default-unprofiled "$P" run --no-network -- grep -c root /etc/passwd
step native-unprofiled "$P" run --profile native --no-network -- grep -c root /etc/passwd
# The --fixture helper lives beside the command, in its PID namespace and
# with its user (NEW-2): its label, read by the command.
printf '{"method":"GET","path":"/","status":200,"body":"ok"}' >"$OUT/fixture.json"
helper_label() {
    "$P" run "$@" --no-network --fixture "$OUT/fixture.json" -- sh -c '
for d in /proc/[0-9]*; do
    if tr "\0" " " <"$d/cmdline" | grep -qx "[^ ]* probe http-fixture "; then
        echo "${d#/proc/} $(tr -d "\0" <"$d/attr/current")"
    fi
done'
}
step default-fixture-label helper_label
step native-fixture-label helper_label --profile native
# A command that is /usr/local/bin/playpen itself (NEW-3): does its
# unshare(CLONE_NEWUSER) succeed (errno null)?
step default-self "$P" run --no-network -- /usr/local/bin/playpen probe syscalls
# The command's first exec must not be a secure one (re-review N1): a
# variable the C library drops for AT_SECURE survives, and the auxiliary
# vector of the command (the shell) has AT_SECURE (type 23) 0.
secure_cmd='echo "TMPDIR=${TMPDIR-unset}"; od -An -v -tu8 -w16 /proc/$$/auxv | awk "\$1 == 23 {print \"AT_SECURE=\" \$2}"'
step default-secure "$P" run --no-network --env TMPDIR=/tmp/pp-x -- sh -c "$secure_cmd"
step native-secure "$P" run --profile native --no-network -- sh -c "$secure_cmd"
# pasta as the command (N6): X's exec stacks, so it starts, but its
# re-exec of pasta.avx2 would leave playpen and is refused; executed by a
# program the command starts, pasta is refused outright.
step default-pasta "$P" run --no-network -- /usr/bin/pasta --version
step default-pasta-child "$P" run --no-network -- sh -c '/usr/bin/pasta --version'
# Joining a run's user namespace from outside (re-review N2): the user's
# own shell, unconfined, runs borrow.c, which opens the command's
# /proc/PID/ns/user and joins it with setns. It owns that namespace, so it gets every capability in
# it, and can make namespaces there; AppArmor does not mediate joining.
borrow() {
    "$P" run --no-network -- sleep 8 &
    local pid=
    for _ in $(seq 50); do
        pid=$(pgrep -u "$(id -u)" -f "^sleep 8$" | head -1)
        [ -n "$pid" ] && break
        sleep 0.1
    done
    echo "command pid=$pid label=$(tr -d '\0' <"/proc/$pid/attr/current")"
    /data/borrow "$pid"
    echo "borrow exit=$?"
    wait
}
step borrow-userns borrow
# Ordinary runs, offline and with pasta. The guest has no network device:
# pasta copies a dummy interface, and the allowed destination is on it.
step default-offline "$P" run --no-network --report "$OUT/default-offline.report.json" -- /usr/bin/id
step default-network "$P" run --allow 192.0.2.1:80/tcp --report "$OUT/default-network.report.json" -- /usr/bin/id
step native-offline "$P" run --profile native --no-network --report "$OUT/native-offline.report.json" -- /usr/bin/id
step native-network "$P" run --profile native --allow 192.0.2.1:80/tcp --report "$OUT/native-network.report.json" -- /usr/bin/id
# The labels of Playpen's processes, pasta and the command while a run
# with the network lasts.
labels() {
    "$P" run --allow 192.0.2.1:80/tcp -- sleep 3 &
    sleep 2
    ps -eo label:40,user:8,args | grep -E '[p]laypen|[p]asta|[s]leep 3'
    wait
}
step labels-during-run labels
step doctor-offline "$P" doctor --mode offline --format text --no-color
exit 0
