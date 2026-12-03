#!/bin/sh
# Runs COMMAND with the test-only AppArmor profile playpen-qualify loaded,
# and has it unloaded when this script ends, however it ends (bn-3r94).
# From the unpacked release bundle, as the user who qualifies:
#
#   apparmor/qualify-with-test-profile.sh [--max-hours H] \
#       playpen qualify --profile native --source CHECKOUT --bones BONES
#
# 1. It runs sudo once, at the start, to start a keeper: this script as
#    root (--keeper). The keeper accepts this script's PID only when it is
#    an ancestor of its own process (the shell that ran sudo), and records
#    that PID with its start time (field 22 of /proc/PID/stat). It makes a
#    private directory with mktemp, a FIFO there that only you may open,
#    and a root process (--keeper-run) in its own session that ignores
#    INT, TERM and HUP. Before COMMAND runs it copies
#    apparmor/playpen-qualify, the file next to this script, and this
#    script into that directory, which only root may write; it refuses a
#    file that declares any profile other than playpen-qualify
#    (`apparmor_parser -N`). After that, root reads nothing that you can
#    write, and takes nothing from your environment. The keeper loads the
#    copy with `apparmor_parser -r` (never from /etc/apparmor.d, so
#    nothing loads it again at boot).
# 2. This script opens the FIFO and runs COMMAND in its own session and
#    process group (setsid) without it.
# 3. Every second the keeper checks three things, and unloads the profile
#    at the first that holds:
#    - the FIFO said `done` or reached end of file (this script ended);
#    - the process with this script's PID is gone, or has another start
#      time (this script ended, SIGKILL included, even when some other
#      process of yours holds the FIFO open);
#    - H hours (--max-hours, default 6, at most 24) have passed since the
#      load. The keeper then also sends TERM to this script, and the
#      script exits 3: a result past the ceiling does not count.
#    Nothing that you can hold keeps the profile loaded: a FIFO writer
#    only delays end of file, and the keeper reads this script's PID and
#    start time from /proc as root.
#    It unloads by name, writing playpen-qualify to the kernel's
#    .remove file (never by a profile file), and reads the kernel's list
#    of loaded profiles, up to three times until playpen-qualify is not
#    listed. No sudo runs then, so an expired sudo timestamp cannot hold
#    the profile loaded.
# 4. On an exit it can catch (COMMAND finished with any status, or INT,
#    TERM or HUP for this script, ignored from then on) the script writes
#    `done` to the FIFO and closes it, sends TERM and CONT to COMMAND's
#    process group, and waits up to 30 s for the keeper's verdict. When
#    the keeper says the profile is still listed, that it cannot read the
#    list, or does not answer, or when the keeper had unloaded it before
#    COMMAND ended, the script says so and exits 3. Then it waits up to
#    10 s for the process group to end, sends KILL and waits 5 s more.
#
# Only a crash of the machine, or of the keeper (killed by root, say),
# leaves the profile loaded: a reboot drops it, and `playpen doctor` warns
# while it is loaded. After SIGKILL of this script COMMAND keeps running,
# without the profile.
#
# Exit status: COMMAND's; 128+N after signal N; 1 when the keeper did not
# start or the load failed; 2 for a usage error; 3 when the profile may
# still be loaded, or was unloaded before COMMAND ended.
set -u
me=qualify-with-test-profile
remove='echo -n playpen-qualify | sudo tee /sys/kernel/security/apparmor/.remove'
# No function may stand in for a command or builtin of this script: bash,
# as /bin/sh too, imports exported functions from the environment.
unset -f [ test apparmor_parser awk cat chmod chown cp date echo env grep id \
    kill mkfifo mktemp mv printf ps rm rmdir setsid sleep tr
IFS=$(printf ' \t\n_')
IFS=${IFS%_}
# Where the kernel lists loaded profiles and takes the name of one to
# remove. The keeper, as root, takes nothing from the caller's
# environment, whatever sudo kept: a fixed PATH and TMPDIR, and the real
# securityfs. PLAYPEN_QUALIFY_APPARMOR is for tests with a fake
# apparmor_parser, which run the keeper as the user.
if { [ "${1-}" = --keeper ] || [ "${1-}" = --keeper-run ]; } &&
    [ "$(PATH=/usr/bin:/bin id -u)" = 0 ]; then
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    TMPDIR=/tmp
    export PATH TMPDIR
    aa=/sys/kernel/security/apparmor
    root=1
else
    aa=${PLAYPEN_QUALIFY_APPARMOR:-/sys/kernel/security/apparmor}
    root=
fi

# 0 when the kernel lists playpen-qualify, 1 when it does not, 2 when the
# list cannot be read.
listed() {
    [ -r "$aa/profiles" ] || return 2
    grep -q '^playpen-qualify (' "$aa/profiles"
}

# STATUS into the keeper's status file, in one rename.
verdict() {
    echo "$1" >"$dir/status.new" && mv -f "$dir/status.new" "$dir/status"
}

# The start time of process PID (field 22 of /proc/PID/stat; the command
# name, field 2, may hold spaces and parentheses), or nothing when there
# is no such process.
started() { # PID
    [ -r "/proc/$1/stat" ] || return 0
    awk '{ sub(/.*\) /, ""); print $20 }' "/proc/$1/stat"
}

# 0 when the argument is a whole number.
whole() {
    case $1 in
    '' | *[!0-9]*) return 1 ;;
    esac
}

case ${1-} in
--keeper) # PROFILE PID SECONDS, as root: prints the keeper's directory.
    trap '' INT TERM HUP
    if [ $# != 4 ] || ! whole "$3" || ! whole "$4" || [ "$4" -lt 1 ]; then
        echo "$me: usage: --keeper PROFILE PID SECONDS" >&2
        exit 1
    fi
    # The caller's PID counts only when it is an ancestor of this process
    # (the shell that ran sudo), never PID 1: a PID that the caller made
    # up can only make the keeper unload sooner.
    wpid=$3
    p=$$
    n=0
    found=
    while [ "$n" -lt 8 ]; do
        p=$(awk '$1 == "PPid:" { print $2 }' "/proc/$p/status") || break
        whole "$p" && [ "$p" -gt 1 ] || break
        if [ "$p" = "$wpid" ]; then
            found=1
            break
        fi
        n=$((n + 1))
    done
    if [ -z "$found" ]; then
        echo "$me: PID $wpid is not an ancestor of the keeper" >&2
        exit 1
    fi
    wstart=$(started "$wpid")
    if ! whole "$wstart"; then
        echo "$me: cannot read the start time of PID $wpid" >&2
        exit 1
    fi
    # At most 24 hours, whatever the caller asked.
    secs=$4
    [ "$secs" -gt 86400 ] && secs=86400
    owner=${SUDO_UID:-0}
    whole "$owner" || owner=0
    dir=$(mktemp -d -t playpen-qualify.XXXXXX) || exit 1
    chmod 0755 "$dir" || exit 1
    # The caller's files are read here, once, before any command of theirs
    # runs: the profile and this script are copied into the keeper's
    # directory, which only root may write, and nothing the caller can
    # write is read by root after this (review th-1haite).
    if ! cp -- "$2" "$dir/playpen-qualify" || ! cp -- "$0" "$dir/keeper.sh"; then
        echo "$me: cannot copy $2 and $0 for the keeper" >&2
        rm -f "$dir/playpen-qualify" "$dir/keeper.sh"
        rmdir "$dir"
        exit 1
    fi
    chmod 0644 "$dir/playpen-qualify" "$dir/keeper.sh"
    # It declares the profile playpen-qualify, and no other, child
    # profiles included: loading it can then replace no other profile.
    names=$(apparmor_parser -N "$dir/playpen-qualify")
    if [ "$names" != playpen-qualify ]; then
        echo "$me: refused: $2 must declare the one profile playpen-qualify; apparmor_parser -N lists:" $names >&2
        rm -f "$dir/playpen-qualify" "$dir/keeper.sh"
        rmdir "$dir"
        exit 1
    fi
    mkfifo -m 0600 "$dir/fifo" &&
        chown "$owner" "$dir/fifo" &&
        : >"$dir/status" || exit 1
    # From the copy, and as root with nothing of the caller's environment.
    if [ -n "$root" ]; then
        set -- env -i PATH="$PATH" /bin/sh "$dir/keeper.sh"
    else
        set -- /bin/sh "$dir/keeper.sh"
    fi
    setsid "$@" --keeper-run "$dir" "$wpid" "$wstart" "$secs" </dev/null >"$dir/log" 2>&1 &
    echo "$dir"
    exit 0
    ;;
--keeper-run) # DIR PID STARTTIME SECONDS, as root, in its own session.
    trap '' INT TERM HUP
    dir=$2
    wpid=$3
    wstart=$4
    secs=$5
    t0=$(date +%s)
    if apparmor_parser -r "$dir/playpen-qualify" && listed; then
        verdict loaded
    else
        verdict load-failed
    fi
    # Reads the FIFO until `done` or end of file. The open waits for the
    # script's own open; when that never comes, the PID check below ends
    # the wait. A writer that another process holds delays end of file
    # only: the PID check does not depend on the FIFO.
    (
        exec 3<"$dir/fifo"
        while read -r line <&3; do
            [ "$line" = done ] && break
        done
        : >"$dir/eof"
    ) &
    reader=$!
    while :; do
        if [ -e "$dir/eof" ]; then
            reason=closed
            break
        fi
        if [ "$(started "$wpid")" != "$wstart" ]; then
            reason=gone
            break
        fi
        if [ $(($(date +%s) - t0)) -ge "$secs" ]; then
            reason=ceiling
            break
        fi
        sleep 1
    done
    echo "$reason" >"$dir/reason"
    echo "keeper: $reason after $(($(date +%s) - t0)) s"
    # The reader ignores TERM, as this process does.
    kill -KILL "$reader"
    wait "$reader"
    if [ "$reason" = ceiling ] && [ "$(started "$wpid")" = "$wstart" ]; then
        kill -TERM "$wpid"
        kill -CONT "$wpid"
    fi
    tries=0
    while :; do
        tries=$((tries + 1))
        # By name, never by file: the kernel removes playpen-qualify and
        # only it.
        printf '%s' playpen-qualify >"$aa/.remove"
        listed
        state=$?
        if [ "$state" = 1 ]; then
            verdict unloaded
            break
        fi
        if [ "$tries" -ge 3 ]; then
            if [ "$state" = 0 ]; then verdict still-loaded; else verdict unreadable; fi
            break
        fi
        sleep 1
    done
    echo "keeper: $(cat "$dir/status") after $tries tries"
    # The script reads the verdict; then the directory goes.
    sleep 60
    rm -f "$dir/fifo" "$dir/status" "$dir/reason" "$dir/eof" "$dir/log" \
        "$dir/playpen-qualify" "$dir/keeper.sh"
    rmdir "$dir"
    exit 0
    ;;
esac

usage="usage: $0 [--max-hours H] COMMAND [ARG]..."
hours=6
if [ "${1-}" = --max-hours ]; then
    if [ $# -lt 2 ]; then
        echo "$usage" >&2
        exit 2
    fi
    hours=$2
    shift 2
fi
# H hours as whole seconds, at least 1, for a decimal H above 0 and at
# most 24.
secs=$(awk -v h="$hours" 'BEGIN {
    if (h !~ /^[0-9]+(\.[0-9]+)?$/ || h + 0 <= 0 || h + 0 > 24) exit 1
    s = int(h * 3600); if (s < 1) s = 1; print s }') || secs=
if [ -z "$secs" ]; then
    echo "$me: --max-hours takes a number of hours above 0 and at most 24, not '$hours'" >&2
    exit 2
fi
if [ $# = 0 ]; then
    echo "$usage" >&2
    exit 2
fi
here=$(cd "$(dirname -- "$0")" && pwd) || exit 2
self=$here/${0##*/}
profile=$here/playpen-qualify
if [ ! -r "$profile" ]; then
    echo "$me: cannot read $profile" >&2
    exit 2
fi

# The keeper's directory, once it has started.
dir=
# COMMAND's process group (its PID, from setsid), and COMMAND while it is
# not yet reaped.
group=
child=

# Waits up to SECONDS for the keeper's status to be one of WORDS; prints
# the status it last read. 0 when it was one of them.
await_status() { # SECONDS WORD...
    limit=$1
    shift
    n=0
    while :; do
        s=
        [ -r "$dir/status" ] && s=$(cat "$dir/status")
        for w in "$@"; do
            if [ "$s" = "$w" ]; then
                echo "$s"
                return 0
            fi
        done
        if [ "$n" -ge "$limit" ]; then
            echo "$s"
            return 1
        fi
        sleep 1 9>&-
        n=$((n + 1))
    done
}

# 0 while a process of the group other than a zombie exists.
group_alive() {
    [ -n "$group" ] &&
        ps -e -o pgid= -o stat= | awk -v g="$group" '$1 == g && $2 !~ /^Z/ { n++ } END { exit n == 0 }'
}

# Waits up to SECONDS for the group to end; 0 when it has.
await_group() {
    n=0
    while group_alive; do
        [ "$n" -ge "$1" ] && return 1
        sleep 1
        n=$((n + 1))
    done
}

# Sends SIGNAL to the group, and CONT so that a stopped process gets it.
# A negative PID is the process group; dash's kill takes no "--".
signal_group() {
    group_alive || return 0
    kill -"$1" "-$group"
    kill -CONT "-$group"
}

finish() {
    status=$?
    trap '' INT TERM HUP
    trap - EXIT
    # A reason from the keeper before this point means that it unloaded
    # the profile while COMMAND ran.
    early=
    if [ -n "$dir" ]; then
        [ -s "$dir/reason" ] && early=$(cat "$dir/reason")
        # The keeper unloads on `done`, or when this script is gone.
        echo done >&9
        exec 9>&-
    fi
    if group_alive; then
        echo "$me: stopping the command (process group $group)" >&2
        signal_group TERM
    fi
    if [ -n "$dir" ]; then
        echo "$me: the keeper unloads playpen-qualify" >&2
        said=$(await_status 30 unloaded still-loaded unreadable)
        case $said in
        unloaded)
            echo "$me: playpen-qualify is not loaded" >&2
            ;;
        still-loaded)
            echo "$me: FAILED: playpen-qualify is STILL LOADED. Unload it now: $remove" >&2
            status=3
            ;;
        unreadable)
            echo "$me: FAILED: the keeper cannot read the list of loaded profiles; playpen-qualify may still be loaded. Unload it: $remove" >&2
            status=3
            ;;
        *)
            echo "$me: FAILED: no answer from the keeper within 30 s (status '${said}'); playpen-qualify may still be loaded. Unload it: $remove" >&2
            status=3
            ;;
        esac
        case $early in
        '') ;;
        ceiling)
            echo "$me: FAILED: the keeper reached the ceiling of $hours h and unloaded playpen-qualify before the command ended; this result does not count" >&2
            status=3
            ;;
        *)
            echo "$me: FAILED: the keeper unloaded playpen-qualify before the command ended (${early}); this result does not count" >&2
            status=3
            ;;
        esac
    fi
    if ! await_group 10; then
        echo "$me: the command did not end within 10 s of TERM; sending KILL" >&2
        signal_group KILL
        await_group 5 ||
            echo "$me: process group $group is still running" >&2
    fi
    # Reap COMMAND if it has ended; never block on it.
    if [ -n "$child" ] && ! group_alive; then
        wait "$child"
    fi
    exit "$status"
}

on_signal() { # NAME STATUS
    trap '' INT TERM HUP
    echo "$me: got SIG$1" >&2
    exit "$2"
}

trap finish EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP

echo "$me: starting the keeper with sudo; it loads $profile and unloads it within $hours h" >&2
dir=$(sudo /bin/sh "$self" --keeper "$profile" "$$" "$secs")
if [ -z "$dir" ] || [ ! -p "$dir/fifo" ]; then
    echo "$me: the keeper did not start" >&2
    dir=
    exit 1
fi
# Read and write, so that the open does not wait for the keeper's reader.
exec 9<>"$dir/fifo"
said=$(await_status 60 loaded load-failed)
if [ "$said" != loaded ]; then
    echo "$me: the keeper did not load playpen-qualify (status '${said}')" >&2
    exit 1
fi
echo "$me: playpen-qualify is loaded" >&2
setsid "$@" <&0 9>&- &
child=$!
group=$child
wait "$child"
status=$?
child=
exit "$status"
