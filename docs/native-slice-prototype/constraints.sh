#!/bin/sh
# usage: constraints.sh <scratch-dir>
# Four questions around the subordinate-ID arrangement that the launch run does not answer:
#   1. Which launcher states stop newuidmap from working (inproc.py)?
#   2. Does it work when the launcher itself already runs inside a user namespace?
#   3. Who can remove what a subordinate-ID workload leaves on disk?
#   4. What does asking for a scope look like when there is no user manager to ask?
# Unprivileged. Throwaway spike code.
set -u
D=$1
HERE=$(cd "$(dirname "$0")" && pwd)
ME=$(id -u); MG=$(id -g); NAME=$(id -un)
SUB=$(awk -F: -v u="$NAME" '$1==u{print $2; exit}' /etc/subuid)
CNT=$(awk -F: -v u="$NAME" '$1==u{print $3; exit}' /etc/subuid)
GSUB=$(awk -F: -v u="$NAME" '$1==u{print $2; exit}' /etc/subgid)
GCNT=$(awk -F: -v u="$NAME" '$1==u{print $3; exit}' /etc/subgid)
MAP="--map-users=0:$ME:1 --map-users=1:$SUB:$CNT --map-groups=0:$MG:1 --map-groups=1:$GSUB:$GCNT"

echo "=== 1. newuidmap: $(stat -c '%A %U' /usr/bin/newuidmap), $(getcap /usr/bin/newuidmap)"
python3 -I "$HERE/inproc.py"

echo "=== 2. the launcher already inside a user namespace (single-ID map, as Playpen makes today)"
unshare --user --map-root-user sh -c "unshare --user $MAP --setuid 0 --setgid 0 cat /proc/self/uid_map; echo \"exit: \$?\""

echo "=== 3. what a subordinate-ID workload leaves behind"
mkdir -p "$D/left" || exit 2
unshare --user $MAP --setuid 0 --setgid 0 sh -c "mkdir -p '$D/left/ws/sub' && touch '$D/left/ws/sub/file' && chown -R 1000:1000 '$D/left/ws' && chmod 700 '$D/left/ws/sub'"
echo "as the operator sees it:"; ls -ln "$D/left" | tail -n +2
echo "operator removes the file directly:"; rm "$D/left/ws/sub/file"; echo "exit: $?"
echo "operator removes it from inside the mapped namespace:"
unshare --user $MAP --setuid 0 --setgid 0 sh -c "rm '$D/left/ws/sub/file' && rmdir '$D/left/ws/sub' '$D/left/ws'"; echo "exit: $?"
ls -A "$D/left" | wc -l

echo "=== 4. asking for a scope with no user manager reachable"
env -u DBUS_SESSION_BUS_ADDRESS -u XDG_RUNTIME_DIR busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
    org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' "playpen-spike-none-$$.scope" fail 2 PIDs au 1 $$ Delegate b true 0
echo "exit: $?"
