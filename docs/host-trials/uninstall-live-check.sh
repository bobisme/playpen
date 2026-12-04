#!/usr/bin/env bash
# README "Uninstall" with a live run, on this host, as an ordinary user
# (bn-7t0, review cr-3olfri th-28z0x0, th-1tvu3p and th-36gktl):
#
#   docs/host-trials/uninstall-live-check.sh WORKDIR PLAYPEN
#
# WORKDIR is an empty scratch directory; PLAYPEN the binary to copy to
# WORKDIR/bin/playpen, first on PATH. README "Uninstall" has three
# stages: 1 (each user: pgrep check, `playpen cleanup`, source install
# removed, pgrep check), 2 (root: chmod 0700, pgrep check, removal) and 3
# (each user: binary gone, pgrep check, `rm -r ~/.cache/playpen`). The
# script takes the blocks from README.md as written, with each `rm`,
# `sudo` and `cargo` turned into `echo WOULD-RUN:`, so nothing is
# changed. Stage 3's /usr/local/bin/playpen is turned into
# WORKDIR/absent/playpen (after stage 2) or, in case 5,
# WORKDIR/bin/playpen.
#   0. No README "Uninstall" block removes the ID locks
#      (/run/user/UID/playpen). Planted: the same check on README with
#      stage 3's earlier line, which removed them, must fail.
#   1. with a native run alive without a workspace copy;
#   2. with one alive with a workspace copy;
#   then, as a planted negative, stage 1 without its first pgrep check
#   with a workspace-copy run alive, and again with a run alive without
#   a workspace copy: the live count must stop both (bn-6f33);
#   3. with no run alive and a planted `pgrep` first on PATH that exits 2:
#      each stage must stop with "pgrep failed (exit 2)" and print no line
#      past the check. The form README had before th-1tvu3p
#      (`! pgrep ... &&`) is run the same way and goes on (exit 0);
#   4. with no run alive: every stage goes on;
#   5. a launch with the binary not executable. Root's `chmod 0700`
#      cannot be run here, so WORKDIR/bin/playpen is made 0600 (no
#      execute for this user, as 0700 root:root gives every other user):
#      a launch through PATH, by path and by execv must fail with EACCES
#      and start no run. Stage 3 must stop while that file exists, and
#      go on once it is removed (as stage 2 removes the binary).
# The blocks must exit 1 in 1, 2, 3 and in the plants, and 0 in 4.
# Needs --profile native to work here (subordinate IDs, a user manager).
set -u
W=$(realpath "$1")
P=$(realpath "$2")
README=$(cd "$(dirname "$0")/../.." && pwd)/README.md
mkdir -p "$W/bin" "$W/ws" "$W/badpgrep"
cp "$P" "$W/bin/playpen"
chmod 0755 "$W/bin/playpen"
export PATH=$W/bin:$PATH
echo "playpen: $(command -v playpen) $(sha256sum "$W/bin/playpen" | cut -d' ' -f1)"
bad=0

# slotcheck README: exit 1 if a README "Uninstall" block removes the ID
# locks, that is, a line with `rm` names /run/user or XDG_RUNTIME_DIR.
slotcheck() {
    python3 -I - "$1" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
u = s[s.index("### Uninstall"):s.index("### Where the native profile was tested")]
hits = [l.strip() for b in re.findall(r"```sh\n(.*?)```", u, re.S)
        for l in b.splitlines()
        if re.search(r"(^|[\s;&|{(])rm\s", l) and re.search(r"/run/user|XDG_RUNTIME_DIR", l)]
for h in hits:
    print(f"removes the ID locks: {h}")
print(f"blocks that remove the ID locks: {len(hits)}")
sys.exit(1 if hits else 0)
PY
}
echo "== 0. no block removes the ID locks"
slotcheck "$README"
rc=$?
echo "-- README.md exit $rc (want 0)"
[ "$rc" = 0 ] || bad=1
python3 -I - "$README" "$W/README-planted.md" <<'PY'
import sys
s = open(sys.argv[1]).read()
old = '  rm -r ~/.cache/playpen\n'
assert s.count(old) == 1
open(sys.argv[2], "w").write(
    s.replace(old, '  rm -r ~/.cache/playpen "/run/user/$(id -u)/playpen"\n'))
PY
echo "-- planted: stage 3 with its earlier rm of /run/user/UID/playpen"
slotcheck "$W/README-planted.md"
rc=$?
echo "-- README-planted.md exit $rc (want 1)"
[ "$rc" = 1 ] || bad=1

# The blocks as written, by the extractor the lifecycle guests use too.
python3 -I "$(dirname "$0")/uninstall-blocks.py" "$README" "$W" || exit 1
python3 -I - "$W" <<'PY'
import re, sys
w = sys.argv[1]
stage1 = open(f"{w}/stage1.sh").read()
assert not re.search(r"(^|\s)rm ", stage1), "stage 1 removes something"
def safe(b):
    return re.sub(r"(?m)(^|\s)(rm|sudo|cargo) ", r"\1echo WOULD-RUN: \2 ", b)
for name in ("stage1", "stage2", "stage3"):
    t = safe(open(f"{w}/{name}.sh").read())
    if name == "stage3":
        open(f"{w}/stage3-after2-safe.sh", "w").write(
            t.replace("/usr/local/bin/playpen", f"{w}/absent/playpen"))
        t = t.replace("/usr/local/bin/playpen", f"{w}/bin/playpen")
    open(f"{w}/{name}-safe.sh", "w").write(t)
# The plant: stage 1 from `c=$(playpen cleanup` on.
open(f"{w}/stage1-nopgrep.sh", "w").write(
    safe(stage1).split("esac; } &&\n", 1)[1].lstrip())
PY
# The blocks as README had them before th-1tvu3p, removal lines as echo.
printf '%s\n' '! pgrep -a -u "$(id -u)" -x playpen &&' \
    '  echo WOULD-RUN: rm -r ~/.cache/playpen "/run/user/$(id -u)/playpen"' >"$W/old-block1-safe.sh"
printf '%s\n' '! pgrep -a -x playpen &&' \
    '  echo WOULD-RUN: sudo rm /usr/local/bin/playpen' >"$W/old-block2-safe.sh"
printf '%s\n' '#!/bin/sh' 'echo "planted pgrep: exit 2" >&2' 'exit 2' >"$W/badpgrep/pgrep"
chmod 0755 "$W/badpgrep/pgrep"
for f in stage1.sh stage1-safe.sh stage2.sh stage2-safe.sh stage3.sh stage3-safe.sh \
    stage3-after2-safe.sh stage1-nopgrep.sh old-block1-safe.sh old-block2-safe.sh badpgrep/pgrep; do
    echo "== $f:"
    cat "$W/$f"
done

blocks() { # WANT FILE...
    local want=$1 f rc
    shift
    for f in "$@"; do
        echo "-- ${f##*/}:"
        bash "$f"
        rc=$?
        echo "-- ${f##*/} exit $rc (want $want)"
        [ "$rc" = "$want" ] || bad=1
    done
}
runs() { # the run's `sleep 300`, if any
    local p
    p=$(pgrep -d, -f '^sleep 300$') && ps -o pid=,user=,args= -p "$p" || echo none
}
# alive NAME WANT FILES -- ARGS...: a native run of `sleep 300` with ARGS
# alive while FILES run, then TERM to its launcher.
alive() {
    local name=$1 want=$2 files=() launcher
    shift 2
    while [ "$1" != -- ]; do files+=("$1"); shift; done
    shift
    echo "== $name"
    setsid playpen run --profile native --no-network "$@" -- sleep 300 >>"$W/runs.log" 2>&1 &
    launcher=$!
    for _ in $(seq 30); do
        pgrep -f '^sleep 300$' >/dev/null && break
        sleep 1
    done
    echo "launcher $launcher alive: $(kill -0 "$launcher" && echo yes || echo no)"
    echo "the run's command: $(runs)"
    echo "cleanup's count: $(playpen cleanup --format json | grep -o '"live[a-z_]*":[0-9]*' | tr '\n' ' ')"
    blocks "$want" "${files[@]}"
    kill -TERM "$launcher"
    wait "$launcher"
    echo "launcher exit $?"
    for _ in $(seq 30); do
        pgrep -f '^sleep 300$' >/dev/null || break
        sleep 1
    done
    echo "the run's command left: $(runs)"
}
all=("$W/stage1-safe.sh" "$W/stage2-safe.sh" "$W/stage3-after2-safe.sh")
alive "1. a native run without a workspace copy" 1 "${all[@]}" --
alive "2. a native run with a workspace copy" 1 "${all[@]}" -- --workspace-copy "$W/ws"
alive "plant: stage 1 without its first pgrep check, workspace-copy run alive" 1 "$W/stage1-nopgrep.sh" -- --workspace-copy "$W/ws"
alive "plant: stage 1 without its first pgrep check, run alive without a workspace copy" 1 "$W/stage1-nopgrep.sh" --

echo "== 3. no run alive, a planted pgrep that exits 2 first on PATH"
echo "the run's command: $(runs)"
echo "pgrep in the blocks: $(PATH=$W/badpgrep:$PATH command -v pgrep)"
PATH=$W/badpgrep:$PATH blocks 1 "${all[@]}" >"$W/case3.log" 2>&1
cat "$W/case3.log"
n=$(grep -c '^playpen: pgrep failed (exit 2), so runs were not checked' "$W/case3.log")
echo "pgrep-failed messages: $n (want 3)"
[ "$n" = 3 ] || bad=1
# Only stage 2's first line (chmod 0700) may come before the check, and
# stage 1 must not reach cleanup.
n=$(grep -e 'WOULD-RUN:' -e 'stage 1 done' -e 'killed runs' "$W/case3.log" |
    grep -vc 'WOULD-RUN: sudo chmod 0700 /usr/local/bin/playpen$')
echo "lines past the check: $n (want 0)"
[ "$n" = 0 ] || bad=1
for f in stage1-safe.sh stage2-safe.sh stage3-after2-safe.sh; do
    grep -q "^-- $f exit 1 (want 1)\$" "$W/case3.log" || bad=1
done
echo "== 3, the old form with the same planted pgrep: it goes on (want 0)"
PATH=$W/badpgrep:$PATH blocks 0 "$W/old-block1-safe.sh" "$W/old-block2-safe.sh"

echo "== 4. no run alive"
blocks 0 "${all[@]}" 2>&1 | tee "$W/case4.log"
grep -q 'exit [^0] (want 0)' "$W/case4.log" && bad=1
n=$(grep 'WOULD-RUN:' "$W/case4.log" | grep -c -e '/run/user' -e 'XDG_RUNTIME_DIR')
echo "removal lines that name the runtime directory: $n (want 0)"
[ "$n" = 0 ] || bad=1
echo "ID locks still there: $(ls -d "/run/user/$(id -u)/playpen/slots" || echo none)"

echo "== 5. stage 3 and a launch with the binary not executable"
chmod 0600 "$W/bin/playpen"
echo "binary: $(stat -c '%a %U:%G %n' "$W/bin/playpen") (models root's chmod 0700 for a non-root user)"
echo "-- launch through PATH:"
playpen run --profile native --no-network -- sleep 300
rc=$?
echo "-- exit $rc (want 126)"
[ "$rc" = 126 ] || bad=1
echo "-- launch by path:"
"$W/bin/playpen" run --profile native --no-network -- sleep 300
rc=$?
echo "-- exit $rc (want 126)"
[ "$rc" = 126 ] || bad=1
echo "-- execv:"
python3 -I -c '
import errno, os, sys
try:
    os.execv(sys.argv[1], [sys.argv[1], "run", "--profile", "native", "--no-network", "--", "sleep", "300"])
except OSError as e:
    print(f"execv: errno {e.errno} ({errno.errorcode[e.errno]}): {e.strerror}")
    sys.exit(0 if e.errno == errno.EACCES else 1)
' "$W/bin/playpen"
rc=$?
echo "-- exit $rc (want 0: EACCES)"
[ "$rc" = 0 ] || bad=1
echo "the run's command after the launches: $(runs)"
pgrep -f '^sleep 300$' >/dev/null && bad=1
echo "-- stage 3 while the binary is still there (want 1):"
blocks 1 "$W/stage3-safe.sh"
rm "$W/bin/playpen"
echo "binary removed (as stage 2 does): $(ls "$W/bin")"
echo "-- stage 3 after it (want 0):"
blocks 0 "$W/stage3-safe.sh"

echo "== result: $([ $bad = 0 ] && echo every block as wanted || echo A BLOCK DID NOT EXIT AS WANTED)"
exit $bad
