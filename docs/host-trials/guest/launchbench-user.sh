#!/bin/bash
# Runs as the test user under its manager in the launch-benchmark guest
# (bn-njc9), from launchbench-root.sh. Usage: launchbench-user.sh OUT RUN
# Writes OUT/RUN/: context.txt (the user's groups, the binary's mode),
# single.err (one native launch's stderr, outside the timing), bench.out
# (tests/launch_bench.rs's output), the timed launches' stderr per profile
# (LAUNCH_BENCH_STDERR), and exit-codes.txt.
set -u
d=$1/$2
mkdir -p "$d"
{
    id
    stat -c '%a %U:%G %n' /usr/local/bin/playpen
} >"$d/context.txt" 2>&1
/usr/local/bin/playpen run --profile native --no-network -- /usr/bin/true >"$d/single.out" 2>"$d/single.err"
echo "single $?" >>"$d/exit-codes.txt"
PLAYPEN_BIN=/usr/local/bin/playpen PLAYPEN_REVISION="$(cat /data/REVISION)" LAUNCH_BENCH_STDERR="$d" \
    /data/launch_bench --exact native_launch_within_ceiling --ignored --nocapture >"$d/bench.out" 2>&1
echo "bench $?" >>"$d/exit-codes.txt"
