# Staging for tests/guest_tamper.rs (bn-2e1v), sourced by runner.sh with its put, copy, die, $R, $D,
# $bin and $kernel. The tamper suite runs `playpen run --profile observed-native` as guest_observed
# does, so it stages what guest_observed's script stages (nft, newuidmap and newgidmap, the netfilter
# modules, the operator's subordinate range, and this test binary as /usr/bin/guest-observed-helper,
# which this target does not use). It adds:
#
# - this test binary as /usr/bin/guest-tamper-helper: the workload of every attempt runs it in its
#   helper modes (`--attempt`, `--starve`, `--canary`);
# - (the AppArmor parser and the profile, ip, pasta, the dummy and tun modules, and mkfs.btrfs and the
#   loop module for the btrfs case, bn-1q17, come from
#   guest_observed's script);
HERE_TAMPER=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tests/guest/stage/guest_observed.sh
. "$HERE_TAMPER/guest_observed.sh"
put "$bin" "$R/usr/bin/guest-tamper-helper"
# The networked run's ip, pasta and network modules (review of bn-2e1v, F6) come from guest_observed's
# script, which stages them for its broker case too (bn-285i).
