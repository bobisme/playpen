# Staging for tests/guest_tamper.rs (bn-2e1v), sourced by runner.sh with its put, copy, die, $R, $D,
# $bin and $kernel. The tamper suite runs `playpen run --profile observed-native` as guest_observed
# does, so it stages what guest_observed's script stages (nft, newuidmap and newgidmap, the netfilter
# modules, the operator's subordinate range, and this test binary as /usr/bin/guest-observed-helper,
# which this target does not use). It adds:
#
# - this test binary as /usr/bin/guest-tamper-helper: the workload of every attempt runs it in its
#   helper modes (`--attempt`, `--starve`, `--canary`);
# - (the AppArmor parser and the profile come from guest_observed's script);
HERE_TAMPER=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tests/guest/stage/guest_observed.sh
. "$HERE_TAMPER/guest_observed.sh"
put "$bin" "$R/usr/bin/guest-tamper-helper"
# For the networked run (review of bn-2e1v, F6): ip and pasta (staged as regular files at
# /usr/bin/pasta and /usr/bin/pasta.avx2, the paths the profile names, as Ubuntu installs them), and
# the dummy and tun modules, decompressed in /etc/guest/netmod/ in load order (the test loads them).
copy /usr/bin/ip
put "$(readlink -f /usr/bin/pasta)" "$R/usr/bin/pasta"
[ ! -e /usr/bin/pasta.avx2 ] || put "$(readlink -f /usr/bin/pasta.avx2)" "$R/usr/bin/pasta.avx2"
mkdir -p "$R/etc/guest/netmod"
for m in dummy tun; do
	src=$(modinfo -k "$(uname -r)" -n "$m") || die "guest_tamper: no module $m for $(uname -r)"
	case $src in
	*.ko.zst) zstd -dq -o "$R/etc/guest/netmod/$m.ko" -- "$src" || die "cannot decompress $src" ;;
	*.ko) put "$src" "$R/etc/guest/netmod/$m.ko" ;;
	*) die "guest_tamper: module $m is $src, neither .ko nor .ko.zst" ;;
	esac
	printf '%s\n' "$m" >> "$R/etc/guest/netmod/order"
done
