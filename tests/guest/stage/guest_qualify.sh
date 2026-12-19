# Staging for tests/guest_qualify.rs (bn-2rlo), sourced by runner.sh: a guest that boots systemd with the
# static release binary (guest_lifecycle.sh), what `playpen run --profile observed-native` needs on a host
# (guest_observed.sh: nft, newuidmap, newgidmap, the netfilter modules, the operator's subordinate range),
# and the prebuilt observed_qualify suite with its library closure, its path in
# /etc/guest/observed-qualify-path (the test installs it in /usr/local/libexec/playpen-qualify). Build it
# first: `cargo test --offline --no-run --test observed_qualify`; the newest build in the target
# directory's debug tree is taken, and it must be newer than tests/observed_qualify.rs.
# shellcheck source=tests/guest/stage/guest_lifecycle.sh
. "$HERE/stage/guest_lifecycle.sh"
# shellcheck source=tests/guest/stage/guest_observed.sh
. "$HERE/stage/guest_observed.sh"
# chmod, for the plant that changes the pin directory's mode during a case.
copy /usr/bin/chmod
tree=${target:-$top/target}/debug
# The newest: sorted whole, then its first line read from that (not sort | head -1, which fails under
# pipefail once sort writes more than head reads, bn-9g2v).
suite=$(find "$tree" -type f -executable -name 'observed_qualify-*' ! -name '*.d' -printf '%T@ %p\n' | sort -rn)
suite=$(sed -n '1s/^[^ ]* //p' <<< "$suite")
[ -n "$suite" ] || die "guest_qualify needs the prebuilt suite in $tree: cargo test --offline --no-run --test observed_qualify"
[ "$suite" -nt "$top/tests/observed_qualify.rs" ] || die "the suite $suite is older than tests/observed_qualify.rs; build it again"
copy "$suite"
printf '%s\n' "$suite" > "$R/etc/guest/observed-qualify-path"
