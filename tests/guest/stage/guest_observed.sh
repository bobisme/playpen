# Staging for tests/guest_observed.rs (bn-1szh), sourced by runner.sh with its put, copy, die, $R, $D
# and $kernel. `playpen run --profile observed-native` needs what `native` needs on a host: nft and the
# netfilter modules its ruleset loads, newuidmap and newgidmap, and a subordinate range for the
# operator. The guest has no module but overlay, and the root disk is read-only, so:
#
# - nft, newuidmap and newgidmap with their libraries (newuidmap and newgidmap get their file
#   capabilities in the guest, on copies the test makes, since the staged files are not root's);
# - the running kernel's netfilter modules, decompressed, in /etc/guest/nf/, in load order in
#   /etc/guest/nf/order (the test loads them with finit_module);
# - /etc/subuid and /etc/subgid giving the operator (op, UID 1000) 100000-165535.
copy /usr/bin/nft /usr/bin/newuidmap /usr/bin/newgidmap
mkdir -p "$R/etc/guest/nf"
order=(nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_nat nf_tables nft_ct nf_reject_ipv4 nf_reject_ipv6
	nft_reject nft_reject_inet nft_chain_nat nft_masq)
command -v zstd > /dev/null || die "guest_observed needs zstd to decompress the netfilter modules"
for m in "${order[@]}"; do
	src=$(modinfo -k "$(uname -r)" -n "$m") || die "guest_observed: no module $m for $(uname -r)"
	case $src in
	*.ko.zst) zstd -dq -o "$R/etc/guest/nf/$m.ko" -- "$src" || die "cannot decompress $src" ;;
	*.ko) put "$src" "$R/etc/guest/nf/$m.ko" ;;
	*) die "guest_observed: module $m is $src, neither .ko nor .ko.zst" ;;
	esac
	printf '%s\n' "$m" >> "$R/etc/guest/nf/order"
done
printf 'op:100000:65536\n' > "$R/etc/subuid"
printf 'op:100000:65536\n' > "$R/etc/subgid"
# A copy of the test binary in /usr/bin, which a run reads, for the cases whose command is the binary's
# own helper mode (`--socketpairs`).
put "$bin" "$R/usr/bin/guest-observed-helper"
