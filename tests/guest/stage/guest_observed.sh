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
# The host's apparmor_parser with its library closure, the ABI and tunables files the packaged profile
# includes, and parser.conf, so that in a guest booted with PLAYPEN_GUEST_APPARMOR=1 the test loads
# packaging/apparmor/playpen (with its paths set to the guest's) as a host with AppArmor would, which
# `observed-native` requires there (bn-2e1v). Nothing is loaded on the host. guest_tamper sources this.
HERE_OBSERVED=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
command -v apparmor_parser > /dev/null || die "guest_observed needs apparmor_parser on the host (the apparmor package)"
copy "$(command -v apparmor_parser)"
for d in /etc/apparmor.d/abi /etc/apparmor.d/tunables; do
	[ -d "$d" ] || die "guest_observed: no $d on the host"
	while IFS= read -r -d '' f; do
		mkdir -p -- "$R$(dirname -- "$f")"
		put "$f" "$R$f"
	done < <(find "$d" -type f -print0)
done
mkdir -p "$R/etc/apparmor"
[ ! -f /etc/apparmor/parser.conf ] || put /etc/apparmor/parser.conf "$R/etc/apparmor/parser.conf"
mkdir -p "$R/etc/guest/apparmor"
put "$HERE_OBSERVED/../../../packaging/apparmor/playpen" "$R/etc/guest/apparmor/playpen"
# The packet drivers' modules (bn-1zpi), decompressed, in /etc/guest/pkt/, in load order in
# /etc/guest/pkt/order: the test loads them, makes a tun interface whose descriptor it gives `playpen run`
# as a standard stream, and checks that every name src/packet_device.rs refuses by is what the running
# kernel registers.
mkdir -p "$R/etc/guest/pkt"
for m in tun tap macvlan macvtap ipvlan ipvtap vhost_iotlb vhost vhost_net vdpa irqbypass vhost_vdpa vsock \
	vmw_vsock_virtio_transport_common vhost_vsock slhc ppp_generic ib_core ib_uverbs_support ib_uverbs ib_umad \
	iw_cm ib_cm rdma_cm rdma_ucm uio iommufd vfio; do
	src=$(modinfo -k "$(uname -r)" -n "$m") || die "guest_observed: no module $m for $(uname -r)"
	case $src in
	*.ko.zst) zstd -dq -o "$R/etc/guest/pkt/$m.ko" -- "$src" || die "cannot decompress $src" ;;
	*.ko) put "$src" "$R/etc/guest/pkt/$m.ko" ;;
	*) die "guest_observed: module $m is $src, neither .ko nor .ko.zst" ;;
	esac
	printf '%s\n' "$m" >> "$R/etc/guest/pkt/order"
done
# For a run with a network (guest_tamper's, review of bn-2e1v, F6; this target's broker case,
# bn-285i): ip and pasta (staged as regular files at /usr/bin/pasta and /usr/bin/pasta.avx2, the paths
# the profile names, as Ubuntu installs them), and the dummy and tun modules, decompressed in
# /etc/guest/netmod/ in load order (the test loads them).
copy /usr/bin/ip
put "$(readlink -f /usr/bin/pasta)" "$R/usr/bin/pasta"
[ ! -e /usr/bin/pasta.avx2 ] || put "$(readlink -f /usr/bin/pasta.avx2)" "$R/usr/bin/pasta.avx2"
mkdir -p "$R/etc/guest/netmod"
for m in dummy tun; do
	src=$(modinfo -k "$(uname -r)" -n "$m") || die "guest_observed: no module $m for $(uname -r)"
	case $src in
	*.ko.zst) zstd -dq -o "$R/etc/guest/netmod/$m.ko" -- "$src" || die "cannot decompress $src" ;;
	*.ko) put "$src" "$R/etc/guest/netmod/$m.ko" ;;
	*) die "guest_observed: module $m is $src, neither .ko nor .ko.zst" ;;
	esac
	printf '%s\n' "$m" >> "$R/etc/guest/netmod/order"
done
# mkfs.btrfs and the loop module, as for guest_btrfs: broker_a_spend_on_btrfs_is_seen_and_revoked puts
# the ledger's directory on a btrfs subvolume (review F1 of bn-285i).
# shellcheck source=tests/guest/stage/guest_btrfs.sh
. "$HERE/stage/guest_btrfs.sh"
