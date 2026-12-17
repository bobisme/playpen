# Staging for tests/guest_send_backstop.rs (bn-sfo4), sourced by runner.sh with its put, die, $D and $R: the
# running kernel's gcm and tls modules, decompressed, at /etc/guest/gcm.ko and /etc/guest/tls.ko, for the
# kernel TLS case (the guest has no module but overlay; the test loads them with finit_module); its tun,
# tap, vhost, RDMA (ib_core, ib_uverbs, soft iWARP) and PPP modules the same way, for the device cases
# (bn-1bh9); and a test module, below.
for m in gcm tls tun vhost_iotlb vhost tap vhost_net ib_core ib_uverbs_support ib_uverbs siw slhc ppp_generic; do
	src=$(modinfo -k "$(uname -r)" -n "$m") || die "guest_send_backstop: no module $m for $(uname -r)"
	case $src in
	*.ko.zst)
		command -v zstd > /dev/null || die "guest_send_backstop needs zstd to decompress $src"
		zstd -dq -o "$R/etc/guest/$m.ko" -- "$src" || die "cannot decompress $src"
		;;
	*.ko) put "$src" "$R/etc/guest/$m.ko" ;;
	*) die "guest_send_backstop: module $m is $src, neither .ko nor .ko.zst" ;;
	esac
done
# A TCP upper-layer protocol that keeps tcp_prot (tests/guest/modules/playpen_test_ulp.c), built in the run
# directory against the running kernel's build tree, at /etc/guest/playpen_test_ulp.ko, for the ULP term's
# case.
kb=/usr/lib/modules/$(uname -r)/build
[ -d "$kb" ] || die "guest_send_backstop: no kernel build tree at $kb (linux-headers) for the test ULP"
mkdir -- "$D/ulp" || die "cannot make $D/ulp"
put "$HERE/modules/playpen_test_ulp.c" "$D/ulp/playpen_test_ulp.c"
printf 'obj-m := playpen_test_ulp.o\n' > "$D/ulp/Kbuild"
make -s -C "$kb" M="$D/ulp" modules || die "guest_send_backstop: building the test ULP module failed"
put "$D/ulp/playpen_test_ulp.ko" "$R/etc/guest/playpen_test_ulp.ko"
