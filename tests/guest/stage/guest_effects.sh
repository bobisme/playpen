# Staging for tests/guest_effects.rs (bn-31ov), sourced by runner.sh with its put, die and $R. The
# running kernel's gcm and tls modules, decompressed, at /etc/guest/gcm.ko and /etc/guest/tls.ko, for the
# kernel TLS cases, which load them (the guest has no other module but overlay). A host without either
# module stages neither, and those cases fail naming the missing file; the other cases run.
for m in gcm tls; do
	src=$(modinfo -k "$(uname -r)" -n "$m" 2> /dev/null) || continue
	case $src in
	*.ko.zst) command -v zstd > /dev/null && { zstd -dq -o "$R/etc/guest/$m.ko" -- "$src" || die "cannot decompress $src"; } ;;
	*.ko) put "$src" "$R/etc/guest/$m.ko" ;;
	esac
done
