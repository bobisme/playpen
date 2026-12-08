# Staging for tests/guest_kvm_access.rs (bn-200y), sourced by runner.sh with its put, copy, die, $R, $D
# and $kernel. Puts in the guest's root, under /etc/guest/kvm:
#   firecracker  the pinned Firecracker v1.18.0 from `playpen hostile fetch`'s cache (PLAYPEN_FIRECRACKER
#                names another copy), checked against its SHA-256 here;
#   vmlinux      the uncompressed kernel of $kernel (the guest's own), for Firecracker to boot;
#   modules      the file names of the KVM modules in load order, each decompressed beside it: the vendor
#                module the host has loaded (kvm_amd or kvm_intel) after its dependencies;
# and /usr/bin/newuidmap and /usr/bin/newgidmap with their libraries, which the test makes setuid root.
fc_pin=b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba
fc=${PLAYPEN_FIRECRACKER:-${XDG_CACHE_HOME:-$HOME/.cache}/playpen/firecracker/v1.18.0/firecracker}
[ -f "$fc" ] || die "guest_kvm_access needs the pinned Firecracker at $fc; run playpen hostile fetch"
fc_sum=$(sha256sum < "$fc" | cut -d' ' -f1)
[ "$fc_sum" = "$fc_pin" ] || die "$fc has SHA-256 $fc_sum, not the pinned Firecracker v1.18.0's $fc_pin"
K=$R/etc/guest/kvm
mkdir -p "$K"
put "$fc" "$K/firecracker"

# The ELF kernel inside the bzImage: at each compressed payload's magic, decompress what follows and keep
# the first output that is ELF (as the kernel's scripts/extract-vmlinux does). The decompressor's
# complaints about the data after the payload go to $D/extract-vmlinux.err.
elf() { [ "$(head -c 4 -- "$1" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; }
found=
for z in zstd:28b52ffd xz:fd377a585a00 gzip:1f8b08; do
	tool=${z%%:*} magic=${z#*:}
	command -v "$tool" > /dev/null || continue
	# Byte offsets of the magic: the image as one hex string, two characters per byte.
	for off in $(od -An -v -tx1 -- "$kernel" | tr -d ' \n' | grep -ob "$magic" | cut -d: -f1 | head -8); do
		[ $((off % 2)) -eq 0 ] || continue
		tail -c +$((off / 2 + 1)) -- "$kernel" | "$tool" -dc > "$D/vmlinux" 2>> "$D/extract-vmlinux.err" || true
		if elf "$D/vmlinux"; then
			found=1
			break 2
		fi
	done
done
[ -n "$found" ] || die "no ELF kernel found in $kernel; see $D/extract-vmlinux.err"
put "$D/vmlinux" "$K/vmlinux"
rm -f -- "$D/vmlinux"

# The modules, dependencies first.
vendor=
for m in kvm_amd kvm_intel; do [ ! -d "/sys/module/$m" ] || vendor=$m; done
[ -n "$vendor" ] || die "guest_kvm_access: the host has neither kvm_amd nor kvm_intel loaded"
kvm_order=()
kvm_add() {
	local m=$1 d
	for d in $(modinfo -F depends "$m" | tr ',' ' '); do kvm_add "$d"; done
	case " ${kvm_order[*]} " in *" $m "*) ;; *) kvm_order+=("$m") ;; esac
}
kvm_add "$vendor"
for m in "${kvm_order[@]}"; do
	f=$(modinfo -n "$m") || die "modinfo -n $m failed"
	[ ! -e "$K/$m.ko" ] || die "staging: $K/$m.ko exists already"
	case $f in
	*.ko.zst) zstd -dq -o "$K/$m.ko" -- "$f" ;;
	*.ko.xz) xz -dc -- "$f" > "$K/$m.ko" ;;
	*.ko.gz) gzip -dc -- "$f" > "$K/$m.ko" ;;
	*.ko) put "$f" "$K/$m.ko" ;;
	*) die "module $m at $f: unknown compression" ;;
	esac
	printf '%s.ko\n' "$m" >> "$K/modules"
done
copy /usr/bin/newuidmap /usr/bin/newgidmap
