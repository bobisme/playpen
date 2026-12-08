#!/usr/bin/env bash
# Test packaging/guest/build-guest.sh (bn-18wd).
#
#   packaging/guest/test-guest.sh DL
#
# DL is a download made by `build-guest.sh fetch` (the test uses no
# network). It takes about as long as three kernel builds.
#   1. Builds the kernel and root image twice, each into its own new
#      directory, and fails unless both SHA256SUMS are identical and each
#      build matched the lock's output pins (build-guest.sh checks those).
#   2. Planted negatives: a copy of DL with one change each must be refused
#      by `build-guest.sh verify`, naming the reason: one byte of the kernel
#      tarball, of the signed text of sha256sums.asc, of the kernel's
#      detached signature, of a Debian InRelease's signed text, of its
#      signature, of a Packages.xz, and of a package.
#   3. Boots the first build under the pinned Firecracker v1.18.0 (from
#      `playpen hostile fetch`'s cache, checked against its pin here): the
#      serial console must show the static init coming up and starting
#      the guest agent, which finds no vsock device (this boot has none)
#      and exits 1, Firecracker must exit 0, and the images must be
#      unchanged. tests/guest_channel.rs runs the agent with its channel.
#      Then a root image with a Python probe as the agent: Python 3 runs
#      in the guest from the read-only root, and the init reports its exit.
#      A planted negative: the same boot with init=/nonexistent must fail
#      the check.
# Needs what build-guest.sh needs, /dev/kvm, and the cached Firecracker.
set -euo pipefail

fail() { echo "test-guest: FAIL: $*" >&2; exit 1; }
say() { echo "test-guest: $*"; }

[ $# -eq 1 ] || fail "usage: test-guest.sh DL"
dl=$(realpath -- "$1")
here=$(cd "$(dirname "$0")" && pwd)
build=$here/build-guest.sh
FIRECRACKER_SHA256=b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba
fc=${XDG_CACHE_HOME:-$HOME/.cache}/playpen/firecracker/v1.18.0/firecracker
grep -q "\"$FIRECRACKER_SHA256\"" "$here/../../src/firecracker.rs" ||
    fail "the Firecracker pin here is not the one in src/firecracker.rs"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/playpen-guest-test.XXXXXX")
trap 'rm -r "$tmp"' EXIT

digest_of() { local d; d=$(sha256sum < "$1"); echo "${d%% *}"; }

echo "== 1. two builds"
"$build" build "$dl" "$tmp/a"
"$build" build "$dl" "$tmp/b"
cmp "$tmp/a/SHA256SUMS" "$tmp/b/SHA256SUMS" || fail "the two builds differ"
cmp "$tmp/a/vmlinux" "$tmp/b/vmlinux" || fail "the kernels differ"
cmp "$tmp/a/rootfs.ext4" "$tmp/b/rootfs.ext4" || fail "the root images differ"
say "ok, the two builds are byte-identical:"
cat "$tmp/a/SHA256SUMS"

echo "== 2. planted sources"
# plant NAME PATTERN FILE OFFSET: a copy of DL (hard links; the planted file
# is replaced, never written through) whose FILE has the byte at OFFSET
# (negative: from the end; `sig`: see below) changed, must fail verify with PATTERN on stderr.
plant() {
    local name=$1 pattern=$2 file=$3 offset=$4 p=$tmp/plant-$1 status=0
    cp -al "$dl" "$p"
    python3 -I - "$p/$file" "$offset" <<'EOF'
import base64, os, sys
path, offset = sys.argv[1], sys.argv[2]
data = bytearray(open(path, "rb").read())
if offset == "sig":
    # Decode the armored signature block, change its last byte (in the last
    # signature's value), and armor it again with a correct checksum, so
    # gpgv reads a well-formed signature that does not verify.
    text = data.decode()
    head = "-----BEGIN PGP SIGNATURE-----\n"
    start = text.index(head) + len(head)
    end = text.index("-----END PGP SIGNATURE-----")
    lines = [l for l in text[start:end].split("\n") if l and ":" not in l]
    body = [l for l in lines if not l.startswith("=")]
    raw = bytearray(base64.b64decode("".join(body)))
    raw[-1] ^= 0x01
    crc = 0xB704CE
    for b in raw:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    crc &= 0xFFFFFF
    enc = base64.b64encode(bytes(raw)).decode()
    armor = "\n" + "\n".join(enc[i:i + 64] for i in range(0, len(enc), 64))
    armor += "\n=" + base64.b64encode(crc.to_bytes(3, "big")).decode() + "\n"
    data = bytearray((text[:start] + armor + text[end:]).encode())
else:
    offset = int(offset)
    i = offset if offset >= 0 else len(data) + offset
    # A letter or digit stays one, so armor and hex stay well-formed.
    c = data[i]
    data[i] = ord("B") if c == ord("A") else ord("A") if chr(c).isalnum() else c ^ 1
with open(path + ".plant", "wb") as f:
    f.write(data)
os.replace(path + ".plant", path)
EOF
    "$build" verify "$p" > "$tmp/stdout" 2> "$tmp/stderr" || status=$?
    cat "$tmp/stderr" >&2
    [ "$status" -ne 0 ] || fail "plant $name: verify exited 0"
    grep -q -- "$pattern" "$tmp/stderr" || fail "plant $name: stderr lacks '$pattern'"
    say "ok, refused as expected: $name (exit $status)"
    rm -r "$p"
}
kv=$(awk '$1 == "kernel" { print $2 }' "$here/guest.lock")
deb=$(awk '$1 == "deb" && $4 == "python3.13-minimal" { n = split($7, p, "/"); print p[n] }' "$here/guest.lock")
[ -n "$deb" ] || fail "no python3.13-minimal in guest.lock"
# Offsets inside the signed text: line 4 of a clear-signed file is the
# first line of its content. `sig` changes a byte of the signature itself.
off() { head -n "$2" "$dl/$1" | wc -c; }
plant kernel-tarball "not the pinned and signed" "kernel/linux-$kv.tar.xz" 1000000
plant kernel-sums-text "bad signature" kernel/sha256sums.asc "$(off kernel/sha256sums.asc 4)"
plant kernel-tar-signature "bad signature" "kernel/linux-$kv.tar.sign" sig
plant inrelease-text "bad signature" debian/trixie/InRelease "$(off debian/trixie/InRelease 5)"
plant inrelease-signature "bad signature" debian/trixie/InRelease sig
plant security-inrelease-signature "bad signature" debian/trixie-security/InRelease sig
plant packages-index "the signed InRelease gives" debian/trixie/Packages.xz 4096
plant package "not the pinned and signed" "debian/pool/$deb" 2000

echo "== 3. boot under Firecracker v1.18.0"
[ -x "$fc" ] || fail "no Firecracker at $fc; run 'playpen hostile fetch'"
[ "$(digest_of "$fc")" = "$FIRECRACKER_SHA256" ] || fail "$fc is not the pinned Firecracker"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || fail "/dev/kvm is not usable"

# boot NAME KERNEL ROOTFS EXTRA_ARGS: boots a VM of one vCPU and 256 MiB
# with ROOTFS as its read-only root drive; leaves the serial output in
# $tmp/NAME.serial and returns Firecracker's exit status (124 on timeout).
boot() {
    local name=$1 kernel=$2 rootfs=$3 extra=$4 status=0
    cat > "$tmp/$name.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$kernel",
    "boot_args": "console=ttyS0 reboot=k panic=1$extra"
  },
  "drives": [
    {"drive_id": "root", "path_on_host": "$rootfs", "is_root_device": true, "is_read_only": true}
  ],
  "machine-config": {"vcpu_count": 1, "mem_size_mib": 256}
}
EOF
    timeout 60 "$fc" --no-api --config-file "$tmp/$name.json" --level Warning \
        > "$tmp/$name.serial" 2> "$tmp/$name.stderr" || status=$?
    return "$status"
}

# boot_check NAME KERNEL ROOTFS EXTRA_ARGS LINE...: the boot must exit 0
# and the serial output must hold every LINE (a whole line, CR removed).
boot_check() {
    local name=$1 kernel=$2 rootfs=$3 extra=$4 status=0 line
    shift 4
    boot "$name" "$kernel" "$rootfs" "$extra" || status=$?
    tr -d '\r' < "$tmp/$name.serial" > "$tmp/$name.lines"
    if [ "$status" -ne 0 ]; then
        echo "boot $name: Firecracker exited $status" >&2
        tail -n 20 "$tmp/$name.lines" "$tmp/$name.stderr" >&2
        return 1
    fi
    for line in "$@"; do
        grep -qxF -- "$line" "$tmp/$name.lines" || {
            echo "boot $name: no serial line '$line'" >&2
            tail -n 20 "$tmp/$name.lines" >&2
            return 1
        }
    done
    say "boot $name: Firecracker exited 0; serial:"
    grep -E '^(playpen-init|playpen-agent|PROBE)' "$tmp/$name.lines" | sed 's/^/  /'
}

k=$tmp/a/vmlinux r=$tmp/a/rootfs.ext4
before="$(digest_of "$k") $(digest_of "$r")"
boot_check plain "$k" "$r" "" "playpen-init: up" \
    "playpen-agent: cannot connect to the host's control port 5000" "playpen-init: agent exited 1" ||
    fail "the kernel did not boot to the static init"
[ "$before" = "$(digest_of "$k") $(digest_of "$r")" ] || fail "an image changed during the boot"
say "ok, the images are unchanged after the boot"

if boot_check plant-no-init "$k" "$r" " init=/nonexistent" "playpen-init: up" 2> "$tmp/plant.err"; then
    fail "plant no-init: the boot check passed"
fi
say "ok, plant no-init failed the boot check: $(head -n 1 "$tmp/plant.err")"

cat > "$tmp/probe" <<'EOF'
#!/usr/bin/python3 -I
import bz2, ctypes, decimal, hashlib, json, lzma, sqlite3, ssl, subprocess, sys, zlib
print("PROBE python", sys.version.split()[0], flush=True)
print("PROBE", ssl.OPENSSL_VERSION.split()[0], "sqlite", sqlite3.sqlite_version, flush=True)
print("PROBE", subprocess.run(["/bin/sh", "-c", "echo sh ok"], capture_output=True, text=True).stdout.strip(), flush=True)
try:
    open("/usr/probe", "w")
    print("PROBE root writable", flush=True)
except OSError as e:
    print("PROBE root refused write errno", e.errno, flush=True)
sys.exit(7)
EOF
"$build" build "$dl" "$tmp/probe-image" --only rootfs --agent "$tmp/probe"
pyver=$(awk '$1 == "deb" && $4 == "python3.13-minimal" { split($5, v, "-"); print v[1] }' "$here/guest.lock")
boot_check python "$k" "$tmp/probe-image/rootfs.ext4" "" "playpen-init: up" "PROBE python $pyver" \
    "PROBE sh ok" "PROBE root refused write errno 30" "playpen-init: agent exited 7" ||
    fail "Python did not run as the agent"
say "all checks passed"
