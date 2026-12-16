#!/usr/bin/env bash
# Build the hostile preview's guest images as release assets (bn-cxk2).
#
#   packaging/build-guest-assets.sh [--out DIR] [--dl DL]
#
# Run it in a clean checkout (no changes, no untracked files), as
# packaging/build-release.sh is run. It exports packaging/guest of HEAD with
# `git archive` into a new temporary directory and runs, from there,
# `build-guest.sh fetch` into a new download directory (or, with --dl, uses
# DL, a download directory an earlier fetch made; `build` verifies it
# again) and `build-guest.sh build`. That build is reproducible from
# guest.lock and exits 1 unless each output equals its `output` pin, SHA-256
# and size. This script checks the two again against the lock it exported,
# then writes to DIR (default target/release-bundle, beside the tarball
# build-release.sh writes there):
#
#   vmlinux       the guest kernel (0644)
#   rootfs.ext4   the guest's read-only root image (0644)
#
# Before anything else it removes DIR/vmlinux and DIR/rootfs.ext4 of an
# earlier run, so a run that fails leaves no image in DIR to be attached by
# mistake. Each is written to a new file in DIR and renamed over its name.
# These are the release's two image assets: attach them to the release under
# exactly these names. `playpen hostile install-guest --download` fetches them from
# https://github.com/bobisme/playpen/releases/download/vVERSION/ and installs
# them only if they equal the pins compiled into that playpen, so an asset
# of another revision is refused, not installed.
#
# Needs what build-guest.sh needs (bash, curl, gpgv, gpg, xz, python3,
# sha256sum, bwrap with unprivileged user namespaces) and about 2 GB under
# TMPDIR. The kernel build uses every CPU; run this under `nice`.
set -euo pipefail

die() { echo "build-guest-assets: $*" >&2; exit 1; }

out=target/release-bundle
dl=
while [ $# -gt 0 ]; do
    case $1 in
    --out) [ $# -ge 2 ] || die "--out needs a directory"; out=$2; shift 2 ;;
    --dl) [ $# -ge 2 ] || die "--dl needs a directory"; dl=$2; shift 2 ;;
    *) die "usage: $0 [--out DIR] [--dl DL]" ;;
    esac
done

root=$(git rev-parse --show-toplevel) || die "not in a git checkout"
cd "$root"
rm -f -- "$out/vmlinux" "$out/rootfs.ext4" "$out/.vmlinux.partial" "$out/.rootfs.ext4.partial"
dirty=$(git status --porcelain --untracked-files=all)
[ -z "$dirty" ] || die "the checkout is not clean; commit or remove these first:
$dirty"
rev=$(git rev-parse --verify 'HEAD^{commit}')
mkdir -p "$out"
out=$(realpath -- "$out")
if [ -n "$dl" ]; then
    dl=$(realpath -- "$dl")
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/playpen-guest-assets.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/src"
git archive --format=tar "$rev" packaging/guest | tar -xf - -C "$tmp/src"
guest=$tmp/src/packaging/guest
lock=$guest/guest.lock

echo "build-guest-assets: building the guest images of $rev"
if [ -z "$dl" ]; then
    dl=$tmp/dl
    "$guest/build-guest.sh" fetch "$dl"
fi
"$guest/build-guest.sh" build "$dl" "$tmp/out"

# The bytes checked are the ones written to DIR: each is copied to a new
# file there and checked against the lock; only when both match is either
# renamed into place.
for name in vmlinux rootfs.ext4; do
    want=$(awk -v n="$name" '$1 == "output" && $2 == n { print $3 }' "$lock")
    want_size=$(awk -v n="$name" '$1 == "output" && $2 == n { print $4 }' "$lock")
    [ -n "$want" ] && [ -n "$want_size" ] || die "guest.lock of $rev pins no SHA-256 and size for $name"
    part=$out/.$name.partial
    install -m 0644 "$tmp/out/$name" "$part"
    got=$(sha256sum < "$part")
    got=${got%% *}
    got_size=$(stat -c %s -- "$part")
    if [ "$got" != "$want" ] || [ "$got_size" != "$want_size" ]; then
        rm -f -- "$out/.vmlinux.partial" "$out/.rootfs.ext4.partial"
        die "$name has SHA-256 $got and $got_size bytes; guest.lock pins $want and $want_size"
    fi
done
for name in vmlinux rootfs.ext4; do
    mv -f -- "$out/.$name.partial" "$out/$name"
    echo "build-guest-assets: wrote $out/$name"
done
awk '$1 == "output" { print "build-guest-assets: " $2 " sha256 " $3 " size " $4 }' "$lock"
