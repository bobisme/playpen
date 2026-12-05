#!/usr/bin/env bash
# S16 (bn-3ccv): fetch the pinned artifacts, each into its own new directory under /var/tmp/playpen-s16, and
# verify them. Usage: fetch.sh. Prints one `ART name path` line per verified file and exits non-zero on any
# mismatch. Downloads are untrusted data: nothing here executes them, and the tarball is unpacked into a fresh
# directory with no absolute or `..` member names.
#
# Firecracker publishes a SHA-256 file beside each release tarball and no signature (the v1.18.0 tag is an
# unsigned annotated tag, checked through the GitHub API on 2026-12-04). The CI kernel and root file system
# have no published checksum or signature; the only published integrity value is the S3 ETag of the bucket
# listing, which for a single-part upload is the MD5 of the object. Both are pinned here by SHA-256, and the
# kernel's SHA-256 equals the one §14.4 recorded from an independent fetch on 2026-11-28.
set -euo pipefail
TOP=/var/tmp/playpen-s16
FC_VER=v1.18.0
FC_URL=https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VER/firecracker-$FC_VER-x86_64.tgz
FC_TGZ_SHA=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
FC_BIN_SHA=b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba
CI=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64
K_NAME=vmlinux-6.1.155
K_SHA=e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2
K_MD5=44d1aea84475e5bed0dd4f27ddfca550
R_NAME=ubuntu-24.04.squashfs
R_MD5=0dc0850cb4f55566ac47ce94cd7703b2
R_SHA=68321e0482baeb3844dafe8a6b08a6902401a7afc41fbfd8c3d9ea08aadd244f

newdir() { # a new, empty directory under $TOP for one download
	local d
	d=$TOP/dl-$1-$(date +%Y%m%dT%H%M%S)-$$
	mkdir -- "$d"
	echo "$d"
}
get() { # url file
	curl --fail --location --proto '=https' --tlsv1.2 -sS -o "$2" "$1"
}
want() { # file algo expected
	local got
	got=$("${2}sum" -- "$1" | cut -d' ' -f1)
	[ "$got" = "$3" ] || { echo "FAIL $1: $2 $got, expected $3" >&2; exit 1; }
	echo "ok $2 $(basename "$1") $got"
}

mkdir -p "$TOP"

# Firecracker release tarball and its published checksum file.
d=$(newdir firecracker-$FC_VER)
get "$FC_URL" "$d/fc.tgz"
get "$FC_URL.sha256.txt" "$d/fc.tgz.sha256.txt"
pub=$(cut -d' ' -f1 "$d/fc.tgz.sha256.txt")
[ "$pub" = "$FC_TGZ_SHA" ] || { echo "FAIL published checksum $pub differs from the pin $FC_TGZ_SHA" >&2; exit 1; }
want "$d/fc.tgz" sha256 "$FC_TGZ_SHA"
# Member names must be relative and free of `..` before anything is unpacked.
if tar -tzf "$d/fc.tgz" | grep -E '(^/|(^|/)\.\.(/|$))'; then echo "FAIL tarball has unsafe member names" >&2; exit 1; fi
x=$(newdir firecracker-$FC_VER-extract)
tar -xzf "$d/fc.tgz" -C "$x" --no-same-owner --no-same-permissions
fc=$x/release-$FC_VER-x86_64/firecracker-$FC_VER-x86_64
want "$fc" sha256 "$FC_BIN_SHA"
echo "ART firecracker $fc"

# The release's own checksum list covers every member; its seccomp filter source is read as data only.
(cd "$(dirname "$fc")" && sha256sum --quiet -c SHA256SUMS) || { echo "FAIL SHA256SUMS of the release" >&2; exit 1; }
echo "ok SHA256SUMS of the release"
echo "ART seccomp_json $(dirname "$fc")/seccomp-filter-$FC_VER-x86_64.json"

# Guest kernel from Firecracker's CI bucket.
d=$(newdir ci-$K_NAME)
get "$CI/$K_NAME" "$d/$K_NAME"
get "$CI/$K_NAME.config" "$d/$K_NAME.config"
want "$d/$K_NAME" md5 "$K_MD5"
want "$d/$K_NAME" sha256 "$K_SHA"
echo "ART kernel $d/$K_NAME"
echo "ART kernel_config $d/$K_NAME.config"

# Root file system (Ubuntu 24.04 with python3.12) from the same bucket.
d=$(newdir ci-$R_NAME)
get "$CI/$R_NAME" "$d/$R_NAME"
want "$d/$R_NAME" md5 "$R_MD5"
want "$d/$R_NAME" sha256 "$R_SHA"
echo "ART rootfs $d/$R_NAME"
