#!/usr/bin/env bash
# Unpack Debian packages into a root tree, for build-guest.sh (bn-18wd).
#
#   extract-debs.sh DEST POOL LIST
#
# LIST names one package file of POOL per line, in the order to unpack.
# Only each package's data member is unpacked (no maintainer script runs),
# over a merged /usr: DEST/bin, sbin, lib and lib64 are links into DEST/usr,
# created here, and tar keeps them. build-guest.sh runs this in a sandbox
# where only DEST is writable, after it has checked every package against
# the lock and the signed indexes.
set -euo pipefail
die() { echo "extract-debs: $*" >&2; exit 1; }
[ $# -eq 3 ] || die "usage: extract-debs.sh DEST POOL LIST"
dest=$1 pool=$2 list=$3
umask 022
mkdir -p "$dest/usr/bin" "$dest/usr/sbin" "$dest/usr/lib" "$dest/usr/lib64"
for d in bin sbin lib lib64; do
    [ -L "$dest/$d" ] || ln -s "usr/$d" "$dest/$d"
done
while IFS= read -r deb; do
    case $deb in '' | */* | .*) die "bad package name '$deb'" ;; esac
    members=$(ar t "$pool/$deb") || die "$deb: not an ar archive"
    data=$(printf '%s\n' "$members" | grep -xE 'data\.tar(\.(xz|zst|gz))?' || true)
    [ "$(printf '%s\n' "$data" | grep -c .)" = 1 ] || die "$deb: no single data member in: $members"
    case $data in
    *.xz) z=--xz ;;
    *.zst) z=--zstd ;;
    *.gz) z=--gzip ;;
    *) z= ;;
    esac
    ar p "$pool/$deb" "$data" |
        tar -x $z -f - -C "$dest" --keep-directory-symlink --no-same-owner \
            --no-same-permissions --no-overwrite-dir ||
        die "$deb: unpacking $data failed"
done < "$list"
