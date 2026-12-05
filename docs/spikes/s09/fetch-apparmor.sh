#!/usr/bin/env bash
# Fetch Arch's apparmor package the way docs/host-trials/run.sh fetches Arch packages (pacman -Sp: from the
# host's pacman cache when it is there, else from the mirror, with its detached signature), check the
# signature against the Arch keyring in a throwaway GNUPGHOME, refuse a key on the revoked list, and extract
# only what the guest needs into $S09_DIR/aa-pkg: apparmor_parser, the 4.0 ABI file and parser.conf (bn-16m5).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
D=${S09_DIR:?set S09_DIR}
. "$HERE/guard.sh"
s09_guard || exit 2
P=$D/aa-dl
mkdir -p "$P"
u=$(pacman -Sp apparmor)
f=${u##*/}
case $f in "" | *[!A-Za-z0-9._+-]*) echo "fetch-apparmor.sh: odd package name '$f'" >&2; exit 1 ;; esac
case $u in
file://*) cp -- "${u#file://}" "${u#file://}.sig" "$P/" ;;
*) curl -sSf -o "$P/$f" "$u" && curl -sSf -o "$P/$f.sig" "$u.sig" ;;
esac
export GNUPGHOME=$D/gnupg-arch
mkdir -p -m 0700 "$GNUPGHOME"
gpg -q --import /usr/share/pacman/keyrings/archlinux.gpg 2> "$D/gpg-import.log"
status=$(gpg --status-fd 1 --verify "$P/$f.sig" "$P/$f" 2> "$D/gpg-verify.log") || {
	echo "BAD signature: $f" >&2
	exit 1
}
fpr=$(echo "$status" | awk '/VALIDSIG/ {print $NF}')
[ -n "$fpr" ] || { echo "no VALIDSIG: $f" >&2; exit 1; }
if grep -q "^$fpr" /usr/share/pacman/keyrings/archlinux-revoked; then
	echo "revoked key $fpr: $f" >&2
	exit 1
fi
X=$D/aa-pkg
mkdir -p "$X"
tar --zstd -xf "$P/$f" -C "$X" usr/bin/apparmor_parser etc/apparmor.d/abi/4.0 etc/apparmor/parser.conf
echo "apparmor package $f sha256 $(sha256sum "$P/$f" | cut -d' ' -f1) signed by $fpr"
