#!/usr/bin/env bash
# Check a playpen release tarball before it is published or installed.
#
#   packaging/verify-release.sh TARBALL SHA256 [EXPECTED_REVISION]
#
# SHA256 is the tarball's digest as you got it from a source you trust
# independently of the tarball: the output of a build you trust
# (packaging/build-release.sh prints it), or a published digest you
# authenticated another way. The .sha256 file next to a tarball is NOT
# authentication; whoever supplies the tarball can supply it too.
#
# What a pass proves: the tarball is the one with that digest, it holds only
# the expected members, and the bundle is internally consistent (SHA256SUMS
# lists exactly its files and they match; REVISION is one commit id, equal
# to EXPECTED_REVISION if given). REVISION is a claim by the builder, not a
# proof. To tie a bundle to a commit independently, rebuild that commit with
# packaging/build-release.sh (the build is reproducible with the same rustc
# and the same crates) and compare the digests.
#
# It never runs anything from the tarball. In order, it:
#   1. refuses a tarball over 64 MiB, copies it to a private directory and
#      refuses the copy unless its sha256 is SHA256 (before reading it as a
#      tar file);
#   2. refuses an expanded stream over 129 MiB, and lists the members:
#      exactly playpen-<version>-<arch>-linux-musl/ with apparmor/,
#      apparmor/playpen, apparmor/playpen-qualify,
#      apparmor/qualify-with-test-profile.sh, playpen, REVISION and
#      SHA256SUMS; directories 0755, playpen and the script regular files
#      0755, the others regular files 0644; no
#      other names or types (links included); sizes at most 128 MiB in all;
#   3. extracts those members and checks SHA256SUMS and REVISION;
#   4. reads playpen's ELF headers with od (coreutils) and refuses it
#      unless it is a static x86-64 executable: no PT_INTERP program header
#      (no dynamic loader, so LD_PRELOAD, LD_AUDIT and LD_LIBRARY_PATH run
#      nothing in it) and no DT_NEEDED entry. A static-pie binary keeps a
#      PT_DYNAMIC section for its own relocation; that is allowed.
# Exits non-zero with a reason on the first failure.
set -euo pipefail

die() { echo "verify-release: $*" >&2; exit 1; }

max_tarball=$((64 * 1024 * 1024))
max_content=$((128 * 1024 * 1024))
max_stream=$((max_content + 1024 * 1024)) # tar headers and padding

[ $# -ge 2 ] && [ $# -le 3 ] || die "usage: $0 TARBALL SHA256 [EXPECTED_REVISION]"
src=$1
want=$2
expected_rev=${3:-}
[[ $want =~ ^[0-9a-f]{64}$ ]] || die "SHA256 must be 64 lowercase hex digits"
[ -f "$src" ] || die "no such file: $src"
[ "$(stat -L -c %s -- "$src")" -le "$max_tarball" ] || die "$src is larger than $max_tarball bytes"

work=$(mktemp -d "${TMPDIR:-/tmp}/playpen-verify.XXXXXX")
trap 'rm -r "$work"' EXIT
# Check and use one private copy, so the file cannot change after the check.
cp -- "$src" "$work/bundle.tar.gz"
tarball=$work/bundle.tar.gz
[ "$(stat -c %s "$tarball")" -le "$max_tarball" ] || die "$src is larger than $max_tarball bytes"
got=$(sha256sum < "$tarball")
got=${got%% *}
[ "$got" = "$want" ] || die "$src has sha256 $got, not the expected digest $want; nothing was extracted"

# The expanded tar stream, read no further than the limit.
stream=$( { gzip -dc < "$tarball" || true; } | head -c $((max_stream + 1)) | wc -c)
[ "$stream" -le "$max_stream" ] || die "the tarball expands to more than $max_stream bytes"

tar -tvzf "$tarball" > "$work/list" || die "cannot list $src"
mapfile -t lines < "$work/list"
[ "${#lines[@]}" -eq 8 ] || die "expected 8 members, found ${#lines[@]}:
$(cat "$work/list")"

name=
for line in "${lines[@]}"; do
    read -r perms _ _ _ _ member <<< "$line"
    if [[ $perms == d* && $member =~ ^(playpen-[0-9][0-9A-Za-z.+-]*-[a-z0-9_]+-linux-musl)/$ ]]; then
        name=${BASH_REMATCH[1]}
    fi
done
[ -n "$name" ] || die "no top-level playpen-<version>-<arch>-linux-musl/ directory:
$(cat "$work/list")"
declare -A want_perms=(
    ["$name/"]=drwxr-xr-x
    ["$name/apparmor/"]=drwxr-xr-x
    ["$name/apparmor/playpen"]=-rw-r--r--
    ["$name/apparmor/playpen-qualify"]=-rw-r--r--
    ["$name/apparmor/qualify-with-test-profile.sh"]=-rwxr-xr-x
    ["$name/playpen"]=-rwxr-xr-x
    ["$name/REVISION"]=-rw-r--r--
    ["$name/SHA256SUMS"]=-rw-r--r--
)
total=0
declare -A seen=()
for line in "${lines[@]}"; do
    read -r perms _ size _ _ member <<< "$line"
    case $perms in
    d* | -*) ;;
    *) die "member is not a regular file or a directory: $line" ;;
    esac
    [ -n "${want_perms[$member]+x}" ] || die "unexpected member: $line"
    [ -z "${seen[$member]+x}" ] || die "member listed twice: $member"
    seen[$member]=1
    [ "$perms" = "${want_perms[$member]}" ] || die "$member is $perms, expected ${want_perms[$member]}"
    [[ $size =~ ^[0-9]+$ ]] || die "cannot read the size of $member"
    total=$((total + size))
done
[ "$total" -le "$max_content" ] || die "the members hold $total bytes, more than $max_content"

# The listing above is the whole archive, so extract all of it.
mkdir "$work/x"
tar -xzf "$tarball" -C "$work/x" --no-same-owner || die "cannot extract $src"
cd "$work/x/$name"

# SHA256SUMS: exactly the five other files, in the format sha256sum writes.
files=(REVISION apparmor/playpen apparmor/playpen-qualify apparmor/qualify-with-test-profile.sh playpen)
listed=$(sed -E 's/^[0-9a-f]{64}  //' SHA256SUMS | LC_ALL=C sort)
[ "$(grep -c -E '^[0-9a-f]{64}  (REVISION|apparmor/playpen|apparmor/playpen-qualify|apparmor/qualify-with-test-profile\.sh|playpen)$' SHA256SUMS)" -eq 5 ] \
    && [ "$(wc -l < SHA256SUMS)" -eq 5 ] \
    && [ "$listed" = "$(printf '%s\n' "${files[@]}" | LC_ALL=C sort)" ] \
    || die "SHA256SUMS does not list exactly ${files[*]}:
$(cat SHA256SUMS)"
sha256sum --check --strict SHA256SUMS || die "a file in $name does not match SHA256SUMS"

rev=$(cat REVISION)
[[ $rev =~ ^[0-9a-f]{40}$ ]] && [ "$(wc -l < REVISION)" -eq 1 ] \
    || die "REVISION is not one full commit id"
if [ -n "$expected_rev" ] && [ "$rev" != "$expected_rev" ]; then
    die "REVISION is $rev, expected $expected_rev"
fi

# The binary must be static: under the AppArmor profile, a dynamic loader
# would run LD_PRELOAD or LD_AUDIT code with the profile's grants before
# playpen's main. Little-endian fields, read with od (coreutils).
num() { od -An -v -t "u$2" -j "$1" -N "$2" -- playpen | tr -d ' \n'; }
size=$(stat -c %s playpen)
[ "$(od -An -v -t x1 -N 4 -- playpen | tr -d ' \n')" = 7f454c46 ] \
    && [ "$(num 4 1)" = 2 ] && [ "$(num 5 1)" = 1 ] && [ "$(num 18 2)" = 62 ] \
    || die "playpen is not a 64-bit little-endian x86-64 ELF file"
phoff=$(num 32 8)
phentsize=$(num 54 2)
phnum=$(num 56 2)
[ "$phentsize" = 56 ] && [ "$phnum" -ge 1 ] && [ "$phnum" -le 64 ] \
    && [ $((phoff + phnum * phentsize)) -le "$size" ] \
    || die "playpen has unreadable program headers"
for ((i = 0; i < phnum; i++)); do
    ph=$((phoff + i * phentsize))
    case $(num "$ph" 4) in
    3) die "playpen has a program interpreter (PT_INTERP): it is dynamically linked, and the loader would run LD_PRELOAD or LD_AUDIT code under the AppArmor profile; the release binary must be static" ;;
    2)
        off=$(num $((ph + 8)) 8)
        len=$(num $((ph + 32)) 8)
        [ $((off + len)) -le "$size" ] && [ "$len" -le 65536 ] || die "playpen has an unreadable dynamic section"
        for ((d = off; d + 16 <= off + len; d += 16)); do
            tag=$(num "$d" 8)
            [ "$tag" = 0 ] && break
            [ "$tag" = 1 ] && die "playpen needs shared libraries (DT_NEEDED): the release binary must be static"
        done
        ;;
    4)
        # A static glibc binary has no interpreter either, but glibc's
        # name service switch loads libraries with dlopen, which honours
        # LD_LIBRARY_PATH. glibc's crt1.o puts an NT_GNU_ABI_TAG note
        # (owner GNU, type 1) in every executable it links, static or
        # not; musl's start files put none.
        off=$(num $((ph + 8)) 8)
        len=$(num $((ph + 32)) 8)
        align=$(num $((ph + 48)) 8)
        [ "$align" = 8 ] || align=4
        [ $((off + len)) -le "$size" ] && [ "$len" -le 65536 ] || die "playpen has an unreadable note segment"
        n=$off
        while [ $((n + 12)) -le $((off + len)) ]; do
            namesz=$(num "$n" 4)
            descsz=$(num $((n + 4)) 4)
            type=$(num $((n + 8)) 4)
            if [ "$namesz" = 4 ] && [ "$type" = 1 ] &&
                [ "$(od -An -v -t x1 -j $((n + 12)) -N 4 -- playpen | tr -d ' \n')" = 474e5500 ]; then
                die "playpen carries glibc's ABI note (NT_GNU_ABI_TAG): it is linked with glibc, whose name service switch would load libraries named by LD_LIBRARY_PATH under the AppArmor profile; the release binary must be static musl"
            fi
            n=$((n + 12 + (namesz + align - 1) / align * align + (descsz + align - 1) / align * align))
        done
        ;;
    esac
done

echo "verify-release: OK $name sha256 $got (REVISION claims $rev; playpen is static musl)"
