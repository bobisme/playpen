#!/usr/bin/env bash
# Test packaging/build-release.sh and packaging/verify-release.sh.
#
#   packaging/test-release.sh
#
# Run it in a clean checkout; it does two full release builds (minutes).
#   1. Builds the bundle twice, into two output directories (each build in
#      its own temporary directory), lists both tarballs, prints the hashes
#      of both tarballs and both binaries, fails if the listings differ and
#      says whether the tarballs are byte-identical.
#   2. Planted negatives, each of which must fail with its reason (a
#      dynamically linked playpen among them). A forged
#      tarball is passed with its own digest, so the digest check passes and
#      the later check is what refuses it.
#   3. Verify does not run the payload: a forged bundle whose playpen
#      touches a marker file is verified, and the marker must not exist.
set -euo pipefail

fail() { echo "test-release: FAIL: $*" >&2; exit 1; }

root=$(git rev-parse --show-toplevel)
cd "$root"
rev=$(git rev-parse --verify 'HEAD^{commit}')
tmp=$(mktemp -d "${TMPDIR:-/tmp}/playpen-release-test.XXXXXX")
trap 'rm -r "$tmp"' EXIT
verify=$root/packaging/verify-release.sh

digest_of() { local d; d=$(sha256sum < "$1"); echo "${d%% *}"; }

# expect_failure WHAT PATTERN COMMAND...: COMMAND must exit non-zero and
# print PATTERN on stderr.
expect_failure() {
    local what=$1 pattern=$2 status=0
    shift 2
    "$@" 2> "$tmp/stderr" || status=$?
    cat "$tmp/stderr" >&2
    [ "$status" -ne 0 ] || fail "$what: exited 0"
    grep -q -- "$pattern" "$tmp/stderr" || fail "$what: stderr lacks '$pattern'"
    echo "test-release: ok, refused as expected: $what (exit $status)"
}

echo "== 1. two builds of $rev"
packaging/build-release.sh --out "$tmp/a"
packaging/build-release.sh --out "$tmp/b"
ta=$(echo "$tmp"/a/*.tar.gz)
tb=$(echo "$tmp"/b/*.tar.gz)
name=$(basename "$ta" .tar.gz)
[ "$name" = "$(basename "$tb" .tar.gz)" ] || fail "the two builds have different names"
tar -tvf "$ta" > "$tmp/list-a"
tar -tvf "$tb" > "$tmp/list-b"
echo "-- build a: $ta"; cat "$tmp/list-a"
echo "-- build b: $tb"; cat "$tmp/list-b"
diff "$tmp/list-a" "$tmp/list-b" || fail "the two bundles list different contents"
echo "-- tarball sha256"
sha256sum "$ta" "$tb"
echo "-- binary sha256"
tar -xOzf "$ta" "$name/playpen" | sha256sum | sed "s|-\$|a/$name/playpen|"
tar -xOzf "$tb" "$name/playpen" | sha256sum | sed "s|-\$|b/$name/playpen|"
if cmp "$ta" "$tb"; then
    echo "test-release: the two tarballs are byte-identical"
else
    echo "test-release: the two tarballs differ (contents listed the same)"
fi
good=$(digest_of "$ta")

echo "== 2. planted negatives"
"$verify" "$ta" "$good" "$rev"
expect_failure "wrong digest argument" "nothing was extracted" \
    "$verify" "$ta" 0000000000000000000000000000000000000000000000000000000000000000 "$rev"
expect_failure "wrong expected revision" "REVISION is $rev, expected" \
    "$verify" "$ta" "$good" 0000000000000000000000000000000000000000

# forge LABEL CHANGE...: a copy of the bundle, repacked after CHANGE runs in
# its directory; prints the new tarball's path.
forge() {
    local dir=$tmp/forge-$1
    shift
    mkdir -p "$dir/x"
    tar -xzf "$ta" -C "$dir/x"
    (cd "$dir/x/$name" && "$@")
    tar -czf "$dir/$name.tar.gz" -C "$dir/x" "$name"
    echo "$dir/$name.tar.gz"
}
resum() { find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum -- > ../SHA256SUMS.new && mv ../SHA256SUMS.new SHA256SUMS; }

t=$(forge extra sh -c 'echo extra > NOTES')
expect_failure "forged bundle with an extra member" "expected 8 members" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
t=$(forge symlink sh -c 'rm REVISION && ln -s /etc/hostname REVISION')
expect_failure "forged bundle with a symlink member" "not a regular file or a directory" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
t=$(forge tampered sh -c 'echo "# changed" >> apparmor/playpen')
expect_failure "changed apparmor/playpen, SHA256SUMS not regenerated" "does not match SHA256SUMS" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
t=$(forge tampered-script sh -c 'echo "exit 0" >> apparmor/qualify-with-test-profile.sh')
expect_failure "changed apparmor/qualify-with-test-profile.sh, SHA256SUMS not regenerated" "does not match SHA256SUMS" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
t=$(forge script-mode chmod 0644 apparmor/qualify-with-test-profile.sh)
expect_failure "apparmor/qualify-with-test-profile.sh not executable" "expected -rwxr-xr-x" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
t=$(forge big truncate -s 130M playpen)
expect_failure "forged bundle expanding past the size limit" "expands to more than" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
# A dynamically linked playpen (the host's /usr/bin/true) with SHA256SUMS
# regenerated: refused for its program interpreter (bn-23ep, cr-ejh1ks).
dynamic() {
    cp /usr/bin/true playpen
    chmod 0755 playpen
    resum
}
t=$(forge dynamic dynamic)
expect_failure "forged bundle with a dynamically linked playpen" "program interpreter (PT_INTERP)" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
# A static glibc binary has no interpreter and no needed libraries, but
# glibc's name service switch would still dlopen libraries. Needs cc and
# glibc's static libraries on the host.
printf '#include <stdio.h>\nint main(void) { puts("glibc"); return 0; }\n' > "$tmp/glibc.c"
cc -static -O2 -o "$tmp/glibc-static" "$tmp/glibc.c" || fail "cannot build a static glibc program (cc -static)"
static_glibc() {
    cp "$tmp/glibc-static" playpen
    chmod 0755 playpen
    resum
}
t=$(forge static-glibc static_glibc)
expect_failure "forged bundle with a static glibc playpen" "glibc's ABI note (NT_GNU_ABI_TAG)" \
    "$verify" "$t" "$(digest_of "$t")" "$rev"
head -c $((65 * 1024 * 1024)) /dev/urandom > "$tmp/huge.tar.gz"
expect_failure "tarball over 64 MiB" "is larger than" \
    "$verify" "$tmp/huge.tar.gz" "$(digest_of "$tmp/huge.tar.gz")" "$rev"

git clone --quiet --no-hardlinks "$root" "$tmp/clone"
git -C "$tmp/clone" checkout --quiet --detach "$rev"
touch "$tmp/clone/untracked-file"
build_in_clone() ( cd "$tmp/clone" && packaging/build-release.sh --out "$tmp/c" )
expect_failure "checkout with an untracked file" "the checkout is not clean" build_in_clone

echo "== 3. verify does not run the payload"
marker=$tmp/payload-ran
payload() {
    printf '#!/bin/sh\ntouch %s\n' "$marker" > playpen
    chmod 0755 playpen
    resum
}
t=$(forge payload payload)
[ ! -e "$marker" ] || fail "the marker exists before verify"
"$verify" "$t" "$(digest_of "$t")" "$rev" || echo "test-release: verify refused the payload bundle (allowed)"
[ ! -e "$marker" ] || fail "verify ran the playpen in the bundle (the marker exists)"
echo "test-release: ok, the payload did not run"

echo "test-release: all checks passed"
