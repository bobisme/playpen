#!/usr/bin/env bash
# Build the playpen release bundle from the committed revision.
#
#   packaging/build-release.sh [--out DIR]
#
# Run it in a clean checkout (no changes, no untracked files). It exports
# HEAD with `git archive` into a new temporary directory, builds there with
# `cargo build --release --locked --offline --target x86_64-unknown-linux-musl`
# (static, `-C target-feature=+crt-static`), and writes to DIR (default
# target/release-bundle, which git ignores):
#
#   playpen-<version>-x86_64-linux-musl.tar.gz, holding that directory with
#     playpen            the binary (0755), static (x86_64-unknown-linux-musl)
#     apparmor/playpen   packaging/apparmor/playpen of that revision (0644)
#     apparmor/playpen-qualify
#                        packaging/apparmor/playpen-qualify, the test-only
#                        profile for `playpen qualify` (0644)
#     apparmor/qualify-with-test-profile.sh
#                        packaging/apparmor/qualify-with-test-profile.sh,
#                        which loads that profile only while a command runs
#                        (0755)
#     REVISION           the full commit id that was built
#     SHA256SUMS         sha256sum of the five files above
#   playpen-<version>-x86_64-linux-musl.tar.gz.sha256 (a convenience copy of
#     the digest; it is not authentication, as it travels with the tarball)
#
# The tarball is deterministic for given file contents (sorted names, the
# commit time as every mtime, owner 0, gzip without a name or time), and the
# build paths are remapped out of the binary. Before packing, it runs the
# binary it just built (`playpen version`, which must name the Cargo
# version, and runs it with every hostile test plant value, each of which
# it must refuse). After packing, it runs packaging/verify-release.sh with the
# digest it computed and the revision, and prints the digest last.
#
# The digest printed here is what a verifier trusts: it comes from this
# build, not from the tarball. REVISION in the bundle is a claim; to tie a
# bundle to a commit independently, rebuild that commit with this script
# (the build is reproducible with the same rustc and the same crates) and
# compare the digests.
#
# It refuses when RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS or CARGO_BUILD_RUSTFLAGS
# is set, since it sets the flags itself. Needs the crates in Cargo.lock to
# be in the cargo cache already (it builds offline).
set -euo pipefail

die() { echo "build-release: $*" >&2; exit 1; }

out=target/release-bundle
while [ $# -gt 0 ]; do
    case $1 in
    --out) [ $# -ge 2 ] || die "--out needs a directory"; out=$2; shift 2 ;;
    *) die "usage: $0 [--out DIR]" ;;
    esac
done

for v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS; do
    [ -z "${!v+x}" ] || die "$v is set; unset it (this script sets the rustc flags itself)"
done

root=$(git rev-parse --show-toplevel) || die "not in a git checkout"
cd "$root"
dirty=$(git status --porcelain --untracked-files=all)
[ -z "$dirty" ] || die "the checkout is not clean; commit or remove these first:
$dirty"

rev=$(git rev-parse --verify 'HEAD^{commit}')
commit_time=$(git show -s --format=%ct "$rev")
mkdir -p "$out"
out=$(realpath -- "$out")

cargo_home=$(realpath -- "${CARGO_HOME:-$HOME/.cargo}")
tmp=$(mktemp -d "${TMPDIR:-/tmp}/playpen-release.XXXXXX")
trap 'rm -r "$tmp"' EXIT
mkdir "$tmp/src"
git archive --format=tar "$rev" | tar -xf - -C "$tmp/src"

cd "$tmp/src"
pkgid=$(cargo pkgid --offline --locked)
version=${pkgid##*[#@]}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || die "cannot read the version from '$pkgid'"
# The binary is static (musl, crt-static): no dynamic loader runs before
# main, so LD_PRELOAD and LD_AUDIT cannot run code under the AppArmor
# profile's grants. verify-release.sh refuses a dynamic one.
target=x86_64-unknown-linux-musl
[ "$(uname -m)" = x86_64 ] || die "this script builds for $target only"
name=playpen-$version-x86_64-linux-musl

# rustup's std sources (rust-src) sit under the toolchain's sysroot, in the
# builder's home; their paths reach the binary through inlined std code.
sysroot=$(rustc --print sysroot)
echo "build-release: building $name from $rev with $(rustc --version)"
# CARGO_HOME is passed on as it is, so build.rs finds the hallpass crate
# cargo unpacked there; only its path in the binary is remapped.
SOURCE_DATE_EPOCH=$commit_time \
CARGO_TARGET_DIR="$tmp/target" \
RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=$tmp/src=/build/playpen --remap-path-prefix=$tmp/target=/build/target --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rust" \
    cargo build --release --locked --offline --target "$target"

stage=$tmp/stage/$name
mkdir -p "$stage/apparmor"
install -m 0755 "$tmp/target/$target/release/playpen" "$stage/playpen"
install -m 0644 "$tmp/src/packaging/apparmor/playpen" "$stage/apparmor/playpen"
install -m 0644 "$tmp/src/packaging/apparmor/playpen-qualify" "$stage/apparmor/playpen-qualify"
install -m 0755 "$tmp/src/packaging/apparmor/qualify-with-test-profile.sh" "$stage/apparmor/qualify-with-test-profile.sh"
printf '%s\n' "$rev" > "$stage/REVISION"
chmod 0644 "$stage/REVISION"
(cd "$stage" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum --) > "$tmp/SHA256SUMS"
install -m 0644 "$tmp/SHA256SUMS" "$stage/SHA256SUMS"
chmod 0755 "$stage" "$stage/apparmor"
# The builder's own binary, run from staging; the verifier never runs it.
said=$("$stage/playpen" version) || die "the built playpen failed to run 'playpen version'"
[ "$said" = "playpen $version" ] || die "the built playpen printed '$said', expected 'playpen $version'"
# A release refuses every hostile test plant: only a test build takes one
# (bn-3ngg). The refusal comes before anything of a run, and the run gives
# no --allow, so a build that took a plant would be refused for that
# instead: it fails this check and still runs nothing. The old NET-05 plant
# names and a value that is no plant are refused the same way.
for plant in writable-input keep-vsock-dir kill-vmm unreadable-proc unreadable-mountinfo \
    no-netns-link fail-signalfd stall-supervisor private-mount private-run-file late-renewals late-start slow-end mount-export uncapped-channel uncapped-total extra-vm-key \
    no-cut no-cut-no-end no-such-plant; do
    if said=$(PLAYPEN_TEST_HOSTILE_PLANT=$plant "$stage/playpen" run --profile hostile-preview \
        --experimental-hostile-preview -- true 2>&1); then
        die "the built playpen ran with the test plant $plant"
    fi
    case $said in
    *"PLAYPEN_TEST_HOSTILE_PLANT=\"$plant\" is refused: every test plant exists only in a test build"*) ;;
    *) die "the built playpen did not refuse the test plant $plant: $said" ;;
    esac
done
# Nor can a release weaken the VMM's jail: Spec::test_weaken, Weaken, the
# code that acts on them and seccomp::without_rule exist only in a build
# with the test-plants feature (bn-35mn). No environment reaches them, so
# look for them in the binary itself: their symbols, and the error only
# without_rule gives. A release of 5926cc67, which had them, holds
# without_rule, VmmRule and that error. Spec::test_pause and V's sleep in
# test_pause, a function never inlined, are test-build only too (bn-pnr3);
# a release of 98f1c173 had the sleep inline, with no name to find. The
# symbols are the evidence, so a binary without them (stripped, say) is
# refused: V's own self_check must be named.
grep -a -q -F -- 8vmm_jail10self_check "$stage/playpen" \
    || die "the built playpen does not name vmm_jail::self_check: without its symbols the check below sees nothing"
for mark in without_rule weakened_restrictions VmmRule Weaken 'the filter has no ' test_pause; do
    if grep -a -q -F -- "$mark" "$stage/playpen"; then
        die "the built playpen holds the jail's test weakening: it names '$mark'"
    fi
done

tarball=$out/$name.tar.gz
tar --create --directory="$tmp/stage" --sort=name --format=gnu \
    --mtime="@$commit_time" --owner=0 --group=0 --numeric-owner "$name" \
    | gzip -9 -n > "$tarball"
digest=$(sha256sum < "$tarball")
digest=${digest%% *}
printf '%s  %s\n' "$digest" "$name.tar.gz" > "$tarball.sha256"

"$tmp/src/packaging/verify-release.sh" "$tarball" "$digest" "$rev"

echo "build-release: $tarball"
echo "build-release: sha256 $digest"
