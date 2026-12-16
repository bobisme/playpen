#!/usr/bin/env bash
# Build the hostile preview's guest kernel and read-only root image from
# pinned, verified upstream sources (bn-18wd).
#
#   packaging/guest/build-guest.sh fetch DL
#   packaging/guest/build-guest.sh verify DL
#   packaging/guest/build-guest.sh build DL OUT [--only kernel|rootfs] [--agent FILE]
#   packaging/guest/build-guest.sh resolve DL SET NAME...
#
# fetch downloads what guest.lock pins into DL (a new or empty directory),
# over HTTPS only: the Linux tarball, its signature and the signed
# sha256sums.asc from cdn.kernel.org, and for each Debian suite its
# InRelease and Packages.xz and the pinned packages from
# snapshot.debian.org at the lock's snapshot time. Then it runs verify.
# This is the only step that uses the network.
#
# verify checks, and refuses on the first failure:
#   - sha256sums.asc carries a good signature by kernel.org's checksum
#     autosigner (keys/kernel-org-autosigner.asc, fingerprint below), its
#     signed text lists the tarball with the pinned SHA-256, and the tarball
#     has it;
#   - the uncompressed tarball carries a good signature by Greg
#     Kroah-Hartman (keys/kernel-org-gregkh.asc);
#   - each suite's InRelease carries a good signature by one of the primary
#     keys its `suite` line names (keys/debian-*.asc), and debian.py finds,
#     in the signed text only, the SHA-256 of Packages.xz, in it each pinned
#     package at its pinned version and SHA-256, and that SHA-256 in the
#     file.
# The trust anchors are the key files committed here and the fingerprints
# in this script and the lock; nothing is fetched at verify time. A key
# file that holds another key does not widen the set: a signature counts
# only if its primary key's fingerprint is pinned.
#
# build runs verify, then builds without network, in bubblewrap sandboxes:
#   1. the build tools (lock set `tools`: Debian's gcc, binutils, make,
#      e2fsprogs and the rest) are unpacked into a root of their own, and
#      every later step runs in it as root of a user namespace with no
#      network, with the work tree at /build, so no host tool or host path
#      reaches the outputs;
#   2. the kernel: `make allnoconfig` with kernel.config, a check that the
#      resulting .config holds every line of kernel.config, then `vmlinux`
#      with the build time, user, host and version fixed;
#   3. the root image: the packages of lock set `root` (Python 3 and dash)
#      unpacked without maintainer scripts, documentation dropped, init.c
#      built static as /sbin/init, agent.c built static as the guest
#      agent /usr/libexec/playpen/agent (replaced by FILE with --agent),
#      every file owned
#      by root with the snapshot time, and a fixed-size ext4 made by mke2fs
#      -d with a fixed UUID, hash seed and time, without a journal (the
#      guest mounts it read-only).
# OUT (new) receives vmlinux, rootfs.ext4, SHA256SUMS and BUILDINFO. When
# no --agent is given, each output is compared with its `output` pin in
# the lock (SHA-256 and size) and the build exits 1 if one differs. --only builds one of the
# two; --agent puts FILE in the agent's place instead of agent.c (a test
# image: no pin applies).
#
# resolve prints the `deb SET ...` lines for NAME... and their
# dependencies from the verified indexes, for updating the lock.
#
# Needs bash, curl, gpgv, gpg (only to dearmor the key files), xz,
# python3, sha256sum and bwrap (unprivileged user namespaces) on the host,
# and about 2 GB of disk for a build. Run it under `nice`; the kernel
# build uses every CPU.
set -euo pipefail

die() { echo "build-guest: $*" >&2; exit 1; }
say() { echo "build-guest: $*"; }

here=$(cd "$(dirname "$0")" && pwd)
lock=$here/guest.lock
keys=$here/keys

# kernel.org's checksum autosigner and Greg Kroah-Hartman, as published by
# kernel.org's WKD and pgpkeys.git (both checked when pinned).
KERNEL_SUMS_FPR=B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1
KERNEL_TAR_FPR=647F28654894E3BD457199BE38DBBDC86092693E
# The root image's ext4 UUID and directory hash seed: fixed, so two builds
# are byte-identical. Its size: fixed, so the image does not depend on the
# block usage of the host file system it was staged on.
ROOTFS_UUID=5d1e6b0c-6c1f-4b8e-9a43-1c8e0f2a7b55
ROOTFS_SIZE=128M

lockval() { # KEY FIELD
    awk -v k="$1" -v f="$2" '$1 == k { print $f; n++ } END { exit n == 1 ? 0 : 1 }' "$lock" ||
        die "guest.lock needs exactly one '$1' line"
}
kernel_version=$(lockval kernel 2)
kernel_sha=$(lockval kernel 3)
snapshot=$(lockval snapshot 2)
[[ $kernel_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "bad kernel version '$kernel_version'"
[[ $kernel_sha =~ ^[0-9a-f]{64}$ ]] || die "bad kernel SHA-256"
[[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "bad snapshot '$snapshot'"
epoch=$(date -u -d "${snapshot:0:4}-${snapshot:4:2}-${snapshot:6:2}T${snapshot:9:2}:${snapshot:11:2}:${snapshot:13:2}Z" +%s)
kernel_tar=linux-$kernel_version.tar.xz
kernel_dir=https://cdn.kernel.org/pub/linux/kernel/v${kernel_version%%.*}.x
suites=$(awk '$1 == "suite" { print $2 }' "$lock")

fetch_one() { # DIR URL
    local name
    name=$(basename "$2")
    say "fetch $2"
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -sSfL --retry 3 -o "$1/$name" "$2" ||
        die "download failed: $2"
}

# check_sig KEYRING FPRS OUT SIG [DATA]: gpgv must report a good, valid
# signature whose primary key is one of FPRS (comma-separated), and no bad,
# expired or revoked signature by any key of KEYRING. Signatures by keys
# outside KEYRING are ignored (Debian signs each release with the previous
# release's key too). A clear-signed SIG writes its signed text to OUT;
# with DATA ('-' for stdin) SIG is detached and OUT is not written.
check_sig() {
    local keyring=$1 fprs=$2 out=$3 sig=$4 status
    if [ $# -ge 5 ]; then
        status=$(gpgv --homedir "$gnupg" --keyring "$keyring" --status-fd 1 "$sig" "$5" 2>&1) || true
    else
        status=$(gpgv --homedir "$gnupg" --keyring "$keyring" --status-fd 1 --output "$out" "$sig" 2>&1) || true
    fi
    if grep -qE '^\[GNUPG:\] (BADSIG|EXPKEYSIG|REVKEYSIG|EXPSIG) ' <<< "$status"; then
        echo "$status" >&2
        die "bad signature: $sig"
    fi
    local good
    good=$(awk -v fprs=",$fprs," '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && index(fprs, "," $NF ",") { print $NF }' <<< "$status")
    if [ -z "$good" ]; then
        echo "$status" >&2
        die "no good signature by a pinned key ($fprs): $sig"
    fi
    say "good signature by $(echo $good | tr ' ' ','): $(basename "$sig")"
}

# verify DL WORK: the checks above; leaves the verified InRelease texts in
# WORK/verified.
verify() {
    local dl=$1 work=$2
    [ -d "$dl/kernel" ] && [ -d "$dl/debian" ] || die "$dl holds no download (run fetch)"
    gnupg=$work/gnupg
    mkdir -p "$gnupg" "$work/verified"
    chmod 0700 "$gnupg"
    gpg --batch --homedir "$gnupg" --dearmor < "$keys/kernel-org-autosigner.asc" > "$work/kernel-sums.gpg"
    gpg --batch --homedir "$gnupg" --dearmor < "$keys/kernel-org-gregkh.asc" > "$work/kernel-tar.gpg"
    local k
    : > "$work/debian.gpg"
    for k in debian-archive-13 debian-release-13 debian-security-13; do
        gpg --batch --homedir "$gnupg" --dearmor < "$keys/$k.asc" >> "$work/debian.gpg"
    done

    # The kernel: the signed sums, the pin, the file, the developer's signature.
    check_sig "$work/kernel-sums.gpg" "$KERNEL_SUMS_FPR" "$work/verified/sha256sums" "$dl/kernel/sha256sums.asc"
    local listed
    listed=$(awk -v n="$kernel_tar" '$2 == n { print $1 }' "$work/verified/sha256sums")
    [ "$listed" = "$kernel_sha" ] ||
        die "kernel.org's signed sha256sums gives '$listed' for $kernel_tar; the lock pins $kernel_sha"
    local got
    got=$(sha256sum < "$dl/kernel/$kernel_tar")
    got=${got%% *}
    [ "$got" = "$kernel_sha" ] || die "$kernel_tar has SHA-256 $got, not the pinned and signed $kernel_sha"
    say "ok $kernel_tar $got"
    xz -dc "$dl/kernel/$kernel_tar" |
        check_sig "$work/kernel-tar.gpg" "$KERNEL_TAR_FPR" - "$dl/kernel/linux-$kernel_version.tar.sign" -

    # Debian: each InRelease, then debian.py on the signed texts.
    local s fprs
    for s in $suites; do
        fprs=$(awk -v s="$s" '$1 == "suite" && $2 == s { print $5 }' "$lock")
        check_sig "$work/debian.gpg" "$fprs" "$work/verified/$s.InRelease" "$dl/debian/$s/InRelease"
    done
    python3 -I "$here/debian.py" verify "$lock" "$dl/debian" "$work/verified"
}

cmd_fetch() {
    [ $# -eq 1 ] || die "usage: build-guest.sh fetch DL"
    local dl=$1
    if [ -e "$dl" ]; then
        [ -d "$dl" ] && [ -z "$(ls -A "$dl")" ] || die "$dl exists and is not an empty directory"
    fi
    mkdir -p "$dl/kernel" "$dl/debian/pool"
    fetch_one "$dl/kernel" "$kernel_dir/sha256sums.asc"
    fetch_one "$dl/kernel" "$kernel_dir/linux-$kernel_version.tar.sign"
    fetch_one "$dl/kernel" "$kernel_dir/$kernel_tar"
    local s archive dist
    for s in $suites; do
        archive=$(awk -v s="$s" '$1 == "suite" && $2 == s { print $3 }' "$lock")
        dist=$(awk -v s="$s" '$1 == "suite" && $2 == s { print $4 }' "$lock")
        mkdir "$dl/debian/$s"
        fetch_one "$dl/debian/$s" "https://snapshot.debian.org/archive/$archive/$snapshot/dists/$dist/InRelease"
        fetch_one "$dl/debian/$s" "https://snapshot.debian.org/archive/$archive/$snapshot/dists/$dist/main/binary-amd64/Packages.xz"
    done
    local suite file
    awk '$1 == "deb" { print $3, $7 }' "$lock" | sort -u -k2,2 | while read -r suite file; do
        archive=$(awk -v s="$suite" '$1 == "suite" && $2 == s { print $3 }' "$lock")
        [ -e "$dl/debian/pool/$(basename "$file")" ] ||
            fetch_one "$dl/debian/pool" "https://snapshot.debian.org/archive/$archive/$snapshot/$file"
    done

    work=$(mktemp -d "${TMPDIR:-/tmp}/playpen-guest-verify.XXXXXX")
    trap 'rm -r "$work"' EXIT
    verify "$dl" "$work"
    say "fetched and verified into $dl"
}

cmd_verify() {
    [ $# -eq 1 ] || die "usage: build-guest.sh verify DL"

    work=$(mktemp -d "${TMPDIR:-/tmp}/playpen-guest-verify.XXXXXX")
    trap 'rm -r "$work"' EXIT
    verify "$1" "$work"
    say "every signature and pin checked"
}

cmd_resolve() {
    [ $# -ge 3 ] || die "usage: build-guest.sh resolve DL SET NAME..."
    local dl=$1
    shift
    work=$(mktemp -d "${TMPDIR:-/tmp}/playpen-guest-verify.XXXXXX")
    trap 'rm -r "$work"' EXIT
    gnupg=$work/gnupg
    mkdir -p "$gnupg" "$work/verified"
    chmod 0700 "$gnupg"
    : > "$work/debian.gpg"
    for k in debian-archive-13 debian-release-13 debian-security-13; do
        gpg --batch --homedir "$gnupg" --dearmor < "$keys/$k.asc" >> "$work/debian.gpg"
    done
    local s fprs
    for s in $suites; do
        fprs=$(awk -v s="$s" '$1 == "suite" && $2 == s { print $5 }' "$lock")
        check_sig "$work/debian.gpg" "$fprs" "$work/verified/$s.InRelease" "$dl/debian/$s/InRelease" >&2
    done
    python3 -I "$here/debian.py" resolve "$lock" "$dl/debian" "$work/verified" "$@"
}

# host_sandbox CMD...: the host's /usr read-only, no network, the work
# tree at /w and the downloads read-only at /dl.
host_sandbox() {
    bwrap --unshare-all --die-with-parent --new-session \
        --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/bin /sbin \
        --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp \
        --ro-bind "$dl" /dl --ro-bind "$here" /src --bind "$work" /w \
        --clearenv --setenv PATH /usr/bin --setenv LC_ALL C --chdir /w "$@"
}

# tool_sandbox CMD...: the unpacked build tools as a read-only root, root
# of a user namespace, no network, the build tree at /build.
tool_sandbox() {
    nice -n 10 bwrap --unshare-all --die-with-parent --new-session --uid 0 --gid 0 \
        --ro-bind "$work/tools" / --dev /dev --proc /proc --tmpfs /tmp \
        --ro-bind "$dl" /dl --ro-bind "$here" /src --bind "$work/build" /build \
        --clearenv --setenv PATH /usr/sbin:/usr/bin --setenv HOME /build \
        --setenv LC_ALL C --setenv TZ UTC --setenv SOURCE_DATE_EPOCH "$epoch" \
        --chdir /build "$@"
}

unpack_set() { # SET DEST
    awk -v s="$1" '$1 == "deb" && $2 == s { n = split($7, p, "/"); print p[n] }' "$lock" > "$work/$1.list"
    [ -s "$work/$1.list" ] || die "guest.lock pins no package of set $1"
    host_sandbox bash /src/extract-debs.sh "/w/$2" /dl/debian/pool "/w/$1.list"
    say "unpacked $(wc -l < "$work/$1.list") packages of set $1"
}

build_kernel() {
    tool_sandbox tar -xf "/dl/kernel/$kernel_tar" -C /build
    local tree=/build/linux-$kernel_version
    tool_sandbox make -s -C "$tree" ARCH=x86_64 KCONFIG_ALLCONFIG=/src/kernel.config allnoconfig
    local line missing=0
    while IFS= read -r line; do
        grep -qxF -- "$line" "$work/build/linux-$kernel_version/.config" || {
            echo "build-guest: the kernel's .config lacks: $line" >&2
            missing=1
        }
    done < <(grep -E '^(CONFIG_[A-Z0-9_]+=|# CONFIG_[A-Z0-9_]+ is not set$)' "$here/kernel.config")
    [ $missing = 0 ] || die "kernel.config did not apply (an option depends on one that is off)"
    say "kernel .config holds every line of kernel.config"
    tool_sandbox make -s -C "$tree" ARCH=x86_64 -j"$(nproc)" \
        KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S UTC')" \
        KBUILD_BUILD_USER=playpen KBUILD_BUILD_HOST=playpen KBUILD_BUILD_VERSION=1 vmlinux
    install -m 0644 "$work/build/linux-$kernel_version/vmlinux" "$out/vmlinux"
    say "built vmlinux"
}

build_rootfs() {
    local stage=$work/build/stage
    # Unpacked as the caller, who is root in the tool sandbox's namespace,
    # so mke2fs -d records owner 0 for every file.
    unpack_set root build/stage
    rm -r "$stage/usr/share/doc" "$stage/usr/share/man" "$stage/usr/share/lintian" 2>/dev/null || true
    [ -e "$stage/usr/bin/sh" ] || ln -s dash "$stage/usr/bin/sh"
    [ -x "$stage/usr/bin/python3" ] || die "the root set has no /usr/bin/python3"
    [ -x "$stage/usr/bin/dash" ] || die "the root set has no /usr/bin/dash"
    # What this step writes on the host must not be reached through a link
    # or replace a packaged file.
    local p
    for p in dev proc sys tmp run root etc usr/libexec usr/libexec/playpen; do
        [ ! -L "$stage/$p" ] || die "the root set ships /$p as a link"
    done
    for p in etc/passwd etc/group etc/hostname usr/sbin/init usr/libexec/playpen/agent; do
        [ ! -e "$stage/$p" ] && [ ! -L "$stage/$p" ] || die "the root set ships /$p"
    done
    mkdir -p "$stage/dev" "$stage/proc" "$stage/sys" "$stage/tmp" "$stage/run" "$stage/root" \
        "$stage/etc" "$stage/usr/libexec/playpen"
    chmod 1777 "$stage/tmp"
    chmod 0700 "$stage/root"
    printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n' > "$stage/etc/passwd"
    printf 'root:x:0:\nnogroup:x:65534:\n' > "$stage/etc/group"
    printf 'playpen\n' > "$stage/etc/hostname"
    tool_sandbox gcc -static -O2 -Wall -Wextra -Werror -s -ffile-prefix-map=/src/= \
        -o /build/init /src/init.c
    install -m 0755 "$work/build/init" "$stage/usr/sbin/init"
    if [ -n "$agent" ]; then
        install -m 0755 "$agent" "$stage/usr/libexec/playpen/agent"
    else
        tool_sandbox gcc -static -O2 -Wall -Wextra -Werror -s -ffile-prefix-map=/src/= \
            -o /build/agent /src/agent.c
        install -m 0755 "$work/build/agent" "$stage/usr/libexec/playpen/agent"
    fi
    find "$stage" -depth -exec touch -h -d "@$epoch" {} +
    tool_sandbox env E2FSPROGS_FAKE_TIME="$epoch" mke2fs -q -F -t ext4 -b 4096 -I 256 -m 0 \
        -O ^has_journal -L playpen-root -U "$ROOTFS_UUID" \
        -E "hash_seed=$ROOTFS_UUID,root_owner=0:0" -d /build/stage /build/rootfs.ext4 "$ROOTFS_SIZE"
    install -m 0644 "$work/build/rootfs.ext4" "$out/rootfs.ext4"
    say "built rootfs.ext4"
}

cmd_build() {
    [ $# -ge 2 ] || die "usage: build-guest.sh build DL OUT [--only kernel|rootfs] [--agent FILE]"
    dl=$(realpath -- "$1")
    out=$2
    shift 2
    local only=
    agent=
    while [ $# -gt 0 ]; do
        case $1 in
        --only) [ $# -ge 2 ] && [[ $2 =~ ^(kernel|rootfs)$ ]] || die "--only takes kernel or rootfs"; only=$2; shift 2 ;;
        --agent) [ $# -ge 2 ] && [ -f "$2" ] || die "--agent needs a file"; agent=$(realpath -- "$2"); shift 2 ;;
        *) die "unknown argument '$1'" ;;
        esac
    done
    [ ! -e "$out" ] || die "$out exists; give a new directory"
    mkdir -p "$out"
    out=$(realpath -- "$out")
    work=$out/work
    mkdir "$work"
    trap 'rm -r "$work"' EXIT
    verify "$dl" "$work"
    mkdir "$work/tools" "$work/build"
    unpack_set tools tools
    # The links Debian's maintainer scripts would have made.
    [ -e "$work/tools/usr/bin/sh" ] || ln -s bash "$work/tools/usr/bin/sh"
    [ -e "$work/tools/usr/bin/awk" ] || ln -s gawk "$work/tools/usr/bin/awk"
    mkdir -p "$work/tools/dev" "$work/tools/proc" "$work/tools/tmp" "$work/tools/build" \
        "$work/tools/dl" "$work/tools/src"
    [ "$only" = rootfs ] || build_kernel
    [ "$only" = kernel ] || build_rootfs
    {
        echo "kernel $kernel_version $kernel_sha"
        echo "snapshot $snapshot (SOURCE_DATE_EPOCH $epoch)"
        echo "lock $(sha256sum < "$lock" | cut -d' ' -f1)"
        echo "gcc $(tool_sandbox gcc -dumpfullversion)"
        echo "e2fsprogs $(tool_sandbox mke2fs -V 2>&1 | head -1)"
        if [ -n "$agent" ]; then
            echo "agent $(sha256sum < "$agent" | cut -d' ' -f1)"
        else
            echo "agent agent.c $(sha256sum < "$here/agent.c" | cut -d' ' -f1)"
        fi
    } > "$out/BUILDINFO"
    (cd "$out" && sha256sum $(ls vmlinux rootfs.ext4 2>/dev/null) > SHA256SUMS)
    cat "$out/SHA256SUMS"
    if [ -n "$agent" ]; then
        say "built with --agent: rootfs.ext4 is a test image, not compared with its pin"
    fi
    local name want got want_size got_size bad=0
    while read -r got name; do
        # An agent changes only the root image; the kernel keeps its pin.
        if [ -n "$agent" ] && [ "$name" = rootfs.ext4 ]; then
            continue
        fi
        want=$(awk -v n="$name" '$1 == "output" && $2 == n { print $3 }' "$lock")
        want_size=$(awk -v n="$name" '$1 == "output" && $2 == n { print $4 }' "$lock")
        got_size=$(stat -c %s -- "$out/$name")
        if [ -z "$want" ] || [ -z "$want_size" ]; then
            echo "build-guest: no output pin (SHA-256 and size) for $name in guest.lock" >&2
            bad=1
        elif [ "$want" != "$got" ]; then
            echo "build-guest: $name has SHA-256 $got; guest.lock pins $want" >&2
            bad=1
        elif [ "$want_size" != "$got_size" ]; then
            echo "build-guest: $name has $got_size bytes; guest.lock pins $want_size" >&2
            bad=1
        else
            say "$name matches its pin ($got_size bytes)"
        fi
    done < "$out/SHA256SUMS"
    [ $bad = 0 ] || die "the build differs from the pinned outputs"
}

[ $# -ge 1 ] || die "usage: build-guest.sh fetch|verify|build|resolve ..."
sub=$1
shift
case $sub in
fetch) cmd_fetch "$@" ;;
verify) cmd_verify "$@" ;;
build) cmd_build "$@" ;;
resolve) cmd_resolve "$@" ;;
*) die "unknown command '$sub'" ;;
esac
