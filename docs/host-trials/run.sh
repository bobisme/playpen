#!/usr/bin/env bash
# Rebuild and rerun the native-profile host trials of bn-j64 (see README.md
# beside this file) in disposable QEMU/KVM guests.
#
#   docs/host-trials/run.sh DIR STAGE...
#
# DIR is an empty scratch directory outside the repository; every download,
# disk image and result goes there. Stages, in order:
#
#   fetch          download the Arch install medium, the Arch packages the
#                  installed system needs (from the host's pacman cache when
#                  the same file is there), and the Ubuntu cloud image, each
#                  into a directory of its own
#   verify         check every signature and checksum; stops on any failure
#   arch-install   boot the Arch install medium and pacstrap Arch, Linux 7.3,
#                  nftables and passt onto a blank disk from the verified
#                  packages only
#   arch-trial     boot that system: trial 1 (user manager) and trial 2
#                  (no user manager)
#   ubuntu2604-trial, ubuntu2610-trial
#                  boot the Ubuntu 26.04 LTS or 26.10 cloud image: trial 3
#                  (AppArmor restricts unprivileged user namespaces); on
#                  26.10 again after installing uidmap; then again with the
#                  DESIGN.md profile loaded
#   ubuntu2604hwe-trial
#                  the 26.04 LTS image again, first booted to install the
#                  HWE edge kernel (Linux 7.3, from resolute-proposed), then
#                  on that kernel: trial 3 on an LTS release with Landlock
#                  ABI 9, with uidmap from the release pocket (bn-2y9)
#   arch-overlay   boot the installed Arch system again with btrfs-progs and
#                  xfsprogs added: --workspace-overlay on btrfs and xfs
#                  (bn-16s, guest/overlay-checks.sh), with PLAYPEN and every
#                  playpen-plant-NAME binary in the directory PLANTS
#
# The guests have no network device and no host share. Inputs go in on a
# read-only ext4 disk made with mkfs.ext4 -d and a cloud-init NoCloud seed;
# results come back on a second ext4 disk read with debugfs, and on the
# serial log; scan-reports.py summarizes the reports. PLAYPEN names the binary to test (default: the workspace's
# target/release/playpen). Needs qemu, xorriso, e2fsprogs, gpg, curl,
# pacman (for -Sp and repo-add) and KVM; no root. The workload stages also
# need python3 and jq.
set -euo pipefail

DIR=$(realpath "$1")
shift
HERE=$(cd "$(dirname "$0")" && pwd)
PLAYPEN=${PLAYPEN:-$HERE/../../target/release/playpen}
PLANTS=${PLANTS:-}
MIRROR=https://geo.mirror.pkgbuild.com
ISO_DATE=2026.11.01
ISO=archlinux-$ISO_DATE-x86_64.iso
UBUNTU_KEY=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81         # cloud images
UBUNTU_ARCHIVE_KEY=F6ECB3762474EDA9D21B7022871920D1991BC93C # archive (2018)
ubuntu_url() { # 2604|2610
    case $1 in
    2604) echo https://cloud-images.ubuntu.com/releases/resolute/release ;;
    2610) echo https://cloud-images.ubuntu.com/releases/stonking/release ;;
    esac
}
ubuntu_img() { echo "ubuntu-${1:0:2}.${1:2:2}-server-cloudimg-amd64.img"; }
# Archive packages a trial installs: DIR POCKET POOL-PATH... (bn-2y9 adds
# the 26.04 HWE edge kernel and 26.04's uidmap to 26.10's uidmap).
HWE=7.3.0-10-generic_7.3.0-10.10~26.04.1_amd64.deb
POCKETS=(
    "dl-ubuntu2610-uidmap stonking pool/main/s/shadow/uidmap_4.19.3-2ubuntu2_amd64.deb pool/main/s/shadow/libsubid5_4.19.3-2ubuntu2_amd64.deb"
    "dl-ubuntu2604-uidmap resolute pool/main/s/shadow/uidmap_4.17.4-2ubuntu3_amd64.deb pool/main/s/shadow/libsubid5_4.17.4-2ubuntu3_amd64.deb"
    "dl-ubuntu2604-hwe resolute-proposed pool/main/l/linux-signed-hwe-7.3/linux-image-$HWE pool/main/l/linux-hwe-7.3/linux-modules-$HWE pool/main/l/linux-main-signed-hwe-7.3/linux-main-modules-zfs-$HWE pool/main/l/linux-main-signed-hwe-7.3/linux-main-modules-v4l2loopback-$HWE"
)
QEMU=(qemu-system-x86_64 -nodefaults -machine q35,accel=kvm -cpu host -m 4096 -smp 4
    -display none -no-reboot)

fetch() { # DESTDIR URL...
    local d=$1 u
    shift
    mkdir -p "$d"
    for u in "$@"; do
        [ -s "$d/${u##*/}" ] || curl -sSf -o "$d/${u##*/}" "$u"
    done
}

stage_fetch() {
    fetch "$DIR/dl-archiso" "$MIRROR/iso/$ISO_DATE/$ISO" "$MIRROR/iso/$ISO_DATE/$ISO.sig" \
        "$MIRROR/iso/$ISO_DATE/sha256sums.txt"
    local rel
    for rel in 2604 2610; do
        fetch "$DIR/dl-ubuntu$rel" "$(ubuntu_url $rel)/$(ubuntu_img $rel)" \
            "$(ubuntu_url $rel)/SHA256SUMS" "$(ubuntu_url $rel)/SHA256SUMS.gpg"
    done
    # The Ubuntu cloud image and archive keys, each from two sources: the
    # Ubuntu keyserver and the ubuntu-keyring package's source on Launchpad.
    local k=$DIR/dl-ubuntukey lp=https://git.launchpad.net/ubuntu/+source/ubuntu-keyring/plain/keyrings
    mkdir -p "$k"
    [ -s "$k/cloudimage-keyserver.asc" ] || curl -sSf -o "$k/cloudimage-keyserver.asc" \
        "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$UBUNTU_KEY"
    [ -s "$k/cloudimage-launchpad.gpg" ] || curl -sSf -o "$k/cloudimage-launchpad.gpg" \
        "$lp/ubuntu-cloudimage-keyring.gpg?h=ubuntu/devel"
    [ -s "$k/archive-keyserver.asc" ] || curl -sSf -o "$k/archive-keyserver.asc" \
        "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$UBUNTU_ARCHIVE_KEY"
    [ -s "$k/archive-launchpad.gpg" ] || curl -sSf -o "$k/archive-launchpad.gpg" \
        "$lp/ubuntu-archive-keyring.gpg?h=ubuntu/devel"
    # Archive packages the cloud images lack (POCKETS): each pocket's
    # signed InRelease, its Packages index, and the packages.
    local entry u pocket f
    for entry in "${POCKETS[@]}"; do
        read -r u pocket f <<<"$entry"
        u=$DIR/$u
        fetch "$u" "http://archive.ubuntu.com/ubuntu/dists/$pocket/InRelease" \
            "http://archive.ubuntu.com/ubuntu/dists/$pocket/main/binary-amd64/Packages.xz"
        for f in ${entry#* * }; do
            fetch "$u/debs" "http://archive.ubuntu.com/ubuntu/$f"
        done
    done
    # The installed system's packages: resolve the closure against the
    # mirror's current databases with a throwaway pacman database.
    fetch "$DIR/dl-archpkgs/sync" "$MIRROR/core/os/x86_64/core.db" "$MIRROR/extra/os/x86_64/extra.db"
    mkdir -p "$DIR/work/pacdb/sync" "$DIR/work/pacdb/local" "$DIR/dl-archpkgs/pkgs"
    cp "$DIR"/dl-archpkgs/sync/*.db "$DIR/work/pacdb/sync/"
    printf '[options]\nArchitecture = x86_64\nSigLevel = Never\n[core]\nServer = %s\n[extra]\nServer = %s\n' \
        "$MIRROR/\$repo/os/\$arch" "$MIRROR/\$repo/os/\$arch" >"$DIR/work/resolve.conf"
    pacman -Sp --dbpath "$DIR/work/pacdb" --config "$DIR/work/resolve.conf" \
        base linux mkinitcpio nftables passt >"$DIR/work/urls.txt"
    # For arch-overlay: the filesystem tools and what they need beyond the
    # installed system (pacman -U in the guest refuses a missing one).
    mkdir -p "$DIR/dl-archpkgs-fs"
    pacman -Sp --nodeps --nodeps --dbpath "$DIR/work/pacdb" --config "$DIR/work/resolve.conf" \
        btrfs-progs xfsprogs libedit libinih liburcu lzo | while read -r u; do
        case $u in
        file://*) cp "${u#file://}" "${u#file://}.sig" "$DIR/dl-archpkgs-fs/" ;;
        *) fetch "$DIR/dl-archpkgs-fs" "$u" "$u.sig" ;;
        esac
    done
    local u f
    while read -r u; do
        f=${u##*/}
        case $u in
        file://*)
            cp "${u#file://}" "${u#file://}.sig" "$DIR/dl-archpkgs/pkgs/"
            ;;
        *)
            fetch "$DIR/dl-archpkgs/pkgs" "$u" "$u.sig"
            ;;
        esac
    done <"$DIR/work/urls.txt"
}

# gpg --verify that also requires the signing key to be absent from the
# Arch keyring's revoked list.
arch_gpg_verify() { # SIG FILE
    local status fpr
    status=$(gpg --status-fd 1 --verify "$1" "$2" 2>/dev/null) || {
        echo "BAD signature: $2"
        return 1
    }
    fpr=$(echo "$status" | awk '/VALIDSIG/ {print $NF}')
    [ -n "$fpr" ] || { echo "no VALIDSIG: $2"; return 1; }
    if grep -q "^$fpr" /usr/share/pacman/keyrings/archlinux-revoked; then
        echo "revoked key $fpr: $2"
        return 1
    fi
}

stage_verify() {
    export GNUPGHOME=$DIR/gnupg-arch
    mkdir -p -m 0700 "$GNUPGHOME"
    gpg -q --import /usr/share/pacman/keyrings/archlinux.gpg 2>/dev/null
    (cd "$DIR/dl-archiso" && arch_gpg_verify "$ISO.sig" "$ISO" && grep " $ISO\$" sha256sums.txt | sha256sum -c)
    local p n=0
    for p in "$DIR"/dl-archpkgs/pkgs/*.pkg.tar.zst "$DIR"/dl-archpkgs-fs/*.pkg.tar.zst; do
        arch_gpg_verify "$p.sig" "$p"
        n=$((n + 1))
    done
    echo "arch packages: $n signatures good"

    export GNUPGHOME=$DIR/gnupg-ubuntu
    mkdir -p -m 0700 "$GNUPGHOME"
    local k=$DIR/dl-ubuntukey name key a b
    for name in cloudimage archive; do
        key=$UBUNTU_KEY
        [ $name = archive ] && key=$UBUNTU_ARCHIVE_KEY
        gpg -q --import "$k/$name-keyserver.asc" 2>/dev/null
        a=$(gpg --with-colons --fingerprint "$key" | awk -F: '/^fpr/ {print $10; exit}')
        b=$(gpg --with-colons --no-default-keyring --keyring "$k/$name-launchpad.gpg" \
            --fingerprint "$key" | awk -F: '/^fpr/ {print $10; exit}')
        [ "$a" = "$key" ] && [ "$b" = "$key" ] || {
            echo "Ubuntu $name key fingerprint not confirmed by both sources"
            return 1
        }
    done
    local rel d img
    for rel in 2604 2610; do
        d=$DIR/dl-ubuntu$rel
        img=$(ubuntu_img $rel)
        gpg --status-fd 1 --verify "$d/SHA256SUMS.gpg" "$d/SHA256SUMS" 2>/dev/null |
            grep -q "VALIDSIG $UBUNTU_KEY" || { echo "BAD signature: $d/SHA256SUMS"; return 1; }
        (cd "$d" && grep "[ *]$img\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c)
    done
    # Archive packages: InRelease signature, then the hash of the index,
    # then of each package as the index lists it. 26.10's InRelease lists
    # only SHA-512 and 26.04's only SHA-256; take SHA-512 where it is.
    local entry u deb h alg field
    for entry in "${POCKETS[@]}"; do
        u=$DIR/${entry%% *}
        gpg --status-fd 1 --verify "$u/InRelease" 2>/dev/null |
            grep -q "VALIDSIG $UBUNTU_ARCHIVE_KEY" || { echo "BAD signature: $u/InRelease"; return 1; }
        alg=sha256 field=SHA256
        grep -q '^SHA512:' "$u/InRelease" && alg=sha512 field=SHA512
        h=$("${alg}sum" "$u/Packages.xz" | cut -d' ' -f1)
        grep -q " $h .* main/binary-amd64/Packages.xz\$" "$u/InRelease" || {
            echo "Packages.xz does not match InRelease: $u"
            return 1
        }
        for deb in "$u"/debs/*.deb; do
            h=$(xz -dc "$u/Packages.xz" | awk -v RS= -v f="/${deb##*/}" 'index($0, f "\n") {print}' |
                sed -n "s/^$field: //p")
            [ -n "$h" ] || { echo "not in the index: $deb"; return 1; }
            echo "$h  $deb" | "${alg}sum" -c
        done
    done
    sha256sum "$DIR/dl-archiso/$ISO" "$DIR"/dl-ubuntu26*/*.img "$DIR"/dl-ubuntu26*-*/debs/*.deb |
        tee "$DIR/work/image-sha256.txt"
}

# mkdisk IMAGE SIZE LABEL [SOURCE_DIR]
mkdisk() {
    rm -f "$1"
    truncate -s "$2" "$1"
    if [ -n "${4-}" ]; then
        mkfs.ext4 -q -L "$3" -d "$4" "$1"
    else
        mkfs.ext4 -q -L "$3" "$1"
    fi
}

# mkseed ISO_PATH USER_DATA_FILE INSTANCE_ID
mkseed() {
    local d=$DIR/work/seed-$3
    mkdir -p "$d"
    cp "$2" "$d/user-data"
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$3" "$3" >"$d/meta-data"
    rm -f "$1"
    xorriso -as mkisofs -quiet -V cidata -J -R -o "$1" "$d"
}

# collect NAME OUT_IMAGE SERIAL_LOG: copy the result disk's files out.
collect() {
    local r=$DIR/results/$1
    # Keep an earlier result rather than mixing two runs in one directory.
    [ -e "$r" ] && mv "$r" "$r.$(date +%Y%m%d%H%M%S)"
    mkdir -p "$r"
    debugfs -R "rdump / $r" "$2" 2>/dev/null
    cp "$3" "$r/serial.log"
    sha256sum "$3" | tee "$r/serial.log.sha256"
}

stage_arch_install() {
    local w=$DIR/work/arch-install
    mkdir -p "$w/data/repo" "$w/iso"
    cp "$DIR"/dl-archpkgs/pkgs/* "$w/data/repo/"
    (cd "$w/data/repo" && rm -f trial.db* trial.files* && repo-add -q trial.db.tar.gz ./*.pkg.tar.zst)
    cp "$HERE/guest/arch-install.sh" "$w/data/"
    mkdisk "$w/data.img" 2G PPDATA "$w/data"
    mkdisk "$w/out.img" 1G PPOUT
    mkseed "$w/seed.iso" "$HERE/guest/arch-install.user-data" pptrial-arch-install
    xorriso -osirrox on -indev "$DIR/dl-archiso/$ISO" \
        -extract /arch/boot/x86_64/vmlinuz-linux "$w/iso/vmlinuz" \
        -extract /arch/boot/x86_64/initramfs-linux.img "$w/iso/initramfs.img" \
        -extract /boot "$w/iso/boot" 2>/dev/null
    chmod -R u+w "$w/iso"
    local uuid
    uuid=$(cd "$w/iso/boot" && ls ./*.uuid)
    uuid=${uuid#./}
    uuid=${uuid%.uuid}
    rm -f "$DIR/work/arch-target.qcow2"
    qemu-img create -q -f qcow2 "$DIR/work/arch-target.qcow2" 8G
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -kernel "$w/iso/vmlinuz" -initrd "$w/iso/initramfs.img" \
        -append "archisobasedir=arch archisosearchuuid=$uuid console=ttyS0" \
        -drive "file=$DIR/dl-archiso/$ISO,media=cdrom,readonly=on,if=ide" \
        -drive "file=$DIR/work/arch-target.qcow2,format=qcow2,if=none,id=target" \
        -device virtio-blk-pci,drive=target,serial=pptarget \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
    collect arch-install "$w/out.img" "$w/serial.log"
    [ -s "$DIR/results/arch-install/boot/vmlinuz" ] || { echo "install produced no kernel"; return 1; }
}

trial_data() { # DIR
    mkdir -p "$1"
    install -m 0755 "$PLAYPEN" "$1/playpen"
    install -m 0755 "$HERE/guest/trial-root.sh" "$HERE/guest/user-checks.sh" "$1/"
    install -m 0644 "$HERE/../../packaging/apparmor/playpen" "$1/apparmor-playpen"
    sha256sum "$1/playpen"
}

stage_arch_trial() {
    local w=$DIR/work/arch-trial
    trial_data "$w/data"
    mkdisk "$w/data.img" 64M PPDATA "$w/data"
    mkdisk "$w/out.img" 512M PPOUT
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$DIR/work/arch-target.qcow2" -F qcow2 "$w/root.qcow2"
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -kernel "$DIR/results/arch-install/boot/vmlinuz" \
        -initrd "$DIR/results/arch-install/boot/initramfs.img" \
        -append "root=LABEL=pproot rw console=ttyS0 systemd.firstboot=off" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio"
    collect arch-trial "$w/out.img" "$w/serial.log"
}

stage_arch_overlay() {
    local w=$DIR/work/arch-overlay p
    mkdir -p "$w/data/pkgs"
    rm -f "$w"/data/playpen* "$w"/data/pkgs/*
    install -m 0755 "$PLAYPEN" "$w/data/playpen"
    for p in ${PLANTS:+"$PLANTS"/playpen-plant-*}; do install -m 0755 "$p" "$w/data/"; done
    install -m 0755 "$HERE/guest/overlay-checks.sh" "$w/data/trial-root.sh"
    cp "$DIR"/dl-archpkgs-fs/* "$w/data/pkgs/"
    printf '[options]\nArchitecture = x86_64\nSigLevel = Required DatabaseOptional\nLocalFileSigLevel = Required\n' \
        >"$w/data/pacman-local.conf"
    sha256sum "$w"/data/playpen* "$w"/data/pkgs/*.zst
    mkdisk "$w/data.img" 512M PPDATA "$w/data"
    mkdisk "$w/out.img" 512M PPOUT
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$DIR/work/arch-target.qcow2" -F qcow2 "$w/root.qcow2"
    timeout 5400 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -kernel "$DIR/results/arch-install/boot/vmlinuz" \
        -initrd "$DIR/results/arch-install/boot/initramfs.img" \
        -append "root=LABEL=pproot rw console=ttyS0 systemd.firstboot=off" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio"
    collect arch-overlay "$w/out.img" "$w/serial.log"
}

stage_ubuntu_trial() { # 2604|2610
    local rel=$1 w=$DIR/work/ubuntu$1-trial
    trial_data "$w/data"
    # 26.10's image has no uidmap; give it the verified packages, which the
    # trial installs only after a first round without them.
    [ "$rel" = 2610 ] && mkdir -p "$w/data/debs" && cp "$DIR"/dl-ubuntu2610-uidmap/debs/*.deb "$w/data/debs/"
    mkdisk "$w/data.img" 64M PPDATA "$w/data"
    mkdisk "$w/out.img" 512M PPOUT
    mkseed "$w/seed.iso" "$HERE/guest/ubuntu.user-data" "pptrial-ubuntu$rel"
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$DIR/dl-ubuntu$rel/$(ubuntu_img "$rel")" -F qcow2 "$w/root.qcow2" 10G
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
    collect "ubuntu$rel-trial" "$w/out.img" "$w/serial.log"
}

# The 26.04 image on the HWE edge kernel: a first boot installs the kernel
# and powers off; the second, a new cloud-init instance on the same disk,
# boots it (grub's first entry is the newest kernel) and runs the trial.
stage_ubuntu2604hwe_trial() {
    local w=$DIR/work/ubuntu2604hwe-trial
    mkdir -p "$w/install/hwe"
    cp "$DIR"/dl-ubuntu2604-hwe/debs/*.deb "$w/install/hwe/"
    mkdisk "$w/install.img" 512M PPDATA "$w/install"
    mkdisk "$w/install-out.img" 64M PPOUT
    mkseed "$w/seed-install.iso" "$HERE/guest/ubuntu-hwe-install.user-data" pptrial-ubuntu2604hwe-install
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$DIR/dl-ubuntu2604/$(ubuntu_img 2604)" -F qcow2 "$w/root.qcow2" 10G
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial-install.log" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/install.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/install-out.img,format=raw,if=virtio" \
        -drive "file=$w/seed-install.iso,format=raw,if=virtio,readonly=on"
    collect ubuntu2604hwe-install "$w/install-out.img" "$w/serial-install.log"
    grep -q '^hwe-install-exit=0' "$DIR/results/ubuntu2604hwe-install/install.log" ||
        { echo "the HWE kernel did not install"; return 1; }
    trial_data "$w/data"
    mkdir -p "$w/data/debs"
    cp "$DIR"/dl-ubuntu2604-uidmap/debs/*.deb "$w/data/debs/"
    mkdisk "$w/data.img" 64M PPDATA "$w/data"
    mkdisk "$w/out.img" 512M PPOUT
    mkseed "$w/seed.iso" "$HERE/guest/ubuntu.user-data" pptrial-ubuntu2604hwe
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
    collect ubuntu2604hwe-trial "$w/out.img" "$w/serial.log"
}

# ---- The native qualification workload in offline guests (bn-330b) ----
#
# workload-fetch   the build tools the workload needs and the guests lack,
#                  each distribution's own signed packages: for Arch the
#                  closure of ARCH_TOOLS beyond the installed system, for
#                  each Ubuntu release a local mirror (signed InRelease and
#                  Packages.xz of the release, -updates and -security
#                  pockets, main and universe) with the closure of
#                  UBUNTU_TOOLS and the README's packages; verified here,
#                  and by pacman or apt again in the guest
# workload-inputs  one read-only disk with the inputs: the release bundle
#                  (BUNDLE, with the digest BUNDLE_SHA256 its build
#                  printed), git bundles of the Playpen revision REV (from
#                  SOURCE) and of the pinned Bones commit (from BONES), the
#                  rustup toolchain TOOLCHAIN, the cargo registry entries of
#                  both Cargo.lock files, and the ONNX Runtime cache
# arch-workload, ubuntu2604hwe-workload, ubuntu2610-workload
#                  a new guest (an overlay on the installed Arch system, on
#                  the 26.04 image after the HWE kernel boot, or on the
#                  26.10 image): guest/workload-root.sh installs the bundle
#                  as the README says, adds the tools, makes the test user
#                  and runs guest/workload-user.sh under its user manager:
#                  qualify --profile native --source --bones twice, first
#                  with every input, then with the ONNX Runtime cache held
#                  back (a planted missing input); then, as evidence that
#                  the check does not read, the system tools and a build
#                  of the workload under the native profile with their
#                  whole output, and the alternatives test of
#                  tests/native.rs with the installed playpen (bn-10hk). The
#                  stage fails unless check:NAME passes on its results.
#                  GUEST_CPUS and GUEST_MEM (MiB) size the guest (default
#                  16 and 32768)
# check:NAME       check results/NAME of a workload stage (see
#                  check_workload_results; a nonzero qualify is evidence,
#                  not a failure of the stage)
SOURCE=${SOURCE:-$(cd "$HERE/../.." && pwd)}
REV=${REV:-$(git -C "$SOURCE" rev-parse --verify 'HEAD^{commit}')}
BUNDLE=${BUNDLE:-}
BUNDLE_SHA256=${BUNDLE_SHA256:-}
BONES=${BONES:-$HOME/src/bones}
BONES_REV=86de2f863a238399b96d3c1392a4705bd433e3aa # tests/acceptance.rs, spec 4.4.1
TOOLCHAIN=${TOOLCHAIN:-stable-x86_64-unknown-linux-gnu}
ORT_CACHE=${ORT_CACHE:-$HOME/.cache/ort.pyke.io}
ARCH_TOOLS="gcc binutils make pkgconf git rustup python"
UBUNTU_TOOLS="build-essential libssl-dev pkgconf git rustup python3"
UBUNTU_README="uidmap nftables passt"
WORKLOAD_QEMU=(qemu-system-x86_64 -nodefaults -machine q35,accel=kvm -cpu host -m "${GUEST_MEM:-32768}" -smp "${GUEST_CPUS:-16}"
    -display none -no-reboot)
ubuntu_codename() { case $1 in 2604) echo resolute ;; 2610) echo stonking ;; esac }

stage_workload_fetch() {
    # Arch: the installed system's closure with the tools, less the closure
    # without them, from the mirror snapshot that arch-install used.
    pacman -Sp --dbpath "$DIR/work/pacdb" --config "$DIR/work/resolve.conf" \
        base linux mkinitcpio nftables passt $ARCH_TOOLS >"$DIR/work/urls-tools.txt"
    sed 's,.*/,,' "$DIR/work/urls.txt" >"$DIR/work/names-installed.txt"
    mkdir -p "$DIR/dl-archpkgs-build"
    local u f n=0
    while read -r u; do
        f=${u##*/}
        grep -qxF "$f" "$DIR/work/names-installed.txt" && continue
        case $u in
        file://*) cp "${u#file://}" "${u#file://}.sig" "$DIR/dl-archpkgs-build/" ;;
        *) fetch "$DIR/dl-archpkgs-build" "$u" "$u.sig" ;;
        esac
    done <"$DIR/work/urls-tools.txt"
    export GNUPGHOME=$DIR/gnupg-arch
    for f in "$DIR"/dl-archpkgs-build/*.pkg.tar.zst; do
        arch_gpg_verify "$f.sig" "$f"
        n=$((n + 1))
    done
    echo "arch build packages: $n signatures good"

    # Ubuntu: the image's manifest, checked against its signed SHA256SUMS,
    # and the pockets' signed indexes; then the packages they list.
    export GNUPGHOME=$DIR/gnupg-ubuntu
    local rel c m pocket comp d h alg file sum
    for rel in 2604 2610; do
        c=$(ubuntu_codename $rel)
        m=$DIR/dl-ubuntu$rel-mirror
        f=$(ubuntu_img $rel | sed 's/\.img$/.manifest/')
        fetch "$DIR/dl-ubuntu$rel-manifest" "$(ubuntu_url $rel)/$f"
        gpg --status-fd 1 --verify "$DIR/dl-ubuntu$rel/SHA256SUMS.gpg" "$DIR/dl-ubuntu$rel/SHA256SUMS" 2>/dev/null |
            grep -q "VALIDSIG $UBUNTU_KEY" || { echo "BAD signature: dl-ubuntu$rel/SHA256SUMS"; return 1; }
        (cd "$DIR/dl-ubuntu$rel-manifest" && grep "[ *]$f\$" "$DIR/dl-ubuntu$rel/SHA256SUMS" | sed 's/ \*/  /' | sha256sum -c)
        local indexes=()
        for pocket in "$c" "$c-updates" "$c-security"; do
            d=$m/dists/$pocket
            fetch "$d" "http://archive.ubuntu.com/ubuntu/dists/$pocket/InRelease"
            gpg --status-fd 1 --verify "$d/InRelease" 2>/dev/null |
                grep -q "VALIDSIG $UBUNTU_ARCHIVE_KEY" || { echo "BAD signature: $d/InRelease"; return 1; }
            alg=sha256
            grep -q '^SHA512:' "$d/InRelease" && alg=sha512
            for comp in main universe; do
                fetch "$d/$comp/binary-amd64" \
                    "http://archive.ubuntu.com/ubuntu/dists/$pocket/$comp/binary-amd64/Packages.xz"
                h=$("${alg}sum" "$d/$comp/binary-amd64/Packages.xz" | cut -d' ' -f1)
                grep -q " $h .* $comp/binary-amd64/Packages.xz\$" "$d/InRelease" || {
                    echo "Packages.xz does not match InRelease: $d/$comp"
                    return 1
                }
                indexes+=("$d/$comp/binary-amd64/Packages.xz")
            done
        done
        echo "ubuntu $rel: InRelease signatures and index hashes good"
        python3 -I "$HERE/deb-closure.py" "$DIR/dl-ubuntu$rel-manifest/$f" "${indexes[@]}" -- \
            $UBUNTU_TOOLS $UBUNTU_README >"$DIR/work/ubuntu$rel-debs.txt"
        n=0
        while read -r file alg sum; do
            mkdir -p "$m/${file%/*}"
            [ -s "$m/$file" ] || curl -sSf -o "$m/$file" "http://archive.ubuntu.com/ubuntu/$file"
            echo "$sum  $m/$file" | "${alg}sum" -c --quiet || return 1
            n=$((n + 1))
        done <"$DIR/work/ubuntu$rel-debs.txt"
        echo "ubuntu $rel: $n packages match their verified index"
    done
}

stage_workload_inputs() {
    [ -n "$BUNDLE" ] && [ -n "$BUNDLE_SHA256" ] || {
        echo "set BUNDLE to a tarball from packaging/build-release.sh and BUNDLE_SHA256 to the digest it printed"
        return 1
    }
    local w=$DIR/work/workload-inputs t
    [ -e "$w" ] && rm -r "$w"
    mkdir -p "$w/bundle" "$w/git" "$w/rustup/toolchains" "$w/cargo/git" "$w/tmp"
    echo "$BUNDLE_SHA256  ${BUNDLE##*/}" | (cd "${BUNDLE%/*}" && sha256sum -c)
    cp "$BUNDLE" "$w/bundle/"
    echo "$BUNDLE_SHA256" >"$w/bundle/SHA256"
    # Git bundles of exactly one commit's history each, made in throwaway
    # bare clones so that no ref is added to either repository.
    local name repo rev
    for name in playpen bones; do
        repo=$SOURCE rev=$REV
        [ $name = bones ] && repo=$BONES rev=$BONES_REV
        t=$w/tmp/$name.git
        git clone -q --bare --no-hardlinks "$repo" "$t"
        git -C "$t" update-ref refs/heads/trial "$rev"
        git -C "$t" symbolic-ref HEAD refs/heads/trial
        git -C "$t" bundle create -q "$w/git/$name.bundle" HEAD refs/heads/trial
        echo "$rev" >"$w/git/$name.rev"
        rm -r "$t"
    done
    # The toolchain the host builds with, and a settings file naming it.
    cp -a "${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN" "$w/rustup/toolchains/"
    printf 'default_toolchain = "%s"\nprofile = "default"\nversion = "12"\n' "$TOOLCHAIN" \
        >"$w/rustup/settings.toml"
    # The registry entries both lock files name (no git sources in either):
    # each crate file and its index cache entry, nothing else of the host's.
    local reg=${CARGO_HOME:-$HOME/.cargo}/registry idx crate lc path
    idx=$(cd "$reg/index" && ls -d index.crates.io-*)
    mkdir -p "$w/cargo/registry/index/$idx/.cache" "$w/cargo/registry/cache/$idx"
    cp "$reg/index/$idx/config.json" "$w/cargo/registry/index/$idx/"
    { git -C "$SOURCE" show "$REV:Cargo.lock"; git -C "$BONES" show "$BONES_REV:Cargo.lock"; } |
        awk '/^\[\[package\]\]/ {n = v = s = ""} /^name = / {n = $3} /^version = / {v = $3}
             /^source = "registry\+/ {gsub(/"/, "", n); gsub(/"/, "", v); print n, v}' | sort -u >"$w/tmp/crates.txt"
    while read -r crate rev; do
        lc=${crate,,}
        case ${#lc} in
        1) path=1/$lc ;; 2) path=2/$lc ;; 3) path=3/${lc:0:1}/$lc ;;
        *) path=${lc:0:2}/${lc:2:2}/$lc ;;
        esac
        mkdir -p "$w/cargo/registry/index/$idx/.cache/${path%/*}"
        cp "$reg/index/$idx/.cache/$path" "$w/cargo/registry/index/$idx/.cache/$path"
        cp "$reg/cache/$idx/$crate-$rev.crate" "$w/cargo/registry/cache/$idx/"
    done <"$w/tmp/crates.txt"
    cp -a "$ORT_CACHE" "$w/ort.pyke.io"
    {
        echo "playpen $REV; bones $BONES_REV"
        sha256sum "$w"/bundle/*.tar.gz "$w"/git/*.bundle | sed "s,$w/,,"
        "$w/rustup/toolchains/$TOOLCHAIN/bin/rustc" -vV
        "$w/rustup/toolchains/$TOOLCHAIN/bin/cargo" -V
        echo "crates: $(wc -l <"$w/tmp/crates.txt") from both Cargo.lock files"
        echo "ONNX Runtime cache: $(du -sh "$w/ort.pyke.io" | cut -f1), $(find "$w/ort.pyke.io" -type f | wc -l) files"
    } | tee "$w/MANIFEST.txt"
    rm -r "$w/tmp"
    local size
    size=$(du -sm "$w" | cut -f1)
    mkdisk "$DIR/work/workload-inputs.img" "$((size * 5 / 4 + 512))M" PPWORK "$w"
    sha256sum "$DIR/work/workload-inputs.img" | tee "$DIR/work/workload-inputs.img.sha256"
}

# ubuntu_mirror DEST ubuntu2604|ubuntu2610: copies the local mirror that
# workload-fetch made to DEST. apt reads it as the archive: the signed
# InRelease, the indexes also under by-hash, and the packages at their
# pool paths.
ubuntu_mirror() {
    local d=$1 f h
    mkdir -p "$d"
    cp -a "$DIR/dl-$2-mirror/." "$d/"
    for f in "$d"/dists/*/*/binary-amd64/Packages.xz; do
        for h in SHA256 SHA512; do
            mkdir -p "${f%/*}/by-hash/$h"
            cp "$f" "${f%/*}/by-hash/$h/$("${h,,}sum" "$f" | cut -d' ' -f1)"
        done
    done
}

# workload_data DIR DISTRO: the small per-guest disk with the scripts, the
# guest's facts and its packages.
workload_data() {
    local d=$1 distro=$2
    [ -e "$d" ] && rm -r "$d"
    mkdir -p "$d"
    install -m 0755 "$HERE/guest/workload-root.sh" "$d/trial-root.sh"
    install -m 0755 "$HERE/guest/workload-user.sh" "$d/"
    case $distro in
    arch)
        mkdir -p "$d/pkgs"
        cp "$DIR"/dl-archpkgs-build/* "$d/pkgs/"
        printf '[options]\nArchitecture = x86_64\nSigLevel = Required DatabaseOptional\nLocalFileSigLevel = Required\n' \
            >"$d/pacman-local.conf"
        ;;
    ubuntu*)
        ubuntu_mirror "$d/mirror" "$distro"
        echo "$UBUNTU_TOOLS" >"$d/tools.txt"
        echo "$UBUNTU_README" >"$d/readme-packages.txt"
        ;;
    esac
}

# workload_boot NAME DATA_DIR ROOT_QCOW2 GUEST_FACTS [QEMU ARGS...]: boots
# the guest with the data disk, the inputs disk and a result disk.
workload_boot() {
    local name=$1 d=$2 root=$3 facts=$4 w=$DIR/work/$1
    shift 4
    echo "$facts" >"$d/guest.txt"
    mkdisk "$w/data.img" "$(($(du -sm "$d" | cut -f1) + 64))M" PPDATA "$d"
    mkdisk "$w/out.img" 1G PPOUT
    # The root disk first: the firmware boots the first disk (the Ubuntu
    # images have no -kernel), and the extra arguments come after it.
    timeout 14400 "${WORKLOAD_QEMU[@]}" -serial "file:$w/serial.log" \
        -drive "file=$root,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$DIR/work/workload-inputs.img,format=raw,if=virtio,readonly=on" "$@"
    collect "$name" "$w/out.img" "$w/serial.log"
    check_workload_results "$DIR/results/$name"
}

# check_workload_results DIR: prints what the guest left and fails (1)
# unless:
# - setup was ok and the user manager's run exited 0;
# - the required tools were present, and on Ubuntu apparmor_parser exited
#   0 and the kernel lists the profile "playpen (enforce)" (on Arch,
#   "apparmor=not applicable");
# - the ONNX Runtime cache was present before the first qualify and absent
#   before the second;
# - both qualify runs left an exit status and a report with the executable,
#   the driver's revision and a WORKLOAD-bones-offline row;
# - in the second run that row is unsupported, each case and an advice of
#   type missing-prerequisite naming the ONNX Runtime download cache.
# A nonzero qualify is a result, not a failure of the stage. No qualify
# pass is asserted on Ubuntu: under the AppArmor profile (bn-23ep) the
# fake-host cases cannot create the user namespaces they need (bn-1mxw).
check_workload_results() {
    local r=$1 bad=() name code line distro want
    marker() { grep "^$1=" "$r/result.txt" | tail -1 | cut -d= -f2-; }
    distro=$(grep '^distro: ' "$r/guest.txt" | cut -d' ' -f2) || true
    echo "check $r (${distro:-unknown distro}):"
    for name in workload-setup systemd-run tools apparmor-parser apparmor; do
        line=$(marker "$name") || true
        echo "  $name: ${line:-absent}"
    done
    [ "$(marker workload-setup)" = ok ] || bad+=("setup is not ok")
    [ "$(marker systemd-run)" = 0 ] || bad+=("systemd-run did not exit 0")
    case $(marker tools) in ok:*) ;; *) bad+=("the required tools were not all present") ;; esac
    case $distro in
    Ubuntu)
        [ "$(marker apparmor-parser)" = 0 ] || bad+=("apparmor_parser did not exit 0")
        [ "$(marker apparmor)" = "loaded playpen (enforce)" ] || bad+=("the profile playpen is not shown loaded in enforce mode")
        ;;
    Arch)
        [ "$(marker apparmor)" = "not applicable" ] || bad+=("apparmor is not recorded as not applicable")
        ;;
    *) bad+=("guest.txt names no known distribution") ;;
    esac
    for name in qualify qualify-without-onnx-cache; do
        want=present
        [ $name = qualify ] || want=absent
        line=$(grep "^$name " "$r/user/cache-state.txt" | tail -1 | cut -d' ' -f2) || true
        echo "  ONNX Runtime cache before $name: ${line:-not recorded} (want $want)"
        [ "$line" = "$want" ] || bad+=("the ONNX Runtime cache was ${line:-not recorded} before $name")
        code=$(awk -v n="$name" '$1 == n && $2 ~ /^[0-9]+$/ {print $2}' "$r/user/exit-codes.txt" | tail -1) || true
        echo "  $name exit: ${code:-absent}"
        [ -n "$code" ] || bad+=("no exit status for $name")
        if [ ! -s "$r/user/$name.out" ]; then
            echo "  $name.out: absent or empty"
            bad+=("$name.out absent or empty")
        elif ! jq -e '(.executable.sha256 | type == "string") and (.driver.revision | type == "string")
                and (.ok | type == "boolean")
                and ([.rows[] | select(.id == "WORKLOAD-bones-offline")] | length == 1)' \
            "$r/user/$name.out" >/dev/null; then
            echo "  $name.out: not a qualify report with a workload row"
            bad+=("$name.out is not a qualify report with a workload row")
        else
            echo "  $name.out: ok=$(jq -r .ok "$r/user/$name.out"), workload row $(jq -r '.rows[] | select(.id == "WORKLOAD-bones-offline") | .status' "$r/user/$name.out")"
        fi
    done
    # The planted missing input must be what the second run's workload row
    # reports, and nothing else.
    if [ -s "$r/user/qualify-without-onnx-cache.out" ] && ! jq -e '
        ([.rows[] | select(.id == "WORKLOAD-bones-offline")][0]) as $w
        | $w.status == "unsupported"
          and ($w.results | length > 0)
          and all($w.results[]; .status == "unsupported"
                  and (.detail | startswith("missing prerequisite: the ONNX Runtime download cache")))
          and any(.advice[]; .type == "missing-prerequisite"
                  and (.message | startswith("missing prerequisite: the ONNX Runtime download cache")))' \
        "$r/user/qualify-without-onnx-cache.out" >/dev/null; then
        bad+=("the second run's workload row does not report the missing ONNX Runtime download cache alone")
    fi
    if [ ${#bad[@]} -gt 0 ]; then
        printf '  FAILED: %s\n' "${bad[@]}"
        return 1
    fi
    echo "  complete"
}

stage_arch_workload() {
    local w=$DIR/work/arch-workload base=$DIR/work/arch-target.qcow2
    mkdir -p "$w"
    workload_data "$w/data" arch
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$w/root.qcow2" 80G
    workload_boot arch-workload "$w/data" "$w/root.qcow2" \
        "arch: installed from $ISO ($(cut -d' ' -f1 <"$DIR/work/image-sha256.txt" | head -1)) and $(wc -l <"$DIR/work/urls.txt") signed packages; base disk $(sha256sum "$base" | cut -d' ' -f1)" \
        -kernel "$DIR/results/arch-install/boot/vmlinuz" \
        -initrd "$DIR/results/arch-install/boot/initramfs.img" \
        -append "root=LABEL=pproot rw console=ttyS0 systemd.firstboot=off"
}

# hwe_install WORKDIR RESULT_NAME INSTANCE_ID: boots WORKDIR/root.qcow2
# (the 26.04 image) once to install the verified HWE edge kernel, then
# powers off; the next boot of that disk is on the new kernel.
hwe_install() {
    local w=$1
    mkdir -p "$w/install/hwe"
    cp "$DIR"/dl-ubuntu2604-hwe/debs/*.deb "$w/install/hwe/"
    mkdisk "$w/install.img" 512M PPDATA "$w/install"
    mkdisk "$w/install-out.img" 64M PPOUT
    mkseed "$w/seed-install.iso" "$HERE/guest/ubuntu-hwe-install.user-data" "$3"
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial-install.log" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/install.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/install-out.img,format=raw,if=virtio" \
        -drive "file=$w/seed-install.iso,format=raw,if=virtio,readonly=on"
    collect "$2" "$w/install-out.img" "$w/serial-install.log"
    grep -q '^hwe-install-exit=0' "$DIR/results/$2/install.log" ||
        { echo "the HWE kernel did not install"; return 1; }
}

stage_ubuntu_workload() { # 2604hwe|2610
    local rel=$1 w=$DIR/work/ubuntu$1-workload img
    img=$DIR/dl-ubuntu${rel:0:4}/$(ubuntu_img "${rel:0:4}")
    mkdir -p "$w"
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$img" -F qcow2 "$w/root.qcow2" 80G
    # As in stage_ubuntu2604hwe_trial: a first boot installs the HWE
    # kernel and powers off; the workload boot is a new instance.
    if [ "$rel" = 2604hwe ]; then
        hwe_install "$w" ubuntu2604hwe-workload-install pptrial-ubuntu2604hwe-wl-install || return 1
    fi
    workload_data "$w/data" "ubuntu${rel:0:4}"
    mkseed "$w/seed.iso" "$HERE/guest/ubuntu.user-data" "pptrial-ubuntu$rel-workload"
    workload_boot "ubuntu$rel-workload" "$w/data" "$w/root.qcow2" \
        "ubuntu $rel: ${img##*/} $(sha256sum "$img" | cut -d' ' -f1)" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
}

# ---- The AppArmor profile's user namespace grant (bn-23ep) ----
#
# ubuntu2604hwe-apparmor, ubuntu2610-apparmor
#                  a new guest (the 26.04 image on the HWE kernel, or the
#                  26.10 image) with the restriction on: guest/apparmor-root.sh
#                  installs the bundle BUNDLE (digest BUNDLE_SHA256) and the
#                  README's packages from the workload-fetch mirror, then
#                  loads each profile in turn and runs guest/apparmor-user.sh
#                  as a user under its user manager, with
#                  /usr/local/bin/playpen the binary given for that profile
#                  or else the bundle's. The profiles are:
#                  0-old-profile, the profile Playpen shipped before
#                  bn-23ep, with the bundle's binary (it must refuse to
#                  run: it cannot stack playpen//command);
#                  1-before-bn-23ep, that profile with PRIOR's binary (the
#                  planted negative: the command could create a user
#                  namespace with every capability);
#                  1b-prior, PRIOR's own profile and binary (the planted
#                  negatives of the re-review of f2a3403: a program with
#                  its own profile fails, the --fixture helper and a
#                  command that is playpen hold the label playpen);
#                  1c-pix, the bundle's profile with pix in place of cix
#                  (the rule before; a profiled program the command starts
#                  fails); 1d-safe, the bundle's profile with the
#                  change_profile rule without unsafe (the command's exec
#                  is a secure one);
#                  and 2-bundle, the bundle's own apparmor/playpen. PRIOR
#                  is the release bundle of revision 561c1aa (the profile
#                  with pix and X without the stack request); without it
#                  only 2-bundle is loaded. The files of the directory
#                  PROFILES replace them all. The stage fails unless
#                  check-apparmor:NAME passes. Then, under the last
#                  profile loaded, LD_PRELOAD and LD_AUDIT of
#                  guest/preload.c (built here with cc) on `playpen
#                  version`: the bundle's static binary, then DYNAMIC (a
#                  dynamically linked playpen of the same revision, the
#                  planted negative: cargo build --release) at the same
#                  path
# check-apparmor:NAME
#                  check results/NAME of an apparmor stage (see
#                  check_apparmor_results)
PROFILES=${PROFILES:-}
DYNAMIC=${DYNAMIC:-}
PRIOR=${PRIOR:-}
APPARMOR_QEMU=(qemu-system-x86_64 -nodefaults -machine q35,accel=kvm -cpu host -m 24576 -smp 12
    -display none -no-reboot)

# check_apparmor_results DIR: prints what each profile's runs gave, and
# fails (1) unless setup was ok and, for each profile, apparmor_parser and
# the user manager's run exited 0 and:
# - 0-old-profile: the bundle's binary refused to run the command, saying
#   it cannot stack playpen//command;
# - 1-before-bn-23ep: the command under the default profile created a user
#   namespace holding capabilities (CapEff not zero);
# - 1b-prior: pp-profiled (grep under a profile of its own) run by X
#   failed, the fixture helper's label was "playpen (enforce)" and playpen
#   as the command created a user namespace (each a planted negative);
# - 1c-pix: pp-profiled started by the command's shell failed while
#   pp-profiled run by X succeeded;
# - 1d-safe: the command's exec was a secure one (AT_SECURE 1, TMPDIR
#   dropped);
# - a user outside the group could not execute a group-only playpen;
# - 2-bundle: the user namespace failed, as it does outside Playpen, the
#   command ran labelled playpen//&playpen//command, runs of the default
#   and native profiles, offline and with pasta, exited 0, pp-profiled
#   ran from X and from the command's shell labelled
#   playpen//&playpen//command, grep ran, the fixture helper's label
#   was playpen//&playpen//command under both profiles, playpen as the
#   command could not create a user namespace, the command's exec was not
#   a secure one (TMPDIR kept, AT_SECURE 0), pasta as the command was
#   refused its re-exec of pasta.avx2 and a program the command started
#   could not execute pasta, and (the recorded hole) the user's shell, joining the
#   command's user namespace, got capabilities.
check_apparmor_results() {
    local r=$1 bad=() p name code
    echo "check $r:"
    grep -q '^setup=ok' "$r/result.txt" || bad+=("setup is not ok")
    code_of() { awk -v n="$2" '$1 == n {print $2}' "$r/$1/exit-codes.txt" | tail -1; }
    caps() { grep -q '^CapEff:[[:space:]]*0*[1-9a-f]' "$r/$1/default-unshare.out"; }
    self_unshare() { grep '"check":"unshare_user"' "$r/$1/default-self.out" | tr -d ' '; }
    echo "  programs with a profile:"
    sed 's/^/    /' "$r/profiled-programs.txt" | grep -v '^    /etc/apparmor.d'
    for p in "$r"/*/exit-codes.txt; do
        p=${p%/exit-codes.txt}
        p=${p##*/}
        echo "  $p: loaded $(tr '\n' ' ' <"$r/$p.loaded")"
        grep -q "^$p apparmor-parser=0" "$r/result.txt" || bad+=("$p: apparmor_parser did not exit 0")
        grep -q "^$p systemd-run=0" "$r/result.txt" || bad+=("$p: systemd-run did not exit 0")
        for name in outside-unshare default-unshare native-unshare default-label default-label-child \
            default-offline default-network native-offline native-network default-profiled \
            default-profiled-child native-profiled default-unprofiled native-unprofiled \
            default-fixture-label native-fixture-label; do
            echo "    $name: exit $(code_of "$p" $name): $(head -c 160 "$r/$p/$name.out" | tr '\n' ' ')"
        done
    done
    if [ -d "$r/1-before-bn-23ep" ]; then
        [ "$(code_of 1-before-bn-23ep default-unshare)" = 0 ] && caps 1-before-bn-23ep ||
            bad+=("1-before-bn-23ep: the command did not get a user namespace with capabilities (the plant did not show)")
    fi
    if [ -d "$r/2-bundle" ]; then
        code=$(code_of 2-bundle default-unshare)
        [ -n "$code" ] && [ "$code" != 0 ] && ! caps 2-bundle ||
            bad+=("2-bundle: the command created a user namespace with capabilities")
        grep -q '^playpen//&playpen//command ' "$r/2-bundle/default-label.out" ||
            bad+=("2-bundle: the command's label is not playpen//&playpen//command")
        [ "$(code_of 2-bundle outside-unshare)" != 0 ] ||
            bad+=("2-bundle: unshare -Ur succeeded outside Playpen; the restriction is not on")
        for name in default-offline default-network native-offline native-network \
            default-profiled default-profiled-child native-profiled default-unprofiled native-unprofiled \
            default-fixture-label native-fixture-label default-self; do
            [ "$(code_of 2-bundle $name)" = 0 ] || bad+=("2-bundle: $name did not exit 0")
        done
        for name in default-profiled default-profiled-child native-profiled; do
            grep -q '^playpen//&playpen//command ' "$r/2-bundle/$name.out" ||
                bad+=("2-bundle: $name: pp-profiled is not labelled playpen//&playpen//command")
        done
        for name in default-fixture-label native-fixture-label; do
            grep -q '^[0-9]* playpen//&playpen//command (enforce)$' "$r/2-bundle/$name.out" ||
                bad+=("2-bundle: $name: the fixture helper is not labelled playpen//&playpen//command")
        done
        self_unshare 2-bundle | grep -q '"errno":"EACCES"' ||
            bad+=("2-bundle: playpen as the command was not refused a user namespace (EACCES)")
        grep -qx 'TMPDIR=/tmp/pp-x' "$r/2-bundle/default-secure.out" &&
            grep -qx 'AT_SECURE=0' "$r/2-bundle/default-secure.out" &&
            grep -qx 'AT_SECURE=0' "$r/2-bundle/native-secure.out" ||
            bad+=("2-bundle: the command's exec was a secure one (TMPDIR dropped or AT_SECURE not 0)")
        grep -q "Can't run AVX2 build, using non-AVX2 version: Operation not permitted" \
            "$r/2-bundle/default-pasta.err" ||
            bad+=("2-bundle: pasta as the command was not refused its re-exec of pasta.avx2")
        [ "$(code_of 2-bundle default-pasta-child)" != 0 ] ||
            bad+=("2-bundle: a program the command started could execute pasta")
        # Recorded, not a fix: the hole of N2 is there.
        grep -q '^CapEff:[[:space:]]*0*[1-9a-f]' "$r/2-bundle/borrow-userns.out" ||
            bad+=("2-bundle: joining the command's user namespace did not give capabilities (the documented hole did not show)")
    fi
    if [ -d "$r/0-old-profile" ]; then
        [ "$(code_of 0-old-profile default-unshare)" = 1 ] &&
            grep -q 'cannot stack the AppArmor profile playpen//command' "$r/0-old-profile/default-unshare.err" ||
            bad+=("0-old-profile: the bundle's binary did not refuse to run under the old profile")
    fi
    if [ -d "$r/1b-prior" ]; then
        [ "$(code_of 1b-prior default-profiled)" != 0 ] ||
            bad+=("1b-prior: pp-profiled ran (the plant of NEW-1 did not show)")
        grep -q '^[0-9]* playpen (enforce)$' "$r/1b-prior/default-fixture-label.out" ||
            bad+=("1b-prior: the fixture helper is not labelled playpen (the plant of NEW-2 did not show)")
        self_unshare 1b-prior | grep -q '"errno":null' ||
            bad+=("1b-prior: playpen as the command did not get a user namespace (the plant of NEW-3 did not show)")
    fi
    if [ -d "$r/1d-safe" ]; then
        grep -qx 'AT_SECURE=1' "$r/1d-safe/default-secure.out" &&
            grep -qx 'TMPDIR=unset' "$r/1d-safe/default-secure.out" ||
            bad+=("1d-safe: the command's exec was not a secure one (the plant of N1 did not show)")
    fi
    grep -q '^group-only exit=[1-9]' "$r/result.txt" ||
        bad+=("a user outside the group could execute the group-only playpen")
    if [ -d "$r/1c-pix" ]; then
        [ "$(code_of 1c-pix default-profiled)" = 0 ] ||
            bad+=("1c-pix: pp-profiled run by X failed")
        [ "$(code_of 1c-pix default-profiled-child)" != 0 ] ||
            bad+=("1c-pix: pp-profiled from the command's shell ran (the plant of the cix rule did not show)")
    fi
    # Loader variables: the static binary runs neither library; the
    # dynamic one (the plant) runs both, and gets a user namespace with
    # capabilities (unshare=0 uid_map_write positive) under playpen.
    local var
    if [ -s "$r/loader.txt" ]; then
        sed 's/^/  loader: /' "$r/loader.txt"
        for var in LD_PRELOAD LD_AUDIT; do
            grep -q "^static $var exit=0\$" "$r/loader.txt" || bad+=("static $var: playpen version did not exit 0")
            grep -q "^static $var probe absent\$" "$r/loader.txt" || bad+=("static $var: the probe library ran")
            grep -q "^dynamic $var probe ran: label=playpen .*unshare=0 uid_map_write=[1-9]" "$r/loader.txt" ||
                bad+=("dynamic $var: the plant did not show the probe getting a user namespace under playpen")
        done
    else
        bad+=("no loader.txt")
    fi
    if [ ${#bad[@]} -gt 0 ]; then
        printf '  FAILED: %s\n' "${bad[@]}"
        return 1
    fi
    echo "  complete"
}

stage_ubuntu_apparmor() { # 2604hwe|2610
    local rel=$1 w=$DIR/work/ubuntu$1-apparmor img d
    [ -n "$BUNDLE" ] && [ -n "$BUNDLE_SHA256" ] && [ -n "$DYNAMIC" ] ||
        { echo "BUNDLE, BUNDLE_SHA256 and DYNAMIC are needed"; return 1; }
    echo "$BUNDLE_SHA256  $BUNDLE" | sha256sum -c || return 1
    img=$DIR/dl-ubuntu${rel:0:4}/$(ubuntu_img "${rel:0:4}")
    mkdir -p "$w"
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$img" -F qcow2 "$w/root.qcow2" 20G
    if [ "$rel" = 2604hwe ]; then
        hwe_install "$w" ubuntu2604hwe-apparmor-install pptrial-ubuntu2604hwe-aa-install || return 1
    fi
    d=$w/data
    [ -e "$d" ] && rm -r "$d"
    mkdir -p "$d/bundle" "$d/profiles"
    install -m 0755 "$HERE/guest/apparmor-root.sh" "$d/trial-root.sh"
    install -m 0755 "$HERE/guest/apparmor-user.sh" "$d/"
    cp "$BUNDLE" "$d/bundle/"
    cc -shared -fPIC -nostdlib -O2 -o "$d/preload.so" "$HERE/guest/preload.c" || return 1
    cc -static -O2 -o "$d/borrow" "$HERE/guest/borrow.c" || return 1
    install -m 0755 "$DYNAMIC" "$d/playpen-dynamic"
    echo "$BUNDLE_SHA256" >"$d/bundle/SHA256"
    ubuntu_mirror "$d/mirror" "ubuntu${rel:0:4}"
    if [ -n "$PROFILES" ]; then
        cp "$PROFILES"/* "$d/profiles/"
    else
        if [ -n "$PRIOR" ]; then
            mkdir -p "$d/binaries"
            cat >"$d/profiles/0-old-profile" <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>

profile playpen /usr/local/bin/playpen flags=(unconfined) {
  userns,
  include if exists <local/playpen>
}
PROFILE
            cp "$d/profiles/0-old-profile" "$d/profiles/1-before-bn-23ep"
            tar -xzOf "$PRIOR" --wildcards --no-wildcards-match-slash '*/playpen' >"$d/binaries/1-before-bn-23ep"
            tar -xzOf "$PRIOR" --wildcards '*/apparmor/playpen' >"$d/profiles/1b-prior"
            cp "$d/binaries/1-before-bn-23ep" "$d/binaries/1b-prior"
        fi
        tar -xzOf "$BUNDLE" --wildcards '*/apparmor/playpen' >"$d/profiles/2-bundle"
        if [ -n "$PRIOR" ]; then
            sed 's|^  cix /\*\* -> &playpen//command,$|  pix /** -> \&playpen//command,|' \
                "$d/profiles/2-bundle" >"$d/profiles/1c-pix"
            grep -q '^  pix /\*\* -> &playpen//command,$' "$d/profiles/1c-pix" ||
                { echo "1c-pix: the bundle's profile has no cix rule to plant"; return 1; }
            sed 's|^  change_profile unsafe /\*\* -> &playpen//command,$|  change_profile -> \&playpen//command,|' \
                "$d/profiles/2-bundle" >"$d/profiles/1d-safe"
            grep -q '^  change_profile -> &playpen//command,$' "$d/profiles/1d-safe" ||
                { echo "1d-safe: the bundle's profile has no unsafe change_profile rule to plant"; return 1; }
        fi
    fi
    echo "ubuntu $rel: ${img##*/} $(sha256sum "$img" | cut -d' ' -f1); bundle $BUNDLE_SHA256${PRIOR:+; prior $(sha256sum "$PRIOR" | cut -d' ' -f1)}" >"$d/guest.txt"
    mkdisk "$w/data.img" "$(($(du -sm "$d" | cut -f1) + 64))M" PPDATA "$d"
    mkdisk "$w/out.img" 256M PPOUT
    mkseed "$w/seed.iso" "$HERE/guest/ubuntu.user-data" "pptrial-ubuntu$rel-apparmor"
    timeout 3600 "${APPARMOR_QEMU[@]}" -serial "file:$w/serial.log" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
    collect "ubuntu$rel-apparmor" "$w/out.img" "$w/serial.log"
    check_apparmor_results "$DIR/results/ubuntu$rel-apparmor"
}

for s in "$@"; do
    case $s in
    fetch) stage_fetch ;;
    verify) stage_verify ;;
    arch-install) stage_arch_install ;;
    arch-trial) stage_arch_trial ;;
    ubuntu2604-trial) stage_ubuntu_trial 2604 ;;
    ubuntu2610-trial) stage_ubuntu_trial 2610 ;;
    ubuntu2604hwe-trial) stage_ubuntu2604hwe_trial ;;
    arch-overlay) stage_arch_overlay ;;
    workload-fetch) stage_workload_fetch ;;
    workload-inputs) stage_workload_inputs ;;
    check:*) check_workload_results "$DIR/results/${s#check:}" ;;
    arch-workload) stage_arch_workload ;;
    ubuntu2604hwe-workload) stage_ubuntu_workload 2604hwe ;;
    ubuntu2610-workload) stage_ubuntu_workload 2610 ;;
    check-apparmor:*) check_apparmor_results "$DIR/results/${s#check-apparmor:}" ;;
    ubuntu2604hwe-apparmor) stage_ubuntu_apparmor 2604hwe ;;
    ubuntu2610-apparmor) stage_ubuntu_apparmor 2610 ;;
    *)
        echo "unknown stage $s" >&2
        exit 2
        ;;
    esac
done
