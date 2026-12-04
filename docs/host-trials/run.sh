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

# A DIR that is missing or looks like a stage would otherwise run no stage
# and exit 0, which reads as a pass: refuse it (exit 2).
STAGES='fetch verify arch-install arch-trial ubuntu2604-trial ubuntu2610-trial
    ubuntu2604hwe-trial arch-overlay workload-fetch workload-inputs
    arch-workload ubuntu2604hwe-workload ubuntu2610-workload
    ubuntu2604hwe-apparmor ubuntu2610-apparmor lifecycle-inputs
    arch-lifecycle ubuntu2604hwe-lifecycle ubuntu2610-lifecycle arch-launchbench'
usage() {
    echo "run.sh: $1" >&2
    echo "usage: docs/host-trials/run.sh DIR STAGE... (DIR first, then at least one stage)" >&2
    exit 2
}
[ $# -ge 1 ] || usage "no DIR and no stage given"
case $1 in *:*) usage "DIR '$1' looks like a stage (it holds ':')" ;; esac
for s in $STAGES; do
    [ "$1" != "$s" ] || usage "DIR '$1' is a stage name"
done
[ $# -ge 2 ] || usage "no stage follows DIR '$1'"
for s in "${@:2}"; do
    case $s in
    check:* | check-apparmor:* | check-lifecycle:* | check-launchbench:*)
        [ -d "$1" ] || usage "DIR '$1' is not an existing directory, which $s needs"
        ;;
    esac
done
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
#                  tests/native.rs with the installed playpen (bn-10hk). On
#                  Ubuntu the qualify runs have the test-only AppArmor
#                  profile playpen-qualify loaded, and a third qualify runs
#                  after it is unloaded (bn-3r94); with PLANT (a playpen
#                  binary that does not ask for the test profile, put on
#                  the inputs disk by workload-inputs) a fourth runs that
#                  binary with the test profile loaded. The test profile
#                  is loaded only by the bundle's
#                  apparmor/qualify-with-test-profile.sh, whose fail-closed
#                  checks (a nonzero exit, a kill, and a copy without its
#                  traps as the planted negative) also run there. The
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
PLANT=${PLANT:-}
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

# toolchain_inputs W REV...: into W, the rustup toolchain TOOLCHAIN and a
# settings file naming it, the registry entries that the Cargo.lock of each
# REV of SOURCE and of the pinned Bones commit name, and the ONNX Runtime
# cache. W/tmp must exist.
toolchain_inputs() {
    local w=$1 r
    shift
    # The toolchain the host builds with, and a settings file naming it.
    cp -a "${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$TOOLCHAIN" "$w/rustup/toolchains/"
    printf 'default_toolchain = "%s"\nprofile = "default"\nversion = "12"\n' "$TOOLCHAIN" \
        >"$w/rustup/settings.toml"
    # The registry entries the lock files name (no git sources in any):
    # each crate file and its index cache entry, nothing else of the host's.
    local reg=${CARGO_HOME:-$HOME/.cargo}/registry idx crate rev lc path
    idx=$(cd "$reg/index" && ls -d index.crates.io-*)
    mkdir -p "$w/cargo/registry/index/$idx/.cache" "$w/cargo/registry/cache/$idx"
    cp "$reg/index/$idx/config.json" "$w/cargo/registry/index/$idx/"
    { for r in "$@"; do git -C "$SOURCE" show "$r:Cargo.lock"; done; git -C "$BONES" show "$BONES_REV:Cargo.lock"; } |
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
    toolchain_inputs "$w" "$REV"
    # A planted playpen for the Ubuntu guests' plant phase (bn-3r94), if
    # given: one that does not ask for the test profile.
    if [ -n "$PLANT" ]; then
        mkdir -p "$w/plant"
        install -m 0755 "$PLANT" "$w/plant/playpen"
    fi
    {
        echo "playpen $REV; bones $BONES_REV"
        sha256sum "$w"/bundle/*.tar.gz "$w"/git/*.bundle | sed "s,$w/,,"
        "$w/rustup/toolchains/$TOOLCHAIN/bin/rustc" -vV
        "$w/rustup/toolchains/$TOOLCHAIN/bin/cargo" -V
        echo "crates: $(wc -l <"$w/tmp/crates.txt") from both Cargo.lock files"
        echo "ONNX Runtime cache: $(du -sh "$w/ort.pyke.io" | cut -f1), $(find "$w/ort.pyke.io" -type f | wc -l) files"
        [ -z "$PLANT" ] || echo "plant: $(sha256sum "$w/plant/playpen" | cut -d' ' -f1)"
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
    install -m 0644 "$HERE/guest/doctor-warnings.py" "$d/"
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
# - on Ubuntu (bn-3r94): the qualify phase ran under the bundle's
#   qualify-with-test-profile.sh, which exited 0; inside it the kernel
#   listed "playpen-qualify (enforce)", after it "not loaded"; with
#   it, the first qualify passed OBJ-02 and reported the test profile
#   loaded; `unshare -Ur` in a run still failed; without it, qualify
#   passed no row, reported it not loaded and every case named it, and
#   the plain cargo test of the fake host printed SKIPPED naming it; and
#   the fail-closed checks of check_fail_closed_results passed.
# A nonzero qualify is a result, not a failure of the stage.
check_workload_results() {
    local r=$1 bad=() name code line distro want phases
    marker() { grep "^$1=" "$r/result.txt" | tail -1 | cut -d= -f2- || true; }
    distro=$(grep '^distro: ' "$r/guest.txt" | cut -d' ' -f2) || true
    echo "check $r (${distro:-unknown distro}):"
    phases="qualify evidence"
    [ "$distro" = Ubuntu ] && phases="qualify negative evidence"
    for name in workload-setup tools apparmor-parser apparmor apparmor-test-loaded \
        apparmor-test-wrapper apparmor-test-unloaded plant-apparmor-test-loaded plant-restored; do
        line=$(marker "$name") || true
        echo "  $name: ${line:-absent}"
    done
    [ "$(marker workload-setup)" = ok ] || bad+=("setup is not ok")
    for name in $phases; do
        line=$(marker "systemd-run:$name") || true
        echo "  systemd-run:$name: ${line:-absent}"
        [ "$line" = 0 ] || bad+=("systemd-run of phase $name did not exit 0")
    done
    case $(marker tools) in ok:*) ;; *) bad+=("the required tools were not all present") ;; esac
    case $distro in
    Ubuntu)
        [ "$(marker apparmor-parser)" = 0 ] || bad+=("apparmor_parser did not exit 0")
        [ "$(marker apparmor)" = "loaded playpen (enforce)" ] || bad+=("the profile playpen is not shown loaded in enforce mode")
        [ "$(marker apparmor-test-loaded)" = "playpen-qualify (enforce)" ] || bad+=("the test profile is not shown loaded inside qualify-with-test-profile.sh")
        [ "$(marker apparmor-test-wrapper)" = 0 ] || bad+=("qualify-with-test-profile.sh of the qualify phase did not exit 0")
        [ "$(marker apparmor-test-unloaded)" = "not loaded" ] || bad+=("the test profile is still shown loaded after qualify-with-test-profile.sh")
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
    [ "$distro" = Ubuntu ] && check_test_profile_results "$r"
    if [ ${#bad[@]} -gt 0 ]; then
        printf '  FAILED: %s\n' "${bad[@]}"
        return 1
    fi
    echo "  complete"
}

# The rows of `qualify --profile native` (src/qualification/profile.rs,
# NATIVE_ROWS), each implemented.
NATIVE_ROW_IDS="ADM-01 ADM-02 OBJ-01 OBJ-02 OBJ-03-inherited-descriptors NET-03-filter NET-03-host-unix-sockets LIFE-01 LIFE-02-memory-tasks WORKLOAD-bones-offline"

# check_test_profile_results DIR: the bn-3r94 part of
# check_workload_results on Ubuntu; adds to its bad.
# - With the test profile loaded, qualify exited 0 with ok true, the
#   selection check passed, every row of NATIVE_ROW_IDS is there exactly
#   once and passed with every case passed, no other row, and it reported
#   the test profile loaded.
# - Without it: qualify exited nonzero with ok false and reported the
#   test profile not loaded; every row of NATIVE_ROW_IDS is there exactly
#   once and no other, each unsupported with a nonempty result for exactly
#   each of its expected cases, each unsupported with "missing
#   prerequisite: the AppArmor test profile playpen-qualify is not
#   loaded", and a missing-prerequisite advice names it.
# - unshare -Ur in a run: the run started (playpen reported the command's
#   exit), the command's label holds playpen//command, and unshare printed
#   Permission denied.
# - The fake host's plain cargo test printed SKIPPED naming playpen-qualify.
# - With a plant (PLANT given here, or plant=staged in the guest's result):
#   its phase ran (systemd-run:plant=0) under qualify-with-test-profile.sh
#   (exit 0; the kernel listed the test profile inside, not after), the
#   bundle's binary went back, and its qualify exited
#   nonzero with ok false, the selection check not passed and no row
#   passed, OBJ-02 failed.
check_test_profile_results() {
    local r=$1 u=$1/user code want
    exit_of() { awk -v n="$1" '$1 == n && $2 ~ /^[0-9]+$/ {print $2}' "$u/exit-codes.txt" | tail -1; }
    rowstat() { jq -r --arg id "$2" '.rows[] | select(.id == $id) | .status' "$u/$1.out"; }
    want=$(printf '%s\n' $NATIVE_ROW_IDS | jq -R . | jq -s -c 'sort')
    if [ ! -s "$u/qualify.out" ]; then
        bad+=("qualify.out absent or empty")
    else
        code=$(exit_of qualify)
        echo "  qualify (test profile loaded): exit ${code:-absent}, ok=$(jq -r .ok "$u/qualify.out"), selection $(jq -r .selection_check.status "$u/qualify.out"), apparmor $(jq -c .driver.apparmor "$u/qualify.out")"
        jq -r '.rows[] | "    \(.id) \(.status)"' "$u/qualify.out"
        [ "$code" = 0 ] || bad+=("qualify with the test profile loaded exited ${code:-absent}, not 0")
        jq -e --argjson want "$want" '(.ok == true)
            and (.selection_check.status == "passed")
            and ([.rows[].id] | sort) == $want
            and all(.rows[]; .status == "passed" and (.results | length > 0)
                    and all(.results[]; .status == "passed"))' \
            "$u/qualify.out" >/dev/null ||
            bad+=("with the test profile loaded, qualify is not ok, the selection check did not pass, or a row is missing, repeated, extra or not passed")
        jq -e '.driver.apparmor.test_profile_state | startswith("loaded")' "$u/qualify.out" >/dev/null ||
            bad+=("qualify did not report the test profile loaded")
    fi
    if [ ! -s "$u/qualify-without-test-profile.out" ]; then
        bad+=("qualify-without-test-profile.out absent or empty")
    else
        echo "  qualify-without-test-profile: ok=$(jq -r .ok "$u/qualify-without-test-profile.out"), apparmor $(jq -c .driver.apparmor "$u/qualify-without-test-profile.out")"
        jq -r '.rows[] | "    \(.id) \(.status): \(.detail | .[0:160])"' "$u/qualify-without-test-profile.out"
        code=$(exit_of qualify-without-test-profile)
        echo "  qualify-without-test-profile exit: ${code:-absent}"
        case $code in '' | 0) bad+=("qualify without the test profile exited ${code:-absent}, not nonzero") ;; esac
        # Every row of NATIVE_ROW_IDS once and no other; each unsupported,
        # with a result for exactly each of its expected cases, each
        # unsupported for the missing test profile (review th-237iu3).
        jq -e --argjson want "$want" '(.ok == false)
            and (.driver.apparmor.test_profile_state | startswith("not loaded"))
            and ([.rows[].id] | sort) == $want
            and all(.rows[]; .status == "unsupported"
                and (.cases | length > 0) and (.results | length > 0)
                and ([.results[] | {suite, test}] | sort) == ([.cases[] | {suite, test}] | sort)
                and all(.results[]; .status == "unsupported"
                    and (.detail | startswith("missing prerequisite: the AppArmor test profile playpen-qualify is not loaded"))))
            and any(.advice[]; .type == "missing-prerequisite" and (.message | contains("playpen-qualify")))' \
            "$u/qualify-without-test-profile.out" >/dev/null ||
            bad+=("without the test profile, the report is not every native row once, each unsupported with a result for each of its cases naming the missing playpen-qualify")
    fi
    code=$(exit_of run-unshare)
    echo "  run-unshare exit: ${code:-absent}: $(tr '\n' ' ' <"$u/run-unshare.err")"
    echo "  run-label: $(tr '\n' ' ' <"$u/run-label.out")"
    echo "  outside-unshare exit: $(exit_of outside-unshare): $(tr '\n' ' ' <"$u/outside-unshare.out") $(tr '\n' ' ' <"$u/outside-unshare.err")"
    echo "  outside-unshare-label: $(tr '\n' ' ' <"$u/outside-unshare-label.out")"
    case $code in '' | 0) bad+=("unshare -Ur in a run did not fail with the test profile loaded") ;; esac
    grep -q '^playpen: command exited with status [1-9]' "$u/run-unshare.err" ||
        bad+=("the run of unshare -Ur did not start its command (no 'command exited' line)")
    grep -q '^unshare: unshare failed: Permission denied$' "$u/run-unshare.err" ||
        bad+=("unshare in the run did not fail with Permission denied")
    [ "$(exit_of run-label)" = 0 ] && grep -q 'playpen//command' "$u/run-label.out" ||
        bad+=("the run's command label does not hold playpen//command")
    if cat "$u/fake-host-test.out" "$u/fake-host-test.err" | grep -q 'SKIPPED: .*playpen-qualify'; then
        echo "  fake-host-test: $(cat "$u/fake-host-test.out" "$u/fake-host-test.err" | grep -o 'SKIPPED: .*' | head -1 | cut -c1-200)"
    else
        bad+=("the plain cargo test of the fake host did not print SKIPPED naming playpen-qualify")
    fi
    if [ -n "$PLANT" ] || [ "$(marker plant)" = staged ]; then
        echo "  plant: staged=$(marker plant), systemd-run:plant=$(marker systemd-run:plant), loaded=$(marker plant-apparmor-test-loaded), unloaded=$(marker plant-apparmor-test-unloaded), restored=$(marker plant-restored)"
        [ "$(marker plant)" = staged ] || bad+=("PLANT was given but the guest did not stage it")
        [ "$(marker systemd-run:plant)" = 0 ] || bad+=("systemd-run of phase plant did not exit 0")
        [ "$(marker plant-apparmor-test-loaded)" = "playpen-qualify (enforce)" ] || bad+=("the test profile is not shown loaded for the plant")
        [ "$(marker plant-apparmor-test-wrapper)" = 0 ] || bad+=("qualify-with-test-profile.sh of the plant phase did not exit 0")
        [ "$(marker plant-apparmor-test-unloaded)" = "not loaded" ] || bad+=("the test profile is still shown loaded after the plant")
        [ "$(marker plant-restored)" = ok ] || bad+=("the bundle's binary was not put back after the plant")
        code=$(exit_of qualify-plant)
        if [ ! -s "$u/qualify-plant.out" ]; then
            bad+=("qualify-plant.out absent or empty")
        else
            echo "  qualify-plant (no request; test profile loaded): exit ${code:-absent}, ok=$(jq -r .ok "$u/qualify-plant.out"), selection $(jq -r .selection_check.status "$u/qualify-plant.out"), OBJ-02 $(rowstat qualify-plant OBJ-02)"
            jq -r '.rows[] | "    \(.id) \(.status): \(.detail | .[0:160])"' "$u/qualify-plant.out"
            case $code in '' | 0) bad+=("the plant's qualify exited ${code:-absent}, not nonzero") ;; esac
            jq -e '(.ok == false)
                and (.selection_check.status != "passed")
                and ([.rows[] | select(.status == "passed")] | length == 0)
                and ([.rows[] | select(.id == "OBJ-02")][0].status == "failed")' \
                "$u/qualify-plant.out" >/dev/null ||
                bad+=("the plant's qualify passed something: ok, the selection check or a row, or OBJ-02 did not fail")
        fi
    fi
    echo "  restrict-unprivileged-unconfined: $(marker restrict-unprivileged-unconfined)"
    check_fail_closed_results "$r"
}

# check_fail_closed_results DIR: the fail-closed checks of the bundle's
# qualify-with-test-profile.sh (th-2xmfoo); adds to check_workload_results'
# bad.
# - A command that exits 7 inside the script: the kernel listed the test
#   profile inside; the script exited 7; after it the profile is not
#   loaded.
# - The script killed with TERM while cargo test ran under the test
#   profile (a process labelled playpen-qualify was seen): it stopped the
#   command's process group (its message, no kill error, at most 60 s to
#   exit), it exited 143,
#   the profile is not loaded after, none of the test user's processes is
#   left (its user manager aside), and doctor then warns of nothing.
# - SIGKILL of the script mid-qualify (th-3ep0dg): the keeper unloaded
#   the profile within 5 s, and doctor then warns of nothing.
# - A same-UID process that the command detaches opens the FIFO by path
#   and holds it (th-1052hn): when the command exits 0 the script exits 0
#   within 20 s and the profile is not loaded; after SIGKILL of the script
#   the keeper unloads within 5 s and doctor warns of nothing.
# - Planted negative: a copy whose keeper has no PID check; with the
#   holder, the profile stays loaded 15 s after SIGKILL of the script and
#   doctor warns naming the unload command; when the holder is stopped
#   the keeper unloads within 10 s and doctor warns of nothing.
# - Planted negative: the keeper killed with SIGKILL: the script says the
#   keeper did not answer and exits 3, the profile stays loaded, doctor
#   warns naming the unload command, that command (as root) unloads it,
#   and doctor then warns of nothing.
# - Every run of the script made one sudo call, the keeper's start, and
#   none at teardown (th-3ep0dg).
# - A command that ignores TERM, and one stopped that ignores it
#   (th-3fgwwg): unloaded within 2 s of the TERM to the script, exit 143
#   within 20 s, nothing left.
check_fail_closed_results() {
    local r=$1 name
    for name in exit7-inside exit7-wrapper exit7-after kill-running kill-wrapper kill-seconds kill-after \
        kill-leftover kill-doctor sigkill-running sigkill-unloaded-within sigkill-wrapper sigkill-leftover \
        sigkill-doctor reopen-exit-wrapper reopen-exit-seconds reopen-exit-after reopen-exit-holds \
        reopen-kill-holds reopen-kill-before reopen-kill-unloaded-within reopen-kill-doctor \
        nolive-checks nolive-holds nolive-before nolive-after nolive-doctor \
        nolive-released-unloaded-within nolive-doctor-after keeperkill-keeper keeperkill-wrapper \
        keeperkill-said keeperkill-after keeperkill-doctor keeperkill-remove keeperkill-removed \
        keeperkill-doctor-after; do
        echo "  failclosed-$name: $(marker "failclosed-$name")"
    done
    [ "$(marker failclosed-exit7-inside)" = "playpen-qualify (enforce)" ] || bad+=("exit 7: the test profile was not loaded inside the script")
    [ "$(marker failclosed-exit7-wrapper)" = 7 ] || bad+=("exit 7: the script did not exit 7")
    [ "$(marker failclosed-exit7-after)" = "not loaded" ] || bad+=("exit 7: the test profile is still loaded after the script")
    case $(marker failclosed-kill-running) in '' | 0 | *[!0-9]*) bad+=("kill: no process ran under playpen-qualify before the kill") ;; esac
    [ "$(marker failclosed-kill-wrapper)" = 143 ] || bad+=("kill: the script did not exit 143")
    # It stopped the command's process group at once: it said so, its kill
    # printed no error, and it exited within 60 s of the TERM (a qualify
    # left to finish takes minutes).
    grep -q '^qualify-with-test-profile: stopping the command (process group [0-9]*)$' "$r/kill-qualify.err" ||
        bad+=("kill: the script did not say it stopped the command's process group")
    if grep ': kill: ' "$r/kill-qualify.err"; then bad+=("kill: the script's kill of the process group failed"); fi
    case $(marker failclosed-kill-seconds) in
    [0-9] | [1-5][0-9] | 60) ;;
    *) bad+=("kill: the script took $(marker failclosed-kill-seconds) s, not at most 60, to exit after TERM") ;;
    esac
    [ "$(marker failclosed-kill-after)" = "not loaded" ] || bad+=("kill: the test profile is still loaded after the killed script")
    [ "$(marker failclosed-kill-leftover)" = 0 ] || {
        bad+=("kill: processes of the killed qualify were left")
        if [ -r "$r/failclosed-kill-leftover.txt" ]; then cut -c1-200 "$r/failclosed-kill-leftover.txt"; fi
    }
    [ "$(marker failclosed-kill-doctor)" = none ] || bad+=("kill: doctor warned after the script unloaded the profile")
    local warned="AppArmor test profile (names the unload command)"
    case $(marker failclosed-sigkill-running) in '' | 0 | *[!0-9]*) bad+=("sigkill: no process ran under playpen-qualify before the kill") ;; esac
    case $(marker failclosed-sigkill-unloaded-within) in
    [0-5]) ;;
    *) bad+=("sigkill: the keeper did not unload the test profile within 5 s of SIGKILL of the script") ;;
    esac
    [ "$(marker failclosed-sigkill-doctor)" = none ] || bad+=("sigkill: doctor warned after the keeper unloaded")
    local loaded="playpen-qualify (enforce)"
    [ "$(marker failclosed-reopen-exit-holds)" = 1 ] || bad+=("reopen, exit: the holder did not hold the FIFO")
    [ "$(marker failclosed-reopen-exit-wrapper)" = 0 ] || bad+=("reopen, exit: the script did not exit 0")
    case $(marker failclosed-reopen-exit-seconds) in
    [0-9] | 1[0-9] | 20) ;;
    *) bad+=("reopen, exit: the script took $(marker failclosed-reopen-exit-seconds) s, not at most 20") ;;
    esac
    [ "$(marker failclosed-reopen-exit-after)" = "not loaded" ] || bad+=("reopen, exit: the test profile is still loaded after the script")
    [ "$(marker failclosed-reopen-kill-holds)" = 1 ] || bad+=("reopen, SIGKILL: the holder did not hold the FIFO")
    [ "$(marker failclosed-reopen-kill-before)" = "$loaded" ] || bad+=("reopen, SIGKILL: the test profile was not loaded before the kill")
    case $(marker failclosed-reopen-kill-unloaded-within) in
    [0-5]) ;;
    *) bad+=("reopen, SIGKILL: the keeper did not unload within 5 s while another process held the FIFO") ;;
    esac
    [ "$(marker failclosed-reopen-kill-doctor)" = none ] || bad+=("reopen, SIGKILL: doctor warned after the keeper unloaded")
    [ "$(marker failclosed-nolive-checks)" = 0 ] || bad+=("liveness plant: the copy still checks the PID")
    [ "$(marker failclosed-nolive-holds)" = 1 ] || bad+=("liveness plant: the holder did not hold the FIFO")
    [ "$(marker failclosed-nolive-before)" = "$loaded" ] || bad+=("liveness plant: the test profile was not loaded before the kill")
    [ "$(marker failclosed-nolive-after)" = "$loaded" ] || bad+=("liveness plant: the profile did not stay loaded while the holder held the FIFO (the plant did not show)")
    [ "$(marker failclosed-nolive-doctor)" = "$warned" ] || bad+=("liveness plant: doctor did not warn naming the unload command")
    case $(marker failclosed-nolive-released-unloaded-within) in
    [0-9] | 10) ;;
    *) bad+=("liveness plant: the keeper did not unload within 10 s of the holder's end") ;;
    esac
    [ "$(marker failclosed-nolive-doctor-after)" = none ] || bad+=("liveness plant: doctor still warned after the unload")
    [ "$(marker failclosed-keeperkill-keeper)" = gone ] || bad+=("keeper plant: the keeper was not killed")
    [ "$(marker failclosed-keeperkill-wrapper)" = 3 ] || bad+=("keeper plant: the script did not exit 3")
    [ "$(marker failclosed-keeperkill-said)" = "no answer" ] || bad+=("keeper plant: the script did not say the keeper did not answer")
    [ "$(marker failclosed-keeperkill-after)" = "playpen-qualify (enforce)" ] || bad+=("keeper plant: the profile did not stay loaded (the plant did not show)")
    [ "$(marker failclosed-keeperkill-doctor)" = "$warned" ] || bad+=("keeper plant: doctor did not warn naming the unload command")
    [ "$(marker failclosed-keeperkill-remove)" = 0 ] && [ "$(marker failclosed-keeperkill-removed)" = "not loaded" ] ||
        bad+=("keeper plant: the unload command doctor names did not unload the test profile")
    [ "$(marker failclosed-keeperkill-doctor-after)" = none ] || bad+=("keeper plant: doctor still warned after the unload")
    # th-1haite: the bundle's file replaced or deleted after the load:
    # the command saw the profile loaded (its output, 1, is not checked:
    # exit 0 is), the script exited 0, playpen-qualify is not loaded after,
    # pp-other still is. A file declaring pp-other too: refused, exit 1,
    # nothing loaded. As root the keeper ignored PLAYPEN_QUALIFY_APPARMOR
    # (loaded by the real list, unloaded by the real .remove); the plant
    # that honours it says unloaded while the kernel still lists it.
    local c k
    for c in replace delete; do
        echo "  failclosed-file$c: exit $(marker "failclosed-file$c-wrapper"), after $(marker "failclosed-file$c-after"), pp-other $(marker "failclosed-file$c-other")"
        [ "$(marker "failclosed-file$c-wrapper")" = 0 ] || bad+=("file $c: the script did not exit 0")
        [ "$(marker "failclosed-file$c-after")" = "not loaded" ] || bad+=("file $c: playpen-qualify is still loaded after the script")
        [ "$(marker "failclosed-file$c-other")" = 1 ] || bad+=("file $c: pp-other is no longer loaded")
    done
    echo "  failclosed-two: exit $(marker failclosed-two-wrapper), said $(marker failclosed-two-said), after $(marker failclosed-two-after)"
    [ "$(marker failclosed-two-wrapper)" = 1 ] || bad+=("two profiles: the script did not exit 1")
    [ "$(marker failclosed-two-said)" = refused ] || bad+=("two profiles: the keeper did not refuse the file")
    [ "$(marker failclosed-two-after)" = "not loaded" ] || bad+=("two profiles: playpen-qualify is loaded")
    for k in gate nogate; do
        echo "  failclosed-$k: status $(marker "failclosed-$k-status"), during $(marker "failclosed-$k-during"), verdict $(marker "failclosed-$k-verdict"), after $(marker "failclosed-$k-after"), fake .remove '$(marker "failclosed-$k-fake-remove")'"
    done
    [ "$(marker failclosed-gate-status)" = loaded ] || bad+=("env gate: the keeper as root did not read the real list")
    [ "$(marker failclosed-gate-during)" = "playpen-qualify (enforce)" ] || bad+=("env gate: the profile was not loaded")
    [ "$(marker failclosed-gate-verdict)" = unloaded ] && [ "$(marker failclosed-gate-after)" = "not loaded" ] ||
        bad+=("env gate: the keeper as root did not unload through the real .remove")
    [ "$(marker failclosed-nogate-fixed)" = 0 ] || bad+=("env plant: the copy still fixes the path as root")
    [ "$(marker failclosed-nogate-status)" = load-failed ] || bad+=("env plant: the keeper did not take the fake list (the plant did not show)")
    [ "$(marker failclosed-nogate-after)" = "playpen-qualify (enforce)" ] || bad+=("env plant: the profile was not left loaded (the plant did not show)")
    [ "$(marker failclosed-other-end)" = 1 ] || bad+=("pp-other was not loaded at the end")
    # One sudo call for each run of the script, the keeper's start.
    for name in qualify failclosed-exit7 failclosed-stubborn failclosed-stopped failclosed-kill \
        failclosed-sigkill failclosed-reopen-exit failclosed-reopen-kill failclosed-nolive \
        failclosed-keeperkill failclosed-filereplace failclosed-filedelete; do
        echo "  $name: sudo calls $(marker "$name-sudo"): $(marker "$name-sudo-args")"
        case $(marker "$name-sudo"):$(marker "$name-sudo-args") in
        "1:sh "*".sh --keeper playpen-qualify "[0-9]*" 21600;") ;;
        *) bad+=("$name: not exactly one sudo call, the keeper's start") ;;
        esac
    done
    # A command that ignores TERM, or is stopped and ignores it
    # (th-3fgwwg): the profile was loaded before the TERM and gone within
    # 2 s of it, long before the KILL at 10 s; the script exited 143 within
    # 20 s; nothing of the command was left.
    for name in stubborn stopped; do
        echo "  failclosed-$name: before $(marker "failclosed-$name-before"), unloaded within $(marker "failclosed-$name-unloaded-within") s, exit $(marker "failclosed-$name-wrapper") after $(marker "failclosed-$name-seconds") s, after $(marker "failclosed-$name-after"), left $(marker "failclosed-$name-left")"
        [ "$(marker "failclosed-$name-before")" = "playpen-qualify (enforce)" ] || bad+=("$name: the test profile was not loaded before the TERM")
        case $(marker "failclosed-$name-unloaded-within") in
        0 | 1 | 2) ;;
        *) bad+=("$name: the test profile was not unloaded within 2 s of the TERM") ;;
        esac
        [ "$(marker "failclosed-$name-wrapper")" = 143 ] || bad+=("$name: the script did not exit 143")
        case $(marker "failclosed-$name-seconds") in
        [0-9] | 1[0-9] | 20) ;;
        *) bad+=("$name: the script took more than 20 s to exit") ;;
        esac
        [ "$(marker "failclosed-$name-after")" = "not loaded" ] || bad+=("$name: the test profile is loaded after the script")
        [ "$(marker "failclosed-$name-left")" = 0 ] || bad+=("$name: the command was left running")
    done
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

# ---- Install, upgrade, crash recovery and removal (bn-7t0) ----
#
# lifecycle-inputs one read-only disk: build A, the trial baseline
#                  (BUNDLE_A, the digest BUNDLE_A_SHA256 its build printed,
#                  revision REV_A), and build B, the prospective release
#                  (BUNDLE, BUNDLE_SHA256, REV), each a tarball of
#                  packaging/build-release.sh; one git bundle of SOURCE with
#                  both revisions (branches trial-a and trial-b), the Bones
#                  bundle, and toolchain_inputs for both revisions
# arch-lifecycle, ubuntu2610-lifecycle, ubuntu2604hwe-lifecycle
#                  a new guest, as for the workload stages:
#                  guest/lifecycle-root.sh installs build A as README
#                  "Install" says, shows the prerequisite refusals and the
#                  setup that works, qualifies A, kills a native run's
#                  launcher, upgrades to B as README "Upgrade" says, has B's
#                  `playpen cleanup` remove the killed run, qualifies B (on
#                  Ubuntu under B's qualify-with-test-profile.sh), and
#                  removes Playpen as README "Uninstall" says. The stage
#                  fails unless check-lifecycle:NAME passes. GUEST_CPUS and
#                  GUEST_MEM size the guest, as for the workload stages
# check-lifecycle:NAME
#                  check results/NAME of a lifecycle stage (see
#                  check_lifecycle_results)
BUNDLE_A=${BUNDLE_A:-}
BUNDLE_A_SHA256=${BUNDLE_A_SHA256:-}
REV_A=${REV_A:-}

stage_lifecycle_inputs() {
    [ -n "$BUNDLE_A" ] && [ -n "$BUNDLE_A_SHA256" ] && [ -n "$REV_A" ] && [ -n "$BUNDLE" ] && [ -n "$BUNDLE_SHA256" ] || {
        echo "set BUNDLE_A, BUNDLE_A_SHA256 and REV_A (build A) and BUNDLE and BUNDLE_SHA256 (build B, of REV)"
        return 1
    }
    local w=$DIR/work/lifecycle-inputs t b sum rev lc
    [ -e "$w" ] && rm -r "${w:?}"
    mkdir -p "$w/bundle-a" "$w/bundle-b" "$w/git" "$w/rustup/toolchains" "$w/cargo/git" "$w/tmp"
    REV_A=$(git -C "$SOURCE" rev-parse --verify "$REV_A^{commit}")
    for lc in a b; do
        b=$BUNDLE sum=$BUNDLE_SHA256 rev=$REV
        [ $lc = a ] && b=$BUNDLE_A sum=$BUNDLE_A_SHA256 rev=$REV_A
        echo "$sum  ${b##*/}" | (cd "${b%/*}" && sha256sum -c) || return 1
        cp "$b" "$w/bundle-$lc/"
        echo "$sum" >"$w/bundle-$lc/SHA256"
        echo "$rev" >"$w/bundle-$lc/REV"
    done
    # One git bundle with both revisions' history, made in a throwaway bare
    # clone so that no ref is added to the repository; and Bones' bundle.
    t=$w/tmp/playpen.git
    git clone -q --bare --no-hardlinks "$SOURCE" "$t"
    git -C "$t" update-ref refs/heads/trial-a "$REV_A"
    git -C "$t" update-ref refs/heads/trial-b "$REV"
    git -C "$t" symbolic-ref HEAD refs/heads/trial-b
    git -C "$t" bundle create -q "$w/git/playpen.bundle" HEAD refs/heads/trial-a refs/heads/trial-b
    echo "$REV_A" >"$w/git/playpen-a.rev"
    echo "$REV" >"$w/git/playpen-b.rev"
    rm -r "${t:?}"
    t=$w/tmp/bones.git
    git clone -q --bare --no-hardlinks "$BONES" "$t"
    git -C "$t" update-ref refs/heads/trial "$BONES_REV"
    git -C "$t" symbolic-ref HEAD refs/heads/trial
    git -C "$t" bundle create -q "$w/git/bones.bundle" HEAD refs/heads/trial
    echo "$BONES_REV" >"$w/git/bones.rev"
    rm -r "${t:?}"
    toolchain_inputs "$w" "$REV_A" "$REV"
    {
        echo "build A (trial baseline) $REV_A; build B (prospective release) $REV; bones $BONES_REV"
        sha256sum "$w"/bundle-?/*.tar.gz "$w"/git/*.bundle | sed "s,$w/,,"
        "$w/rustup/toolchains/$TOOLCHAIN/bin/rustc" -vV
        "$w/rustup/toolchains/$TOOLCHAIN/bin/cargo" -V
        echo "crates: $(wc -l <"$w/tmp/crates.txt") from the three Cargo.lock files"
        echo "ONNX Runtime cache: $(du -sh "$w/ort.pyke.io" | cut -f1), $(find "$w/ort.pyke.io" -type f | wc -l) files"
    } | tee "$w/MANIFEST.txt"
    rm -r "${w:?}/tmp"
    local size
    size=$(du -sm "$w" | cut -f1)
    mkdisk "$DIR/work/lifecycle-inputs.img" "$((size * 5 / 4 + 512))M" PPWORK "$w"
    sha256sum "$DIR/work/lifecycle-inputs.img" | tee "$DIR/work/lifecycle-inputs.img.sha256"
}

# lifecycle_boot NAME ROOT_QCOW2 GUEST_FACTS DISTRO [QEMU ARGS...]: the
# per-guest disk (workload_data with the lifecycle scripts), the inputs
# disk and a result disk; then the check.
lifecycle_boot() {
    local name=$1 root=$2 facts=$3 distro=$4 w=$DIR/work/$1 d=$DIR/work/$1/data
    shift 4
    mkdir -p "$w"
    workload_data "$d" "$distro"
    rm "$d/workload-user.sh"
    install -m 0755 "$HERE/guest/lifecycle-root.sh" "$d/trial-root.sh"
    install -m 0755 "$HERE/guest/lifecycle-user.sh" "$d/"
    # README "Uninstall" as written, for the guest's removal (stages 1-3).
    mkdir -p "$d/uninstall"
    python3 -I "$HERE/uninstall-blocks.py" "$HERE/../../README.md" "$d/uninstall" >"$d/uninstall/SOURCE.txt" || return 1
    cat "$d/uninstall/SOURCE.txt"
    echo "$facts" >"$d/guest.txt"
    mkdisk "$w/data.img" "$(($(du -sm "$d" | cut -f1) + 64))M" PPDATA "$d"
    mkdisk "$w/out.img" 1G PPOUT
    timeout 14400 "${WORKLOAD_QEMU[@]}" -serial "file:$w/serial.log" \
        -drive "file=$root,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio" \
        -drive "file=$DIR/work/lifecycle-inputs.img,format=raw,if=virtio,readonly=on" "$@"
    collect "$name" "$w/out.img" "$w/serial.log"
    check_lifecycle_results "$DIR/results/$name"
}

stage_arch_lifecycle() {
    local w=$DIR/work/arch-lifecycle base=$DIR/work/arch-target.qcow2
    mkdir -p "$w"
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$w/root.qcow2" 80G
    lifecycle_boot arch-lifecycle "$w/root.qcow2" \
        "arch: installed from $ISO and $(wc -l <"$DIR/work/urls.txt") signed packages; base disk $(sha256sum "$base" | cut -d' ' -f1)" arch \
        -kernel "$DIR/results/arch-install/boot/vmlinuz" \
        -initrd "$DIR/results/arch-install/boot/initramfs.img" \
        -append "root=LABEL=pproot rw console=ttyS0 systemd.firstboot=off"
}

stage_ubuntu_lifecycle() { # 2604hwe|2610
    local rel=$1 w=$DIR/work/ubuntu$1-lifecycle img
    img=$DIR/dl-ubuntu${rel:0:4}/$(ubuntu_img "${rel:0:4}")
    mkdir -p "$w"
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$img" -F qcow2 "$w/root.qcow2" 80G
    if [ "$rel" = 2604hwe ]; then
        hwe_install "$w" ubuntu2604hwe-lifecycle-install pptrial-ubuntu2604hwe-lc-install || return 1
    fi
    mkseed "$w/seed.iso" "$HERE/guest/ubuntu.user-data" "pptrial-ubuntu$rel-lifecycle"
    lifecycle_boot "ubuntu$rel-lifecycle" "$w/root.qcow2" \
        "ubuntu $rel: ${img##*/} $(sha256sum "$img" | cut -d' ' -f1)" "ubuntu${rel:0:4}" \
        -drive "file=$w/seed.iso,format=raw,if=virtio,readonly=on"
}

# check_lifecycle_results DIR: prints what the guest left and fails (1)
# unless all of these hold:
# - setup ok and the script reached its end; every user phase's
#   systemd-run exited 0;
# - each build installed (exit 0), right after the install 0755 root:root
#   on Arch and 0750 root:playpen-users on Ubuntu (one install command),
#   and the installed binary is the bundle's (SHA256SUMS); A and B differ
#   in binary and revision;
# - on Ubuntu: each build's profile loaded in enforce mode and the file is
#   the bundle's; the binary still 0750 root:playpen-users after it; the
#   same install command on a scratch copy under strace (A to a new file,
#   B over a 0755 one) exited 0, made 0750 root:playpen-users, and its
#   calls on the file pass install-strace-check.py: each open for
#   writing creates a new file (O_CREAT|O_EXCL, owner bits only), over an
#   existing file only after an unlink (or after a chmod that took
#   execute from others); a chown and a chmod, the first chown before the
#   first chmod; no chmod with execute for others;
# - refusals: on Ubuntu, newuidmap absent before the README's packages and
#   the native run refused naming it; with no subordinate range, refused
#   naming it; then a native run exited 0;
# - qualify A: a report of the installed A with A's source (a baseline:
#   its result is recorded, not required), or, when the guest stopped it
#   at its time limit (systemd-run:qualify-a=timeout), the dump of what it
#   waited on;
# - the killed run: its command ran as a subordinate ID, the launcher
#   died of SIGKILL, it left a run directory with entries not the user's;
# - after the upgrade, B's `playpen cleanup` exited 0, complete, and
#   removed exactly the directories the killed run left; no run directory
#   and no process of a subordinate ID was left;
# - qualify B: exit 0, ok, selection check passed, every row of
#   NATIVE_ROW_IDS once, passed, every case passed, of the installed B
#   with B's source; on Ubuntu under qualify-with-test-profile.sh (exit 0;
#   the test profile listed inside, not after; the report says loaded;
#   the binary 0750 root:playpen-users before, in every sample taken
#   every 2 s during it, and after);
# - on Ubuntu: unshare -Ur in a run of B refused (Permission denied, the
#   command's label holds playpen//command); doctor then warned of nothing,
#   and its report was ok with every check and probe ok (it names any that
#   is not);
# - the removal: README "Uninstall" stages 1, 2 (on Ubuntu its Ubuntu
#   block) and 3, the blocks of README.md, each exited 0 (stage 1 said
#   "stage 1 done"); no binary, no command, no profile file, no profile
#   named playpen* loaded, the other profiles the same as once the
#   README's packages were in; on Ubuntu no group; no file or process of
#   a subordinate ID, no playpen process; no ~/.cache/playpen; in
#   /run/user/UID/playpen, which Uninstall leaves, only the user's
#   `slots` directory and its lock files (named by number, the user's);
#   the unrelated files unchanged, the unrelated root and user processes
#   alive with the same start time, the shared packages installed and
#   their tools present;
# - the user's manager stopped (terminate-user): /run/user/UID gone.
check_lifecycle_results() {
    local r=$1 u=$1/user bad=() distro name v a b want
    m() { grep "^$1=" "$r/result.txt" | tail -1 | cut -d= -f2- || true; }
    um() { grep "^$1=" "$u/markers.txt" | tail -1 | cut -d= -f2- || true; }
    ex() { awk -v n="$1" '$1 == n && $2 ~ /^[0-9]+$/ {print $2}' "$u/exit-codes.txt" | tail -1; }
    distro=$(grep '^distro: ' "$r/guest.txt" | cut -d' ' -f2) || true
    echo "check $r (${distro:-unknown distro}):"
    grep -E '^[a-z0-9:-]+=' "$r/result.txt" | sed 's/^/  /'
    if [ -s "$u/markers.txt" ]; then sed 's/^/  user: /' "$u/markers.txt"; fi
    [ "$(m lifecycle-setup)" = ok ] || bad+=("setup is not ok")
    [ "$(m lifecycle-end)" = ok ] || bad+=("the guest script did not reach its end")
    local phases="setup-ok refusal-range killed-run after-upgrade qualify-b uninstall-stage1 uninstall-stage3"
    [ "$distro" = Ubuntu ] && phases="$phases refusal-newuidmap claims"
    for name in $phases; do
        [ "$(m "systemd-run:$name")" = 0 ] || bad+=("phase $name did not exit 0")
    done
    # The two installs.
    for v in a b; do
        [ "$(m "install-$v")" = 0 ] || bad+=("build $v did not install")
        [ -n "$(m "bundle-$v-playpen")" ] && [ "$(m "installed-$v")" = "$(m "bundle-$v-playpen")" ] ||
            bad+=("build $v: the installed binary is not the bundle's")
        # On Ubuntu the group-only install is one command (README; review
        # cr-3olfri th-34glvl): the mode right after it is already 0750
        # root:playpen-users, with no 0755 step before.
        want="755 root:root"
        [ "$distro" != Ubuntu ] || want="750 root:playpen-users"
        a=$(m "installed-$v-mode")
        [ "$a" = "$want" ] || bad+=("build $v: right after install the mode is ${a:-not recorded}, not $want")
    done
    [ "$(m installed-a)" != "$(m installed-b)" ] || bad+=("builds A and B are the same binary")
    [ "$(m bundle-a-revision)" != "$(m bundle-b-revision)" ] || bad+=("builds A and B have the same revision")
    if [ "$distro" = Ubuntu ]; then
        for v in a b; do
            [ "$(m "apparmor-parser-$v")" = 0 ] || bad+=("build $v: apparmor_parser did not exit 0")
            [ "$(m "apparmor-$v")" = "playpen (enforce)" ] || bad+=("build $v: the profile playpen is not loaded in enforce mode")
            [ -n "$(m "profile-$v")" ] && [ "$(m "profile-$v")" = "$(m "bundle-$v-profile")" ] ||
                bad+=("build $v: /etc/apparmor.d/playpen is not the bundle's profile")
            [ "$(m "group-only-$v")" = "750 root:playpen-users" ] || bad+=("build $v: the group-only mode was not applied")
            # The install command's system calls on a scratch copy: no
            # step gives others execute, chown before chmod.
            a=$(m "install-strace-$v")
            [ "$a" = 0 ] || bad+=("build $v: the install under strace did not exit 0 (${a:-not recorded})")
            a=$(m "install-strace-$v-mode")
            [ "$a" = "750 root:playpen-users" ] || bad+=("build $v: the install under strace made ${a:-nothing recorded}, not 750 root:playpen-users")
            if [ -s "$r/install-strace-$v.txt" ]; then
                echo "  install of build $v under strace ($(m install-implementation); before: $(m "install-strace-$v-before")):"
                b=existing
                [ "$(m "install-strace-$v-before")" != absent ] || b=new
                python3 -I "$HERE/install-strace-check.py" "$r/install-strace-$v.txt" "/root/install-strace-$v/playpen" "$b" ||
                    bad+=("build $v: the install's system calls fail the check (above)")
            else
                bad+=("build $v: install-strace-$v.txt absent or empty")
            fi
        done
        a=$(m install-strace-b-before)
        [ "$a" = "755 root:root" ] || bad+=("the strace of B's install was not over a 0755 file (${a:-not recorded})")
        [ "$(m newuidmap-before)" = absent ] || bad+=("newuidmap was present before the README's packages")
        a=$(ex refusal-newuidmap-run)
        case $a in '' | 0) bad+=("without uidmap the native run was not refused (exit ${a:-absent})") ;; esac
        grep -q 'newuidmap' "$u/refusal-newuidmap-run.err" || bad+=("the refusal without uidmap does not name newuidmap")
        [ "$(m apt-readme-packages)" = 0 ] || bad+=("apt-get install of the README's packages did not exit 0")
    fi
    [ "$(m range-removed)" = "/etc/subuid:0 /etc/subgid:0 " ] || bad+=("the user's ranges were not removed for the refusal")
    a=$(ex refusal-range-run)
    case $a in '' | 0) bad+=("without a subordinate range the native run was not refused (exit ${a:-absent})") ;; esac
    grep -q 'needs a subordinate range' "$u/refusal-range-run.err" || bad+=("the refusal without a range does not name the subordinate range")
    [ "$(ex setup-ok-run)" = 0 ] || bad+=("with every prerequisite, the native run did not exit 0")
    # Build A's qualify: a report, attributable; its result is the baseline.
    # A qualify that the guest stopped after its time limit is a result too,
    # with what its processes waited on (hang-qualify-a.txt).
    if [ "$(m systemd-run:qualify-a)" = timeout ]; then
        echo "  qualify A (baseline): stopped after the guest's time limit; what it waited on:"
        if [ -s "$r/hang-qualify-a.txt" ]; then
            grep -E '^## |^state: ' "$r/hang-qualify-a.txt" | head -40 | cut -c1-200 | sed 's/^/    /'
        else
            bad+=("qualify A timed out and left no hang-qualify-a.txt")
        fi
    elif [ "$(m systemd-run:qualify-a)" != 0 ]; then
        bad+=("phase qualify-a did not exit 0")
    elif [ ! -s "$u/qualify-a.out" ]; then
        bad+=("qualify-a.out absent or empty")
    else
        echo "  qualify A (baseline): exit $(ex qualify-a), ok=$(jq -r .ok "$u/qualify-a.out")"
        jq -r '.rows[] | "    \(.id) \(.status)"' "$u/qualify-a.out"
        jq -e --arg sha "$(m installed-a)" --arg rev "$(m bundle-a-revision)" \
            '.executable.sha256 == $sha and .driver.revision == $rev' "$u/qualify-a.out" >/dev/null ||
            bad+=("qualify A is not a report of the installed build A with A's source")
    fi
    # The killed run.
    [ "$(um killed-run-started)" = yes ] || bad+=("the killed run's command did not run as a subordinate ID")
    [ "$(ex killed-run)" = 137 ] || bad+=("the killed run's launcher did not end by SIGKILL")
    case $(um killed-run-left) in '' | 0) bad+=("the killed run left no run directory") ;; esac
    case $(um killed-run-foreign-entries) in '' | 0) bad+=("the killed run left nothing that rm could not remove") ;; esac
    # Crash recovery by build B.
    [ "$(ex cleanup-b)" = 0 ] || bad+=("build B's cleanup did not exit 0")
    if [ -s "$u/cleanup-b.out" ]; then
        a=$(jq -r '.removed[] | sub(".*/"; "")' "$u/cleanup-b.out" | sort | tr '\n' ' ')
        b=$(sort "$u/killed-run-left.txt" | tr '\n' ' ')
        echo "  cleanup B removed: ${a:-nothing} (the killed run left: ${b:-nothing})"
        [ -n "$b" ] && [ "$a" = "$b" ] || bad+=("build B's cleanup did not remove exactly what the killed run left")
        jq -e '.complete == true' "$u/cleanup-b.out" >/dev/null || bad+=("build B's cleanup is not complete")
    else
        bad+=("cleanup-b.out absent or empty")
    fi
    [ "$(um after-upgrade-runs)" = 0 ] || bad+=("a run directory is left after build B's cleanup")
    [ "$(um after-upgrade-processes)" = 0 ] || bad+=("a process of a subordinate ID is left after build B's cleanup")
    # Build B's qualify: every required row and case passed.
    want=$(printf '%s\n' $NATIVE_ROW_IDS | jq -R . | jq -s -c 'sort')
    if [ ! -s "$u/qualify-b.out" ]; then
        bad+=("qualify-b.out absent or empty")
    else
        echo "  qualify B: exit $(ex qualify-b), ok=$(jq -r .ok "$u/qualify-b.out"), selection $(jq -r .selection_check.status "$u/qualify-b.out")"
        jq -r '.rows[] | "    \(.id) \(.status) (\([.results[] | .status] | group_by(.) | map("\(length) \(.[0])") | join(", ")))"' "$u/qualify-b.out"
        [ "$(ex qualify-b)" = 0 ] || bad+=("qualify B exited $(ex qualify-b), not 0")
        jq -e --argjson want "$want" --arg sha "$(m installed-b)" --arg rev "$(m bundle-b-revision)" \
            '(.ok == true) and (.selection_check.status == "passed")
            and .executable.sha256 == $sha and .driver.revision == $rev
            and ([.rows[].id] | sort) == $want
            and all(.rows[]; .status == "passed" and (.results | length > 0)
                and all(.results[]; .status == "passed"))' "$u/qualify-b.out" >/dev/null ||
            bad+=("qualify B is not ok with every row and case passed, of the installed build B with B's source")
    fi
    if [ "$distro" = Ubuntu ]; then
        # B qualifies in the group-only mode (bn-2y72): 0750
        # root:playpen-users before, in every sample during, and after.
        v=$(m qualify-b-mode)
        [ "$v" = "750 root:playpen-users" ] || bad+=("before qualify B the binary is ${v:-not recorded}, not 750 root:playpen-users")
        v=$(m qualify-b-mode-samples)
        [[ $v =~ ^[1-9][0-9]*$ ]] || bad+=("no sample of the binary's mode during qualify B (${v:-not recorded})")
        v=$(m qualify-b-modes-seen)
        [ "$v" = "750 root:playpen-users" ] || bad+=("during qualify B the binary was ${v:-not recorded}, not only 750 root:playpen-users")
        v=$(m group-only-b-after-qualify)
        [ "$v" = "750 root:playpen-users" ] || bad+=("after qualify B the binary is ${v:-not recorded}, not 750 root:playpen-users")
        [ "$(m qualify-b-wrapper)" = 0 ] || bad+=("qualify-with-test-profile.sh of qualify B did not exit 0")
        [ "$(m qualify-b-test-profile-inside)" = "playpen-qualify (enforce)" ] || bad+=("the test profile was not loaded inside the script")
        [ "$(m qualify-b-test-profile-after)" = "not loaded" ] || bad+=("the test profile is loaded after the script")
        [ -s "$u/qualify-b.out" ] && jq -e '.driver.apparmor.test_profile_state | startswith("loaded")' "$u/qualify-b.out" >/dev/null ||
            bad+=("qualify B did not report the test profile loaded")
        a=$(ex run-unshare)
        case $a in '' | 0) bad+=("unshare -Ur in a run of build B was not refused") ;; esac
        grep -q '^unshare: unshare failed: Permission denied$' "$u/run-unshare.err" ||
            bad+=("unshare in the run did not fail with Permission denied")
        [ "$(ex run-label)" = 0 ] && grep -q 'playpen//command' "$u/run-label.out" ||
            bad+=("the run's command label does not hold playpen//command")
        [ "$(m doctor-after-qualify)" = none ] || bad+=("doctor warned after qualify: $(m doctor-after-qualify)")
        # Doctor after qualify (group-only mode back on) must also pass:
        # ok true and no check or probe that is not ok (review of bn-7t0;
        # bn-2y72: the filter probe execs playpen as the subordinate ID).
        if [ ! -s "$u/doctor-after-qualify.out" ]; then
            bad+=("doctor-after-qualify.out absent or empty")
        else
            a=$(jq -r '[(.checks // [])[], (.probes // [])[] | select(.ok != true)
                | "\(.name): \(.detail | split(" | ") | map(select(test("os error|denied|refused"; "i"))) | last // .[0:120])"]
                | unique | join("; ")' "$u/doctor-after-qualify.out")
            echo "  doctor after qualify: ok=$(jq -r .ok "$u/doctor-after-qualify.out")${a:+, not ok: $a}"
            jq -e '.ok == true' "$u/doctor-after-qualify.out" >/dev/null && [ -z "$a" ] ||
                bad+=("doctor after qualify is not ok: ${a:-ok is not true}")
        fi
        v=$(m after-group)
        [ "$v" = absent ] || bad+=("the group playpen-users is not absent after the removal (${v:-not recorded})")
    fi
    # The removal.
    # README "Uninstall", its three stages as README.md has them.
    [[ $(m uninstall-blocks) =~ ^README\.md\ [0-9a-f]{64}: ]] || bad+=("the guest did not record README's Uninstall blocks")
    v=$(ex uninstall-stage1)
    [ "$v" = 0 ] || bad+=("stage 1 (the user's check and cleanup) exited ${v:-absent}, not 0")
    [ -s "$u/uninstall-stage1.out" ] && grep -qx 'playpen: stage 1 done' "$u/uninstall-stage1.out" ||
        bad+=("stage 1 did not say it was done")
    want=stage2.sh
    [ "$distro" != Ubuntu ] || want=stage2-ubuntu.sh
    [ "$(m uninstall-stage2-block)" = "$want" ] || bad+=("stage 2 ran $(m uninstall-stage2-block), not README's $want")
    v=$(m uninstall-stage2)
    [ "$v" = 0 ] || bad+=("stage 2 (root's chmod, check and removal) exited ${v:-absent}, not 0")
    v=$(ex uninstall-stage3)
    [ "$v" = 0 ] || bad+=("stage 3 (the user's removal of the cache) exited ${v:-absent}, not 0")
    [ "$(m after-binary)" = absent ] || bad+=("the binary is still there")
    [ "$(m after-command)" = none ] || bad+=("the user still finds a playpen command: $(m after-command)")
    [ "$(m after-profile-file)" = absent ] || bad+=("/etc/apparmor.d/playpen is still there")
    [ "$(m after-profiles-playpen)" = 0 ] || bad+=("a profile named playpen* is still loaded")
    [ -n "$(m profiles-other-before)" ] && [ "$(m profiles-other)" = same ] ||
        bad+=("the other loaded profiles changed: $(m profiles-other-before) before, $(m profiles-other-after) after")
    [ "$(m after-subordinate-files)" = 0 ] || bad+=("files of a subordinate ID are left")
    [ "$(m after-subordinate-processes)" = 0 ] || bad+=("processes of a subordinate ID are left")
    [ "$(m after-playpen-processes)" = 0 ] || bad+=("a playpen process is left")
    [ "$(m after-cache-playpen)" = absent ] || bad+=("~/.cache/playpen is still there")
    # What Uninstall leaves in /run/user/UID/playpen: the user's slots
    # directory with at least one lock file (the trial's runs took IDs),
    # and nothing else (review cr-3olfri th-3oqvij).
    a=$(m tester-uid)
    v=$(m after-slot-dir)
    [ "$v" = present ] || bad+=("/run/user/UID/playpen was not recorded present after the removal (${v:-no marker})")
    if [[ ! $a =~ ^[0-9]+$ ]]; then
        bad+=("the test user's UID was not recorded")
    elif [ ! -e "$r/after-slot-dir.txt" ]; then
        bad+=("after-slot-dir.txt absent")
    else
        # grep exits 1 when it finds nothing; that is a result here.
        b=$(grep -v -x -E "$a d slots|$a f slots/[0-9]+" "$r/after-slot-dir.txt" | head -5 | paste -sd';' - || true)
        [ -z "$b" ] || bad+=("/run/user/UID/playpen holds more than the user's lock files: $b")
        grep -q -x "$a d slots" "$r/after-slot-dir.txt" ||
            bad+=("/run/user/UID/playpen has no slots directory of the user's")
        n=$(grep -c -x -E "$a f slots/[0-9]+" "$r/after-slot-dir.txt" || true)
        [ "$n" -ge 1 ] || bad+=("/run/user/UID/playpen/slots holds no lock file of the user's")
        echo "  /run/user/UID/playpen after the removal: ${v:-no marker}, $(grep -c . "$r/after-slot-dir.txt" || true) entries, $n lock files"
    fi
    [ "$(m unrelated-files)" = same ] || bad+=("the unrelated files changed")
    for name in root user; do
        a=$(m "unrelated-$name-process")
        [[ $a =~ ^[0-9]+\ [0-9]+$ ]] && [ "$(m "unrelated-$name-process-after")" = "$a" ] ||
            bad+=("the unrelated $name process did not survive")
    done
    [ "$(m after-packages)" = 3 ] || bad+=("the shared packages are not all installed")
    [ -z "$(m after-tool-missing)" ] || bad+=("a shared tool is missing: $(m after-tool-missing)")
    # systemd removes /run/user/UID, with the ID locks, when the user's
    # manager stops (README "Uninstall").
    echo "  runtime directory: terminate-user exit $(m terminate-user), $(m after-terminate-runtime-dir) (lingering $(m linger-before-terminate)); with lingering off: $(m after-unlinger-runtime-dir || true)"
    [ "$(m after-runtime-dir)" = gone ] || bad+=("/run/user/UID is still there after the user's manager stopped ($(m after-runtime-dir))")
    if [ ${#bad[@]} -gt 0 ]; then
        printf '  FAILED: %s\n' "${bad[@]}"
        return 1
    fi
    echo "  complete"
}

# arch-launchbench (bn-njc9)
#                  boot the installed Arch system (arch-install) and run
#                  tests/launch_bench.rs as a user in playpen-users against
#                  /usr/local/bin/playpen installed group-only
#                  (root:playpen-users 0750, README "Install"), where each
#                  native launch copies playpen for its subordinate ID
#                  (bn-2y72): PLAYPEN, then guest/launchbench-plant.sh (0.12
#                  s before each native launch, then PLAYPEN, also
#                  group-only), then PLAYPEN again; then PLAYPEN installed
#                  0755 root:root, where no copy is made. LAUNCH_BENCH names
#                  the prebuilt test binary (cargo test --release --test
#                  launch_bench --no-run prints it) and PLAYPEN_REVISION the
#                  revision the bench prints. The host's load before and
#                  after goes to the results. The stage fails unless
#                  check-launchbench:arch-launchbench passes on them.
# check-launchbench:NAME
#                  check results/NAME (see check_launchbench_results)
LAUNCH_BENCH=${LAUNCH_BENCH:-}
OWN_COPY='is not executable by your subordinate ID'
LAUNCHBENCH_RUNS='candidate-1 plant candidate-2 control-0755'

stage_arch_launchbench() {
    [ -n "$LAUNCH_BENCH" ] && [ -x "$LAUNCH_BENCH" ] || {
        echo "set LAUNCH_BENCH to the launch_bench test binary (cargo test --release --test launch_bench --no-run)"
        return 1
    }
    local w=$DIR/work/arch-launchbench r=$DIR/results/arch-launchbench
    local d=$w/data
    [ -e "$d" ] && rm -r "${d:?}"
    mkdir -p "$d"
    install -m 0755 "$PLAYPEN" "$d/playpen"
    sha256sum "$PLAYPEN" | cut -d' ' -f1 >"$d/playpen.sha256"
    echo "${PLAYPEN_REVISION:-not given}" >"$d/REVISION"
    install -m 0755 "$LAUNCH_BENCH" "$d/launch_bench"
    install -m 0755 "$HERE/guest/launchbench-root.sh" "$d/trial-root.sh"
    install -m 0755 "$HERE/guest/launchbench-user.sh" "$HERE/guest/launchbench-plant.sh" "$d/"
    echo "arch: installed from $ISO and $(wc -l <"$DIR/work/urls.txt") signed packages; base disk $(sha256sum "$DIR/work/arch-target.qcow2" | cut -d' ' -f1)" >"$d/guest.txt"
    sha256sum "$d/playpen" "$d/launch_bench"
    mkdisk "$w/data.img" "$(($(du -sm "$d" | cut -f1) + 64))M" PPDATA "$d"
    mkdisk "$w/out.img" 256M PPOUT
    rm -f "$w/root.qcow2"
    qemu-img create -q -f qcow2 -b "$DIR/work/arch-target.qcow2" -F qcow2 "$w/root.qcow2"
    { date -u; uptime; } >"$w/host-load-before.txt"
    timeout 3600 "${QEMU[@]}" -serial "file:$w/serial.log" \
        -kernel "$DIR/results/arch-install/boot/vmlinuz" \
        -initrd "$DIR/results/arch-install/boot/initramfs.img" \
        -append "root=LABEL=pproot rw console=ttyS0 systemd.firstboot=off" \
        -drive "file=$w/root.qcow2,format=qcow2,if=virtio" \
        -drive "file=$w/data.img,format=raw,if=virtio,readonly=on" \
        -drive "file=$w/out.img,format=raw,if=virtio"
    { date -u; uptime; } >"$w/host-load-after.txt"
    collect arch-launchbench "$w/out.img" "$w/serial.log"
    cp "$w/host-load-before.txt" "$w/host-load-after.txt" "$r/"
    check_launchbench_results "$r"
}

# check_launchbench_results DIR: prints each run's numbers and fails (1),
# the measurement invalid, unless all of these hold:
# - setup ok, the guest script reached its end, each run's systemd-run
#   exited 0;
# - /usr/local/bin/playpen was 750 root:playpen-users in candidate-1,
#   plant and candidate-2 and 755 root:root in control-0755; the plant's
#   binary 750 root:playpen-users;
# - the timed binary (the bench's sha256 line) is the one given to the
#   guest in every run but the plant, and the plant's binary is too;
# - each bench either passed or failed only on the ceiling, and printed
#   its native p95 minus default p95; the plant failed the ceiling;
# - the own-copy start line (OWN_COPY): in candidate-1, plant and
#   candidate-2 in each of the 50 timed native and native
#   --without-limits launches and in the untimed one; in control-0755 in
#   none of them.
# A candidate past the ceiling is a finding, not an invalid run: it is
# printed as failed.
check_launchbench_results() {
    local r=$1 bad=() run d want mode code n c prof added verdict
    m() { grep "^$1=" "$r/result.txt" | tail -1 | cut -d= -f2- || true; }
    # COUNT FILE: the timed launches in FILE and how many printed OWN_COPY.
    count() {
        awk -v p="$OWN_COPY" '/^### timed launch [0-9]+$/ {n++; next}
            n && index($0, p) {seen[n] = 1}
            END {c = 0; for (i in seen) c++; print n + 0, c}' "$1"
    }
    echo "check $r:"
    sed 's/^/  /' "$r/guest.txt"
    sed 's/^/  host load: /' "$r/host-load-before.txt" "$r/host-load-after.txt" 2>&1
    [ "$(m launchbench-setup)" = ok ] || bad+=("setup is not ok: $(m launchbench-setup)")
    [ "$(m launchbench-end)" = ok ] || bad+=("the guest script did not reach its end")
    want=$(m playpen-sha256)
    [[ $want =~ ^[0-9a-f]{64}$ ]] || bad+=("the guest did not record playpen's SHA-256")
    [ "$(m plant-binary-mode)" = "750 root:playpen-users" ] || bad+=("the plant's binary was $(m plant-binary-mode), not 750 root:playpen-users")
    [ "$(m plant-binary)" = "$want" ] || bad+=("the plant's binary is not playpen")
    for run in $LAUNCHBENCH_RUNS; do
        d=$r/user/$run
        echo "  $run: /usr/local/bin/playpen $(m "mode-$run"), guest load before $(m "load-before-$run")"
        [ "$(m "systemd-run:$run")" = 0 ] || bad+=("$run: systemd-run exited $(m "systemd-run:$run")")
        mode="750 root:playpen-users"
        [ "$run" != control-0755 ] || mode="755 root:root"
        [ "$(m "mode-$run")" = "$mode" ] || bad+=("$run: the binary was $(m "mode-$run"), not $mode")
        if [ ! -s "$d/bench.out" ]; then
            bad+=("$run: bench.out absent or empty")
            continue
        fi
        grep -E '^(sha256|revision|kernel|load average|default |native |test result)' "$d/bench.out" | sed 's/^/    /'
        if [ "$run" != plant ]; then
            grep -qx "sha256:   $want" "$d/bench.out" || bad+=("$run: the timed binary is not playpen")
        fi
        code=$(awk '$1 == "bench" {print $2}' "$d/exit-codes.txt" | tail -1)
        added=$(sed -n 's/^native p95 - default p95: \([0-9.]*\) ms (ceiling 100.0 ms)$/\1/p' "$d/bench.out")
        [ -n "$added" ] || bad+=("$run: no native p95 minus default p95 line")
        if [ "$code" = 0 ] && grep -q '^test result: ok. 1 passed' "$d/bench.out"; then
            verdict=passed
        elif [ "$code" = 101 ] && grep -q 'past the §19.3 ceiling of 100.0 ms' "$d/bench.out"; then
            verdict=failed
        else
            verdict=invalid
            bad+=("$run: the bench exited ${code:-absent} and neither passed nor failed on the ceiling")
        fi
        echo "    => native p95 - default p95 ${added:-?} ms: $verdict"
        [ "$run" != plant ] || [ "$verdict" = failed ] || bad+=("the plant did not fail the ceiling ($verdict)")
        for prof in native native-without-limits default; do
            read -r n c < <(count "$d/$prof.stderr" 2>/dev/null || echo "0 0")
            echo "    $prof: $c of $n timed launches printed the own-copy line"
            [ "$prof" != default ] || continue
            [ "$n" = 50 ] || bad+=("$run: $prof.stderr holds $n timed launches, not 50")
            if [ "$run" = control-0755 ]; then
                [ "$c" = 0 ] || bad+=("$run: $c $prof launches printed the own-copy line")
            else
                [ "$c" = 50 ] || bad+=("$run: only $c of the $prof launches printed the own-copy line")
            fi
        done
        if [ "$run" = control-0755 ]; then
            ! grep -q "$OWN_COPY" "$d/single.err" || bad+=("$run: the untimed launch printed the own-copy line")
        else
            grep -q "$OWN_COPY" "$d/single.err" || bad+=("$run: the untimed launch did not print the own-copy line")
        fi
    done
    if [ ${#bad[@]} -gt 0 ]; then
        printf '  INVALID: %s\n' "${bad[@]}"
        return 1
    fi
    echo "  valid"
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
    lifecycle-inputs) stage_lifecycle_inputs ;;
    check-lifecycle:*) check_lifecycle_results "$DIR/results/${s#check-lifecycle:}" ;;
    arch-lifecycle) stage_arch_lifecycle ;;
    ubuntu2604hwe-lifecycle) stage_ubuntu_lifecycle 2604hwe ;;
    ubuntu2610-lifecycle) stage_ubuntu_lifecycle 2610 ;;
    arch-launchbench) stage_arch_launchbench ;;
    check-launchbench:*) check_launchbench_results "$DIR/results/${s#check-launchbench:}" ;;
    *)
        echo "unknown stage $s" >&2
        exit 2
        ;;
    esac
done
