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
# pacman (for -Sp and repo-add) and KVM; no root.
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
    *)
        echo "unknown stage $s" >&2
        exit 2
        ;;
    esac
done
