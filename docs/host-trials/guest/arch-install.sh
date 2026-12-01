#!/bin/bash
# Runs as root in the official Arch install medium (cloud-init runcmd).
# Installs Arch onto the blank disk with serial "pptarget" from the local,
# signed package repository on /data/repo, adds the boot unit that runs the
# trial, and copies the kernel and an initramfs to /out/boot for the host.
set -eux
exec > >(tee -a /out/install.log /dev/ttyS0) 2>&1

uname -a
# The medium's pacman-init.service waits for time-sync.target, which never
# comes without a network; initialize the keyring the same way here.
systemctl start etc-pacman.d-gnupg.mount || true
pacman-key --init
pacman-key --populate archlinux
dev=/dev/disk/by-id/virtio-pptarget
mkfs.ext4 -q -L pproot "$dev"
mount "$dev" /mnt

# Packages come only from /data/repo and must carry a valid signature from
# the install medium's Arch keyring.
cat >/tmp/pacman-trial.conf <<'EOF'
[options]
Architecture = x86_64
SigLevel = Required DatabaseOptional
LocalFileSigLevel = Required
[trial]
Server = file:///data/repo
EOF
pacstrap -C /tmp/pacman-trial.conf -M /mnt base linux mkinitcpio nftables passt

echo 'LABEL=pproot / ext4 rw,relatime 0 1' >/mnt/etc/fstab
echo trial-arch >/mnt/etc/hostname
systemd-firstboot --root=/mnt --locale=C.UTF-8 --timezone=UTC --root-password-hashed='!' --setup-machine-id --force

cat >/mnt/usr/local/sbin/pp-trial <<'EOF'
#!/bin/bash
mkdir -p /data /out
mount -o ro LABEL=PPDATA /data
mount LABEL=PPOUT /out
bash /data/trial-root.sh arch
sync
umount /out
systemctl poweroff --no-block
EOF
chmod 0755 /mnt/usr/local/sbin/pp-trial
cat >/mnt/etc/systemd/system/pp-trial.service <<'EOF'
[Unit]
Description=playpen host trial (bn-j64)
After=systemd-logind.service systemd-user-sessions.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/pp-trial
TimeoutStartSec=infinity
[Install]
WantedBy=multi-user.target
EOF
arch-chroot /mnt systemctl enable pp-trial.service

kver=$(ls /mnt/usr/lib/modules)
arch-chroot /mnt mkinitcpio -k "$kver" -S autodetect -g /boot/pp-initramfs.img
mkdir -p /out/boot
cp /mnt/boot/vmlinuz-linux /out/boot/vmlinuz
cp /mnt/boot/pp-initramfs.img /out/boot/initramfs.img
arch-chroot /mnt pacman -Q >/out/target-packages.txt
getcap /mnt/usr/bin/newuidmap /mnt/usr/bin/newgidmap
umount /mnt
sync
echo "install done, kernel $kver"
