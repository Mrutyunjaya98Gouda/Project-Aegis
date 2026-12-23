#!/usr/bin/env bash
# Builds the virtual machine that the device tests run in: a plain Ubuntu with
# systemd, udev and the distribution's own kernel. Needs root (mmdebstrap), no KVM.
#
# Usage: sudo tests/vm/build-image.sh [OUTPUT_DIR]      SUITE=noble by default
set -euo pipefail

SUITE="${SUITE:-noble}"
OUT="${1:-$(dirname "$0")/../../target/vm/$SUITE}"
mkdir -p "$OUT"
OUT="$(realpath "$OUT")"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

PACKAGES=(
    systemd systemd-sysv udev dbus kmod util-linux fdisk e2fsprogs mount
    linux-image-virtual      # an ordinary kernel, not one configured for the tests
    initramfs-tools          # 22.04 has the driver of the virtual disk as a module
    qemu-guest-agent         # how the tests run commands in the machine
    udisks2                  # the service behind desktop automounting
    python3-minimal libpython3-stdlib
)

mmdebstrap --mode=root --variant=minbase \
    --components=main,universe \
    --include="$(IFS=,; echo "${PACKAGES[*]}")" \
    --aptopt='APT::Install-Recommends "false"' \
    "$SUITE" "$ROOT" \
    "deb https://archive.ubuntu.com/ubuntu $SUITE main universe" \
    "deb https://archive.ubuntu.com/ubuntu $SUITE-updates main universe" \
    "deb https://security.ubuntu.com/ubuntu $SUITE-security main universe"

echo aegis-test > "$ROOT/etc/hostname"
echo '/dev/vda / ext4 defaults 0 1' > "$ROOT/etc/fstab"
# Ordinary accounts, for the tests of who may do what.
chroot "$ROOT" useradd --create-home member
chroot "$ROOT" useradd --create-home stranger
# Nothing here should wait for a network or for a person.
chroot "$ROOT" systemctl mask systemd-networkd-wait-online.service \
    apt-daily.timer apt-daily-upgrade.timer e2scrub_reap.service getty@tty1.service

KERNEL="$(find "$ROOT/boot" -name 'vmlinuz-*' | sort -V | tail -1)"
install -m 0644 "$KERNEL" "$OUT/vmlinuz"
install -m 0644 "${KERNEL/vmlinuz-/initrd.img-}" "$OUT/initrd"
basename "$KERNEL" | sed 's/^vmlinuz-//' > "$OUT/kernel-version"

rm -f "$OUT/root.img" "$OUT/root.qcow2"
mke2fs -q -t ext4 -d "$ROOT" "$OUT/root.img" 3G
qemu-img convert -O qcow2 "$OUT/root.img" "$OUT/root.qcow2"
rm -f "$OUT/root.img"
echo "Built $OUT with kernel $(cat "$OUT/kernel-version")"
