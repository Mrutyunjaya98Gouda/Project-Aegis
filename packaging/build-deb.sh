#!/usr/bin/env bash
# Builds the Debian package of the daemon and the command line: target/debian/*.deb
#
# Usage: packaging/build-deb.sh [VERSION]      The version is only changed for tests.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)}"
ARCH="$(dpkg --print-architecture)"
OUT=target/debian
ROOT="$OUT/root"
BIN="${AEGIS_BIN:-target/release}"

if [ -z "${AEGIS_BIN:-}" ]; then
    cargo build --release --locked -p aegis-daemon
fi

rm -rf "$ROOT"
install -D -m 0755 "$BIN/aegis-daemon" "$ROOT/usr/lib/aegis/aegis-daemon"
install -D -m 0755 "$BIN/aegis-udev" "$ROOT/usr/lib/aegis/aegis-udev"
install -D -m 0755 "$BIN/aegisctl" "$ROOT/usr/bin/aegisctl"
install -D -m 0644 packaging/aegis.toml "$ROOT/etc/aegis/aegis.toml"
install -d -m 0755 "$ROOT/etc/aegis/rules.d"
install -D -m 0644 -t "$ROOT/usr/share/aegis/rules" rules/*.yar
install -D -m 0644 packaging/71-aegis.rules "$ROOT/usr/lib/udev/rules.d/71-aegis.rules"
install -D -m 0644 packaging/aegis.service "$ROOT/usr/lib/systemd/system/aegis.service"
install -D -m 0644 packaging/aegis.sysusers "$ROOT/usr/lib/sysusers.d/aegis.conf"
install -D -m 0644 LICENSE "$ROOT/usr/share/doc/aegis/copyright"

# The versions of the C library that the programs need, found by the tools of Debian.
mkdir -p "$OUT/debian"
printf 'Source: aegis\n\nPackage: aegis\nArchitecture: any\n' > "$OUT/debian/control"
LIBRARIES="$(cd "$OUT" && dpkg-shlibdeps -O root/usr/lib/aegis/* root/usr/bin/* 2> /dev/null |
    sed -n 's/^shlibs:Depends=//p')"

install -d -m 0755 "$ROOT/DEBIAN"
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: aegis
Version: $VERSION
Architecture: $ARCH
Maintainer: Mrutyunjaya Gouda <Mrutyunjaya98Gouda@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT/usr" | cut -f1)
Depends: $LIBRARIES, systemd (>= 249), udev, kmod
Conflicts: usbguard
Section: admin
Priority: optional
Homepage: https://github.com/Mrutyunjaya98Gouda/Project-Aegis
Description: keeps new USB devices off until they are checked and approved
 Every new USB device stays switched off. Disks are scanned with YARA rules while
 they are write-protected. A person then decides about each device.
 .
 Devices that are connected during the installation stay on.
CONTROL
echo /etc/aegis/aegis.toml > "$ROOT/DEBIAN/conffiles"
install -m 0755 -t "$ROOT/DEBIAN" packaging/debian/{postinst,prerm,postrm}

dpkg-deb --root-owner-group --build "$ROOT" "$OUT/aegis_${VERSION}_$ARCH.deb"
