#!/usr/bin/env bash
# Builds the Debian package of the desktop app: target/debian/aegis-desktop_*.deb
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
ARCH="$(dpkg --print-architecture)"
OUT=target/debian-desktop
ROOT="$OUT/root"

(cd aegis-ui && npm ci --ignore-scripts --no-fund --no-audit && npm run build)
cargo build --release --locked -p aegis-ui --features bundled

rm -rf "$ROOT"
install -D -m 0755 target/release/aegis-ui "$ROOT/usr/bin/aegis-ui"
install -D -m 0644 packaging/aegis-desktop.desktop "$ROOT/usr/share/applications/aegis-desktop.desktop"
install -D -m 0644 aegis-ui/src-tauri/icons/128x128.png \
    "$ROOT/usr/share/icons/hicolor/128x128/apps/aegis.png"
install -D -m 0644 LICENSE "$ROOT/usr/share/doc/aegis-desktop/copyright"

mkdir -p target/debian "$OUT/debian"
printf 'Source: aegis\n\nPackage: aegis-desktop\nArchitecture: any\n' > "$OUT/debian/control"
LIBRARIES="$(cd "$OUT" && dpkg-shlibdeps -O root/usr/bin/* 2> /dev/null |
    sed -n 's/^shlibs:Depends=//p')"

install -d -m 0755 "$ROOT/DEBIAN"
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: aegis-desktop
Version: $VERSION
Architecture: $ARCH
Maintainer: Mrutyunjaya Gouda <Mrutyunjaya98Gouda@users.noreply.github.com>
Installed-Size: $(du -sk "$ROOT/usr" | cut -f1)
Depends: aegis (= $VERSION), $LIBRARIES
Section: admin
Priority: optional
Homepage: https://github.com/Mrutyunjaya98Gouda/Project-Aegis
Description: desktop app to approve and block USB devices
 Shows the USB devices that Aegis keeps off, what they can do and the result of
 the scan. It works for people in the group aegis.
CONTROL

dpkg-deb --root-owner-group --build "$ROOT" "target/debian/aegis-desktop_${VERSION}_$ARCH.deb"
