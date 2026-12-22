#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
BINARY="${2:-target/release/renoadblock}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_NAME="renoadblock"
STAGE="target/deb-stage/${PKG_NAME}_${VERSION}_${ARCH}"
OUT_DIR="dist"

if [ ! -f "$BINARY" ]; then
  echo "Error: binary not found at $BINARY. Build with 'cargo build --release -p reno-app' first." >&2
  exit 1
fi

rm -rf "$STAGE"
mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/scalable/apps" \
  "$STAGE/usr/share/icons/hicolor/256x256/apps" \
  "$STAGE/usr/share/doc/${PKG_NAME}" \
  "$OUT_DIR"

install -m 0755 "$BINARY" "$STAGE/usr/bin/renoadblock"
if command -v strip >/dev/null 2>&1; then
  strip "$STAGE/usr/bin/renoadblock" || true
fi

install -m 0644 assets/renoadblock.svg "$STAGE/usr/share/icons/hicolor/scalable/apps/renoadblock.svg"
if [ -f assets/renoadblock-256.png ]; then
  install -m 0644 assets/renoadblock-256.png "$STAGE/usr/share/icons/hicolor/256x256/apps/renoadblock.png"
fi
install -m 0644 LICENSE "$STAGE/usr/share/doc/${PKG_NAME}/copyright"

cat > "$STAGE/usr/share/applications/renoadblock.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=RenoAdblock
GenericName=Ad & Privacy Shield
Comment=System-wide local ad-blocker and privacy shield (EasyList, EasyPrivacy, AdGuard, DoH)
Exec=/usr/bin/renoadblock
Icon=renoadblock
Terminal=false
Categories=Network;Security;Utility;
Keywords=adblock;privacy;proxy;dns;easylist;easyprivacy;adguard;
StartupWMClass=renoadblock
EOF

INSTALLED_KB="$(du -sk "$STAGE/usr" | awk '{print $1}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: RenoAdblock Contributors <noreply@github.com>
Homepage: https://github.com/LocShadowVN/RenoAdblock
Depends: libc6, libfontconfig1, libxkbcommon0
Recommends: libnss3-tools
Description: Local cross-platform ad-blocker and privacy shield in Rust
 RenoAdblock blocks ads, trackers, telemetry, CNAME cloaking, and tracking URL
 parameters locally on your machine using EasyList, EasyPrivacy, and AdGuard
 filter lists with HTTP/1.1 + HTTP/2 MITM filtering, Stealth Mode, Brotli/Zstd
 cosmetic injection, and encrypted DoH DNS sinkholing.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
exit 0
EOF

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/postrm"

DEB_OUT="${OUT_DIR}/${PKG_NAME}_${VERSION}_${ARCH}.deb"
if command -v fakeroot >/dev/null 2>&1; then
  fakeroot dpkg-deb --build --root-owner-group "$STAGE" "$DEB_OUT"
else
  dpkg-deb --build --root-owner-group "$STAGE" "$DEB_OUT"
fi

echo "Built Debian package: $DEB_OUT"
