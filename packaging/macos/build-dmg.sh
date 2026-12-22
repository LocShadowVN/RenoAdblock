#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
BINARY="${2:-target/release/renoadblock}"
ARCH="$(uname -m)"
APP_NAME="RenoAdblock"
STAGE="target/macos-stage"
APP_BUNDLE="${STAGE}/${APP_NAME}.app"
OUT_DIR="dist"

if [ ! -f "$BINARY" ]; then
  echo "Error: binary not found at $BINARY" >&2
  exit 1
fi

rm -rf "$STAGE"
mkdir -p \
  "$APP_BUNDLE/Contents/MacOS" \
  "$APP_BUNDLE/Contents/Resources" \
  "$OUT_DIR"

cp "$BINARY" "$APP_BUNDLE/Contents/MacOS/renoadblock"
chmod +x "$APP_BUNDLE/Contents/MacOS/renoadblock"

# Build macOS AppIcon.icns from high-res PNG when sips & iconutil are available
if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1 && [ -f assets/renoadblock-512.png ]; then
  ICONSET="${STAGE}/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" assets/renoadblock-512.png --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    if [ "$sz2" -le 512 ]; then
      sips -z "$sz2" "$sz2" assets/renoadblock-512.png --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    fi
  done
  iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns" || true
  rm -rf "$ICONSET"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>RenoAdblock</string>
  <key>CFBundleDisplayName</key>
  <string>RenoAdblock</string>
  <key>CFBundleIdentifier</key>
  <string>dev.renoadblock.app</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>renoadblock</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Ad-hoc codesign so macOS Gatekeeper / Keychain handle the bundle cleanly
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_BUNDLE" || true
fi

DMG_STAGE="${STAGE}/dmg-root"
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_OUT="${OUT_DIR}/RenoAdblock-${VERSION}-macOS-${ARCH}.dmg"
rm -f "$DMG_OUT"
hdiutil create \
  -volname "RenoAdblock ${VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov -format UDZO \
  "$DMG_OUT"

echo "Built macOS DMG installer: $DMG_OUT"
