#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1 | sed 's/\.0$//')
BIN=target/aarch64-apple-darwin/release/ag_unlocker
if [ ! -f "$BIN" ]; then
    echo 'Сначала выполните bash macos/build.command' >&2
    exit 1
fi
# In the standard workspace layout source/ and run/ are siblings.
if [ "$(basename "$PWD")" = source ]; then
    OUT="$PWD/../run"
else
    OUT="$PWD/run"
fi
OUT="${AG_PERSONAL_OUT:-$OUT}"
BUNDLE="$OUT/Antigravity-Personal-${VERSION}-macos-arm64"
# Older builds out of the way, and none of them in Spotlight: every copy of the
# app it finds is registered with LaunchServices, and Launchpad then shows the
# icon of whichever one it picks - an old build's, after the icon changed.
mkdir -p "$OUT"
touch "$OUT/.metadata_never_index"
find "$OUT" -maxdepth 1 -name 'Antigravity-Personal-*-macos-arm64*' ! -name "Antigravity-Personal-${VERSION}-macos-arm64*" -exec rm -rf {} +
APP="$BUNDLE/Antigravity Personal.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ag_unlocker"
# The Lucide/Feather notice its ISC/MIT terms ask for is compiled into the
# binary and printed by `ag_unlocker --license`; no file beside it.
rm -f "$APP/Contents/Resources/THIRD-PARTY-NOTICES.txt" "$APP/Contents/Resources/PROVENANCE.md"
cp macos/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
# The adaptive icon (macOS 26+: light, dark, clear, tinted), compiled from
# macos/AppIcon.icon by tools/make_icons.sh. Older systems use the .icns.
cp macos/Assets.car "$APP/Contents/Resources/Assets.car"
# Only the app goes out; the terminal UI is the app's own `--tui`.
rm -f "$BUNDLE/PROVENANCE.md" "$BUNDLE/README.md" "$BUNDLE/THIRD-PARTY-NOTICES.txt" \
    "$BUNDLE/Запустить.command" "$BUNDLE/Терминал.command"
chmod +x "$APP/Contents/MacOS/ag_unlocker"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>ag_unlocker</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleIconName</key><string>AppIcon</string>
<key>CFBundleIdentifier</key><string>local.antigravity.personal</string>
<key>CFBundleName</key><string>Antigravity Personal</string>
<key>CFBundleDisplayName</key><string>Antigravity Personal</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>${VERSION}</string>
<key>CFBundleVersion</key><string>${VERSION}</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
/usr/bin/plutil -lint "$APP/Contents/Info.plist"
# The rule macOS keeps beside a permission it was given («Управление
# приложениями»). An ad-hoc signature's own one is the hash of this very build,
# so the window, the service's copy and every new version each looked like
# another program and took the tick off one another.
RULE='-r=designated => identifier "local.antigravity.personal"'
/usr/bin/codesign --force --sign - --identifier local.antigravity.personal "$RULE" "$APP/Contents/MacOS/ag_unlocker"
/usr/bin/codesign --force --sign - "$RULE" "$APP"
/usr/bin/codesign --verify --deep --strict --verbose "$APP"
# The .dmg holds the .app and an Applications symlink for drag-and-drop install.
DMG="$OUT/AntigravityPersonal.dmg"
DMG_STAGE=$(mktemp -d)
trap 'rm -rf "$DMG_STAGE"' EXIT
ditto "$APP" "$DMG_STAGE/Antigravity Personal.app"
ln -s /Applications "$DMG_STAGE/Applications"
rm -f "$OUT"/Antigravity-Personal-*.tar.gz "$OUT"/Antigravity-Personal-*.dmg "$DMG"
hdiutil create -volname "Antigravity Personal" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG" >/dev/null
rm -rf "$DMG_STAGE"
trap - EXIT
printf '\nГотово: %s\nОбраз: %s\n' "$APP" "$DMG"
