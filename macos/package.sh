#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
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
APP="$BUNDLE/Antigravity Personal.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ag_unlocker"
# The Lucide/Feather icon font is compiled into the binary (gui/theme.rs), and
# its ISC/MIT terms require the notice to travel with every copy.
cp assets/lucide-LICENSE.txt "$APP/Contents/Resources/THIRD-PARTY-NOTICES.txt"
cp macos/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
# The adaptive icon (macOS 26+: light, dark, clear, tinted), compiled from
# macos/AppIcon.icon by tools/make_icons.sh. Older systems use the .icns.
cp macos/Assets.car "$APP/Contents/Resources/Assets.car"
cp PROVENANCE.md "$APP/Contents/Resources/PROVENANCE.md"
# Only the app goes out: the notices and PROVENANCE travel inside it, and
# the terminal UI is the app's own `--tui`.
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
/usr/bin/codesign --force --sign - "$APP/Contents/MacOS/ag_unlocker"
/usr/bin/codesign --force --sign - "$APP"
/usr/bin/codesign --verify --deep --strict --verbose "$APP"
# The archive holds the .app alone; the updater looks for it at any depth.
tar -C "$BUNDLE" -czf "$BUNDLE.tar.gz" "Antigravity Personal.app"
printf '\nГотово: %s\nАрхив: %s.tar.gz\n' "$APP" "$BUNDLE"
