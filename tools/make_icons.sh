#!/bin/bash
# Rebuilds every icon from assets/icon-master.png. Run on a Mac with Xcode 26+
# (actool compiles the adaptive Icon Composer document). The outputs are
# committed, so building the app itself needs neither Xcode nor Python.
#
#   python3 -m pip install pillow numpy
#   bash tools/make_icons.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
"$PY" tools/make_icons.py

DEV=$(xcode-select -p)
case "$DEV" in */CommandLineTools) DEV=/Applications/Xcode.app/Contents/Developer ;; esac
ACTOOL="$DEV/usr/bin/actool"
[ -x "$ACTOOL" ] || { echo "Нет actool: нужен Xcode 26+" >&2; exit 1; }

OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
"$ACTOOL" macos/AppIcon.icon \
    --compile "$OUT" \
    --app-icon AppIcon \
    --platform macosx \
    --minimum-deployment-target 13.0 \
    --output-partial-info-plist "$OUT/partial.plist" \
    --output-format human-readable-text --notices --warnings --errors
cp "$OUT/Assets.car" macos/Assets.car
cp "$OUT/AppIcon.icns" macos/AppIcon.icns
echo "Иконки обновлены."
