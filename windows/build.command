#!/bin/bash
# Builds the Windows x64 version on a Mac (or Linux) by cross-compiling with
# mingw-w64, and packs it into a folder and a .zip next to the macOS build.
#
# One-time setup on the Mac:
#   brew install mingw-w64
#   rustup target add x86_64-pc-windows-gnu
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET=x86_64-pc-windows-gnu
LINKER=x86_64-w64-mingw32-gcc
if ! command -v "$LINKER" >/dev/null; then
    echo 'Нет mingw-w64. Установите: brew install mingw-w64' >&2
    exit 1
fi
if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "Нет цели Rust $TARGET. Установите: rustup target add $TARGET" >&2
    exit 1
fi

export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$LINKER"
cargo build --locked --release --target "$TARGET"

VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
BIN="target/$TARGET/release/ag_unlocker.exe"
if [ "$(basename "$PWD")" = source ]; then
    OUT="$PWD/../run"
else
    OUT="$PWD/run"
fi
OUT="${AG_PERSONAL_OUT:-$OUT}"
NAME="Antigravity-Personal-${VERSION}-windows-x64"
BUNDLE="$OUT/$NAME"
rm -rf "$BUNDLE" "$BUNDLE.zip"
mkdir -p "$BUNDLE"
# AG_<version>.exe: the name a newer copy recognises as an older window to
# close (instances.rs).
cp "$BIN" "$BUNDLE/AG_${VERSION}.exe"
cp windows/README.md "$BUNDLE/README.md"
cp PROVENANCE.md "$BUNDLE/"
# The Lucide/Feather icon font is compiled in; its ISC/MIT notice travels along.
cp assets/lucide-LICENSE.txt "$BUNDLE/THIRD-PARTY-NOTICES.txt"
(cd "$OUT" && /usr/bin/zip -qr "$NAME.zip" "$NAME")
printf '\nГотово: %s\nАрхив: %s.zip\n' "$BUNDLE/AG_${VERSION}.exe" "$BUNDLE"
