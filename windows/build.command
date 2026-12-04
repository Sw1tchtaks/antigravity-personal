#!/bin/bash
# Builds the Windows x64 version on a Mac (or Linux) by cross-compiling with
# mingw-w64. The result is a single AG_<version>.exe next to the macOS build.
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
mkdir -p "$OUT"
# AG_<version>.exe: the name a newer copy recognises as an older window to
# close (instances.rs). One file, nothing beside it: the exe is the release.
cp "$BIN" "$OUT/AG_${VERSION}.exe"
printf '\nГотово: %s\n' "$OUT/AG_${VERSION}.exe"
