#!/bin/bash
# Build on Apple Silicon; outputs a self-contained app and portable launchers.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "$(uname -s)" != Darwin ]; then
    echo 'Собирать эту версию нужно на macOS.' >&2
    exit 1
fi
if [ "$(uname -m)" != arm64 ]; then
    echo 'Нужен Mac с Apple Silicon. Если Терминал запущен через Rosetta, откройте обычный Терминал.' >&2
    exit 1
fi
export MACOSX_DEPLOYMENT_TARGET=13.0
export PATH="${HOME}/.cargo/bin:${PATH}"
if ! xcrun --find clang >/dev/null 2>&1; then
    echo 'Установите инструменты Apple: xcode-select --install' >&2
    exit 1
fi
if ! command -v cargo >/dev/null 2>&1; then
    echo 'Установите Rust с https://rustup.rs и повторите сборку.' >&2
    exit 1
fi
if command -v rustup >/dev/null 2>&1; then
    rustup target add aarch64-apple-darwin
fi
cargo build --locked --release --bin ag_unlocker --target aarch64-apple-darwin
bash macos/package.sh
