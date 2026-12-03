#!/bin/sh
# Local launcher only: never downloads an upstream release.
set -eu
cd "$(dirname "$0")"
if [ -x "./Antigravity Personal.app/Contents/MacOS/ag_unlocker" ]; then
    exec "./Antigravity Personal.app/Contents/MacOS/ag_unlocker" --tui "$@"
elif [ -x ./target/aarch64-apple-darwin/release/ag_unlocker ]; then
    exec ./target/aarch64-apple-darwin/release/ag_unlocker --tui "$@"
else
    echo 'Сначала выполните bash macos/build.command' >&2
    exit 1
fi
