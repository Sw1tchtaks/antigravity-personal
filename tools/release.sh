#!/bin/bash
# Выпускает релиз с этого Mac: тесты, сборка macOS и Windows, тег, релиз на GitHub.
#   bash tools/release.sh "- Что изменилось" ["- Ещё строка" ...]
# Версия — из Cargo.toml; каждая строка аргументов — строка заметок к релизу.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=Sw1tchtaks/antigravity-personal
VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
TAG="v$VERSION"
[ $# -gt 0 ] || { echo 'Нужны заметки: bash tools/release.sh "- Что изменилось"' >&2; exit 1; }
NOTES=$(printf '%s\n' "$@")
[ -z "$(git status --porcelain)" ] || { echo 'Есть незакоммиченные изменения' >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null && { echo "Тег $TAG уже есть" >&2; exit 1; }
[ "$(gh repo view "$REPO" --json visibility -q .visibility)" = PUBLIC ] || { echo 'Репозиторий не публичный' >&2; exit 1; }

export PATH="${HOME}/.cargo/bin:${PATH}"
echo "== тесты"
cargo test --locked --release -q 2>&1 | grep -E 'test result|FAILED|error' || true
cargo test --locked --release -q >/dev/null 2>&1 || { echo 'Тесты не прошли' >&2; exit 1; }

echo "== macOS"
bash macos/build.command >/dev/null
MAC="run/Antigravity-Personal-$VERSION-macos-arm64.tar.gz"
[ -f "$MAC" ] || { echo "нет $MAC" >&2; exit 1; }

echo "== Windows"
rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
cargo build --locked --release --target x86_64-pc-windows-gnu -q
OUT=run/windows-$VERSION
rm -rf "$OUT" && mkdir -p "$OUT"
# Without this section the exe has no icon, name or version in Windows.
x86_64-w64-mingw32-objdump -h target/x86_64-pc-windows-gnu/release/ag_unlocker.exe | grep -q '\.rsrc' \
    || { echo "В exe нет ресурсов (иконка, версия)" >&2; exit 1; }
cp target/x86_64-pc-windows-gnu/release/ag_unlocker.exe "$OUT/AntigravityPersonal.exe"

echo "== $TAG"
git push -q origin HEAD:main
git tag -a "$TAG" -m "$NOTES"
git push -q origin "$TAG"
gh release create "$TAG" "$MAC" "$OUT/AntigravityPersonal.exe" \
    --repo "$REPO" --title "Antigravity Personal $VERSION" --notes "$NOTES" --latest
echo "Готово: https://github.com/$REPO/releases/tag/$TAG"
