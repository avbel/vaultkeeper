#!/usr/bin/env bash
# Builds target/kit/Vaultkeeper-kit-<version>.zip: the app bundle, the unpacked Chrome extension, an installer and a guide
# for installing on another Apple-silicon Mac. Pass --no-build to reuse target/bundle and browsers/release.
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION=$(scripts/version.sh)
CHROME_ZIP="browsers/release/vaultkeeper-chrome-$VERSION.zip"
FIREFOX_XPI="browsers/release/vaultkeeper-firefox-$VERSION.xpi"

if [ "${1:-}" != "--no-build" ]; then
  # The app contains the Safari extension, which needs the packages too.
  (cd browsers && pnpm install --frozen-lockfile && pnpm run package)
  scripts/bundle-macos.sh
fi
[ -d target/bundle/Vaultkeeper.app ] || { echo "missing target/bundle/Vaultkeeper.app" >&2; exit 1; }
[ -f "$CHROME_ZIP" ] || { echo "missing $CHROME_ZIP" >&2; exit 1; }

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
KIT="$STAGE/Vaultkeeper-kit"
mkdir -p "$KIT/chrome-extension"
ditto target/bundle/Vaultkeeper.app "$KIT/Vaultkeeper.app"
unzip -q "$CHROME_ZIP" -d "$KIT/chrome-extension"
# The signed add-on comes from `pnpm sign:firefox`, which needs AMO credentials, so it is optional here.
if [ -f "$FIREFOX_XPI" ]; then
  cp "$FIREFOX_XPI" "$KIT/vaultkeeper-firefox.xpi"
fi
cp packaging/kit/install.command packaging/kit/uninstall.command packaging/kit/INSTALL.md "$KIT/"
codesign --verify --strict "$KIT/Vaultkeeper.app"

mkdir -p target/kit
OUT="target/kit/Vaultkeeper-kit-$VERSION.zip"
rm -f "$OUT"
ditto -c -k --keepParent --norsrc --noextattr --noqtn "$KIT" "$OUT"
echo "built $OUT ($(du -h "$OUT" | cut -f1))"
