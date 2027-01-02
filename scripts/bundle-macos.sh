#!/usr/bin/env bash
# Builds target/bundle/Vaultkeeper.app for Apple silicon.
#
# Signing: uses the identity named by VAULTKEEPER_SIGN_IDENTITY; unset, the first "Developer ID
# Application" identity in the keychain, then "vaultkeeper local" (scripts/make-signing-cert.sh),
# then an ad-hoc signature. Only Developer ID keeps keychain items readable across updates without
# a password prompt: the login keychain ties an item to the creator's Team ID, and code with no
# Team ID (self-signed or ad hoc) to its cdhash, which every build changes. A Developer ID
# signature carries a secure timestamp, which notarization requires.
#
# A Developer ID build contains the Safari extension (scripts/bundle-safari-extension.sh), which
# needs pnpm's packages in browsers/, or its built scripts in VAULTKEEPER_SAFARI_DIST;
# VAULTKEEPER_SAFARI=0 leaves it out. Other signatures have no
# Team ID to share an App Group under, so they never contain it.
#
# Both signatures use the hardened runtime (`--options runtime`), with no entitlement but the App
# Group shared with that extension: dyld then
# ignores DYLD_* variables and library validation refuses dylibs signed by anyone else, so another
# process of this user cannot run the bundled binary with injected code. That matters because the
# daemon admits a UI process by its code signature (cdhash), see crates/ipc/src/peer.rs.
set -euo pipefail

cd "$(dirname "$0")/.."
TARGET=aarch64-apple-darwin
IDENTITIES=$(security find-identity -v -p codesigning)
DEVELOPER_ID=$(sed -n 's/^ *[0-9]*) [0-9A-F]* "\(Developer ID Application: .*\)"$/\1/p' <<<"$IDENTITIES" | head -n 1)
IDENTITY="${VAULTKEEPER_SIGN_IDENTITY:-${DEVELOPER_ID:-vaultkeeper local}}"
OUT=target/bundle
APP="$OUT/Vaultkeeper.app"
VERSION=$(scripts/version.sh)

APP_GROUP=""
if [[ "$IDENTITY" == "Developer ID Application: "* && "${VAULTKEEPER_SAFARI:-1}" != 0 ]] \
  && grep -qF "\"$IDENTITY\"" <<<"$IDENTITIES"; then
  TEAM=$(sed -n 's/^.*(\([0-9A-Z]\{10\}\))$/\1/p' <<<"$IDENTITY")
  APP_GROUP="$TEAM.org.vaultkeeper"
  # Before the long build, which would be wasted without them.
  if [ -z "$TEAM" ] || { [ -z "${VAULTKEEPER_SAFARI_DIST:-}" ] && [ ! -d browsers/node_modules ]; }; then
    echo "the Safari extension needs a Team ID in \"$IDENTITY\" and \"pnpm install\" in browsers/ (VAULTKEEPER_SAFARI=0 leaves it out)" >&2
    exit 1
  fi
fi
export VAULTKEEPER_SAFARI_APP_GROUP="$APP_GROUP"

rustup target add "$TARGET" >/dev/null
cargo build --release --locked --target "$TARGET" -p vaultkeeper

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "${CARGO_TARGET_DIR:-target}/$TARGET/release/vaultkeeper" "$APP/Contents/MacOS/vaultkeeper"
sed "s/@VERSION@/$VERSION/g" packaging/macos/Info.plist > "$APP/Contents/Info.plist"

if command -v rsvg-convert >/dev/null && command -v iconutil >/dev/null; then
  ICONSET=$(mktemp -d)/AppIcon.iconset
  mkdir -p "$ICONSET"
  for size in 16 32 128 256 512; do
    rsvg-convert -w "$size" -h "$size" packaging/macos/icon.svg -o "$ICONSET/icon_${size}x${size}.png"
    rsvg-convert -w $((size * 2)) -h $((size * 2)) packaging/macos/icon.svg -o "$ICONSET/icon_${size}x${size}@2x.png"
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
else
  echo "rsvg-convert not found: bundle has no app icon (brew install librsvg)" >&2
fi

if grep -qF "\"$IDENTITY\"" <<<"$IDENTITIES"; then
  TIMESTAMP=()
  if [[ "$IDENTITY" == "Developer ID Application: "* ]]; then
    TIMESTAMP=(--timestamp)
  fi
  ENTITLEMENTS=()
  if [ -n "$APP_GROUP" ]; then
    ENTITLEMENTS=(--entitlements "$(mktemp)")
    scripts/bundle-safari-extension.sh "$APP" org.vaultkeeper.desktop "$APP_GROUP" "$IDENTITY" "${ENTITLEMENTS[1]}"
  fi
  codesign --force --options runtime ${TIMESTAMP[@]+"${TIMESTAMP[@]}"} ${ENTITLEMENTS[@]+"${ENTITLEMENTS[@]}"} --sign "$IDENTITY" --identifier org.vaultkeeper.desktop "$APP"
  echo "signed with \"$IDENTITY\""
else
  codesign --force --options runtime --sign - --identifier org.vaultkeeper.desktop "$APP"
  echo "ad-hoc signed (run scripts/make-signing-cert.sh once for a stable identity)"
fi
codesign --verify --strict --deep "$APP"
SIGNATURE=$(codesign --display --verbose "$APP" 2>&1)
if [[ "$SIGNATURE" != *"flags="*"runtime"* ]]; then
  echo "the bundle is not signed with the hardened runtime" >&2
  exit 1
fi
echo "built $APP ($VERSION, $(lipo -archs "$APP/Contents/MacOS/vaultkeeper"))"
