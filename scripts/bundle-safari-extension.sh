#!/usr/bin/env bash
# Puts the signed Safari extension into an app bundle that is not signed yet:
#   scripts/bundle-safari-extension.sh <App.app> <app bundle id> <App Group> <identity> <entitlements out>
#
# The app must then be signed with the entitlements written to <entitlements out>; its signature
# seals the extension. The App Group starts with the Team ID of a Developer ID <identity>: macOS
# then needs no provisioning profile. The daemon must be built with
# VAULTKEEPER_SAFARI_APP_GROUP=<App Group>. Safari hides the extension until the app is notarized.
set -euo pipefail

cd "$(dirname "$0")/.."
APP=$1
BUNDLE_ID=$2
APP_GROUP=$3
IDENTITY=$4
APP_ENTITLEMENTS=$5
SOURCES=packaging/macos/safari
APPEX="$APP/Contents/PlugIns/VaultkeeperSafari.appex"

fill() {
  sed -e "s/@VERSION@/$(scripts/version.sh)/g" -e "s/@BUNDLE_ID@/$BUNDLE_ID/g" \
    -e "s/@APP_GROUP@/$APP_GROUP/g" "$SOURCES/$1"
}

DIST=${VAULTKEEPER_SAFARI_DIST:-}
if [ -n "$DIST" ]; then
  [ -f "$DIST/manifest.json" ] || { echo "no Safari extension in $DIST" >&2; exit 1; }
elif [ ! -d browsers/node_modules ]; then
  echo "the Safari extension needs its packages: run \"pnpm install --frozen-lockfile\" in browsers/" >&2
  exit 1
else
  (cd browsers && node scripts/build.mjs safari)
  DIST=browsers/dist/safari
fi

rm -rf "$APPEX"
mkdir -p "$APPEX/Contents/MacOS"
cp -R "$DIST" "$APPEX/Contents/Resources"
fill Info.plist > "$APPEX/Contents/Info.plist"
# An app extension has no main(): the system enters it through NSExtensionMain.
xcrun swiftc -O -swift-version 5 -target arm64-apple-macos13.0 -application-extension \
  -module-name VaultkeeperSafari -Xlinker -e -Xlinker _NSExtensionMain \
  -framework AppKit -framework Foundation -framework SafariServices -framework Security \
  "$SOURCES"/*.swift -o "$APPEX/Contents/MacOS/VaultkeeperSafari"

ENTITLEMENTS=$(mktemp)
trap 'rm -f "$ENTITLEMENTS"' EXIT
fill extension.entitlements > "$ENTITLEMENTS"
fill app.entitlements > "$APP_ENTITLEMENTS"
codesign --force --options runtime --timestamp --entitlements "$ENTITLEMENTS" \
  --sign "$IDENTITY" "$APPEX"
