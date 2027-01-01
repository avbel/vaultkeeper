#!/usr/bin/env bash
# Builds and starts the Safari extension prototype next to an installed Vaultkeeper:
#   scripts/safari-prototype.sh build | run | stop
#
# It has its own bundle id, App Group, data dir and keychain prefix (a `vw-it` build), so the real
# app and vault are never touched. Release builds use scripts/bundle-macos.sh and have no Safari
# extension.
set -euo pipefail

cd "$(dirname "$0")/.."
TEAM=CDKE67FT62
BUNDLE_ID=org.vaultkeeper.desktop.safariproto
APP_GROUP=$TEAM.org.vaultkeeper.proto
TARGET=aarch64-apple-darwin
NAME="Vaultkeeper Safari Prototype"
APP="$PWD/target/safari-prototype/$NAME.app"
APPEX="$APP/Contents/PlugIns/VaultkeeperSafari.appex"
DATA_DIR="$HOME/Library/Application Support/vaultkeeper-safari-prototype"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
SOURCES=packaging/macos/safari

fill() {
  sed -e "s/@VERSION@/$(scripts/version.sh)/g" -e "s/@BUNDLE_ID@/$BUNDLE_ID/g" \
    -e "s/@APP_GROUP@/$APP_GROUP/g" "$1"
}

sign() {
  codesign --force --options runtime --timestamp --entitlements "$1" \
    --sign "Developer ID Application" "$2"
}

build() {
  (cd browsers && node scripts/build.mjs safari)
  VAULTKEEPER_SAFARI_APP_GROUP=$APP_GROUP cargo build --release --locked --target $TARGET \
    -p vaultkeeper --bin vaultkeeper --features vw-it

  rm -rf "$APP"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APPEX/Contents/MacOS"
  cp "${CARGO_TARGET_DIR:-target}/$TARGET/release/vaultkeeper" "$APP/Contents/MacOS/vaultkeeper"
  sed "s/@VERSION@/$(scripts/version.sh)/g" packaging/macos/Info.plist > "$APP/Contents/Info.plist"
  plutil -replace CFBundleIdentifier -string "$BUNDLE_ID" "$APP/Contents/Info.plist"
  plutil -replace CFBundleName -string "$NAME" "$APP/Contents/Info.plist"
  plutil -replace CFBundleDisplayName -string "$NAME" "$APP/Contents/Info.plist"

  cp -R browsers/dist/safari "$APPEX/Contents/Resources"
  fill $SOURCES/Info.plist > "$APPEX/Contents/Info.plist"
  # An app extension has no main(): the system enters it through NSExtensionMain.
  xcrun swiftc -O -swift-version 5 -target arm64-apple-macos13.0 -application-extension \
    -module-name VaultkeeperSafari -Xlinker -e -Xlinker _NSExtensionMain \
    -framework Foundation -framework SafariServices \
    $SOURCES/*.swift -o "$APPEX/Contents/MacOS/VaultkeeperSafari"

  local entitlements
  entitlements=$(mktemp -d)
  fill $SOURCES/app.entitlements > "$entitlements/app"
  fill $SOURCES/extension.entitlements > "$entitlements/extension"
  # Inside out: the app's signature seals the extension's.
  sign "$entitlements/extension" "$APPEX"
  sign "$entitlements/app" "$APP"
  codesign --verify --strict --deep "$APP"
  echo "built $APP"
}

run() {
  mkdir -p -m 700 "$DATA_DIR"
  if [ ! -e "$DATA_DIR/settings.json" ]; then
    # No updates, and a shortcut nobody uses: an empty one means the default, which belongs to the
    # installed app.
    cat > "$DATA_DIR/settings.json" <<'JSON'
{
  "browser_integration": true,
  "browser_safari": true,
  "auto_update": false,
  "hotkey": "Ctrl+Alt+Shift+Cmd+Y",
  "generator_hotkey": "",
  "new_send_hotkey": ""
}
JSON
  fi
  "$LSREGISTER" -f "$APP"
  open -n "$APP" --env "VAULTKEEPER_TEST_DATA_DIR=$DATA_DIR" \
    --env "VAULTKEEPER_TEST_KEYCHAIN_PREFIX=safari-prototype"
  echo "log: $DATA_DIR/logs; extension: log stream --predicate 'subsystem == \"org.vaultkeeper.safari\"'"
}

# By full path, so the installed app is never matched.
stop() {
  pkill -f "^$APP/Contents/MacOS/vaultkeeper" || echo "not running"
}

case "${1:-}" in
  build | run | stop) "$1" ;;
  *)
    echo "usage: $0 build | run | stop" >&2
    exit 2
    ;;
esac
