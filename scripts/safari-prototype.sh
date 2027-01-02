#!/usr/bin/env bash
# Builds and starts the Safari extension prototype next to an installed Vaultkeeper:
#   scripts/safari-prototype.sh build | run | stop
#
# It has its own bundle id, App Group, data dir and keychain prefix (`safari-prototype` feature), so the real
# app and vault are never touched. Release builds use scripts/bundle-macos.sh.
set -euo pipefail

cd "$(dirname "$0")/.."
TEAM=CDKE67FT62
BUNDLE_ID=org.vaultkeeper.desktop.safariproto
APP_GROUP=$TEAM.org.vaultkeeper.proto
TARGET=aarch64-apple-darwin
NAME="Vaultkeeper Safari Prototype"
# Safari lets the extension read its app there, and not in the user's own folders.
APP="/Applications/$NAME.app"
DATA_DIR="$HOME/Library/Application Support/vaultkeeper-safari-prototype"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

build() {
  VAULTKEEPER_SAFARI_APP_GROUP=$APP_GROUP cargo build --release --locked --target $TARGET \
    -p vaultkeeper --bin vaultkeeper --features safari-prototype

  rm -rf "$APP"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
  cp "${CARGO_TARGET_DIR:-target}/$TARGET/release/vaultkeeper" "$APP/Contents/MacOS/vaultkeeper"
  sed "s/@VERSION@/$(scripts/version.sh)/g" packaging/macos/Info.plist > "$APP/Contents/Info.plist"
  plutil -replace CFBundleIdentifier -string "$BUNDLE_ID" "$APP/Contents/Info.plist"
  plutil -replace CFBundleName -string "$NAME" "$APP/Contents/Info.plist"
  plutil -replace CFBundleDisplayName -string "$NAME" "$APP/Contents/Info.plist"

  local entitlements identity="Developer ID Application"
  entitlements=$(mktemp)
  scripts/bundle-safari-extension.sh "$APP" "$BUNDLE_ID" "$APP_GROUP" "$identity" "$entitlements"
  codesign --force --options runtime --timestamp --entitlements "$entitlements" \
    --sign "$identity" "$APP"
  rm -f "$entitlements"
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
  open -n "$APP"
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
