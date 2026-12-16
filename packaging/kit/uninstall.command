#!/usr/bin/env bash
# Removes the app and the extension files. Saved logins stay on your Vaultwarden server.
set -euo pipefail

pkill -x vaultkeeper 2>/dev/null || true
sleep 1
rm -rf /Applications/Vaultkeeper.app
rm -rf "$HOME/Library/Application Support/Vaultkeeper"
for browser in \
  "Google/Chrome" "Google/Chrome Beta" "Google/Chrome Dev" "Google/Chrome Canary" \
  "Microsoft Edge" "Microsoft Edge Beta" "Microsoft Edge Dev" "Microsoft Edge Canary" \
  "BraveSoftware/Brave-Browser" "BraveSoftware/Brave-Browser-Beta" "BraveSoftware/Brave-Browser-Nightly" \
  "Vivaldi" "com.operasoftware.Opera" "com.operasoftware.OperaGX" "Arc/User Data" "net.imput.helium" \
  "Chromium" "Mozilla"; do
  rm -f "$HOME/Library/Application Support/$browser/NativeMessagingHosts/org.vaultkeeper.browser.json"
done
echo "Removed. Also remove the extension from each browser's extensions page."
