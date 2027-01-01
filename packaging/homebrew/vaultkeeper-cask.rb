# The cask of avbel/homebrew-tap (Casks/vaultkeeper.rb), for the macOS app. Committed to the tap by
# hand once; afterwards the release workflow's `homebrew` job rewrites version and sha256 with
# scripts/bump-homebrew.rb. The app updates itself in place (auto_updates), as a dmg install does.
cask "vaultkeeper" do
  version "0.0.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/avbel/vaultkeeper/releases/download/v#{version}/Vaultkeeper-v#{version}-arm64.app.zip"
  name "Vaultkeeper"
  desc "Bitwarden-compatible password manager for the desktop"
  homepage "https://github.com/avbel/vaultkeeper"

  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :ventura

  app "Vaultkeeper.app"

  uninstall launchctl: "vaultkeeper",
            quit:      "org.vaultkeeper.desktop"

  zap trash: [
    "~/Library/Group Containers/CDKE67FT62.org.vaultkeeper",
    "~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Google/Chrome Beta/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Google/Chrome Dev/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Google/Chrome Canary/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Microsoft Edge Beta/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Microsoft Edge Dev/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Microsoft Edge Canary/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/BraveSoftware/Brave-Browser-Beta/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/BraveSoftware/Brave-Browser-Nightly/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Vivaldi/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/com.operasoftware.Opera/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/com.operasoftware.OperaGX/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Arc/User Data/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/net.imput.helium/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Chromium/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/Mozilla/NativeMessagingHosts/org.vaultkeeper.browser.json",
    "~/Library/Application Support/vaultkeeper",
    "~/Library/LaunchAgents/vaultkeeper.plist",
    "~/Library/Logs/vaultkeeper",
  ]

  caveats <<~EOS
    Vaultkeeper updates itself from the menu bar or automatically; `brew upgrade` skips it
    unless you pass --greedy.
    Log out of each account in the app before `brew uninstall --zap`: refresh tokens stay in the
    login keychain under items prefixed "vaultkeeper".
  EOS
end
