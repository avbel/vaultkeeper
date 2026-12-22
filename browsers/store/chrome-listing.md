# Chrome Web Store listing

The upload API does not change the listing, so these answers are pasted into the developer dashboard by hand.
Keep the description in sync with the AMO text in `amo-metadata.json`, which the release workflow sends on every Firefox
submission.

## Store listing tab

- **Description:** below.
- **Category:** Tools. **Language:** English.
- **Store icon:** `dist/chrome/icons/icon-128.png`.
- **Small promo tile (440×280):** `store/promo-small-440x280.png`.
- **Screenshots (1280×800 or 640×400, at least one):** take them by hand in Chrome on a real login page.
- **Official URL:** none. **Homepage URL:** https://avbel.github.io/vaultkeeper/
- **Support URL:** https://github.com/avbel/vaultkeeper/issues

### Description

IMPORTANT: This extension requires the free Vaultkeeper desktop app installed on your computer (macOS, Windows, or Linux). It will NOT work on its own without the desktop app and a self-hosted Vaultwarden server.

Vaultkeeper fills logins, passkeys and bank cards on web pages from the Vaultkeeper desktop app, a lightweight native password manager for self-hosted Vaultwarden (Bitwarden-compatible) servers, and offers to save new and changed passwords. Works across Chrome, Edge, Brave, Vivaldi, Opera, Arc, Helium and Chromium.

A thin client by design. The extension never holds your vault, your master password or a list of logins. Each request goes to the app on the same computer over native messaging, and every choice is made in Vaultkeeper's own windows, so web pages never touch your vault.

What it does

- Fill a login from the icon in the login field, the toolbar popup, the right-click menu or Ctrl+Shift+L (Cmd+Shift+L on macOS). When only one saved login matches the site, it is filled at once.
- Save new logins and update changed passwords from a small prompt that does not take focus from the page.
- Generate a strong password or passphrase on sign-up and change-password forms.
- Sign in with passkeys and save new ones, stored the way Bitwarden stores them, so they work in the Bitwarden apps too.
- Fill bank cards after an explicit confirmation.
- Ask before filling a login saved for a different site. Lookalike domains are never matched.
- Quick unlock with Touch ID (macOS), Windows Hello (Windows), or a PIN on every platform. On macOS, optionally require Touch ID before every fill.

Requirements
The free Vaultkeeper app, signed in to a Vaultwarden server (tested with 1.38.0, including V2/COSE account encryption):

- macOS 13 or newer on Apple silicon (.dmg or brew install --cask avbel/tap/vaultkeeper)
- Windows 11 24H2 or newer on x64 or ARM64 (installer or portable .zip)
- Linux on Wayland (GNOME, KDE Plasma, Sway, Hyprland) on x86_64 and ARM64: Ubuntu/Debian (.deb), Fedora (.rpm), Arch Linux (PKGBUILD), or Homebrew (brew install avbel/tap/vaultkeeper)

Download it from https://avbel.github.io/vaultkeeper/ or https://github.com/avbel/vaultkeeper/releases.
Then turn on Settings → Browsers → Browser integration (and Use with Chrome / your browser) in the app, open the extension's popup and confirm that the pairing code matches.

About Vaultkeeper
A single Rust binary with no Electron and no web view. It lives in the system tray and adds a Quick Panel with a global hotkey, auto-type, an SSH agent, scheduled encrypted backups, breach and weak-password reports, Send, Emergency Access and a CLI for scripts and AI agents. Free and open source under GPL-3.0.

Vaultkeeper is an independent project, not affiliated with, endorsed by or supported by Bitwarden Inc. or the Vaultwarden project.

## Privacy tab

### Single purpose

Fill and save website logins and passkeys from the Vaultkeeper password manager app installed on the same computer.

### Permission justifications

- **nativeMessaging:** The extension has no vault of its own. Every fill, save and passkey request goes to the
  Vaultkeeper desktop app through native messaging, and the app answers with only the one login the user picked.
- **contextMenus:** Adds "Fill with Vaultkeeper" and "Choose another login…" to the right-click menu of editable fields.
- **scripting:** When a tab was already open before the extension was installed or updated, it has no content script.
  The extension then injects its own bundled content script into that tab, only after the user asks to fill it. No
  remote code is injected.
- **Host permissions (https://\*/\*, http://\*/\*):** Login forms and passkey requests can appear on any website. The
  content script detects login fields to show the fill icon, fills the login the user chose, offers to save a submitted
  password, and passes the site's WebAuthn (passkey) requests to the app. It reads nothing else from the page.

### Remote code

No, I am not using remote code. All JavaScript is in the package.

### Data usage

What user data the item collects or uses:

- [x] **Authentication information:** usernames and passwords filled or submitted on login forms, and passkey
      requests. They are passed only to the Vaultkeeper app on the same computer.
- [x] **Website content:** the login form fields on the page, to detect and fill them.
- [ ] Every other category.

Certify all three statements:

- I do not sell or transfer user data to third parties, outside of the approved use cases.
- I do not use or transfer user data for purposes that are unrelated to my item's single purpose.
- I do not use or transfer user data to determine creditworthiness or for lending purposes.

**Privacy policy URL:** https://github.com/avbel/vaultkeeper/blob/main/PRIVACY.md

## Distribution tab

Public, all regions. Paid features: none.

## Test instructions (for reviewers)

Requires the Vaultkeeper desktop app (macOS 13+ Apple silicon, Windows 11 24H2+ x64/ARM64, or Linux Wayland) from https://github.com/avbel/vaultkeeper/releases, signed in to a Vaultwarden server. The --mock demo vault has no background service for the extension, so use a test server URL, email and password from test credentials.

1. Install the app and sign in.
2. Settings → Browsers → turn on Browser integration and Use with Chrome.
3. Click the Vaultkeeper icon on a login page to pair.
