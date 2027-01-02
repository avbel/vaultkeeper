# Vaultkeeper

<p align="center">
  <img src="docs/vaultkeeper-icon.svg" alt="Vaultkeeper blue keyhole shield icon" width="128">
</p>

Vaultkeeper is a lightweight native desktop client for self-hosted
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers, which speak the Bitwarden API. It is written in Rust with a
[Slint](https://slint.dev) UI, runs in the system tray, and opens a window only when you need one.

**Supported platforms:** macOS 13+ on Apple silicon, Windows 11 24H2+ on x64 and ARM64, and Linux on Wayland
(GNOME, KDE Plasma, Sway and Hyprland on the latest Ubuntu and Fedora, and Arch Linux) on x86_64 and ARM64. See
[Linux](#linux) for what differs there.

Vaultkeeper is an independent project. It is **not affiliated with, endorsed by or supported by Bitwarden Inc. or the
Vaultwarden project**. It is tested against Vaultwarden 1.38.0 (see `tests/e2e/compose.yaml`), including accounts
that use Bitwarden's new account encryption (V2), which the web vault of Vaultwarden 1.38 creates.

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/manager-dark.webp">
  <img src="docs/screenshots/manager-light.webp" alt="The Vaultkeeper Manager window with the sidebar of types and folders, the item list, and a selected login's details">
</picture>

<table>
  <tr>
    <td width="45%"><img src="docs/screenshots/quick.webp" alt="The Quick Panel with fuzzy search, per-item copy actions and keyboard shortcuts"></td>
    <td width="27%"><img src="docs/screenshots/generator.webp" alt="The password generator with length, character sets and minimum counts"></td>
    <td width="28%"><img src="docs/screenshots/settings-light.webp" alt="The Settings window in the light theme on its Security tab, with locking, unlock and breach-check options"></td>
  </tr>
  <tr>
    <td align="center">Quick Panel</td>
    <td align="center">Password generator</td>
    <td align="center">Settings, light theme</td>
  </tr>
</table>

Screenshots show the demo vault (`vaultkeeper --mock`).

## Why not Bitwarden Desktop?

It is a good app, and it works with Vaultwarden too. This is where they differ:

| | Vaultkeeper | Bitwarden Desktop |
|---|---|---|
| Automatic backups | Daily or weekly, with a warning if one is late | Only by hand |
| Search from any app with a shortcut | Yes | No |
| Auto-type into other apps | macOS, Windows and Linux | Windows only |
| Weak, reused and leaked password reports | In the app | Only in the web vault or browser extension |
| Emergency access | In the app | Only in the web vault |
| Command line access | Built in | A separate tool |
| Memory use in the tray (macOS) | About 30 MB | About 310 MB |
| Download size on Windows | 16 MB | 153 MB |
| How it is built | Native Rust | Electron |
| Free and open source | Yes | Yes |

Checked on 25 December 2026 with Vaultkeeper 0.12.1 and Bitwarden Desktop 2026.11.2 (64-bit Windows installers). Memory
is the physical footprint of all of an app's processes, measured on an M2 Max Mac with the same 300 logins, unlocked, with
the window closed.

What is behind the numbers:

- **No Electron.** Electron apps ship a full Chromium and Node.js runtime. Vaultkeeper is a single Rust binary.
- **No JavaScript.** The UI is written in Slint and drawn by its software renderer, with no web view.
- **Small memory footprint.** A background daemon owns the tray icon, the vault, sync and the SSH agent. App windows run in a
  separate UI process of the same binary, which exits about 120 s after the last window closes. After that, memory is
  back at the tray-only level.
- **Fast, native Rust.** Crypto, networking and the vault logic are plain Rust, and the Quick Panel stays warm for 120 s
  after use so repeated opens are instant.
- **Automatic backups.** No Bitwarden client backs up a self-hosted vault on its own. Vaultkeeper writes password-protected
  copies that any Bitwarden or Vaultwarden server can import, so losing the server does not lose the vault.

The two-process design exists because the window's memory is not fully returned after it closes (about 42 MB 10 s after the
spike's window was dropped). See the "Step 0 result" section of
[docs/solutions/vaultkeeper-architecture.md](docs/solutions/vaultkeeper-architecture.md).

## Features

- Quick Panel with a global hotkey and fuzzy search: copy password, username or TOTP code from the keyboard
- Manager window: nested folders, Archive, password history with one-click restore, organizations and collections, moving
  items into an organization or between collections, attachments, trash
- Batch actions in the Manager: select several items (or all) and move them to a folder, archive or unarchive them, move
  them to the trash, restore them, or delete them permanently
- Item editing: clone an item, choose a match rule for each web address, add custom fields linked to a login, card or
  identity field, and remove a passkey from a login
- Emergency access (grantor and grantee): invite trusted contacts, confirm fingerprints, request and approve recovery, view
  a grantor's items or take over an account
- Password reports in the sidebar: reused and weak passwords (computed locally), and, only if you opt in, passwords found
  in known breaches (sends just a 5-character hash prefix to api.pwnedpasswords.com) and logins whose site was breached
  after the password was last set (downloads the public list of breached sites from haveibeenpwned.com and matches it
  locally; nothing from the vault is sent)
- Send: share text or a file up to 100 MB through an encrypted, self-deleting link (optional password and view limit), from
  the Manager, tray, CLI or a global New Send hotkey
- One-time login sharing via Send: share a login's credentials directly as a one-time readable encrypted note (with reveal protection)
- TOTP codes with a countdown
- Password and passphrase generator, from the tray or its own hotkey
- Auto-type of username and password into the previous app (key presses, no clipboard)
- SSH agent for the vault's SSH keys, with approval prompts, optional biometric verification, time-limited "don't ask again" approvals per key (5 minutes to until lock), and per-key "Use without approval"
- [CLI access](#cli-access): read individual logins you choose to share (TOTP codes included), inject `vk://` secrets into commands with `vaultkeeper run`, check, lock and sync the vault, generate passwords, and create Sends
- Chrome, Edge and Firefox extension that fills logins, passkeys, and bank cards (with explicit confirmation) and saves new logins through native Vaultkeeper windows (see `docs/USAGE.md`); Safari on macOS fills logins
- Two-step login: authenticator app, email, Duo (Universal Prompt), YubiKey OTP, recovery codes, and hardware security keys over USB, NFC, and Bluetooth (Linux and macOS)
- Quick unlock with Touch ID on macOS or Windows Hello on Windows, or with a PIN on every platform (five wrong PINs
  turn it off)
- Log in with device: sign in by approving the request in another Bitwarden app, and approve other devices' login
  requests from Vaultkeeper, checking the fingerprint phrase. Vaultwarden takes a request only from a device that has
  logged in to the account before
- Scheduled encrypted backups: a password-protected Bitwarden JSON file, plus an AES-encrypted zip of the attachments,
  written daily or weekly to a folder you choose (iCloud, Syncthing, a USB drive), keeping the last N; the tray warns when
  the newest is stale. The same export can be made once from Settings
- Import from a KeePass database (`.kdbx`) or a CSV export of Chrome, Edge, Firefox, Safari, 1Password, LastPass and other
  password managers; importing the same file twice adds nothing
- Change the master password in Settings, and ask the server for your password hint when you can't log in
- Lock after a set time, or log out instead
- Multiple accounts
- Offline mode from an encrypted local cache
- Live sync over the server websocket
- Clipboard auto-clear, and copied secrets are hidden from clipboard history
- Start at login (tray only)
- Light and dark themes, or follow the system appearance

## Requirements

- macOS 13 or newer on Apple silicon, Windows 11 version 24H2 or newer on x64 or ARM64, or a Wayland session of
  GNOME, KDE Plasma, Sway or Hyprland on the latest Ubuntu or Fedora, or on Arch Linux (no X11)
- A Vaultwarden server, or use `--mock` to try the demo vault

## Install

### macOS

> [!WARNING]
> From 0.5.5 on, the macOS app is signed with an Apple Developer ID and notarized. Copies older than 0.5.4 cannot update
> to it by themselves. Either install [0.5.4](https://github.com/avbel/vaultkeeper/releases/tag/v0.5.4) first (download
> its dmg and replace the app in Applications), and it then updates itself to 0.5.5; or reinstall: download the latest
> dmg and replace the app in Applications. Your vault and settings are kept either way.
>
> After the first Developer ID version starts, macOS asks once more for your login keychain password so Vaultkeeper can
> read its keychain items. Enter it and choose **Always Allow**, not *Allow*: later updates then read them without
> asking. With *Allow*, the prompt comes back each time Vaultkeeper reads them, until you choose **Always Allow**.

With [Homebrew](https://brew.sh):

```sh
brew install --cask avbel/tap/vaultkeeper
```

The cask installs `/Applications/Vaultkeeper.app`. The app keeps
updating itself, so `brew upgrade` skips it unless you pass `--greedy`. Or install by hand:

Download `Vaultkeeper-<version>-arm64.dmg` from [Releases](https://github.com/avbel/vaultkeeper/releases), open it and
drag Vaultkeeper to Applications. Do this before the first launch: an app started from Downloads runs from a temporary
path, and the browser extension cannot find it there. The app is signed with a Developer ID and notarized by Apple; later
versions install from the tray or automatically (see "Updates" in [docs/USAGE.md](docs/USAGE.md)).

### Windows

Download `Vaultkeeper-v<version>-x64-setup.exe` or `Vaultkeeper-v<version>-arm64-setup.exe` for your PC from
[Releases](https://github.com/avbel/vaultkeeper/releases), run the installer, and open Vaultkeeper from the Start menu.
For portable use, extract the matching ZIP and run `vaultkeeper.exe`.

### Linux

Download a native package for your distribution from [Releases](https://github.com/avbel/vaultkeeper/releases):

- **Ubuntu / Debian** (`.deb`, `amd64` and `arm64`): `sudo apt install ./vaultkeeper_<version>_amd64.deb`
- **Fedora** (`.rpm`, `x86_64` and `aarch64`): `sudo dnf install ./vaultkeeper-<version>-1.x86_64.rpm`
- **Arch Linux** (`PKGBUILD` in Releases, not published to the AUR): download `PKGBUILD` and run `makepkg -si`

Or install with [Homebrew](https://brew.sh) on Linux:

```sh
brew install avbel/tap/vaultkeeper
vaultkeeper   # once: writes the launcher entry
```

Homebrew installs link the desktop's own libraries; install them if they are missing:

- Ubuntu: `sudo apt install libxkbcommon0 libwayland-client0 libegl1 libfontconfig1 libudev1`
- Fedora: `sudo dnf install libxkbcommon libwayland-client mesa-libEGL fontconfig systemd-libs`

The app's built-in updater is off for `.deb`, `.rpm`, Arch (`pacman`), and Homebrew installs — updates come from your
package manager. Each release also has `vaultkeeper-v<version>-x86_64-unknown-linux-gnu.tar.gz` and
`…-aarch64-unknown-linux-gnu.tar.gz`.

### Verify a download

Since 0.12.1, the Linux tarballs and Windows installers have a `.sig` file next to them, a standard
[minisign](https://jedisct1.github.io/minisign/) signature:

```sh
minisign -Vm <file> -x <file>.sig -P RWQ/Qbtn0A1OmhE73r1n3KDRreOIPP+G9VUQDyZALbw3Nfjt+GjLcIp4
```

The trusted comment it prints must name the version and file you downloaded. The `.minisig` files are for the app's own
updater, and `minisign` cannot read them.

### Browser extension

Install the Vaultkeeper extension from the Chrome Web Store (Chrome and Edge) or
[Firefox Add-ons](https://addons.mozilla.org/firefox/addon/vaultkeeper-app/) and turn on browser integration in the
app's settings. Each GitHub release also carries a Mozilla-signed `vaultkeeper-firefox-v<version>.xpi`: open it in
Firefox to install the add-on without the store (its version ends in `.1`; install a newer release's `.xpi` to update it).

On macOS the Safari extension comes inside the Vaultkeeper app (0.12.4 or newer), with nothing to download. Keep the app
in the Applications folder, turn on *Use with Safari* in Settings → Browsers, then tick Vaultkeeper in Safari → Settings
→ Extensions. Passkeys stay with Safari.

Each release lists SHA-256 checksums in `SHA256SUMS`.

## Build from source

`rustup` installs the Rust toolchain pinned in `rust-toolchain.toml`.

### Build on macOS

Install the Xcode Command Line Tools (`xcode-select --install`) to build the Swift shim in `crates/platform/swift`.

```sh
git clone https://github.com/avbel/vaultkeeper.git
cd vaultkeeper
scripts/make-signing-cert.sh   # once; creates a local code-signing certificate
scripts/bundle-macos.sh        # -> target/bundle/Vaultkeeper.app
ditto target/bundle/Vaultkeeper.app /Applications/Vaultkeeper.app
open /Applications/Vaultkeeper.app
```

The certificate step is optional but recommended: a stable code identity keeps keychain access and the Accessibility
permission across rebuilds. Details, including the signing prompt, are in [docs/USAGE.md](docs/USAGE.md).

To open the demo vault from a standard macOS installation, run
`/Applications/Vaultkeeper.app/Contents/MacOS/vaultkeeper --mock`.

### Build on Windows

From the repository root, use PowerShell with the Rust MSVC toolchain and Visual Studio C++ Build Tools installed.

```powershell
.\scripts\bundle-windows.ps1 -Build -Arch x64   # use arm64 for Windows on ARM
.\out\stage\vaultkeeper.exe
```

### Build on Linux

Install the development headers, then build:

- Ubuntu: `sudo apt install build-essential pkg-config libfontconfig1-dev libxkbcommon-dev libwayland-dev libdbus-1-dev libudev-dev`
- Fedora: `sudo dnf install gcc pkgconf-pkg-config fontconfig-devel libxkbcommon-devel wayland-devel dbus-devel systemd-devel`

```sh
cargo build --release
target/release/vaultkeeper
```

From macOS, `scripts/check-linux.sh` runs clippy (or, with `--test`, the tests) for the Linux build in Docker.

## Usage

Log in with your server URL, email and master password, then use the tray icon or the Quick Panel hotkey. To try the demo
vault without a server, run `vaultkeeper --mock` and use `mock` as the master password. The user guide
[docs/USAGE.md](docs/USAGE.md) covers first login, log in with device, the Quick Panel keys, auto-type and the Accessibility permission, Touch ID, PIN unlock,
the SSH agent setup, start at login, settings, files and uninstalling.

```
vaultkeeper              start (or ask the running instance) and open the vault window
vaultkeeper tray         system tray only
vaultkeeper search       open the Quick Panel, as its hotkey does (no vault window)
vaultkeeper generator    open the password generator, as its hotkey does
vaultkeeper send         open the New Send form, as its hotkey does
vaultkeeper --mock       demo vault
```

### CLI access

1. Keep Vaultkeeper running and turn on **Enable CLI access** in Settings.
2. Edit each login you want to share, check **Allow CLI access**, and save. Both controls are off by default.
3. The Windows installer and Linux packages (`.deb`, `.rpm`, Arch, Homebrew) put Vaultkeeper on the `PATH`. On macOS,
   turning on **Enable CLI access** adds the following line to `~/.zshrc` (Zsh is the default macOS shell), so new
   terminals find `vaultkeeper`. When your login shell is Bash, it also adds the line to the first of
   `~/.bash_profile`, `~/.bash_login` and `~/.profile` that exists (or creates `~/.bash_profile`); when fish has a
   config directory, it writes `conf.d/vaultkeeper.fish` there. It skips a file that already puts Vaultkeeper on the
   `PATH`, and skips all of this when the app runs from the disk image or the Downloads folder; move it to
   Applications first. Turning CLI access off, or uninstalling, leaves these lines in place; remove the block marked
   `# Added by Vaultkeeper` by hand. For another shell, copy the terminal setup command from Settings or add the line
   to that shell's startup file. If an AI agent uses a separate shell that does not read these files, add Vaultkeeper
   to that shell's `PATH`.

   ```sh
   export PATH='/Applications/Vaultkeeper.app/Contents/MacOS':"$PATH"
   ```

| Command | Output |
|---|---|
| `vaultkeeper status` | One JSON line: `version`, `running`, `cli_access`, `state` (`unlocked`, `locked`, `logged_out`), `offline`, `last_sync`; exits 0 only while unlocked and never opens the unlock window |
| `vaultkeeper lock` | Locks the vault, as the tray's Lock does |
| `vaultkeeper sync` | Syncs the vault now and waits for the result |
| `vaultkeeper list` | JSON array with a `key` and `title` for each eligible login |
| `vaultkeeper get_fields <key>` | JSON array describing non-empty fields with `field`, `label`, and `private` |
| `vaultkeeper get <key> <field> [--allow-private]` | The selected field as plain text, without an added newline |
| `vaultkeeper run [--env-file FILE]... [--allow-private] -- <command>` | Starts the command with every `vk://<key>/<field>` environment value (inherited or from the env files) replaced by that field's value |
| `vaultkeeper generate [options]` | A new password, or with `--passphrase` a passphrase; needs neither the app nor CLI access (`vaultkeeper --help` lists the options) |
| `vaultkeeper send [options]` | Opens the New Send form filled from the options and piped text; with `--send-immediately` creates the Send and prints its link (needs **Let the CLI create Sends**) |
| `vaultkeeper --help` | Usage and guidance for AI agents |
| `vaultkeeper --version` | Installed version |

The CLI uses an encrypted connection to the desktop app. Programs running as you can read opted-in logins from the active
account while it is unlocked. Logins that require a master password re-prompt are excluded. If the vault is locked,
Vaultkeeper prompts you to unlock it in the app. Unlock it, then retry the command.

Use the field ID from `get_fields` exactly as listed and refresh the list after editing the login. `otp` is the
current TOTP code and `totp` the seed. A custom field is listed as `custom:<label>` when its label is unique and
holds only letters, digits, inner spaces and `._:@+-`, else as `custom:<n>` by position. A label reference keeps
naming its field when the fields are reordered and fails only after a rename or a second field with the same label;
`custom:<n>` keeps working but then names whichever field is in that position. Quote a value with a space, in the
shell and in env files: `API='vk://KEY/custom:API key'`. Fields marked `private`, including passwords,
TOTP seeds and codes, and hidden custom fields, require `--allow-private`. The flag prevents
accidental disclosure. Privacy follows the field type, so ordinary fields such as notes can still contain secrets.
For a private value, add the flag only when piping the value directly into the intended command's stdin.
Running that command on its own can expose the value in the terminal or agent transcript. See the
[Vaultkeeper CLI skill](skills/vaultkeeper-cli/SKILL.md) for a pipeline example.

For a program that reads its credentials from environment variables, keep references in the environment or a `.env`
file and start it with `vaultkeeper run`, as with 1Password's `op run`:

```sh
# .env
DB_USER=vk://KEY/username
DB_PASSWORD=vk://KEY/password

vaultkeeper run --env-file .env --allow-private -- npm start
```

A reference is a whole value, `vk://<key>/<field>`, with the key from `list` and the field ID from `get_fields`.
In env files, `$NAME` and `${NAME}` expand (from the inherited environment first), so single-quote a value that
contains `$`.
The values exist only in the started command's environment; nothing is written to disk. The same rules as `get`
apply: only opted-in logins, and private fields only with `--allow-private`. If any reference cannot be resolved, the
command does not start. On macOS and Linux the command replaces the `vaultkeeper` process, so it keeps the terminal,
signals and exit status; on Windows `vaultkeeper` waits and exits with its status. Output is not masked, so a
command that prints its environment prints the values.

Every command exits with a status that says what went wrong, so scripts need not parse the message:

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | Another error |
| 2 | Invalid arguments |
| 3 | The vault is locked |
| 4 | Logged out |
| 5 | The login is missing or not shared with the CLI |
| 6 | The field is missing or empty, or its label is not unique |
| 7 | A private field without `--allow-private` |
| 8 | Vaultkeeper is not running or cannot be reached (restart it after an update) |
| 9 | Turned off in Settings (**Enable CLI access**, or **Let the CLI create Sends**), or the app is still starting |
| 10 | Timed out; a Send or sync may still finish |
| 11 | Vaultkeeper was updated: restart it |
| 12 | The server is unreachable |
| 78 | Linux: the security check refused to run |

Once `vaultkeeper run` has started the command, it exits with the command's own status, which may use the same
numbers; check stderr to tell them apart.

## Project layout

Cargo workspace (Rust edition 2024):

| Path | Purpose |
|---|---|
| `app/` | The `vaultkeeper` binary: Slint UI, tray, daemon and UI processes, hotkeys, auto-type |
| `crates/api` | HTTP client and wire models for the Bitwarden/Vaultwarden API |
| `crates/crypto` | Bitwarden-compatible key derivation and `EncString` crypto |
| `crates/gen` | TOTP codes and password/passphrase generation |
| `crates/ipc` | Daemon to UI process IPC over a local socket, including peer verification |
| `crates/linux` | Linux kernel and desktop probes for the security chains |
| `crates/platform` | OS integration: keychain, Touch ID, autostart, clipboard, single instance, hardening |
| `crates/ssh` | SSH agent adapter over the vendored `ssh_agent` |
| `crates/vault` | Session state, encrypted cache, decrypted views and vault operations |
| `crates/webauthn` | WebAuthn client data and the software authenticator for vault passkeys |
| `crates/win` | Windows security helpers (SDDL, named pipes) |
| `browsers/` | The Chrome, Edge, Firefox and Safari extension (TypeScript) |
| `packaging/macos/safari` | The app extension that connects Safari to the app (Swift) |
| `vendor/ssh_agent` | Vendored from Bitwarden's clients repository, with patches listed in `vendor/PATCHES.md` |
| `vendor/secure_memory` | Vendored from Bitwarden's clients repository |

## Development

```sh
scripts/check.sh    # cargo fmt --check, clippy with -D warnings; also the pre-commit hook in .githooks
SLINT_BACKEND=winit-software cargo nextest run --workspace
scripts/e2e.sh      # end-to-end tests against Docker Vaultwarden + Mailpit
```

The tests need [cargo-nextest](https://nexte.st) (`cargo install cargo-nextest --locked`), which runs each test in its own
process, as CI does. With plain `cargo test`, the tests that switch the app's language make others fail at random.

`scripts/e2e.sh` starts a disposable Vaultwarden and Mailpit with Docker Compose, runs the vault scenarios and then the
app's own, which start a real daemon process and drive it over IPC. Docker is required.

## Security notes

- Secrets are decrypted on demand and handed out as zeroizing values; only names and other list data are decrypted at
  unlock.
- The vault cache on disk is encrypted. macOS keeps refresh tokens in the login keychain. Windows seals them with a key
  derived from the vault's user key and wraps them with DPAPI. Linux seals them with a key derived from the vault's
  user key and, where it works, `systemd-creds` (tied to the TPM when there is one); no keyring daemon is used.
- On Linux, Vaultkeeper checks at start which protections the system offers (keys kept out of swap and dumps, no
  memory reading by other programs, sealed sign-in data, connection peer checks, a private runtime folder and more)
  and refuses to start when a required one is missing. Settings → *System
  protection* and `vaultkeeper security status` show what is in use; see "System protection" in
  [docs/USAGE.md](docs/USAGE.md). An optional BPF protection keeps other programs running as you away from
  Vaultkeeper's files, sockets and memory; see [Linux: optional BPF protection](#linux-optional-bpf-protection).
- On macOS, the daemon and UI process talk over a Unix socket with mode 0600. The daemon checks the peer's uid and code
  signature (audit token plus `SecCode`) and accepts only a UI process with its own signature. On Windows, the daemon
  creates a named pipe and passes the connected client handle to the UI process at launch.
- macOS release bundles are signed with the hardened runtime, so other processes cannot inject code into them.
- macOS updates install only when they satisfy the running app's designated requirement: from 0.5.5 on, a Developer ID
  Application certificate of the maintainer's team (CDKE67FT62), notarized by Apple. Its key is in the maintainer's
  keychain and in the release workflow's secrets, so either of those controls updates. Releases up to 0.5.3 were signed
  with a self-signed certificate; 0.5.4, still signed with it, also accepts Developer ID builds and moves them over.

See the [architecture and threat model](docs/solutions/vaultkeeper-architecture.md) and the
[Windows security design](docs/solutions/windows-support.md).
Vaultkeeper has not had an independent security audit.

## Linux

Wayland only, on GNOME, KDE Plasma, Sway and Hyprland as the latest Ubuntu and Fedora ship them, and on Arch
Linux. Details are in [docs/USAGE.md](docs/USAGE.md)
and the [Linux design](docs/solutions/linux-support.md).

- **Tray:** a StatusNotifierItem icon that follows the panel's colours. GNOME shows it only with the AppIndicator
  extension (Ubuntu ships it; Fedora does not).
- **Hotkeys:** Ctrl-based, as on Windows; the Quick Panel is Ctrl+Shift+Space. GNOME and KDE register them through the
  GlobalShortcuts portal. On Sway and Hyprland, Settings shows the bind lines to add to the compositor's config.
- **Clipboard:** KDE, Sway and Hyprland take copies through Wayland data-control, marked so clipboard history skips
  them. GNOME has no data-control, so copies go through its RemoteDesktop portal, which asks once.
- **Auto-type:** the RemoteDesktop portal on GNOME and KDE, a virtual keyboard on Sway and Hyprland.
- **Lock:** on screen lock, sleep and logout through logind and the desktop's screensaver service. On Sway and
  Hyprland, make the idle daemon lock through `loginctl lock-session`.
- **Not yet:** fingerprint unlock (PIN unlock works). The Landlock app sandbox is available but off by
  default.

## Linux: optional BPF protection

By default, any program running under your account can read the files Vaultkeeper keeps in its data folder, talk to its
sockets, or attach a debugger, unless the system blocks it. The optional BPF protection closes that gap with a small
kernel policy (a BPF LSM program) loaded by a root helper, `vaultkeeper-bpf`:

- Only the Vaultkeeper build you enrolled can open, rename or delete the files in its data folder and connect to its
  sockets. A copied, patched or unknown binary is refused, even when it runs as you.
- No other program can attach to Vaultkeeper, read its memory, or stop it with a signal, whatever the ptrace settings.
- A build is identified by its fs-verity digest, which the release pipeline signs. The helper checks that signature
  before it enrols a build, and fs-verity then makes the enrolled file read-only for good.
- Root is not restricted; the protection is about other programs running as you.

**Requirements:** Linux 6.12 or newer with `bpf` in the kernel's LSM list, and a filesystem with fs-verity support
(btrfs works as is; ext4 needs its `verity` feature). When something is missing, the installer stops and prints the
exact change for your system (the boot option, or the `tune2fs -O verity` command). The helper (`vaultkeeper-bpf`)
ships in every Linux package: the `.deb` and `.rpm`, the Homebrew install and the release `.tar.gz`. Nothing extra
is downloaded.

**Turn it on** once, from a terminal. With the `.deb` or `.rpm`, `sudo vaultkeeper security install` is enough; the
form below also works for Homebrew, whose folder sudo does not search:

```sh
sudo "$(command -v vaultkeeper)" security install
```

This installs the helper and a system service that loads the protection at every boot, then enrols the running build.
Restart Vaultkeeper: it registers its folders when it starts, and Settings → *System protection* shows
*Protection from other programs: Active* once a self-test confirms that a plain program is refused.

**After an update** the new build is not enrolled yet. Vaultkeeper asks for the administrator password once to enrol
it (or use *Enroll…* in Settings, or `vaultkeeper security enroll`).

**Check, pause, remove:**

```sh
sudo "$(command -v vaultkeeper)" security verify     # what is loaded, enrolled and protected
sudo systemctl stop vaultkeeper-bpf                   # pause until the next boot
sudo "$(command -v vaultkeeper)" security uninstall  # remove the helper, its service and its policy
```

Details and design: [BPF protection notes](docs/solutions/linux-bpf-spike.md).

## License

GPL-3.0-only, see [LICENSE](LICENSE). The `ssh_agent` and `secure_memory` crates under `vendor/` are vendored from
Bitwarden's GPL-licensed clients repository (upstream commit recorded in `vendor/UPSTREAM.txt`); Vaultkeeper stays under the
same license.

## Donate

I'm a solo developer building Vaultkeeper on my own. If it makes your day a little easier, I'd really appreciate a coffee — any donation means a lot!

- **USDT**
  - Tron (TRC-20): `TG8BtjjRkcovUWqafGDac6L3oVjQQAd4KL`
  - Ethereum (ERC-20): `0xd9dc5eDF087709f48bF176293ADa5F1996a1682a`
  - BNB Smart Chain (BEP-20): `0xd9dc5eDF087709f48bF176293ADa5F1996a1682a`
- **USDC**
  - Base: `0xd9dc5eDF087709f48bF176293ADa5F1996a1682a`
  - Solana: `8MjyFxfWsSP3hccQMbeF3hdYoE48t5Qjb1xVuHp8BhCH`
  - Ethereum (ERC-20): `0xd9dc5eDF087709f48bF176293ADa5F1996a1682a`
- **Ethereum (ETH):** `0xd9dc5eDF087709f48bF176293ADa5F1996a1682a`
- **Tron (TRX):** `TG8BtjjRkcovUWqafGDac6L3oVjQQAd4KL`
- **Bitcoin (BTC):** `bc1q92n6mdlpl4ztnsv0uqz4j9gfcmqx898hgjdpwr`
- **Dash (DASH):** `XordcUZq4CnsRbnzxpaQkqsMA3MBt47ZgQ`
- **Sui (SUI):** `0xc733c5da1b2d2c7d0f0aa7ac5445fe754838dd865c5df2e968915246b9885d0d`
- **Aptos (APT):** `0xb6d1f9a31500bbf66d6df858064e595acbd76f51ead3456d3127e40aefec52ad`
- **GRAM / TON:** `UQAATGyfQ097BWxmru2GIm-V7elQiiL4w_UFLTweFOzwyF6p`
