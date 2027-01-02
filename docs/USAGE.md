# Vaultkeeper on macOS (Apple silicon)

## Build and install

```sh
cd ~/Projects/vaultkeeper
scripts/bundle-macos.sh        # -> target/bundle/Vaultkeeper.app
ditto target/bundle/Vaultkeeper.app /Applications/Vaultkeeper.app
open /Applications/Vaultkeeper.app
```

`bundle-macos.sh` signs with the first "Developer ID Application" identity in your keychain (or
the one named by `VAULTKEEPER_SIGN_IDENTITY`). Only a Developer ID build keeps the keychain items
(the refresh token) readable across rebuilds without a keychain password prompt. Without one,
`scripts/make-signing-cert.sh` creates a self-signed "vaultkeeper local" certificate, and without
that the bundle is ad-hoc signed; either way macOS asks for the keychain items again after each
rebuild.

**Signing prompt.** `bundle-macos.sh` shows a keychain prompt ("codesign wants to sign using key
…") on every build. Click **Allow**, not *Always Allow*. The prompt is the protection: Vaultkeeper's
keychain items trust anything signed with that identity, so a key that signs without asking
would let any process sign its own binary as Vaultkeeper and read the refresh token silently.
*Always Allow* re-creates exactly that. While creating the certificate the script also asks once
for your login keychain password (`security set-key-partition-list`); without that step the
codesign prompt rejects even the correct password. If your certificate was made by an older version of the
script (which trusted `codesign` without a prompt), run `scripts/make-signing-cert.sh --recreate`
once; Vaultkeeper then asks one more time for its keychain items after the next build.

**Safari.** A Developer ID build contains the Safari extension, so it needs pnpm and the packages in
`browsers/` (`pnpm -C browsers install --frozen-lockfile`); `VAULTKEEPER_SAFARI=0` leaves the
extension out. Safari lists the extension only once the app is notarized (`scripts/notarize.sh`), or
while *Allow unsigned extensions* is on in its Developer settings.

The app has no Dock icon. It lives in the menu bar; a Dock icon appears only while the vault
window is open.

Update: quit Vaultkeeper from the tray menu **first**, then rebuild, `ditto` it again and open it.
The background process only accepts a window process with exactly its own code signature, so
a running old version refuses the new one's windows until it is quit.

## First login

1. Open the app; the login window appears.
2. Enter the **server URL** of your Vaultwarden (e.g. `https://vault.example.com`), email and master
   password. Plain `http://` is accepted only for localhost and private-network addresses
   (10.x, 172.16–31.x, 192.168.x, `*.local`).
3. If the account has two-step login, enter the code from your authenticator app or the email. If
   the server asks for a new-device code, enter that.
4. The vault syncs and the Manager window opens.

**Security key (FIDO2 / U2F, e.g. YubiKey).** Add the key once in the web vault (Settings →
Security → Two-step login → Passkey). When it is one of your two-step methods,
the login window starts with it: plug the key in over USB and touch it, or hold it to an NFC reader,
and enter its PIN if it asks. *Use security key* tries again; the other methods stay available
above. The server URL must have the same scheme, host and port as the server's `DOMAIN` setting,
or the server refuses the key's answer. Notes:
- NFC on Linux needs pcsc-lite (`pcscd` running, e.g. the `pcscd` package); macOS has PC/SC
  built in; Windows handles NFC and Bluetooth keys in its own security key dialog.
- **Bluetooth keys** (Linux and macOS): pair the key once in the system's Bluetooth settings, then
  click *Use a Bluetooth key* in the login window and press the key's button. macOS asks once for
  permission to use Bluetooth.

**YubiKey OTP.** Choose *YubiKey OTP*, click the code field and touch the YubiKey: it types the
44-character code and submits it.

**Duo and organization Duo.** Choose *Duo* (or *Duo (organization)*); Vaultkeeper opens Duo's
Universal Prompt in your browser. Approve the login there. The browser ends on the server's Duo
page and may offer to open Bitwarden: decline, copy the address of that page from the address bar,
paste it into the login window and press *Continue*. *Open Duo in your browser* starts over with a
fresh prompt (each one is valid for 5 minutes). The older Duo iframe prompt is not supported.

**Log in with device.** Instead of the master password, enter the server URL and email and click
*Log in with device*. The window shows a fingerprint phrase; approve the request on a device where
you are logged in (web vault, mobile app, Bitwarden desktop or another Vaultkeeper) after checking
that it shows the same phrase. Vaultkeeper asks every 3 seconds and logs in once it is approved;
two-step login and a new-device code still follow if the account needs them. Notes:
- The vault is read-only, and a PIN or biometric unlock can't be set, until you enter the master
  password once on this device (lock and unlock, or any master password prompt). The vault key
  arrives through the server and nothing signs it, so a hostile server could send its own key and
  read what you save. The master password shows whether the key is yours; if it isn't, the vault
  locks and asks you to log out. A key that opens none of your items is refused at login.
- Vaultwarden accepts a request only from a device it already knows for the account, so this
  computer must have logged in with the master password once before.
- Vaultwarden accepts an approval within 5 minutes of the request; Vaultkeeper keeps asking for
  up to 15 minutes, the server's limit. *Back* abandons it.
- A device that approves with the old method (sending the master password hash instead of the
  key) is refused; update that app.

**Forgotten master password.** *Get password hint* in the login and lock windows asks the server
for the hint you saved with the password. The server emails it; a Vaultwarden without mail shows it
right in the window, if its admin allows that. Nobody can read or reset the password itself.

More accounts: tray menu or sidebar account switcher → *Add account*. *Log out* removes all of that
account's local data: cache, keychain items, Touch ID enrollment, SSH keys in the agent and the
clipboard if it holds a copied secret.

## Daily use

- **Quick Panel:** ⌘⇧Space (Settings → Shortcuts), the tray icon → *Quick search*, or
  `vaultkeeper search` (bind it to a launcher shortcut). Type, then:
  - ⇧Enter copies the username;
  - Enter copies the password;
  - ⌘Enter copies the TOTP code;
  - ⌘⇧Enter, or the *Auto-type* button on a login row, types the username, Tab and the password
    into the app that was in front when you opened the panel (see *Auto-type* below).
- **Edit conflicts:** if the item changed on another device while you were editing, saving is
  refused with a message; your typed values stay in the form, Cancel loads the latest version.
- **Manager window:** every row has one-click copy buttons for username, password and TOTP (with a
  countdown ring). The sidebar has folders (create, rename, delete), organizations and collections,
  and the item types you have items of. The detail pane edits items and attachments.
- **Clone:** *Clone* in the detail pane opens a new item's form filled with the shown item, named
  "… - Clone"; nothing is created until you save. Custom fields, password history, folder and options come along;
  attachments and passkeys stay with the original. An organization item is cloned into the same organization and those of
  its collections you can add items to. An item whose password is hidden from you cannot be cloned.
- **Match rules:** the picker beside each web address in a login's edit form says which pages the address is offered
  on: *Default* (Settings → Browsers → *Match sites by*), *Base domain*, *Host* (with the port), *Starts with*, *Exact* or *Never*. The
  rule is stored in the item, so other Bitwarden apps follow it too. Two rules work differently here: *Base domain* is never
  wider than the setting, so with *Exact host* there it also means the exact host, and a *Regular expression* address is
  never matched as a pattern.
- **Password reports:** the sidebar's *Reports* group lists *Reused* (the same password on several logins) and *Weak*
  (zxcvbn score 0 to 2, which counts the login's username against the password). Selecting an entry runs the report
  and narrows the list to what it found; switching to another entry reuses that report, selecting the shown entry
  again refreshes it, and a report on screen runs again shortly after the vault changes. Both are computed in the daemon from the
  decrypted vault, with no network use; logins in the trash, without a password, or whose password you may not view
  are left out. *Exposed* and *Breached* appear only with their opt-ins below. While *Breached* is selected, the detail
  pane names the breach and the day the password was last set.
- **Collections:** the detail pane's *Move to organization…* moves a personal item into an
  organization's collections, as the official clients' *Assign collections* does. This can't be
  undone: the item can't go back to your personal vault or to another organization. On an
  organization item, *Change…* changes which of its collections it is in. Read-only collections
  stay assigned. An item from before per-item keys that has attachments can't be moved here; use
  the official client for those.
- **Send.** Choose *+ New ▸ Send* (or ⌘N in the Send list), then select *Text* or *File*.
  Enter your text or choose one file up to 100 MB. Give the Send a name, choose when it will be
  deleted (1 hour to 30 days), and optionally set a password, a view limit, *Hide my email*, or
  a private note. Vaultkeeper encrypts the content and copies the link after saving. The row's
  link button or Enter copies it again. Recipients open the link in your server's web vault.
  Share any password separately. You can edit a Text Send and keep its link working.
  *Remove password* and *Delete* are available for both types.
  The tray's *New Send*, the *New Send* hotkey (Settings → Shortcuts, none by default) and
  `vaultkeeper send` open the same form from anywhere. Given options or piped text,
  `vaultkeeper send` fills the form from them; with
  `--send-immediately` it creates the Send with no window, copies the link and prints it. That
  needs *Enable CLI access* and *Let the CLI create Sends* in Settings, both off by default.
  See `vaultkeeper --help` for the options.
- Copied secrets are hidden from clipboard history, and cleared after 30 s (configurable) if the
  clipboard still holds them. The background process does the clearing, so it happens even when
  the windows have closed, and also on lock, log out, account switch and Quit. Time asleep counts.
- **Password Generator:** in the tray menu, its own global hotkey if you set one (Settings → Shortcuts), and
  the *Generate* button on the password field when editing an item.
- **Settings:** tray menu → *Settings*, or ⌘, in the Manager.
- **Sync:**
  - live through the server websocket;
  - also on unlock, every 30 min and *Sync now*;
  - the tray's *Sync now* reads *Syncing…* while it runs, and an open Manager shows *Vault synced*
    or why it failed. Under it the tray menu shows *Last synced 12:04* (the date too, if it was
    not today), or the failure until a later sync succeeds.
- **Offline:** when the server can't be reached the app keeps working from the encrypted cache. A
  toast tells you so, and it syncs as soon as the server is back.
- **Lock:** after *Lock after* of inactivity (Settings → Security; *Never* turns the timer off), on
  sleep or screen lock while *Lock on sleep or screen lock* is on (the default), or from the tray.
  A settings file from an older version with *On sleep / screen lock* becomes *Never* plus that
  switch.
- **Log out on timeout:** *Log out instead of locking* (Settings → Security, off by default) logs
  the account in use out once *Lock after* has passed, with everything *Log out* removes, PIN and
  Touch ID enrollment included. The time goes on after a lock, so a computer that slept or a vault
  you locked yourself is logged out too; an account you have not unlocked since Vaultkeeper started
  is not, nor are your other accounts. Logging in again needs the server, so you can't open the
  vault offline after that. Backups resume once you log in.
- **Broken settings file:** if `settings.json` cannot be read, Vaultkeeper starts with the defaults,
  keeps the old file as `settings.json.broken` and says so once in a window toast.

### Linked fields and passkeys of an item

*+ Linked field* in the edit form of a login, card or identity adds a custom field that points at
one of the item's own fields, such as the username. Name it after the page's input (its `id`,
`name` or label): the Bitwarden browser extension then fills the linked value there. Vaultkeeper's
own extension does not fill custom fields.

A login that holds a passkey shows when it was made in the edit form. *Remove* next to it deletes
the passkey once you save; until then *Keep* takes that back. The website still lists the passkey in
your account there, so first make sure that you can sign in another way, and remove it there too.

## Auto-type

Open the Quick Panel with the hotkey (or the tray) while the login form is in front, pick the
login and press ⌘⇧Enter or its *Auto-type* button. The panel closes, the previous app comes back
to the front and Vaultkeeper types `username`, Tab, `password` as key presses (only the password when
the username is empty). Nothing goes through the clipboard. It works for logins with a password.

- Items with *Ask for master password* need it first: open them in the Manager (⌘O) and confirm,
  then *Auto-type* works until the vault locks.
- Typing starts once you let go of ⌘ and ⇧. It stops, and the next window says why, when the app
  does not come back to the front within a second, when another app (or Vaultkeeper) comes to the
  front while typing, when a modifier key is held down, or when the vault locks.
- Opened with ⌘K from the Manager there is no other app to type into; in the Manager ⌘⇧Enter
  opens the item's URI.

**Accessibility permission.** macOS lets an app send key presses to other apps only with the
Accessibility permission. The first *Auto-type* shows the system's request; allow Vaultkeeper in
System Settings → Privacy & Security → Accessibility, then try again. Nothing is typed until it is
allowed. macOS ties the permission to the app's code signature: a build signed with a certificate
(Developer ID, or `scripts/make-signing-cert.sh`) keeps it across rebuilds; an
ad-hoc signed build is a new app to macOS after each rebuild, so remove the old Vaultkeeper entry
from the list and allow it again.

## Copying on Linux

On KDE, Sway and Hyprland a copy needs no permission: the compositor's data-control protocol takes
it, marked as a secret so clipboard history skips it.

GNOME has no such protocol, so Vaultkeeper copies through the desktop's RemoteDesktop portal, the
only route GNOME gives a background program to the clipboard. The first copy opens GNOME's
*Remote Desktop* dialog:

1. Switch on **Allow Remote Interaction**. GNOME keeps *Share* disabled until you do; there is no
   clipboard-only choice in that dialog.
2. Leave **Clipboard** switched on and press **Share**.

That switch also allows Vaultkeeper to send keyboard input. The copy path never sends any; the
keyboard is in the request only because GNOME stores no grant for a session without a device and
would then ask on every start. The portal offers no way to state a purpose in the dialog, so it
shows none. The grant is kept (`clipboard-portal-token` in the data directory) and later copies ask
nothing; revoke it in the desktop's privacy settings. GNOME shows its orange remote-session
indicator while Vaultkeeper holds the session.

While the dialog is open the Manager and the Quick Panel say *Waiting for clipboard permission*,
and the value lands when you press *Share*; the clear countdown starts then. If you close the
dialog, or leave it unanswered for three minutes, the copy falls back to the plain X11 clipboard
when the session has one (clipboard history may record it there) and fails with a message
otherwise. Vaultkeeper does not ask again for five minutes.

GNOME keeps its own copy of whatever is on the clipboard and offers it again when the owner
lets go. When the clear time comes Vaultkeeper therefore first replaces its selection with an
empty marker, which makes GNOME drop that copy, then releases it and checks what the desktop
reports. If the clipboard still offers the value, the log says the clear failed instead of
reporting it done. A Vaultkeeper that is killed cannot do this, and GNOME then keeps the value.

Limits of that check:

- Clipboard history may already hold the value. Only KDE and the wlroots compositors honour the
  secret mark; a GNOME history extension (GPaste, Clipboard Indicator) records the copy when it is
  made, and clearing the clipboard does not remove it from that history.
- The check looks at what the desktop reports within a quarter of a second after the release. A
  history extension that puts the value back later than that is not noticed.
- It reads back only `text/plain` types. An X11 program that offers the value only as
  `UTF8_STRING` or `STRING` is not recognised as offering text.
- A copy you make in another program is left alone when the clear time comes. If you make it in
  the instant the clear runs, before the desktop has told Vaultkeeper about it, the clear can
  still replace it.

## Auto-type on Linux

Auto-type works in Wayland sessions only; the shortcut is Ctrl+Shift+Enter. Vaultkeeper tries two
routes and the first that works types:

1. **GNOME and KDE:** the RemoteDesktop portal. The first use shows the desktop's "allow keyboard
   control" dialog; the grant is stored (`autotype-portal-token` in the data directory) and later
   uses ask nothing. Revoke it in the desktop's privacy settings. Closing the dialog stops that
   attempt, and Vaultkeeper does not ask again for five minutes.
2. **Sway and Hyprland:** a virtual keyboard (`zwp_virtual_keyboard_v1`, served by wlroots-based
   compositors only), with a keymap generated for the text, so the keyboard layout does not matter
   there and non-ASCII characters work. There is nothing to allow.

**KDE (KWin)** resolves a character in any layout of the session, and even one that no layout has
(`€` or `ö` while Russian is active), so the keyboard layout does not matter there and nothing is
refused because of it. Typing a character of another layout leaves that layout active, so
Vaultkeeper reads the layout through `org.kde.keyboard` before typing and switches back afterwards,
also when typing fails or is cancelled; if that service is missing, it types anyway and leaves the
layout as it ends up.

**GNOME** looks each character up in the keyboard layout that is active and drops one the layout
lacks, and the portal offers no way to choose the layout. So Vaultkeeper reads the session's keymap
while the Quick Panel still has the focus and types only when every character of the login comes
out right in the active layout; otherwise it types nothing and says why (for example `Ж` or `ö` on
a US layout, or Latin letters while a Russian layout is active). When another layout of the session
has every character, the message names it ("switch the keyboard layout to English (US)"); otherwise
switch to a layout that has them all, or copy the password instead. A login whose characters are
spread over two layouts cannot be auto-typed there. With GNOME's "switch input sources
individually for each window", the target window's layout is unknown, so the text must be typeable
in every configured layout. Where the compositor also has a virtual keyboard, a login the portal
route refuses because of the layout is typed through that instead.

On both desktops, with Caps Lock or another locked modifier on, nothing is typed by either route
(on KDE only when the login has letters that Caps Lock would change).

The GNOME check has limits. The layout can still change between the check and the last key, for
example when you switch it while the text is being typed or while the first-use permission dialog
is open (it waits up to 180 seconds). XKB options that switch the layout with a key (such as
`grp:lshift_toggle`) and sticky keys are not modelled. On GNOME with more than four input sources,
or with per-window sources, the target window can get a keymap that was not the one checked.

Where neither exists the window says why (for example that the compositor has no virtual keyboard).
X11 sessions are not supported.

Wayland does not let an app focus another app's window, so the previous window cannot be brought
back as on macOS. Vaultkeeper closes the Quick Panel first, waits a moment for the compositor to
focus the window that was in front, and then types. If you moved the focus meanwhile (a click, a
new window), the text goes to whatever has the focus, so wait for the panel to close before
touching anything. Held modifier keys would be applied to the typed keys (Ctrl+Shift turns Tab
into Ctrl+Tab), so Vaultkeeper keeps the panel open until it sees the keys released and gives up
after two seconds with "Release the shortcut keys and try again". (This wait watches the panel's
own modifier state and has not been verified on a live session yet.) If a Vaultkeeper window has
the focus when you open the panel there is no target and nothing is typed. Typing stops, and the
next window says why, when the vault locks. The panel cannot know which window will receive the
text, so it never says `typing into <app>`.

## Touch ID

Settings → Security → Touch ID → *Enrol* (while unlocked).
- The user key is wrapped to a Secure Enclave key that only works with your currently enrolled
  fingerprints.
- Adding or removing a fingerprint disables Touch ID unlock: unlock with the master password and
  enrol again.
- *Require master password on app start* (off by default) forces the password after every launch.
- *Unlock with Touch ID right away* (off by default; available once Touch ID is enrolled) skips
  the lock window: opening the vault, *Unlock* in the tray, the Quick Panel hotkey, *Ask to unlock
  on start* and an SSH request while locked start the Touch ID prompt at once, and on success go
  straight to what you asked for (Manager, Quick Panel, SSH approval). Cancelling or a failure
  opens the usual lock window (the Quick Panel with its password field for the hotkey); after a
  cancel or failure it does not ask again while that window is open. A cancel shows no error;
  other failures show the reason.
  With *Require master password on app start* the first unlock after launch still needs the
  password. Locking (timer, sleep, ⌘⇧L) never starts a prompt by itself.

## PIN unlock

Settings → Security → *Set PIN* (while unlocked), on macOS, Windows and Linux. A PIN has 4 to 64
characters.
- The lock window and the Quick Panel then ask for the PIN; *Use master password instead* (or
  *Password* in the panel) switches back.
- The PIN goes through the account's KDF, and the key it protects is stored with the OS
  protection (Keychain, DPAPI, systemd-creds), so the PIN works on this computer only. On Linux
  without a working `systemd-creds` a PIN cannot be set: a copy of the files would be enough to
  guess a short PIN offline.
- Five wrong PINs in a row delete the PIN: unlock with the master password and set it again.
- With *Require master password on app start* on, the first unlock after launch needs the master
  password, as for Touch ID. On Linux the setting shows once a PIN is set.
- *Change PIN* replaces it, *Remove* deletes it. Logging out deletes it too.

## Changing the master password

Settings → Security → *Change master password* (while unlocked and online). Enter the current
password, the new one twice (at least 12 characters) and, if you like, a hint.
- The server logs out your other devices, browser extensions and web vault sessions; they need the
  new password. This computer logs in again by itself. With two-step login the login window opens at
  the code.
- Your items are not encrypted again: only the account key is, under the new password. PIN, Touch ID
  and Windows Hello keep working here, and so do your backups, which have their own password. If
  someone else may have had the old password, also rotate the account's encryption key in the web
  vault.
- The hint replaces the one on the server; an empty one removes it. Anyone who knows your email
  address can ask the server to send you the hint, or see it on a Vaultwarden that shows hints, so it
  must not give the password away.
- If the connection breaks at the wrong moment, Vaultkeeper tries the new password to find out
  whether the server saved it. When it can't tell, it says so: log in with the new password first,
  then with the old one.
- Password rules of an organization are not checked.

## Backups and export

Vaultkeeper can keep encrypted copies of your vault in a folder you choose (an iCloud Drive, Syncthing or OneDrive
folder, a USB drive), so losing the server does not lose your data. Settings → *Backup*:

- *Back up automatically*, the folder, *Daily* or *Weekly*, and how many backups to keep (1 to 99, 7 by default).
- *Set password*: the backup password, entered with your master password. It is stored in the vault's account folder,
  encrypted with your account key. Nobody can recover a forgotten backup password: the backups can't be opened without it.
- *Back up now* runs one at once; the line next to it says when the last one ran, or why it failed.
- *Export vault…* writes the same kind of file once, with a password you type for it, into a folder you pick. Exports are
  named `vaultkeeper-export_…` and are never deleted by the schedule.

**When it runs.** The daemon needs the unlocked vault to read it, so a backup runs while the vault is unlocked, online
and synced, once the last one is a day (or a week) old; a vault that stays locked is backed up at the next unlock. When
nothing changed since the last backup, no new copy is written. A failed run is tried again after an hour, and so is
a run that lost the connection to the server: it writes nothing. An item or attachment that can't be read at all (a
file the server no longer has) is left out and counted; Settings and the tray say how many. The tray menu
warns when backups are on but not set up, when the last one failed, and when the newest is older than twice the
schedule; clicking the warning opens Settings.

**What a backup is.** Each backup is one or two files named after the account and the time (UTC):

- `vaultkeeper-backup_<email>-<server>-<id>_<date>-<time>.json` (`<id>` is a short hash of the account id): a password-protected Bitwarden export ("encrypted JSON",
  the format the Bitwarden clients write with *File password protected*), encrypted with the backup password and your
  account's KDF settings (PBKDF2 at least 600,000 iterations). It holds every item you can see outside the trash,
  including organization items and archived ones (Bitwarden's format has no archive flag, so those import as active). Bank account, driver's license and passport items, which Bitwarden's
  import does not take, become secure notes with their values as custom fields. For an organization
  item in a *hide passwords* collection, the password, hidden-field values and password history are
  left out of the export, as they are everywhere else in the app, and an organization's own markers
  (CLI access, SSH skip-approval) are not carried out into the file. A login's web address that fails its integrity
  check is left out too and counted with the items that could not be read. A scheduled backup that leaves out more than
  the one before it doesn't remove older backups.
- `…_attachments.zip`, only when items have attachments: the attachments, in folders named by item id, in a zip
  encrypted with AES-256. Its password is random and is stored in the JSON as a secure note named *Vaultkeeper backup
  attachments (date)*. A zip password is far cheaper to guess than the JSON's, so it is never the backup password.

Files are written under a hidden `.vaultkeeper-….part` name and renamed when complete, so a sync service never
uploads half a backup; the JSON is read back and checked before it is published. Only this account's scheduled backups
in that folder are ever deleted, and only after a backup that left out no more than the one before it, and never after
one of an emptied vault. Changing the backup password makes a new backup due at once. The file names show the
account's e-mail and server to anyone who can see the folder; the item names, attachment contents and everything else
are encrypted. Item ids and attachment file names are visible in the zip's listing.

**Restoring in Vaultkeeper.** Settings → Backup → *Restore or import* → *Choose file…*, then pick the file:
- a Vaultkeeper backup's `.json` (its `_attachments.zip` is found next to it, and its attachments are restored too);
- a Bitwarden export: `.json` (plain, password protected, or "account restricted" when it comes from this same
  account) or the `.zip` with attachments;
- a file of another password manager (see *Importing from another app* below).

Vaultkeeper asks for the file's password only when it needs one; for its own scheduled backups it tries the stored
backup password first. Restore only adds: items already in the vault (the same item, or one with the same content) are
left as they are, items in the trash are counted but not brought back (restore them from the trash), and folders are
matched by name. Organization items land in your personal vault. Running a restore again is safe: it adds only what is
still missing, and gives an item an earlier restore created the attachments that run left out. A restore stops when
the vault locks or the server can't be reached; run it again to continue. Keep a Vaultkeeper backup's file names as
they are: the attachments zip is found by its name.

**Importing from another app.** The same *Choose file…* button takes:
- a CSV export of Chrome, Edge, Firefox, Safari, Bitwarden, LastPass, 1Password, Dashlane, NordPass, Proton Pass,
  KeePass or KeePassXC. Any other CSV file works too when its first row names the columns in English, with at least
  `password` and one of `name`, `username`, `email` or `url`. Values of columns Vaultkeeper does not know become hidden
  custom fields. A row with more values than the first row has columns is left out and counted.
  KeePassXC also writes deleted entries to its CSV, and they are imported into a folder named `Recycle Bin`: empty the
  bin before the export, or import the `.kdbx` file instead.
- a KeePass database (`.kdbx` version 3 or 4). Vaultkeeper asks for its password. Groups become folders, and TOTP secrets,
  additional addresses, custom strings, tags and the last 5 old passwords come along. Left out: the Recycle Bin, expiry
  dates, icons and attachments (the attachments are counted in the result). A database over 64 MB is refused; its
  attachments are usually what makes it that large, so import a copy without them.

An entry without a username, password, address or TOTP secret becomes a secure note. As with a restore, entries already in
the vault are left as they are, so importing the same file twice adds nothing. Databases that also need a key file or a
hardware key, KeePass 1 files (`.kdb`) and KeePass XML exports can't be imported: save the database as `.kdbx` with only a
password first. A CSV file holds your passwords unencrypted, so delete it once the import is done.

**Restoring elsewhere.**
1. In the web vault of a Bitwarden or Vaultwarden server: *Tools* → *Import data*, format *Bitwarden (json)*, choose the
   `.json` file and enter the backup password. Organization items land in your personal vault.
2. For the attachments, find the note *Vaultkeeper backup attachments* among the imported items, copy its password, and
   open the zip with 7-Zip, Keka or The Unarchiver (macOS's Archive Utility can't open AES zips). Then attach the files
   to their items again; the folder names are the original item ids.

Try a restore into a test account once, so you know the password and the steps work before you need them.

On Linux with the Landlock sandbox (`VAULTKEEPER_LANDLOCK=1`) a restore can read files in the backup folder only. The
backup folder is allowed when the daemon starts: a
folder chosen later, or a drive mounted later, needs a restart. Refused, after links are resolved: a folder that
contains your home directory or Vaultkeeper's own files, and inside your home any hidden folder (`~/.ssh`,
`~/.config`, …) and the cache folder.

## Login requests from other devices

When another device uses *Log in with device* for the active account, Vaultkeeper (unlocked) shows
a *Login request* window with the device type, its IP address, the time and the fingerprint phrase.
*Confirm login* only when the other device shows the same phrase: it gets the key to your vault.
*Deny login* refuses it; closing the window leaves the request unanswered until it expires
(15 minutes). Requests arrive over the live sync connection, and the list is also checked after
each sync.

## SSH agent

The agent is off by default. Settings → SSH agent → turn on *SSH agent* (the socket path has a copy button there). The keys come from the vault's SSH-key items. The socket is
`~/Library/Application Support/vaultkeeper/ssh-agent.sock`.

Your `~/.ssh/config` currently points every host at the App Store Bitwarden agent:

```
Host *
    IdentityAgent ~/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock
```

To switch to Vaultkeeper, change that line to:

```
    IdentityAgent "~/Library/Application Support/vaultkeeper/ssh-agent.sock"
```

Rollback: restore the old line.

To try it without editing the config:

```sh
SSH_AUTH_SOCK="$HOME/Library/Application Support/vaultkeeper/ssh-agent.sock" ssh-add -l
ssh -o 'IdentityAgent "~/Library/Application Support/vaultkeeper/ssh-agent.sock"' -T git@github.com
```

Each sign request opens an approval window (process and key fingerprint, auto-deny after 30 s).
- *SSH requires Touch ID* asks for a fingerprint after you click Approve.
- *SSH requires approval* can be set to *Allow remembering*. The prompt then has *Don't ask again for
  this key*: *Ask every time* (the default), 5, 15 or 30 minutes, 1 hour, or *Until lock*. The key is
  not asked again until the time is up or the vault locks, whichever comes first. If the vault
  never locks by itself, *Until lock* is not offered and nothing is remembered for longer than
  1 hour. A key remembered for a local request still asks when a request comes through a
  forwarded agent; remembering it there covers both.
  In the prompt, ↑ and ↓ change the choice (they stop at the ends) and Return approves with it.
- Remembered keys are listed in *Settings → SSH & CLI → Remembered keys*, with the time each one ends and
  a *Forget* button per key (*Forget all* with two or more). While the SSH agent is on and the vault is
  unlocked, the tray menu also has *Forget SSH approvals (N keys)*; the key asks again on its next
  request.
- *Use without approval* (in an SSH key's edit form) signs with that key with no prompt and no
  *SSH requires Touch ID* check while the vault is unlocked; the form warns when that setting is on.
  Requests through a forwarded agent still ask unless *Also for agent forwarding* is ticked too. The
  option is stored in the item (as reserved custom fields), so it follows the key to every device.
  Keys that ask for the master password and keys in an organization always ask. A request counts as
  forwarded only when the client says so (OpenSSH 8.9+ `session-bind`); clients that do not, such as
  older OpenSSH or some library-based tools, look local.
- The agent holds keys only while the vault is unlocked. While it is locked, `ssh-add -l` or a
  connection shows the unlock window first and continues after you unlock. While logged out the
  agent lists no keys.

### SSH agent on Windows

The agent listens on the named pipe `\\.\pipe\openssh-ssh-agent`, which is where Windows OpenSSH
(`C:\Windows\System32\OpenSSH\ssh.exe`) looks, so there is no `IdentityAgent` line or
`SSH_AUTH_SOCK` to set. Settings → SSH agent shows the pipe name instead of a socket path.

- The built-in *OpenSSH Authentication Agent* service uses the same pipe name. Stop and disable it
  (`Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled`), or Vaultkeeper's agent
  cannot start. If it is still running, Settings shows that message and turns the
  toggle back off; run those two commands in an administrator PowerShell, then turn the agent on again.
- Git for Windows bundles its own `ssh`, which does not use the pipe. Point Git at the Windows one:
  `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`.
- WSL cannot open a Windows pipe directly; it needs a relay such as `npiperelay` that exposes the
  pipe as `SSH_AUTH_SOCK` inside the distribution.
- *SSH requires Windows Hello* asks for a Windows Hello gesture (face, fingerprint or PIN) after
  you click Approve.

## Browsers

Firefox, Firefox-based browsers (LibreWolf, Waterfox, Zen, Floorp and GNU IceCat) and Chromium-based browsers
(Chrome, Edge, Brave, Vivaldi, Opera, Arc, Helium and Chromium) can fill logins
from Vaultkeeper and offer to save new or changed passwords. The
browser extension is a thin client: it holds no password, key or copy of the vault. Matching, every
decision and every prompt are in Vaultkeeper's own windows.

1. Settings → Browsers → turn on *Browser integration*. *Detected browsers* lists the browsers found on
   this computer; turn on *Use with …* for the ones you use (all are off at first). This writes the native messaging
   connection file for each of them and every release channel you have
   (`~/Library/Application Support/<browser>/NativeMessagingHosts/org.vaultkeeper.browser.json`). The
   Firefox-based browsers all read Firefox's file, which stays while any of them is on.
   Integration starts only with the signed app build; otherwise the state line says why.
   Vaultkeeper checks the signature of the browser that starts it. A browser it cannot check (pure
   Chromium on macOS and Windows; LibreWolf and Floorp on Windows; IceCat outside Linux packages; Zen and
   Waterfox tarball, AppImage or Flatpak installs; portable or self-built browsers) is refused unless you turn on
   *Allow unverified browsers*. Keep that off: while it is on, any program running under your account
   can pose as a browser and ask to connect. An unverified browser always shows the picker and never
   fills on its own, and a browser paired as a verified one cannot be reused from an unverified one.
   A browser started for automation or debugging (with switches such as `--load-extension`,
   `--remote-debugging-port` or `--headless`) also counts as unverified.
2. Install the extension (see `browsers/README.md`). Every Firefox-based browser uses the Firefox Add-ons
   extension. Every Chromium-based browser uses the Chrome Web
   Store extension or the same zip loaded unpacked (Edge and Opera ask you to allow extensions from
   other stores first). Then open its popup. The first connection opens a
   *Connect <browser>?* window with a code. Check that it matches the code in the extension popup,
   then click *Connect*. *Deny* is the default; Return does not approve.

   **Safari** (macOS) needs no download: its extension comes with the app, which must be in the Applications folder. Turn on *Use with Safari*, then tick
   Vaultkeeper in Safari → Settings → Extensions, and click its toolbar button. Safari asks for each website whether
   the extension may read it; *Always Allow on This Website* is enough to fill there, and pairing needs no website at
   all. Passkeys are left to Safari.
3. **Fill:** click the Vaultkeeper icon in a login field, press ⌘⇧L, or use the popup's *Fill this
   page*. A native window lists the logins saved for the site; pick one with the arrows and Return.
   When only one login matches the site it is filled at once, with no window, once you have picked a
   login for that site in this browser (see the setting below).
   Later fills of the same site in the same browser session need no window until the vault locks, the
   Mac sleeps or the screen locks. *Choose another login…* in the popup always shows the window.
   Picking a login saved for a different site asks for a second confirmation (the default is *Cancel*).
   After you confirm, a small *Add this address?* window may offer to add the site to that login so
   it matches (and fills at once) next time. It is offered only when one of the login's saved
   addresses has exactly the same site name under another ending: `site.com` and `site.io`, or
   `example.co.uk` and `example.com`. A different name such as `site.another.com`, a lookalike with a
   different letter (`sitе.com` with a Cyrillic "е") and sites on shared hosts such as `github.io`
   are never offered. Nothing is changed unless you click *Add*, and *Not now* is not asked again
   for that login and site until Vaultkeeper restarts.
   Logins that require the master password ask for it in the window.
   When Vaultkeeper cannot tell a login form from a sign-up form (one password field and a button
   such as *Next*, beside a *Create account* link or on a registration page), the icon opens a
   menu with *Fill a saved login* and *New account: use a strong password* instead of filling at
   once.
4. **Locked vault:** a fill shows the unlock window first and continues after you unlock.
5. **Save:** after you sign in with a new account or a changed password, a small *Save login?* or
   *Update password?* window appears in the top-right corner without taking focus from the browser,
   so answer it with the mouse. It also times out after 30 s (*Not now*). *Never for this site*
   stops the offers for that site. Nothing is offered in private windows, on unencrypted sites other
   than local ones, or when the stored password is already the same.
6. **New passwords:** on a sign-up or change-password form, click the shield in the new password
   field and choose *Use a strong password*. Vaultkeeper generates one with your Password Generator settings,
   fitted to the field's length limits (a passphrase that does not fit becomes a password), and fills
   it into the password and repeat-password fields. A locked vault shows the unlock window first.
   When you submit the form, *Save new login?* (or *Update password?* on a change form) appears even
   if *Offer to save logins* is off; *Never for this site* still applies. A form with neither a
   username nor a current-password field may be a sign-up or a reset by email link, so *Save
   password?* lets you pick one of the site's logins or *New login* (saved without a username).
   Only the field you opened the menu on and empty password fields are filled.
   To make a second account on a site where you already have one, choose *New account: use a
   strong password*: an email Vaultkeeper filled for the existing login is cleared so you can type
   the new one, and the submit offers *Save new login?*. If you leave the username empty,
   *Save password?* lets you choose *New login*. Keeping the old username would offer to update
   the existing login's password instead. In a private window
   the password is filled and listed in the Password Generator, but no save is offered. Until a login holds it, the password is kept sealed with
   your vault key for 24 hours, also through a lock, and listed under *Unsaved passwords from
   websites* in the Password Generator window, where you can copy it, save it as a login or remove it. Log
   out, switching accounts and quitting the app drop the list. A page that changes the filled value
   gets a warning and no save offer. The page's `passwordrules` and `pattern` attributes are not
   read yet; only `minlength` and `maxlength` are.
7. **Passkeys:** when a site creates a passkey, a *Save passkey?* window offers to keep it in a
   new login or in one of the site's logins (the one with the same account name is chosen if there
   is one; a login that already holds this site's passkey is not offered, and neither is one that
   asks for the master password when Touch ID is the check). When a site asks for one the vault
   holds, *Sign in with a passkey?* lists them. Both windows work like the save window (no focus
   taken, 30 s), and both ask for Touch ID before anything is signed or stored. Where no biometric
   is available (Linux, or a Mac without Touch ID) the same window asks for your master password
   after you click *Sign in* or *Save* (60 s), and that covers logins that ask for the master
   password too. Passkeys are stored as the Bitwarden clients store them, so
   passkeys made here work in Bitwarden and the other way round. Everything else goes straight to
   the browser's own passkey dialog, so a security key keeps working as before: *Not now*, a
   refused Touch ID, a locked vault (unlock Vaultkeeper and try again), a site the vault holds no
   passkey for, a site that asks for a security key, logins that ask for the master password
   (while Touch ID is the check), and requests from a frame of another site. Passkeys in the username field's
   suggestion list (conditional mediation) are left to the browser too. Turn off *Save and use
   passkeys* in Settings → Browsers to leave every site to the browser's own passkeys.
8. **Settings:** *Require Touch ID to fill* (asked for every fill, including remembered ones and single matches), *Fill at once when only one login matches* (on by default: with exactly one saved login for an encrypted page, no picker is shown once you have picked a login for that site in this browser; the first fill of each site, sites with several matches, `http` pages and re-prompt items still show it),
   *Fill remembered logins when a page opens* (off by default: a login you picked before is filled as an encrypted
   page loads, with no click, only while the vault is unlocked and Touch ID is not required; the trade-off is that
   scripts on that page can read what was filled without you asking for it),
   *Offer to save logins*, *Copy TOTP code after filling*
   (the code goes to the clipboard and is cleared like other copies) and *Match sites by* (*Domain*
   or *Exact host*, for saved addresses without their own rule; a saved address's own match
   rule from the Bitwarden web vault always wins). *Paired browsers* lists each connection with its
   fingerprint, when it last used the vault (a fill, a save, a passkey or a generated password, such
   as *Last used 3 Dec, 14:05*) and a *Remove* button; a browser unused for 3 months is marked, as
   it may be left over. Removing it closes that browser's live connection.

The activity log is `~/Library/Logs/vaultkeeper/browser.log`: time, browser, host and item id of
every fill and how it was released (`picker`, `remembered`, `single` or `auto`), never a secret.

The login you pick for a site is remembered for that paired browser until you log out, so the next fill on the
same site skips the picker, also after restarting the browser or the app and after the vault was locked. Logging
out, switching accounts and removing the browser under *Paired browsers* forget it. Touch ID, if required, is still
asked for.

Known limits:

- Malware running as your macOS user can drive a real browser with a copied profile, so pairing and
  the browser signature check are barriers, not guarantees. Nothing is released without a click in a
  Vaultkeeper window, and a remembered login belongs to one paired browser and ends at log out.
- A filled password can be read by scripts of the page it was filled into (for example after XSS).
- JavaScript strings cannot be wiped; the extension keeps a credential only for one message hand-off.
- The parent-process check can be bypassed by starting the host and then replacing its parent.
- Equivalent-domain lists are not supported. Filling on page load is off unless you turn on *Fill remembered logins when
  a page opens*; it covers only remembered picks on encrypted pages, never asks to unlock, and never starts the app on a
  page load. The extension connects when the browser starts (only once it has been paired before; this starts the app
  if it is closed, as a click on the extension does), and a fill on a restored tab waits up to 3 s for that connection.

To remove a browser, turn off *Use with …* (the connection file is deleted), remove the pairing,
and remove the extension in the browser.

## Start at login

Settings → Security → *Start at login*. This installs `~/Library/LaunchAgents/vaultkeeper.plist`, which
starts `vaultkeeper tray`, so only the menu bar icon shows. *Ask to unlock on start* opens the unlock
window at launch. With no account added yet, the sign-in window opens instead.
- Enable it from the copy in `/Applications`, because the agent stores the path of the executable
  that enabled it.
- To remove it: turn the setting off, or `rm ~/Library/LaunchAgents/vaultkeeper.plist`.
- After a crash macOS starts Vaultkeeper again (`KeepAlive` on a failed exit); *Quit* from the tray
  stays quit. An agent written by an older version is updated on its next start at login.

## Lock on Linux

Vaultkeeper follows `systemd-logind` and the desktop's screensaver service, so sleep, logout and a
screen lock from GNOME, KDE, Omarchy or `loginctl lock-session` lock the vault. Sway and Hyprland
have no screensaver service: make the idle daemon lock through logind, so Vaultkeeper hears it.

```
# sway: ~/.config/sway/config (the `lock` hook fires on logind's Lock signal)
exec swayidle -w lock 'swaylock -f' before-sleep 'loginctl lock-session' \
    timeout 300 'loginctl lock-session'

# hyprland: ~/.config/hypr/hypridle.conf
general {
    lock_cmd = pidof hyprlock || hyprlock
    before_sleep_cmd = loginctl lock-session
}
listener {
    timeout = 300
    on-timeout = loginctl lock-session
}
```

## System protection

Settings → *System protection* (at the bottom, closed until you open it; Linux only) lists what
Vaultkeeper uses on this computer to keep your vault away from other programs. The header counts
the protections: `7 of 9 protections active · 1 limited · 1 off`. Each row says what it protects
you from, how it is used here and, in small type, the technical name. Anything that needs a look
is repeated first under *Needs attention*, with a *How to turn it on* list when there is
something to do. *Re-check* probes again after you fixed something, *Copy details* copies the
report for a bug report.

| State | Meaning |
| --- | --- |
| Active | The strongest mechanism is in use, no caveat. |
| Limited | It works, with a stated weakness (for example sign-in data sealed by a host key only). |
| Off | Not in use; Vaultkeeper still runs. The app sandbox is Off until you turn it on. |
| Missing | A required protection has no working mechanism; the start was overridden. |

The desktop integration rows (tray icon, desktop portal, notifications, global shortcuts) are
listed but not counted in the header.

`vaultkeeper security status` prints the same rows and header; `vaultkeeper security status
--technical` prints the raw chain table, and `vaultkeeper security requirements` says what
Vaultkeeper needs from the system and how to fix it. The sandbox, memory-reading and shortcut rows
exist only in the running app, so the command names them and points to Settings.

When a required protection is missing, Vaultkeeper refuses to start and prints why. Two ways to
start anyway:

- `vaultkeeper --skip-security-issues` starts once.
- `vaultkeeper security accept` accepts the issues refused right now for every later start (the
  list shows under *Accepted issues* in Settings and takes effect at the next start). A new issue
  refuses again.

A window of a process started this way carries the "Security issues skipped" badge.

### Turning the app sandbox on

The Landlock sandbox is off by default, because it also blocks opening files outside
Vaultkeeper's own folders. To turn it on for every start:

1. Create `~/.config/environment.d/vaultkeeper.conf` with one line: `VAULTKEEPER_LANDLOCK=1`
   (`mkdir -p ~/.config/environment.d && echo VAULTKEEPER_LANDLOCK=1 > ~/.config/environment.d/vaultkeeper.conf`).
2. Log out and back in.
3. Open System protection again: *App sandbox* should read Active.

`environment.d` reaches programs started by the systemd user manager (GNOME, KDE Plasma, Hyprland
through UWSM). On plain Sway also add `export VAULTKEEPER_LANDLOCK=1` to `~/.profile`. To try it
once first, quit Vaultkeeper and run `VAULTKEEPER_LANDLOCK=1 vaultkeeper`. With the sandbox on,
attach files from inside `~/.cache` or Vaultkeeper's own folders. Do not edit Vaultkeeper's
`.desktop` files: the app rewrites them.

### Sealing sign-in data to a security chip

*Sign-in data on disk* is Limited when `systemd-creds` has only the host key. Check
`systemd-creds has-tpm2`; if the firmware has a TPM that is off, enable "TPM 2.0" (fTPM, PTT) in the
UEFI setup, or add a virtual TPM to a virtual machine. Vaultkeeper looks for the chip only when
it starts, and data already on disk keeps its old key until it is saved again, so restart
Vaultkeeper and sign out and in to re-seal it now.

## Updates

The tray item above *Quit* checks for a new release on GitHub. Settings → Security → *Update automatically*
(on by default) checks once a day, downloads a new version in the background and installs it once the
vault is locked and no window is open; Vaultkeeper then restarts in the menu bar and you unlock it as
after any restart. With the setting off, nothing is checked until you click *Check for Updates…*, and a
downloaded update waits for *Install Vaultkeeper X and Restart*.

- An update installs only when it is signed like the running app (the maintainer's Developer ID) and uses
  the hardened runtime; anything else is discarded. It is unpacked and checked in
  `~/Library/Application Support/vaultkeeper/update/`, then swapped into place in one step.
- Updates downloaded by the app are not quarantined, so macOS does not ask to confirm them again.
- If macOS refuses to replace the app, or a copy cannot replace itself, the item only offers *Download Vaultkeeper X…*, which opens the release page:
  for example a copy run from the disk image or from Downloads, one in a folder you may not write to (a standard
  account and `/Applications`), or a build signed ad hoc.
- The previous version stays in `update/previous.app` for a minute after the restart. If the new one
  does not start, quit Vaultkeeper and move `previous.app` back to `/Applications/Vaultkeeper.app`.
- When the running copy was started at login (by launchd), it exits with status 75 so that launchd
  starts the new one; otherwise it opens the new one itself.

## Language

Settings → Appearance → Language: *System (default)* follows the system's language when Vaultkeeper has it and is
English otherwise; or pick a language from the list. The change shows at once in every open window and in the tray
menu, and an open form keeps what you typed. Dates follow the chosen language; times are always 24-hour.

Some texts stay as they are: messages your server writes, dialogs the system draws, the operating system's own error
text inside a message, the command line and the logs (English). The browser extension follows the browser's own language instead.

## Themes

Settings → Appearance → Theme: *System* (follows macOS live), *Light*, or *Dark*. Text size is there too.

**Show site icons** (Appearance, on by default) puts each login's website icon in place of its type glyph, in the
lists and in the browser's *Fill login* picker; a site without an icon keeps the glyph. The icons come from your server's `/icons/<host>/icon.png`, as in the official clients, so the server learns which sites
you have logins for. A server set up with an external icon service (Vaultwarden's `ICON_SERVICE`) redirects there,
so that service learns the site names too; only https redirects to public hosts are followed, with no `Referer`.
Switch the setting off to keep your sites to yourself. Icons load only for the rows on screen, after scrolling or
typing pauses, and stay in memory only: the daemon keeps them until the vault locks, and nothing is written to disk.

**Check passwords against known breaches** (Security, off by default) adds the *Exposed* report. Vaultkeeper then
also contacts api.pwnedpasswords.com (Have I Been Pwned's Pwned Passwords range API) when you open a report: for each
password it sends only the first 5 characters of the password's SHA-1 hash, with padding enabled, and compares the
returned list itself, so neither the password nor its full hash leaves the app. The *Exposed* entry does this, and so
does *Breached* once *Exposed* has been opened in the same window while both checks are on (one run then keeps both
counts); *Reused* and *Weak* stay local even with the setting on. The request carries no token or account detail; lookups for
different prefixes run a few at a time in random order. The check is all or nothing: a failed lookup (rate limit,
outage), a minute without finishing, or being offline stops it, and *Exposed* then shows no count and says the
passwords were not checked, while *Reused* and *Weak* are unaffected. Turning the setting off stops lookups still
running. Counts stay in memory, by item and revision, until the vault locks, and nothing is written to disk.

**Check my sites against known breaches** (Security, off by default) adds the *Breached* report. Opening it, or
*Exposed* after *Breached* was opened in the same window with both checks on, downloads the whole public list of breached sites from haveibeenpwned.com (`/api/v3/breaches`, no key) and
matches it on this computer: no address, domain or other vault data is sent, and the request carries no token. A login
is listed when a breach of its site (by registrable domain, so `accounts.example.com` matches a breach of
`example.com`) happened on or after the day its password was last set, as the server's password revision date says,
or the item's creation date when the password never changed. Only breaches that leaked passwords count; lists marked
fabricated, spam, malware or stealer logs are ignored, and so are addresses saved as regular expressions. The list is
kept in `site-breaches.json` in the data directory (it is public data, not encrypted) and fetched again once it is a
day old. When that fails or the app is offline, the older copy is used and a notice gives its date; after a failure
the app waits 15 minutes before asking again, while a download cut short by locking or by turning the setting off is
retried by the next report. With no copy at all, *Breached* shows no count. While *Breached* is shown, a warning about
its list comes before one about the password lookups.

Settings → Shortcuts → *Quick Panel* / *Password Generator* / *New Send* are shortcut recorders: click one,
it shows *Press a shortcut…*, then press the combination. It needs ⌘, ⌥ or ⌃ (⇧ can be added, but
not on its own) plus a letter, digit, Space, F1–F12, Return, Tab, an arrow or one of
`` ` \ [ ] , - . ' ; / = ``. It is saved at once and works system-wide straight away. Esc or
clicking elsewhere cancels; Delete or Backspace removes the Password Generator or New Send hotkey (the Quick
Panel always keeps one). No two can be the same shortcut. Keys are recorded by their position on the
keyboard, as macOS matches global shortcuts, so ⌥ letters and non-Latin layouts record the key
itself. While a recorder waits, Vaultkeeper's own global hotkeys are off, so pressing the current
Quick Panel hotkey records it instead of opening the panel. They come back when recording ends,
when Settings closes, if the window process goes away, and in any case after 30 s. A combination
another app or macOS holds as a global shortcut still never reaches the recorder.

## Files

| Path | Content |
|---|---|
| `~/Library/Application Support/vaultkeeper/` | settings, encrypted vault cache per account, sockets (mode 0600) |
| `…/vaultkeeper/browsers.json`, `browser.sock` | browser pairings (public keys only) and the browser socket |
| login keychain, items prefixed `vaultkeeper` | refresh tokens |
| `…/vaultkeeper/backups/<id>.json` | the backup password (encrypted with the account key) and the last backup's result; kept when you log out, so signing back in resumes the backups |
| `~/Library/LaunchAgents/vaultkeeper.plist` | only with *Start at login* |
| `~/Library/Logs/vaultkeeper/daemon.log`, `ui.log`, `browser.log` | logs of the two processes, at most 1 MiB each plus one older `.1` file; not meant to hold secrets |

To uninstall:
1. Log out of each account in the app, then quit it.
2. `rm -rf /Applications/Vaultkeeper.app "$HOME/Library/Application Support/vaultkeeper" ~/Library/LaunchAgents/vaultkeeper.plist ~/Library/Logs/vaultkeeper`.

## Not supported

Compared with the official Bitwarden clients, Vaultkeeper does not do the following.

- **Two-step login:** the older Duo prompt shown inside the page (Duo's iframe, before the Universal Prompt) is
  not supported; every other method works (see *Log in* above).
- **Account management:** creating an account, changing the KDF settings, rotating the encryption key, and setting up
  or changing two-step login. Do these in the web vault.
- **Import** from another password manager without a file (signing in to it), or from formats other than those under
  *Importing from another app* above. Use the web vault or another Bitwarden client for those.
- **Organization administration:** policies, members, groups and the admin console. Vaultkeeper only reads
  organizations and assigns items to their collections.
- **Other sign-in methods:** SSO and API-key login. Use the master password or *Log in with device*.
- **Equivalent domains** for autofill: a login matches its own domain only.
- **Log in with device** works only from a device that has logged in to the account before, because
  Vaultwarden takes a request only from such a device.

## Emergency access

*Emergency access* (sidebar, below Send) lets someone you trust recover your vault, and lets you be that
person for others. It works with Vaultwarden's emergency access: invitations are sent by the server, so it needs
its mail settings.

**Trusted contacts (you are the grantor).**
1. *+ Invite contact*: enter their email, choose *View* (they read your vault) or *Takeover* (they set a new master
   password for your account), and a wait time. They must already have an account on the server.
2. When they accept, the contact shows *Accepted*. Choose *Confirm…*, and compare the five words with what they see in
   their own app before confirming. Confirming sends them your vault key, encrypted to their key; if the key changed
   since you looked, nothing is sent.
3. When they ask for access the contact shows *Recovery requested*. You can *Approve* at once or *Reject*. Without an
   answer the server approves after the wait time.

**You are trusted by (you are the grantee).**
1. Open the invitation email and copy its link. *Accept invitation…* takes that link. A grant only appears in your list
   after you accept.
2. After the grantor confirms, *Request access* starts the wait time.
3. Once approved, a *View* contact can *View vault*: a read-only list of the grantor's personal items, with copy
   buttons and the usual clipboard clearing. A *Takeover* contact can *Take over account…*, which sets a new master
   password for the grantor's account. The new password needs at least 12 characters. This cannot be undone; the grantor is locked out until they use the new
   password. Its encryption settings (KDF) are the ones the server reports for the grantor's account, within the app's
   usual limits. A contact has one of the two powers, not both.

Decrypted items from *View vault* stay in memory only while the viewer is open; leaving it, switching sections or
locking drops them. Organization items of the grantor are not included. Changes need the server to be reachable.

## Command line

```
vaultkeeper              start (or ask the running instance) and open the vault window
vaultkeeper tray         menu bar only
vaultkeeper search       open the Quick Panel, as its hotkey does (no vault window)
vaultkeeper generator    open the password generator, as its hotkey does
vaultkeeper send         open the New Send form, as its hotkey does; with options or piped text,
                         fill it or create the Send from the terminal (see vaultkeeper --help)
vaultkeeper run -- CMD   start CMD with vk://<key>/<field> references in its environment (or in
                         --env-file files) replaced by the values; needs Enable CLI access
vaultkeeper --mock       run on a built-in demo vault (master password: mock), touches no real data
```

The earlier spellings `--tray`, `--daemon`, `--search`, `--generator` and `--new-send` still work, so existing shortcut bindings and
start-at-login entries keep running; Vaultkeeper rewrites its own start-at-login entry to `tray` on the next start.

## Development

```sh
scripts/check.sh                                            # fmt + clippy (also the pre-commit hook)
SLINT_BACKEND=winit-software cargo nextest run --workspace  # unit + integration tests (needs cargo-nextest)
scripts/e2e.sh                                              # e2e against docker Vaultwarden + Mailpit
```
