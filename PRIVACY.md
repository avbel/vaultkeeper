# Privacy policy

Applies to the Vaultkeeper desktop app and the Vaultkeeper browser extension for Chrome and other Chromium-based browsers, Firefox, and Safari. Last updated
2027-01-01.

## Summary

Vaultkeeper has no servers, no accounts of its own, no analytics and no advertising. The developer receives no data
from you.

## Browser extension

The extension is a thin client for the Vaultkeeper app on the same computer. It talks only to that app, through the
browser's native messaging (in Safari, through the app extension inside the Vaultkeeper app), and never sends
anything over the network.

What it handles, and only to fill or save logins:

- **The address of the page** (origin and path) where you ask to fill, save, or use a passkey, so the app can find the
  matching logins.
- **The username and password you submit** on a login form, passed to the app, which asks you whether to save them. Nothing
  is stored unless you confirm in the app.
- **Passkey requests** a site makes, passed to the app so you can sign in with or save a passkey from your vault.
- **The login you choose in the app**, which the extension types into the page and then discards.

What it stores: a key pair that pairs this browser profile with the app, kept in the extension's own storage. It never
stores your vault, your master password or a list of logins.

It does not read or keep your browsing history, does not send page content anywhere, and does not run code fetched from
the internet.

## Desktop app

Apart from update checks and the optional breach checks (below), the app connects only to the Vaultwarden (Bitwarden-compatible) server you sign in
to, and, if you enable website icons, fetches them through that server. Your vault is cached on disk encrypted; the refresh token is kept in the macOS
keychain. Data sent to your server is governed by whoever runs that server.

Backups and exports are written only to the folder you choose. If that folder is synced (iCloud Drive, OneDrive,
Syncthing), the sync service receives the encrypted files and their names, which include the account's e-mail address and
server. The attachments zip encrypts each file's contents, but its listing shows each attachment's file name and the id of
its item.

With *Update automatically* on (the default), the app asks GitHub's API once a day for the latest Vaultkeeper release
and downloads it from GitHub when it is newer. Like any web request, this shows GitHub your IP address, and the request
names the installed Vaultkeeper version; nothing else is sent. With the setting off, the app contacts GitHub only when
you click *Check for Updates…*.

With *Check passwords against known breaches* on (off by default), selecting the *Exposed* report contacts
api.pwnedpasswords.com, the Pwned Passwords service of Have I Been Pwned. When *Check my sites against known breaches*
is also on, the *Breached* report runs this lookup too once *Exposed* has been opened in the same window, so both
counts stay current; nothing else contacts the service. For each password the app
sends only the first 5 characters of its SHA-1 hash (the service's k-anonymity range lookup, with padding), never the
password, the full hash, a username, an item name or any account detail, and compares the returned list on your
computer. Like any web request, this shows the service your IP address. The *Reused* and *Weak* reports never use the
network, whatever the setting. While the app is offline, no lookup is made. Turning the setting off stops lookups
still running, and the app then no longer contacts that service. Breach counts stay in memory, by item, until the vault
locks; nothing is written to disk.

With *Check my sites against known breaches* on (off by default), selecting the *Breached* report downloads the public
list of breached sites from haveibeenpwned.com when the saved copy is a day old or missing. If both checks are on, the
*Exposed* report also does this once *Breached* has been opened in the same window. After a failed download the app
waits 15 minutes before asking again; a download cut short (by locking or turning the setting off) is retried by the
next report. The request is the same for every user: it carries
no query, no token, no address, domain or item detail, so the service learns only your IP address and that the list
was asked for. Matching against your logins happens on your computer. The list is saved unencrypted, as public data,
in `site-breaches.json` in the app's data directory; it holds nothing from your vault. While the app is offline, no
download is made.

For each paired browser the app records, in `browser-usage.json` in its data directory, the time
that browser last filled, saved, used a passkey or generated a password, so Settings can show it.
Nothing else is recorded with it. Removing the browser under *Paired browsers* deletes its entry.

## Contact

Questions: [open an issue](https://github.com/avbel/vaultkeeper/issues).
