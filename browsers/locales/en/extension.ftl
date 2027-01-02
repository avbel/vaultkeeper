## Shared brand terms
-app-name = Vaultkeeper

## Manifest (Chrome and Firefox extension store metadata)
ext-name = { -app-name }
ext-short-name = { -app-name }
ext-description = Fill logins and passkeys from the { -app-name } app and offer to save new passwords.
ext-description-safari = Fill logins from the { -app-name } app and offer to save new passwords.
command-fill-description = Fill this page with { -app-name }

## Context menu items (browser right-click menu on editable fields)
context-menu-fill = Fill with { -app-name }
context-menu-choose = Choose another login…
context-menu-fill-card = Fill card…

## Popup UI
popup-header = { -app-name }
popup-no-site-access = { -app-name } cannot see web pages. Allow site access in the browser's extension settings.
popup-connecting = Connecting to { -app-name }…
popup-cannot-reach = Cannot reach { -app-name }.
popup-denied = { -app-name } did not approve this browser.
popup-error = { -app-name } returned an error ({ $reason }).
popup-unknown-reason = unknown
popup-pairing-prompt = Confirm this code in { -app-name }:
popup-reset-pairing-hint = Still not connecting? Forget this browser's pairing and pair it again.
popup-reset-pairing = Reset pairing
popup-try-again = Try again
popup-sign-in-first = Sign in to { -app-name } first.
popup-open-app = Open { -app-name }
popup-locked = { -app-name } is locked.
popup-unlock = Unlock
popup-fill-page = Fill this page
popup-choose-login = Choose another login…
popup-fill-card = Fill card…
# Followed by the monospace browser pairing fingerprint.
popup-footer-browser = This browser:

## Popup notices (shown after an action finishes with an error)
notice-no-form = No login form found on this page.
notice-no-card-form = No payment card form found on this page.
notice-unreachable = { -app-name } cannot reach this page. Reload it and try again.
notice-no-response = { -app-name } did not respond. Try again.
notice-failed = { -app-name } could not do that. Try again.

## Unavailable reasons (shown in the popup when the native host refuses connection)
unavailable-not-running-text = { -app-name } is not running.
unavailable-not-running-hint = Start the { -app-name } app, then try again.
unavailable-disabled-text = Browser integration is turned off.
# References the desktop app path: Settings → Browsers.
unavailable-disabled-hint = Turn it on in { -app-name } under Settings, Browsers.
unavailable-version-text = { -app-name } and this extension do not match.
unavailable-version-hint = Update both to the latest version.
unavailable-busy-text = { -app-name } has too many browser connections.
unavailable-busy-hint = Close other browser windows and try again.
unavailable-unverified-parent-text = { -app-name } could not verify this browser.
# References the desktop app UI path: Settings → Browsers → Allow unverified browsers.
unavailable-unverified-parent-hint = Settings → Browsers → Allow unverified browsers lets it connect, with weaker security.
unavailable-app-unreadable-text = Safari cannot check the { -app-name } app where it is now.
unavailable-app-unreadable-hint = Move { -app-name } to the Applications folder, then reopen it and Safari.
unavailable-untrusted-daemon-text = Another program answered in place of { -app-name }.
unavailable-untrusted-daemon-hint = Nothing was sent to it. Quit { -app-name }, then open it again.
unavailable-untrusted-extension-text = { -app-name } did not recognize its Safari extension.
unavailable-untrusted-extension-hint = Quit Safari and { -app-name }, then open both again.

## In-page toasts (shown by the content script)
toast-locked = { -app-name } is locked
toast-no-login = No login chosen
toast-no-card = No card chosen
toast-not-running = { -app-name } is not running
toast-totp-copied = TOTP code copied
toast-no-form = No login form found on this page
toast-no-card-form = No payment card form found on this page
toast-generic = { -app-name } could not fill this page
toast-generated = Strong password filled. { -app-name } will offer to save it when you submit
toast-generated-private = Strong password filled. Private windows are not saved: find it in { -app-name }'s Generator
toast-generated-changed = The page changed the generated password. { -app-name } keeps the original in its Generator
toast-field-too-short = This field is too short for a strong password
toast-insecure-generate = { -app-name } generates passwords only on secure pages
toast-update-app = Update the { -app-name } app to generate passwords
toast-update-app-card = Update the { -app-name } app to fill cards
toast-generate-failed = { -app-name } could not generate a password

## In-page field icon menu and accessible labels
menu-generate = Use a strong password
menu-generate-label = Generate a password with { -app-name }
menu-fill = Fill a saved login
menu-fill-label = Fill with { -app-name }
menu-fill-card-label = Fill card with { -app-name }
menu-new-account = New account: use a strong password
menu-choose-label = { -app-name }: fill or create a login
