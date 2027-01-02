# Vaultkeeper browser extension

Thin client for the Vaultkeeper app (Chrome and other Chromium-based browsers, Firefox, and Safari on macOS; Manifest V3). One Chrome
build serves every Chromium browser: the `key` in `manifest.chrome.json` fixes the extension id, so a Web Store or
unpacked-zip install has the id the app's manifests allow. The app runs on macOS, Windows
and Linux. The extension never holds the vault, the master password or a list of logins; see
`../docs/solutions/BROWSERS.md` for the design, wire protocol and security model.

Layout: `src/background` (native messaging, pairing, router), `src/content` (page detection and fill), `src/ui` (popup,
theme), `src/shared`, `manifest.*.json`, `scripts/`, `test/`.

## Tooling

pnpm, Vite+ (`vite-plus` 1.5.1: build, `vp test`, `vp check`) and TypeScript 7.0.2, plus `jsdom` and `web-ext`. No
runtime dependencies. Tested together: `vp check`, `vp test` and `tsc --noEmit` all work with TypeScript 7, so no fallback
to vitest/TypeScript 6 was needed. `pnpm peers check` warns about an unmet `vite` peer for vitest; that is Vite+'s own
`vite` alias and the build and tests run fine.

```sh
pnpm install
pnpm run build              # dist/chrome and dist/firefox
pnpm run build:safari       # dist/safari, which ships inside the macOS app
pnpm exec vp check          # format, lint, type-aware lint
pnpm exec vp test           # vp test is non-watch by default
pnpm exec tsc --noEmit
pnpm run gen-theme          # regenerate src/ui/theme.css from ../app/ui/theme.slint
node scripts/gen-icons.mjs  # PNG icons from ../packaging/macos/icon.svg (needs rsvg-convert)
```

`src/ui/theme.css` is generated and committed; `test/theme.test.ts` fails when `app/ui/theme.slint` changed and the CSS
was not regenerated. Hand-written tokens (alphas, sizes, fonts) live in `scripts/gen-theme.mjs`.

## Extension ids

`src/shared/ids.ts` and `app/src/daemon/browser/ids.rs` hold the same constants; `test/ids.test.ts` compares them and
checks that the Chrome id is the one derived from the `key` in `manifest.chrome.json`.

The Chrome `key` (public key) is committed so every build has the same id. The matching **private key is not in the
repository**: it is `~/.vaultkeeper-secrets/chrome-extension-key.pem` on the machine that generated it. Keep it if the
extension is ever packed as a `.crx` or uploaded to the Chrome Web Store (which wants its own key and changes the id; then
regenerate both constants). To make a new key: `openssl genrsa 2048`, put the base64 DER public key in the manifest, and
derive the id as the first 32 hex characters of the SHA-256 of that DER with `0-9a-f` mapped to `a-p`.

## Load unpacked

Chrome: `chrome://extensions` → Developer mode → Load unpacked → `dist/chrome`. Branded Chrome ignores
`--load-extension`, so this is manual.

Firefox: `pnpm run run:firefox` (web-ext with the installed Firefox) or `about:debugging` → This Firefox → Load Temporary
Add-on → `dist/firefox/manifest.json`.

Safari: the extension lives inside an app bundle, so there is nothing to load unpacked. `../scripts/safari-prototype.sh
build` and `run` put it in a separate test app with its own data; turn on _Allow unsigned extensions_ in Safari's
Developer settings, since that app is not notarized. `dist/safari` leaves out the passkey scripts.

The app side must be set up first: enable browser integration in Vaultkeeper settings so the native messaging manifest for
the browser is installed.

## Release packages

```sh
pnpm run package   # minified build, then release/vaultkeeper-chrome-<version>.zip and vaultkeeper-firefox-<version>.zip
```

`release/` is ignored by git. `pnpm run build` afterwards restores the readable development build in `dist/`.
The Chrome zip keeps the manifest `key`, so a build loaded from it has the same extension id the app's connection file
allows. The Firefox zip is unsigned: a release Firefox installs only a signed add-on, so sign it (see below) before
handing it to anyone; the zip alone loads only as a temporary add-on.

## Sign (Firefox)

```sh
pnpm run build
WEB_EXT_API_KEY=... WEB_EXT_API_SECRET=... pnpm run sign:firefox   # unlisted channel on AMO
```

An unlisted signature uses up the version number on AMO, and the release workflow then fails to submit that version to
the listed channel. Sign by hand only versions you will not release.

## Store releases

A `v*` tag runs `.github/workflows/release.yml`. After the GitHub release it uploads to both stores from the
`release` environment, and skips a store whose secrets are missing:

- **Chrome Web Store:** `chrome-webstore-upload-cli` uploads `dist/chrome` without the manifest `key` (the store
  rejects it) and publishes. Secrets: `CWS_PUBLISHER_ID`, `CWS_CLIENT_ID`, `CWS_CLIENT_SECRET`, `CWS_REFRESH_TOKEN`
  ([how to get them](https://github.com/fregante/chrome-webstore-upload-keys)). The API only updates an existing item,
  so the first upload is manual: zip `dist/chrome` without `key` in its manifest, add the private key as `key.pem` at the
  zip root so the store keeps the id `agkhmlgldbppfjkpiknbbfbknkdleepk`, and fill the listing from
  `store/chrome-listing.md`.
- **Firefox Add-ons** ([listing](https://addons.mozilla.org/firefox/addon/vaultkeeper-app/)):
  `web-ext sign --channel listed` submits `dist/firefox` for review together with the source
  archive and listing in `store/amo-metadata.json`. Secrets: `AMO_JWT_ISSUER`, `AMO_JWT_SECRET`. AMO accepts each
  version number only once across both channels, so every release needs a new version.

The stores are skipped when nothing under `browsers/` changed since the previous `v*` tag, except tests (`test/`,
`e2e/`) and this README: a release that only bumps the version does not publish a new store version. To submit anyway,
run the workflow by hand with **publish_extensions** checked.

The extension has no version of its own: `scripts/build.mjs` writes the `[workspace.package]` version from the
repository's `Cargo.toml` into both manifests, and the release tag must be `v<that version>`.

AMO requires `data_collection_permissions` for new add-ons, and Firefox supports it from 140, so `strict_min_version`
is 140.0. A lower minimum makes the AMO validator warn. The manifest has no `gecko_android` key: the add-on needs the
desktop app, so it is not offered for Firefox for Android (AMO will not drop Android from a version whose manifest
declares it).

## Pages opened before the extension loaded

A tab that was open when the extension was installed or reloaded has no content script. The background then injects
`content.js` into frame 0 with `scripting.executeScript` (permission `scripting`, no install warning) and resends
`begin_fill` once; it injects only into http(s) tabs and only when the send failed with "Receiving end does not exist".
The popup stays open with a message when the page has no login form or cannot be reached (for example `chrome://` pages
or the Web Store). After pulling a change to the manifest, press Reload on `chrome://extensions` (Firefox: reload the
temporary add-on) and reload the tab you want to test.
