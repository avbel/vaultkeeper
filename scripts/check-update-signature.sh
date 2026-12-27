#!/usr/bin/env bash
# Verifies <asset>.minisig, the updater's format (scripts/sign-update-asset.sh), against the
# release key in packaging/minisign.pub. Needs OpenSSL 3.
#   scripts/check-update-signature.sh <asset path> <version>
set -euo pipefail

asset_path=$1
version=$2
sig=$asset_path.minisig
pub=$(dirname "$0")/../packaging/minisign.pub

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The DER prefix of an Ed25519 public key, then the raw key: the last 32 bytes of minisign's.
{ base64 -d <<< MCowBQYDK2VwAyEA; sed -n 2p "$pub" | base64 -d | tail -c 32; } > "$work/pub.der"
sed -n 2p "$sig" | base64 -d > "$work/blob"
sed -n 4p "$sig" | base64 -d > "$work/gsig"
comment=$(sed -n '3s/^trusted comment: //p' "$sig")
if [ "$comment" != "vaultkeeper $version $(basename "$asset_path")" ]; then
    echo "unexpected trusted comment in $sig: $comment" >&2
    exit 1
fi
tail -c 64 "$work/blob" > "$work/sig"
{ head -c 10 "$work/blob"; openssl dgst -sha512 -binary < "$asset_path"; } > "$work/msg"
{ cat "$work/blob"; printf '%s' "$comment"; } > "$work/gmsg"
openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/pub.der" -rawin -in "$work/msg" -sigfile "$work/sig"
openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/pub.der" -rawin -in "$work/gmsg" -sigfile "$work/gsig"
