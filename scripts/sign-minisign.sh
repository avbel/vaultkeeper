#!/usr/bin/env bash
# Writes <asset>.sig, a standard minisign signature people can check with packaging/minisign.pub.
# The updater cannot read it: installed copies only know the .minisig format of
# scripts/sign-update-asset.sh, so a release carries both, made with the same Ed25519 key.
#   UPDATE_SIGNING_KEY=<Ed25519 PKCS#8 PEM> scripts/sign-minisign.sh <asset path> <version>
set -euo pipefail

asset_path=$1
version=$2
comment="vaultkeeper $version $(basename "$asset_path")"
: "${UPDATE_SIGNING_KEY:?UPDATE_SIGNING_KEY must hold the Ed25519 private key}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(umask 077 && printf '%s\n' "$UPDATE_SIGNING_KEY" > "$work/key.pem")
openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 32 > "$work/pub"
# The same key id as in the .minisig files; minisign only compares it with the public key's.
{ printf Ed; cat "$work/pub"; } | openssl dgst -sha512 -binary | head -c 8 > "$work/keyid"
# "ED" is minisign's prehashed mode: the signed message is the BLAKE2b-512 digest.
openssl dgst -blake2b512 -binary < "$asset_path" > "$work/msg"
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$work/msg" -out "$work/sig"
{ cat "$work/sig"; printf '%s' "$comment"; } > "$work/gmsg"
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$work/gmsg" -out "$work/gsig"
{
    echo "untrusted comment: verify with minisign and packaging/minisign.pub"
    { printf ED; cat "$work/keyid" "$work/sig"; } | base64 | tr -d '\n'; echo
    echo "trusted comment: $comment"
    base64 < "$work/gsig" | tr -d '\n'; echo
} > "$asset_path.sig"
