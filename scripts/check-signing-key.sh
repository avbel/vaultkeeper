#!/usr/bin/env bash
# Fails when UPDATE_SIGNING_KEY does not belong to the public key built into the app
# (RELEASE_PUBLIC_KEY_HEX in crates/release-sig/src/lib.rs): a release signed with another key
# could never be verified by the updater or enrolled by vaultkeeper-bpf.
#   UPDATE_SIGNING_KEY=<Ed25519 PKCS#8 PEM> scripts/check-signing-key.sh
set -euo pipefail

cd "$(dirname "$0")/.."
: "${UPDATE_SIGNING_KEY:?UPDATE_SIGNING_KEY must hold the Ed25519 private key}"

# rustfmt may put the value on the line after the name, so read both.
embedded=$(grep -A1 '^pub const RELEASE_PUBLIC_KEY_HEX' crates/release-sig/src/lib.rs | grep -o '"[0-9a-f]*"' | head -1 | tr -d '"' || true)
derived=$(printf '%s\n' "$UPDATE_SIGNING_KEY" | openssl pkey -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')

if [ -z "$embedded" ]; then
    echo "::error::RELEASE_PUBLIC_KEY_HEX in crates/release-sig/src/lib.rs is empty; set it to $derived" >&2
    exit 1
fi
if [ "$embedded" != "$derived" ]; then
    echo "::error::UPDATE_SIGNING_KEY belongs to public key $derived, but the app embeds $embedded" >&2
    exit 1
fi
echo "UPDATE_SIGNING_KEY matches the embedded public key $embedded"
