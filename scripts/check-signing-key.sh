#!/usr/bin/env bash
# Fails when UPDATE_SIGNING_KEY does not belong to the public key built into the app
# (RELEASE_PUBLIC_KEY_HEX in crates/release-sig/src/lib.rs): a release signed with another key
# could never be verified by the updater or enrolled by vaultkeeper-bpf.
#   UPDATE_SIGNING_KEY=<Ed25519 PKCS#8 PEM> scripts/check-signing-key.sh
set -euo pipefail

cd "$(dirname "$0")/.."
: "${UPDATE_SIGNING_KEY:?UPDATE_SIGNING_KEY must hold the Ed25519 private key}"

embedded=$(sed -n 's/^pub const RELEASE_PUBLIC_KEY_HEX: &str = "\([0-9a-f]*\)";$/\1/p' crates/release-sig/src/lib.rs)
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
