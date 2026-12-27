#!/usr/bin/env bash
# Verifies every <dir>/*.sig with the real minisign:
#   scripts/check-minisign.sh <dir> <version> [public key file]
set -euo pipefail

dir=$1
version=$2
pub=${3:-$(dirname "$0")/../packaging/minisign.pub}

shopt -s nullglob
for sig in "$dir"/*.sig; do
    asset=${sig%.sig}
    comment=$(minisign -VQm "$asset" -x "$sig" -p "$pub")
    if [ "$comment" != "vaultkeeper $version $(basename "$asset")" ]; then
        echo "unexpected trusted comment in $sig: $comment" >&2
        exit 1
    fi
    echo "$sig: ok"
done
