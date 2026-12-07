#!/bin/sh
# Renders a release-ready Arch Linux PKGBUILD from packaging/aur/PKGBUILD using
# the version and tarball checksums in SHA256SUMS:
#   scripts/render-aur.sh <version> <SHA256SUMS> [output path, default out/PKGBUILD]
set -eu

cd "$(dirname "$0")/.."

version=${1:-}
sums=${2:-}
out=${3:-out/PKGBUILD}
if [ -z "$version" ] || [ -z "$sums" ]; then
    echo "usage: $0 <version> <SHA256SUMS> [output path]" >&2
    exit 1
fi
if [ ! -f "$sums" ]; then
    echo "checksum file not found: $sums" >&2
    exit 1
fi

lookup() {
    asset=$1
    sha=$(awk -v target="$asset" '$2 == target { print $1; exit }' "$sums")
    if [ -z "$sha" ]; then
        echo "missing checksum for $asset in $sums" >&2
        exit 1
    fi
    printf '%s' "$sha"
}

sha_x86_64=$(lookup "vaultkeeper-v${version}-x86_64-unknown-linux-gnu.tar.gz")
sha_aarch64=$(lookup "vaultkeeper-v${version}-aarch64-unknown-linux-gnu.tar.gz")
pkgver=$(printf '%s' "$version" | sed 's/-/./g')

mkdir -p "$(dirname "$out")"
sed \
    -e "s/^pkgver=.*/pkgver=${pkgver}/" \
    -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('${sha_x86_64}')/" \
    -e "s/^sha256sums_aarch64=.*/sha256sums_aarch64=('${sha_aarch64}')/" \
    packaging/aur/PKGBUILD > "$out"

echo "$out"
