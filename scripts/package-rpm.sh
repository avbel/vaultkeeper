#!/bin/sh
# Builds an RPM (.rpm) package for one Linux target triple:
#   scripts/package-rpm.sh <target triple> [binary path]
# Installs /usr/share/vaultkeeper/install-kind = "rpm" so the built-in updater stays off.
# Ships the BPF helper (/usr/libexec/vaultkeeper/vaultkeeper-bpf) and the binary's signed
# fs-verity digest from the binary's folder; `sudo vaultkeeper security install` turns it on.
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)

triple=${1:-}
if [ -z "$triple" ]; then
    echo "usage: $0 <target triple> [binary path]" >&2
    exit 1
fi

case "$triple" in
    x86_64-unknown-linux-gnu) rpm_arch=x86_64 ;;
    aarch64-unknown-linux-gnu) rpm_arch=aarch64 ;;
    *)
        echo "unsupported target triple for .rpm: $triple" >&2
        exit 1
        ;;
esac

binary=${2:-"target/$triple/release/vaultkeeper"}
case "$binary" in
    /*) ;;
    *) binary="$root/$binary" ;;
esac
if [ ! -f "$binary" ]; then
    echo "binary not found: $binary" >&2
    exit 1
fi
helper="$(dirname "$binary")/vaultkeeper-bpf"
if [ ! -f "$helper" ]; then
    echo "BPF helper not found: $helper (build it with -p vaultkeeper-bpf)" >&2
    exit 1
fi

version=$(scripts/version.sh)
rpm_version=$(printf '%s' "$version" | sed 's/-/~/g')
topdir=$(mktemp -d)
trap 'rm -rf "$topdir"' EXIT

mkdir -p "$topdir/BUILD" "$topdir/BUILDROOT" "$topdir/RPMS" "$topdir/SOURCES" "$topdir/SPECS" "$topdir/SRPMS"

rpmbuild -bb \
    --target "$rpm_arch" \
    --define "_topdir $topdir" \
    --define "_vk_version $rpm_version" \
    --define "_vk_root $root" \
    --define "_vk_binary $binary" \
    --define "_vk_helper $helper" \
    --define "_vk_verity $(dirname "$binary")/vaultkeeper.verity" \
    "$root/packaging/linux/vaultkeeper.spec" >/dev/null

built="$topdir/RPMS/$rpm_arch/vaultkeeper-${rpm_version}-1.${rpm_arch}.rpm"
if [ ! -f "$built" ]; then
    echo "expected RPM not found: $built" >&2
    exit 1
fi

mkdir -p out
out="out/vaultkeeper-${rpm_version}-1.${rpm_arch}.rpm"
mv "$built" "$out"
echo "$out"
