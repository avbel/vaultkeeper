#!/bin/sh
# Lays out and packs the Linux release tarball for one target triple:
#   vaultkeeper-v<version>-<triple>/{bin/vaultkeeper, libexec/vaultkeeper-bpf,
#   share/vaultkeeper/{install-kind, icons/, vaultkeeper.verity[.minisig]}, LICENSE}
#   → out/vaultkeeper-v<version>-<triple>.tar.gz
# vaultkeeper.verity (the binary's fs-verity digest) and its signature come from the release
# job; vaultkeeper-bpf enrols only a binary whose digest carries that signature.
# Fails when the binary links a library outside packaging/linux/allowed-libs.txt, so the
# formula's runtime package list stays true.
#   scripts/bundle-linux.sh <triple> [install kind, default homebrew]
set -e

cd "$(dirname "$0")/.."

triple=$1
kind=${2:-homebrew}
if [ -z "$triple" ]; then
    echo "usage: $0 <target triple> [install kind]" >&2
    exit 1
fi
version=$(scripts/version.sh)
binary="target/$triple/release/vaultkeeper"
helper="target/$triple/release/vaultkeeper-bpf"
verity="target/$triple/release/vaultkeeper.verity"
name="vaultkeeper-v$version-$triple"
stage="out/$name"

for file in "$binary" "$helper"; do
    needed=$(readelf -d "$file" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p')
    echo "$file links:"
    echo "$needed" | sed 's/^/  /'
    unexpected=$(echo "$needed" | grep -vxF -f packaging/linux/allowed-libs.txt || true)
    if [ -n "$unexpected" ]; then
        echo "::error::$file links libraries outside packaging/linux/allowed-libs.txt: $unexpected" >&2
        exit 1
    fi
done

if [ -f "$verity" ] && command -v fsverity >/dev/null; then
    actual=$(fsverity digest --compact --hash-alg sha256 --block-size 4096 "$binary")
    if [ "$actual" != "$(cat "$verity")" ]; then
        echo "::error::$verity does not match $binary (was it changed after signing?)" >&2
        exit 1
    fi
fi

rm -rf "$stage"
mkdir -p "$stage/bin" "$stage/libexec" "$stage/share/vaultkeeper/icons"
install -m 0755 "$binary" "$stage/bin/vaultkeeper"
install -m 0755 "$helper" "$stage/libexec/vaultkeeper-bpf"
if [ -f "$verity" ]; then
    install -m 0644 "$verity" "$stage/share/vaultkeeper/vaultkeeper.verity"
fi
if [ -f "$verity.minisig" ]; then
    install -m 0644 "$verity.minisig" "$stage/share/vaultkeeper/vaultkeeper.verity.minisig"
fi
printf '%s\n' "$kind" > "$stage/share/vaultkeeper/install-kind"
install -m 0644 packaging/macos/icon.svg "$stage/share/vaultkeeper/icons/io.github.avbel.Vaultkeeper.svg"
install -m 0644 LICENSE "$stage/LICENSE"
tar -C out -czf "out/$name.tar.gz" "$name"
echo "out/$name.tar.gz"
