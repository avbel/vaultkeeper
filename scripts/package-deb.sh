#!/bin/sh
# Builds a Debian (.deb) package for one Linux target triple:
#   scripts/package-deb.sh <target triple> [binary path]
# Installs /usr/share/vaultkeeper/install-kind = "deb" so the built-in updater stays off.
# Ships the BPF helper (/usr/libexec/vaultkeeper/vaultkeeper-bpf) and the binary's signed
# fs-verity digest from the binary's folder; `sudo vaultkeeper security install` turns it on.
set -eu

cd "$(dirname "$0")/.."

triple=${1:-}
if [ -z "$triple" ]; then
    echo "usage: $0 <target triple> [binary path]" >&2
    exit 1
fi

case "$triple" in
    x86_64-unknown-linux-gnu) deb_arch=amd64 ;;
    aarch64-unknown-linux-gnu) deb_arch=arm64 ;;
    *)
        echo "unsupported target triple for .deb: $triple" >&2
        exit 1
        ;;
esac

binary=${2:-"target/$triple/release/vaultkeeper"}
if [ ! -f "$binary" ]; then
    echo "binary not found: $binary" >&2
    exit 1
fi
helper="$(dirname "$binary")/vaultkeeper-bpf"
verity="$(dirname "$binary")/vaultkeeper.verity"
if [ ! -f "$helper" ]; then
    echo "BPF helper not found: $helper (build it with -p vaultkeeper-bpf)" >&2
    exit 1
fi

version=$(scripts/version.sh)
deb_version=$(printf '%s' "$version" | sed 's/-/~/g')
stage="out/deb-$deb_arch"
out="out/vaultkeeper_${deb_version}_${deb_arch}.deb"

rm -rf "$stage"
mkdir -p \
    "$stage/DEBIAN" \
    "$stage/usr/bin" \
    "$stage/usr/libexec/vaultkeeper" \
    "$stage/usr/share/vaultkeeper/icons" \
    "$stage/usr/share/icons/hicolor/scalable/apps" \
    "$stage/usr/share/applications" \
    "$stage/usr/share/doc/vaultkeeper"

install -m 0755 "$binary" "$stage/usr/bin/vaultkeeper"
install -m 0755 "$helper" "$stage/usr/libexec/vaultkeeper/vaultkeeper-bpf"
for file in "$verity" "$verity.minisig"; do
    if [ -f "$file" ]; then
        install -m 0644 "$file" "$stage/usr/share/vaultkeeper/$(basename "$file")"
    fi
done
printf 'deb\n' > "$stage/usr/share/vaultkeeper/install-kind"
chmod 0644 "$stage/usr/share/vaultkeeper/install-kind"
install -m 0644 packaging/macos/icon.svg "$stage/usr/share/vaultkeeper/icons/io.github.avbel.Vaultkeeper.svg"
install -m 0644 packaging/macos/icon.svg "$stage/usr/share/icons/hicolor/scalable/apps/io.github.avbel.Vaultkeeper.svg"
install -m 0644 packaging/linux/io.github.avbel.Vaultkeeper.desktop "$stage/usr/share/applications/io.github.avbel.Vaultkeeper.desktop"
install -m 0644 LICENSE "$stage/usr/share/doc/vaultkeeper/copyright"

installed_size=$(du -sk "$stage/usr" | awk '{print $1}')

cat > "$stage/DEBIAN/control" <<EOF
Package: vaultkeeper
Version: $deb_version
Section: utils
Priority: optional
Architecture: $deb_arch
Maintainer: Vaultkeeper <https://github.com/avbel/vaultkeeper>
Homepage: https://github.com/avbel/vaultkeeper
Depends: libxkbcommon0, libwayland-client0, libegl1, libfontconfig1, libudev1, libelf1t64 | libelf1, zlib1g
Installed-Size: $installed_size
Description: Lightweight desktop client for Vaultwarden
 Bitwarden-compatible desktop password manager for Wayland.
EOF

cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF

cat > "$stage/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF

chmod 0755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/postrm"

mkdir -p out
dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null
rm -rf "$stage"
echo "$out"
