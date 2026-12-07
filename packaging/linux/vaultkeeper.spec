%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

Name:           vaultkeeper
Version:        %{_vk_version}
Release:        1
Summary:        Lightweight desktop client for Vaultwarden
License:        GPL-3.0-only
URL:            https://github.com/avbel/vaultkeeper
AutoReqProv:    no
Requires:       libxkbcommon
Requires:       libwayland-client
Requires:       mesa-libEGL
Requires:       fontconfig
Requires:       systemd-libs

%description
Bitwarden-compatible desktop password manager for Wayland.

%install
install -Dm0755 "%{_vk_binary}" "%{buildroot}/usr/bin/vaultkeeper"
install -d -m0755 "%{buildroot}/usr/share/vaultkeeper"
printf 'rpm\n' > "%{buildroot}/usr/share/vaultkeeper/install-kind"
chmod 0644 "%{buildroot}/usr/share/vaultkeeper/install-kind"
install -Dm0644 "%{_vk_root}/packaging/macos/icon.svg" \
    "%{buildroot}/usr/share/vaultkeeper/icons/io.github.avbel.Vaultkeeper.svg"
install -Dm0644 "%{_vk_root}/packaging/macos/icon.svg" \
    "%{buildroot}/usr/share/icons/hicolor/scalable/apps/io.github.avbel.Vaultkeeper.svg"
install -Dm0644 "%{_vk_root}/packaging/linux/io.github.avbel.Vaultkeeper.desktop" \
    "%{buildroot}/usr/share/applications/io.github.avbel.Vaultkeeper.desktop"
install -Dm0644 "%{_vk_root}/LICENSE" \
    "%{buildroot}/usr/share/licenses/vaultkeeper/LICENSE"

%post
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || :
fi

%postun
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || :
fi

%files
%license /usr/share/licenses/vaultkeeper/LICENSE
/usr/bin/vaultkeeper
/usr/share/vaultkeeper/install-kind
/usr/share/vaultkeeper/icons/io.github.avbel.Vaultkeeper.svg
/usr/share/icons/hicolor/scalable/apps/io.github.avbel.Vaultkeeper.svg
/usr/share/applications/io.github.avbel.Vaultkeeper.desktop
