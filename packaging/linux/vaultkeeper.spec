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
# The BPF helper (vaultkeeper-bpf) links libelf and zlib.
Requires:       libelf.so.1()%{?__isa_bits:(%{__isa_bits}bit)}
Requires:       libz.so.1()%{?__isa_bits:(%{__isa_bits}bit)}

%description
Bitwarden-compatible desktop password manager for Wayland.

%install
install -Dm0755 "%{_vk_binary}" "%{buildroot}/usr/bin/vaultkeeper"
install -Dm0755 "%{_vk_helper}" "%{buildroot}/usr/libexec/vaultkeeper/vaultkeeper-bpf"
install -d -m0755 "%{buildroot}/usr/share/vaultkeeper"
# The signed fs-verity digest lets `vaultkeeper security install` enrol /usr/bin/vaultkeeper;
# a build without it is listed without it, and enrolment then refuses with a clear reason.
echo "%dir /usr/share/vaultkeeper" > "%{_builddir}/verity-files"
for file in "%{_vk_verity}" "%{_vk_verity}.minisig"; do
    if [ -f "$file" ]; then
        install -m0644 "$file" "%{buildroot}/usr/share/vaultkeeper/$(basename "$file")"
        echo "/usr/share/vaultkeeper/$(basename "$file")" >> "%{_builddir}/verity-files"
    fi
done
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

%files -f %{_builddir}/verity-files
%license /usr/share/licenses/vaultkeeper/LICENSE
/usr/bin/vaultkeeper
%dir /usr/libexec/vaultkeeper
/usr/libexec/vaultkeeper/vaultkeeper-bpf
/usr/share/vaultkeeper/install-kind
/usr/share/vaultkeeper/icons/io.github.avbel.Vaultkeeper.svg
/usr/share/icons/hicolor/scalable/apps/io.github.avbel.Vaultkeeper.svg
/usr/share/applications/io.github.avbel.Vaultkeeper.desktop
