//! Native messaging host manifests, one per supported browser.
//!
//! Every function takes the manifest root explicitly so tests can use a temp dir: `Application
//! Support` on macOS, the data dir on Windows, the home directory on Linux ([`root`]).

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use serde::Serialize;
use vk_ipc::browser::protocol::KnownBrowser;

use super::ids;
use crate::settings::Settings;

pub const HOST_NAME: &str = "org.vaultkeeper.browser";
pub const MANIFEST_FILE: &str = "org.vaultkeeper.browser.json";
const HOSTS_DIR: &str = "NativeMessagingHosts";
/// Firefox on Linux spells it in lower case.
#[cfg(target_os = "linux")]
const FIREFOX_LINUX_HOSTS_DIR: &str = "native-messaging-hosts";
/// Firefox's folder below the manifest root, which holds its manifest directory.
#[cfg(target_os = "linux")]
const MOZILLA_DIR: &str = ".mozilla";
#[cfg(not(target_os = "linux"))]
const MOZILLA_DIR: &str = "Mozilla";
/// Subdirectory of the data dir holding the per-user Windows manifests; the registry keys point at
/// a file inside it (§7.8).
pub const WINDOWS_MANIFESTS_DIR: &str = "native-messaging";
#[cfg(unix)]
const MANIFEST_MODE: u32 = 0o644;

/// Where the manifests of `data_dir`'s user go: the data dir itself on Windows (the registry
/// points there), `$HOME` on Linux, the data dir's parent (`Application Support`) on macOS. An
/// e2e build keeps them inside its own data dir.
#[must_use]
pub fn root(data_dir: &Path) -> PathBuf {
    let isolated = || data_dir.join("app-support");
    if cfg!(windows) {
        return data_dir.to_path_buf();
    }
    if cfg!(any(feature = "vw-it", feature = "safari-prototype")) {
        return isolated();
    }
    if cfg!(target_os = "linux") {
        return std::env::var_os("HOME").map_or_else(isolated, PathBuf::from);
    }
    data_dir.parent().map_or_else(isolated, Path::to_path_buf)
}

/// A browser the app writes a native messaging manifest for, in the order Settings lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManifestBrowser {
    Chrome,
    Edge,
    Brave,
    Vivaldi,
    Opera,
    Arc,
    Helium,
    Chromium,
    Firefox,
    LibreWolf,
    Waterfox,
    Zen,
    Floorp,
    IceCat,
}

impl ManifestBrowser {
    pub const ALL: [Self; 14] = [
        Self::Chrome,
        Self::Edge,
        Self::Brave,
        Self::Vivaldi,
        Self::Opera,
        Self::Arc,
        Self::Helium,
        Self::Chromium,
        Self::Firefox,
        Self::LibreWolf,
        Self::Waterfox,
        Self::Zen,
        Self::Floorp,
        Self::IceCat,
    ];

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Edge => "Edge",
            Self::Brave => "Brave",
            Self::Vivaldi => "Vivaldi",
            Self::Opera => "Opera",
            Self::Arc => "Arc",
            Self::Helium => "Helium",
            Self::Chromium => "Chromium",
            Self::Firefox => "Firefox",
            Self::LibreWolf => "LibreWolf",
            Self::Waterfox => "Waterfox",
            Self::Zen => "Zen",
            Self::Floorp => "Floorp",
            Self::IceCat => "IceCat",
        }
    }

    /// What the host reports when it verified a process of this browser. One install switch
    /// covers both: it writes the manifest and admits the verified browser.
    #[must_use]
    pub const fn identity(self) -> KnownBrowser {
        match self {
            Self::Chrome => KnownBrowser::Chrome,
            Self::Edge => KnownBrowser::Edge,
            Self::Brave => KnownBrowser::Brave,
            Self::Vivaldi => KnownBrowser::Vivaldi,
            Self::Opera => KnownBrowser::Opera,
            Self::Arc => KnownBrowser::Arc,
            Self::Helium => KnownBrowser::Helium,
            Self::Chromium => KnownBrowser::Chromium,
            Self::Firefox => KnownBrowser::Firefox,
            Self::LibreWolf => KnownBrowser::LibreWolf,
            Self::Waterfox => KnownBrowser::Waterfox,
            Self::Zen => KnownBrowser::Zen,
            Self::Floorp => KnownBrowser::Floorp,
            Self::IceCat => KnownBrowser::IceCat,
        }
    }

    /// The Settings switch that installs this browser's manifest and admits it.
    #[must_use]
    pub const fn switch(self, settings: &Settings) -> bool {
        match self {
            Self::Chrome => settings.browser_chrome,
            Self::Edge => settings.browser_edge,
            Self::Brave => settings.browser_brave,
            Self::Vivaldi => settings.browser_vivaldi,
            Self::Opera => settings.browser_opera,
            Self::Arc => settings.browser_arc,
            Self::Helium => settings.browser_helium,
            Self::Chromium => settings.browser_chromium,
            Self::Firefox => settings.browser_firefox,
            Self::LibreWolf => settings.browser_librewolf,
            Self::Waterfox => settings.browser_waterfox,
            Self::Zen => settings.browser_zen,
            Self::Floorp => settings.browser_floorp,
            Self::IceCat => settings.browser_icecat,
        }
    }

    pub const fn switch_mut(self, settings: &mut Settings) -> &mut bool {
        match self {
            Self::Chrome => &mut settings.browser_chrome,
            Self::Edge => &mut settings.browser_edge,
            Self::Brave => &mut settings.browser_brave,
            Self::Vivaldi => &mut settings.browser_vivaldi,
            Self::Opera => &mut settings.browser_opera,
            Self::Arc => &mut settings.browser_arc,
            Self::Helium => &mut settings.browser_helium,
            Self::Chromium => &mut settings.browser_chromium,
            Self::Firefox => &mut settings.browser_firefox,
            Self::LibreWolf => &mut settings.browser_librewolf,
            Self::Waterfox => &mut settings.browser_waterfox,
            Self::Zen => &mut settings.browser_zen,
            Self::Floorp => &mut settings.browser_floorp,
            Self::IceCat => &mut settings.browser_icecat,
        }
    }

    /// `None` for the unverified identity, which has no switch of its own.
    #[must_use]
    pub fn for_identity(browser: KnownBrowser) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.identity() == browser)
    }

    /// Whether the host can prove a process of this browser on this system; one it cannot
    /// connects only while unverified browsers are allowed. Pure Chromium builds carry no vendor
    /// signature on macOS and Windows; on Linux the distribution's package path proves them.
    /// LibreWolf and Floorp are signed on Windows by services that sign many open-source
    /// projects (OSSign, SignPath), so the signer does not single them out. IceCat ships only in
    /// Linux distributions. Zen and Waterfox release Linux builds as tarballs, AppImages and
    /// Flatpaks, which live outside any root-owned path; only their Arch packages are proven.
    #[must_use]
    pub const fn verifiable(self) -> bool {
        match self {
            Self::Chromium | Self::IceCat => cfg!(target_os = "linux"),
            Self::LibreWolf | Self::Floorp => !cfg!(windows),
            Self::Zen | Self::Waterfox => !cfg!(target_os = "linux"),
            _ => true,
        }
    }

    /// The profile directory of each release channel, relative to the manifest root. A Chromium
    /// browser reads manifests from `NativeMessagingHosts` inside it (Chromium's
    /// `DIR_USER_DATA`); a Firefox fork reads Firefox's ([`Self::hosts_dir_of`]).
    #[cfg(target_os = "linux")]
    const fn profile_dirs(self) -> &'static [&'static str] {
        match self {
            Self::Chrome => &[
                ".config/google-chrome",
                ".config/google-chrome-beta",
                ".config/google-chrome-unstable",
            ],
            Self::Edge => &[
                ".config/microsoft-edge",
                ".config/microsoft-edge-beta",
                ".config/microsoft-edge-dev",
            ],
            Self::Brave => &[
                ".config/BraveSoftware/Brave-Browser",
                ".config/BraveSoftware/Brave-Browser-Beta",
                ".config/BraveSoftware/Brave-Browser-Nightly",
            ],
            Self::Vivaldi => &[".config/vivaldi", ".config/vivaldi-snapshot"],
            Self::Opera => &[".config/opera"],
            Self::Arc => &[],
            Self::Helium => &[".config/net.imput.helium"],
            Self::Chromium => &[".config/chromium"],
            // Firefox 147 and later put new profiles under the XDG config home; the snap and the
            // Flatpak keep theirs in their own home and read manifests through the portal.
            Self::Firefox => &[
                ".mozilla/firefox",
                ".config/mozilla/firefox",
                "snap/firefox/common/.mozilla/firefox",
                ".var/app/org.mozilla.firefox/.mozilla/firefox",
            ],
            Self::LibreWolf => &[".librewolf", ".config/librewolf"],
            Self::Waterfox => &[".waterfox"],
            Self::Zen => &[".zen", ".config/zen"],
            Self::Floorp => &[".floorp", ".config/floorp"],
            Self::IceCat => &[".mozilla/icecat"],
        }
    }

    /// Below `%LOCALAPPDATA%`, or `%APPDATA%` for the browsers that keep a roaming profile
    /// ([`Self::roaming`]). Only detection uses them: the registry says where the manifest is.
    #[cfg(windows)]
    const fn profile_dirs(self) -> &'static [&'static str] {
        match self {
            Self::Chrome => &[
                "Google/Chrome",
                "Google/Chrome Beta",
                "Google/Chrome Dev",
                "Google/Chrome SxS",
            ],
            Self::Edge => &[
                "Microsoft/Edge",
                "Microsoft/Edge Beta",
                "Microsoft/Edge Dev",
                "Microsoft/Edge SxS",
            ],
            Self::Brave => &[
                "BraveSoftware/Brave-Browser",
                "BraveSoftware/Brave-Browser-Beta",
                "BraveSoftware/Brave-Browser-Nightly",
            ],
            Self::Vivaldi => &["Vivaldi"],
            Self::Opera => &[
                "Opera Software/Opera Stable",
                "Opera Software/Opera GX Stable",
            ],
            Self::Arc => &[],
            Self::Helium => &["imput/Helium"],
            Self::Chromium => &["Chromium"],
            Self::Firefox => &["Mozilla/Firefox"],
            Self::LibreWolf => &["librewolf"],
            Self::Waterfox => &["Waterfox"],
            Self::Zen => &["zen"],
            Self::Floorp => &["Floorp"],
            Self::IceCat => &["Mozilla/icecat"],
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    const fn profile_dirs(self) -> &'static [&'static str] {
        match self {
            Self::Chrome => &[
                "Google/Chrome",
                "Google/Chrome Beta",
                "Google/Chrome Dev",
                "Google/Chrome Canary",
            ],
            Self::Edge => &[
                "Microsoft Edge",
                "Microsoft Edge Beta",
                "Microsoft Edge Dev",
                "Microsoft Edge Canary",
            ],
            Self::Brave => &[
                "BraveSoftware/Brave-Browser",
                "BraveSoftware/Brave-Browser-Beta",
                "BraveSoftware/Brave-Browser-Nightly",
            ],
            Self::Vivaldi => &["Vivaldi"],
            Self::Opera => &["com.operasoftware.Opera", "com.operasoftware.OperaGX"],
            Self::Arc => &["Arc/User Data"],
            Self::Helium => &["net.imput.helium"],
            Self::Chromium => &["Chromium"],
            Self::Firefox => &["Firefox"],
            Self::LibreWolf => &["librewolf"],
            Self::Waterfox => &["Waterfox"],
            Self::Zen => &["zen"],
            Self::Floorp => &["Floorp"],
            Self::IceCat => &["Mozilla/icecat"],
        }
    }

    #[cfg(target_os = "linux")]
    const fn hosts_dir(self) -> &'static str {
        if self.is_gecko() {
            FIREFOX_LINUX_HOSTS_DIR
        } else {
            HOSTS_DIR
        }
    }

    #[cfg(not(target_os = "linux"))]
    const fn hosts_dir(self) -> &'static str {
        let _ = self;
        HOSTS_DIR
    }

    /// The stable channel's profile directory; it exists once the browser has run.
    #[must_use]
    pub fn profile_dir(self, root: &Path) -> PathBuf {
        root.join(self.profile_dirs().first().copied().unwrap_or_default())
    }

    /// Where the browser installed at `profile` reads manifests. Every Firefox fork reads
    /// Firefox's directory: Zen, Floorp and IceCat only that one, LibreWolf and Waterfox after
    /// their own. So they all share Firefox's manifest, which exists while any of them is on.
    fn hosts_dir_of(self, root: &Path, profile: &Path) -> PathBuf {
        if self.is_gecko() {
            root.join(MOZILLA_DIR).join(self.hosts_dir())
        } else {
            profile.join(self.hosts_dir())
        }
    }

    /// The stable channel's manifest directory.
    #[must_use]
    pub fn dir_under(self, app_support: &Path) -> PathBuf {
        self.hosts_dir_of(app_support, &self.profile_dir(app_support))
    }

    #[must_use]
    pub fn manifest_path(self, app_support: &Path) -> PathBuf {
        self.dir_under(app_support).join(MANIFEST_FILE)
    }

    /// The manifest directory of every release channel, installed or not.
    #[cfg(not(windows))]
    fn hosts_dirs(self, root: &Path) -> impl Iterator<Item = (PathBuf, PathBuf)> {
        self.profile_dirs().iter().map(move |profile| {
            let profile = root.join(profile);
            let hosts = self.hosts_dir_of(root, &profile);
            (profile, hosts)
        })
    }

    #[must_use]
    #[cfg(not(windows))]
    pub fn installed(self, app_support: &Path) -> bool {
        self.hosts_dirs(app_support)
            .any(|(profile, _)| profile.is_dir())
    }

    /// Browsers keep their profiles in the per-user app-data trees, not under our data dir.
    #[must_use]
    #[cfg(windows)]
    pub fn installed(self, _data_dir: &Path) -> bool {
        let var = if self.roaming() {
            "APPDATA"
        } else {
            "LOCALAPPDATA"
        };
        std::env::var_os(var).is_some_and(|base| {
            self.profile_dirs()
                .iter()
                .any(|profile| Path::new(&base).join(profile).is_dir())
        })
    }

    #[cfg(windows)]
    const fn roaming(self) -> bool {
        self.is_gecko() || matches!(self, Self::Opera)
    }

    /// Firefox or one of its forks.
    #[must_use]
    pub const fn is_gecko(self) -> bool {
        self.identity().is_gecko()
    }

    /// The vendor segment of the Windows registry path. Chromium's own forks read Chrome's key
    /// when they find nothing under theirs (`launch_context_win.cc`), so they share it.
    const fn registry_software_key(self) -> &'static str {
        match self {
            Self::Chrome | Self::Brave | Self::Vivaldi | Self::Opera | Self::Arc | Self::Helium => {
                r"Google\Chrome"
            }
            Self::Chromium => "Chromium",
            Self::Edge => r"Microsoft\Edge",
            Self::Firefox
            | Self::LibreWolf
            | Self::Waterfox
            | Self::Zen
            | Self::Floorp
            | Self::IceCat => "Mozilla",
        }
    }

    /// Whether removing this browser's manifest would take away `other`'s too: on Windows the
    /// Chromium forks share Chrome's registry key and its manifest file, and on every system the
    /// Firefox forks share Firefox's manifest.
    #[must_use]
    pub fn shares_manifest_with(self, other: Self) -> bool {
        if cfg!(windows) {
            self.registry_software_key() == other.registry_software_key()
        } else {
            self == other || (self.is_gecko() && other.is_gecko())
        }
    }

    /// The full `HKCU` subkey whose default value points at this browser's manifest (§7.8).
    #[must_use]
    pub fn registry_key(self) -> String {
        self.registry_key_under("Software")
    }

    /// [`Self::registry_key`] below another base key, so tests can write somewhere disposable.
    #[must_use]
    pub fn registry_key_under(self, base: &str) -> String {
        format!(
            "{base}\\{}\\NativeMessagingHosts\\{HOST_NAME}",
            self.registry_software_key()
        )
    }

    /// One file per registry key, so the manifests can share one directory.
    const fn manifest_file_stem(self) -> &'static str {
        match self {
            Self::Chrome | Self::Brave | Self::Vivaldi | Self::Opera | Self::Arc | Self::Helium => {
                "chrome"
            }
            Self::Chromium => "chromium",
            Self::Edge => "edge",
            Self::Firefox
            | Self::LibreWolf
            | Self::Waterfox
            | Self::Zen
            | Self::Floorp
            | Self::IceCat => "firefox",
        }
    }

    /// Where the Windows manifest file lives under the data dir; the registry points at it.
    #[must_use]
    pub fn windows_manifest_path(self, data_dir: &Path) -> PathBuf {
        data_dir
            .join(WINDOWS_MANIFESTS_DIR)
            .join(format!("{HOST_NAME}.{}.json", self.manifest_file_stem()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionIds<'a> {
    pub chrome: &'a str,
    pub firefox: &'a str,
}

impl ExtensionIds<'static> {
    pub const DEFAULT: Self = Self {
        chrome: ids::CHROME_EXTENSION_ID,
        firefox: ids::FIREFOX_EXTENSION_ID,
    };
}

impl Default for ExtensionIds<'static> {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Ordered by how much it matters, so several channels report the most notable one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    NotInstalled,
    Unchanged,
    Written,
    Restored,
}

#[derive(Serialize)]
struct Manifest<'a> {
    name: &'a str,
    description: &'a str,
    r#type: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_origins: Option<[String; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_extensions: Option<[&'a str; 1]>,
}

#[must_use]
pub fn render(browser: ManifestBrowser, exe_path: &Path, ids: &ExtensionIds<'_>) -> Vec<u8> {
    let path = exe_path.to_string_lossy();
    let firefox = browser.is_gecko();
    let manifest = Manifest {
        name: HOST_NAME,
        description: "Vaultkeeper",
        r#type: "stdio",
        path: &path,
        allowed_origins: (!firefox).then(|| [format!("chrome-extension://{}/", ids.chrome)]),
        allowed_extensions: firefox.then_some([ids.firefox]),
    };
    let mut bytes = serde_json::to_vec_pretty(&manifest)
        .expect("a manifest of plain strings always serializes");
    bytes.push(b'\n');
    bytes
}

/// The manifest must name the binary that actually runs, so symlinks are resolved.
pub fn current_exe_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    // `canonicalize` resolves the .app bundle symlinks on macOS but adds a `\\?\` verbatim prefix
    // on Windows, which does not belong in a manifest `path` a browser will spawn.
    #[cfg(not(windows))]
    let exe = fs::canonicalize(exe)?;
    // Homebrew's Cellar path is deleted by the next upgrade; its `opt` symlink is not.
    #[cfg(target_os = "linux")]
    let exe = vk_platform::install_kind::stable_path(&exe);
    Ok(exe)
}

#[cfg(windows)]
pub use crate::os::browser::windows::{check_and_restore, install, remove};

/// Writes the manifest into every release channel of `browser` that has a profile, and reports
/// the most notable outcome: a restored file over a new one over an unchanged one.
#[cfg(not(windows))]
pub fn install(
    app_support: &Path,
    browser: ManifestBrowser,
    exe_path: &Path,
    ids: &ExtensionIds<'_>,
) -> io::Result<Outcome> {
    let wanted = render(browser, exe_path, ids);
    let mut outcome = Outcome::NotInstalled;
    let mut failure = None;
    for (profile, dir) in browser.hosts_dirs(app_support) {
        if !profile.is_dir() {
            continue;
        }
        // One channel that cannot be written must not keep the others, or a restore, from
        // happening; its error is reported only when nothing else was written.
        match install_in(&dir, &wanted) {
            Ok(channel) => outcome = outcome.max(channel),
            Err(error) => {
                tracing::warn!(%error, dir = %dir.display(), "cannot write the native messaging manifest");
                failure.get_or_insert(error);
            }
        }
    }
    match failure {
        Some(error) if outcome == Outcome::NotInstalled => Err(error),
        _ => Ok(outcome),
    }
}

#[cfg(not(windows))]
fn install_in(dir: &Path, wanted: &[u8]) -> io::Result<Outcome> {
    let target = dir.join(MANIFEST_FILE);
    let outcome = match existing_state(&target, wanted)? {
        Existing::Matches => return Ok(Outcome::Unchanged),
        Existing::Missing => Outcome::Written,
        Existing::Differs => Outcome::Restored,
    };
    // A Firefox fork may be installed without Firefox, so Firefox's folder may be missing too.
    fs::create_dir_all(dir)?;
    write_atomic(dir, &target, wanted)?;
    Ok(outcome)
}

#[cfg(not(windows))]
pub fn remove(app_support: &Path, browser: ManifestBrowser) -> io::Result<()> {
    for (_, dir) in browser.hosts_dirs(app_support) {
        match fs::remove_file(dir.join(MANIFEST_FILE)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// One browser failing must not stop the others from being checked, so errors are per browser.
#[must_use]
#[cfg(not(windows))]
pub fn check_and_restore(
    app_support: &Path,
    enabled: &[ManifestBrowser],
    exe_path: &Path,
    ids: &ExtensionIds<'_>,
) -> Vec<(ManifestBrowser, io::Result<Outcome>)> {
    enabled
        .iter()
        .map(|&browser| (browser, install(app_support, browser, exe_path, ids)))
        .collect()
}

/// The browsers whose manifests must go: switched off, and not sharing the manifest of one that
/// is on (on Windows, the Chromium forks all use Chrome's registry key).
#[must_use]
pub fn unwanted(enabled: &[ManifestBrowser]) -> Vec<ManifestBrowser> {
    ManifestBrowser::ALL
        .into_iter()
        .filter(|browser| {
            !enabled
                .iter()
                .any(|kept| kept.shares_manifest_with(*browser))
        })
        .collect()
}

#[must_use]
pub fn restored_toast(browser: ManifestBrowser) -> vk_i18n::Message {
    vk_i18n::msg("daemon-browser-file-restored").with("browser", browser.display_name())
}

pub(crate) enum Existing {
    Missing,
    Matches,
    Differs,
}

/// A symlink never counts as a match: the browser would read whatever it points at.
pub(crate) fn existing_state(target: &Path, wanted: &[u8]) -> io::Result<Existing> {
    let metadata = match fs::symlink_metadata(target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Existing::Missing),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Ok(Existing::Differs);
    }
    let current = fs::read(target)?;
    // Windows: step 5d - manifests move to registry registration; file modes do not apply.
    #[cfg(unix)]
    let mode_ok = metadata.permissions().mode() & 0o777 == MANIFEST_MODE;
    #[cfg(not(unix))]
    let mode_ok = true;
    Ok(if current == wanted && mode_ok {
        Existing::Matches
    } else {
        Existing::Differs
    })
}

/// Whether the manifest at `target` names a host executable that no longer exists: the app was
/// moved or an older copy deleted, which is not tampering. A planted host exists on disk.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows installer asks")
)]
pub(crate) fn names_missing_host(target: &Path) -> bool {
    let Ok(bytes) = fs::read(target) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|manifest| {
            manifest
                .get("path")?
                .as_str()
                .map(|path| !Path::new(path).exists())
        })
        .unwrap_or(false)
}

pub(crate) fn write_atomic(dir: &Path, target: &Path, data: &[u8]) -> io::Result<()> {
    let temp = dir.join(format!(
        ".{MANIFEST_FILE}.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = write_temp(&temp, data).and_then(|()| fs::rename(&temp, target));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_temp(temp: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(MANIFEST_MODE);
    let mut file = options.open(temp)?;
    file.write_all(data)?;
    // The umask may have stripped bits from the creation mode.
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(MANIFEST_MODE))?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use super::*;

    const IDS: ExtensionIds<'static> = ExtensionIds {
        chrome: "abcdefghijklmnopabcdefghijklmnop",
        firefox: "browser-extension@vaultkeeper",
    };
    const EXE: &str = "/Applications/Vaultkeeper.app/Contents/MacOS/vaultkeeper";

    fn exe() -> &'static Path {
        Path::new(EXE)
    }

    #[test]
    fn only_a_manifest_whose_host_is_gone_counts_as_relocated() {
        let dir = tempfile::tempdir().expect("directory");
        let manifest = dir.path().join("m.json");
        let host = dir.path().join("host");
        fs::write(&manifest, render(ManifestBrowser::Chrome, &host, &IDS)).expect("manifest");
        assert!(names_missing_host(&manifest));
        fs::write(&host, b"").expect("host");
        assert!(!names_missing_host(&manifest));
        fs::write(&manifest, b"x").expect("garbage");
        assert!(!names_missing_host(&manifest));
        assert!(!names_missing_host(&dir.path().join("absent.json")));
    }

    #[cfg(not(windows))]
    fn root_with(browser: ManifestBrowser) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("directory");
        fs::create_dir_all(browser.profile_dir(root.path())).expect("browser dir");
        root
    }

    #[cfg(unix)]
    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).expect("manifest")).expect("json")
    }

    #[cfg(not(windows))]
    fn all_hosts_dirs(root: &Path) -> Vec<PathBuf> {
        ManifestBrowser::ALL
            .iter()
            .flat_map(|browser| browser.hosts_dirs(root).map(|(_, hosts)| hosts))
            .collect()
    }

    /// Each browser's `DIR_USER_DATA` per channel, as BROWSERS.md section 14 lists them.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_directories_follow_each_browser() {
        assert_eq!(
            all_hosts_dirs(Path::new("/home/me")),
            [
                "/home/me/.config/google-chrome/NativeMessagingHosts",
                "/home/me/.config/google-chrome-beta/NativeMessagingHosts",
                "/home/me/.config/google-chrome-unstable/NativeMessagingHosts",
                "/home/me/.config/microsoft-edge/NativeMessagingHosts",
                "/home/me/.config/microsoft-edge-beta/NativeMessagingHosts",
                "/home/me/.config/microsoft-edge-dev/NativeMessagingHosts",
                "/home/me/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "/home/me/.config/BraveSoftware/Brave-Browser-Beta/NativeMessagingHosts",
                "/home/me/.config/BraveSoftware/Brave-Browser-Nightly/NativeMessagingHosts",
                "/home/me/.config/vivaldi/NativeMessagingHosts",
                "/home/me/.config/vivaldi-snapshot/NativeMessagingHosts",
                "/home/me/.config/opera/NativeMessagingHosts",
                "/home/me/.config/net.imput.helium/NativeMessagingHosts",
                "/home/me/.config/chromium/NativeMessagingHosts",
                // Each profile folder of Firefox (4), LibreWolf (2), Waterfox, Zen (2),
                // Floorp (2) and IceCat: they all read Firefox's directory.
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
                "/home/me/.mozilla/native-messaging-hosts",
            ]
            .map(PathBuf::from)
        );
    }

    /// The optional Landlock sandbox may write only the directories it lists; a browser missing
    /// there would silently get no manifest.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_sandbox_lets_the_daemon_write_every_manifest_directory() {
        use vk_platform::sandbox::{CHROMIUM_MANIFEST_DIRS, FIREFOX_MANIFEST_DIR};
        let home = Path::new("/home/me");
        let mut chromium: Vec<String> = Vec::new();
        for browser in ManifestBrowser::ALL {
            for (_, hosts) in browser.hosts_dirs(home) {
                if browser.is_gecko() {
                    assert_eq!(hosts, home.join(FIREFOX_MANIFEST_DIR));
                } else {
                    let relative = hosts.strip_prefix(home.join(".config")).expect("config");
                    chromium.push(relative.to_str().expect("utf-8").to_owned());
                }
            }
        }
        let mut allowed: Vec<String> = CHROMIUM_MANIFEST_DIRS.map(str::to_owned).to_vec();
        chromium.sort();
        allowed.sort();
        assert_eq!(chromium, allowed);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_channel_that_cannot_be_written_does_not_stop_the_others() {
        let root = tempfile::tempdir().expect("directory");
        let channels: Vec<_> = ManifestBrowser::Brave.hosts_dirs(root.path()).collect();
        for (profile, _) in &channels[..2] {
            fs::create_dir_all(profile).expect("profile");
        }
        // A file where the stable channel's hosts directory should be: nothing can go inside.
        fs::write(&channels[0].1, b"in the way").expect("blocker");

        let outcome = install(root.path(), ManifestBrowser::Brave, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Written);
        assert!(channels[1].1.join(MANIFEST_FILE).is_file());

        fs::remove_dir_all(&channels[1].0).expect("only the blocked channel left");
        assert!(install(root.path(), ManifestBrowser::Brave, exe(), &IDS).is_err());
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn directory_table_matches_the_plan() {
        assert_eq!(
            all_hosts_dirs(Path::new("/s")),
            [
                "/s/Google/Chrome/NativeMessagingHosts",
                "/s/Google/Chrome Beta/NativeMessagingHosts",
                "/s/Google/Chrome Dev/NativeMessagingHosts",
                "/s/Google/Chrome Canary/NativeMessagingHosts",
                "/s/Microsoft Edge/NativeMessagingHosts",
                "/s/Microsoft Edge Beta/NativeMessagingHosts",
                "/s/Microsoft Edge Dev/NativeMessagingHosts",
                "/s/Microsoft Edge Canary/NativeMessagingHosts",
                "/s/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "/s/BraveSoftware/Brave-Browser-Beta/NativeMessagingHosts",
                "/s/BraveSoftware/Brave-Browser-Nightly/NativeMessagingHosts",
                "/s/Vivaldi/NativeMessagingHosts",
                "/s/com.operasoftware.Opera/NativeMessagingHosts",
                "/s/com.operasoftware.OperaGX/NativeMessagingHosts",
                "/s/Arc/User Data/NativeMessagingHosts",
                "/s/net.imput.helium/NativeMessagingHosts",
                "/s/Chromium/NativeMessagingHosts",
                // Firefox, LibreWolf, Waterfox, Zen, Floorp and IceCat.
                "/s/Mozilla/NativeMessagingHosts",
                "/s/Mozilla/NativeMessagingHosts",
                "/s/Mozilla/NativeMessagingHosts",
                "/s/Mozilla/NativeMessagingHosts",
                "/s/Mozilla/NativeMessagingHosts",
                "/s/Mozilla/NativeMessagingHosts",
            ]
            .map(PathBuf::from)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn every_channel_with_a_profile_gets_the_manifest_and_loses_it_on_removal() {
        let root = tempfile::tempdir().expect("directory");
        let channels: Vec<_> = ManifestBrowser::Brave.hosts_dirs(root.path()).collect();
        let (stable_profile, stable_hosts) = &channels[0];
        let (beta_profile, beta_hosts) = &channels[1];
        fs::create_dir_all(stable_profile).expect("stable");
        fs::create_dir_all(beta_profile).expect("beta");

        let outcome = install(root.path(), ManifestBrowser::Brave, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Written);
        assert!(stable_hosts.join(MANIFEST_FILE).is_file());
        assert!(beta_hosts.join(MANIFEST_FILE).is_file());
        assert!(!channels[2].0.exists(), "no profile, nothing created");

        fs::write(beta_hosts.join(MANIFEST_FILE), b"x").expect("tamper");
        let outcome = install(root.path(), ManifestBrowser::Brave, exe(), &IDS).expect("install");
        assert_eq!(
            outcome,
            Outcome::Restored,
            "one tampered channel is reported"
        );

        remove(root.path(), ManifestBrowser::Brave).expect("remove");
        assert!(!stable_hosts.join(MANIFEST_FILE).exists());
        assert!(!beta_hosts.join(MANIFEST_FILE).exists());
    }

    #[test]
    fn a_shared_manifest_stays_while_any_browser_using_it_is_on() {
        let unwanted_with = |enabled: &[ManifestBrowser]| unwanted(enabled);
        assert_eq!(unwanted_with(&ManifestBrowser::ALL), []);
        assert_eq!(unwanted_with(&[]), ManifestBrowser::ALL);
        let only_brave = unwanted_with(&[ManifestBrowser::Brave]);
        assert!(!only_brave.contains(&ManifestBrowser::Brave));
        assert!(only_brave.contains(&ManifestBrowser::Edge));
        assert!(only_brave.contains(&ManifestBrowser::Firefox));
        // On Windows Chrome's registry key is Brave's too; elsewhere every browser has its own.
        assert_eq!(
            only_brave.contains(&ManifestBrowser::Chrome),
            !cfg!(windows)
        );
        assert_eq!(
            only_brave.contains(&ManifestBrowser::Helium),
            !cfg!(windows)
        );
        assert!(only_brave.contains(&ManifestBrowser::Chromium));
        // Every Firefox fork reads Firefox's manifest, on every system.
        let only_zen = unwanted_with(&[ManifestBrowser::Zen]);
        for gecko in [
            ManifestBrowser::Firefox,
            ManifestBrowser::LibreWolf,
            ManifestBrowser::Waterfox,
            ManifestBrowser::Zen,
            ManifestBrowser::Floorp,
            ManifestBrowser::IceCat,
        ] {
            assert!(!only_zen.contains(&gecko), "{gecko:?}");
        }
        assert!(only_zen.contains(&ManifestBrowser::Chrome));
    }

    /// A snap Firefox keeps no profile in `~/.mozilla` but reads the manifest there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_snap_firefox_is_detected_and_gets_the_manifest_in_the_real_home() {
        let root = tempfile::tempdir().expect("directory");
        fs::create_dir_all(root.path().join("snap/firefox/common/.mozilla/firefox"))
            .expect("snap profile");
        assert!(ManifestBrowser::Firefox.installed(root.path()));
        let outcome = install(root.path(), ManifestBrowser::Firefox, exe(), &IDS).expect("install");
        assert_eq!(outcome, Outcome::Written);
        assert!(
            root.path()
                .join(".mozilla/native-messaging-hosts")
                .join(MANIFEST_FILE)
                .is_file()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn a_firefox_fork_writes_firefoxs_manifest_even_without_firefox() {
        let root = root_with(ManifestBrowser::Zen);
        assert!(!ManifestBrowser::Firefox.installed(root.path()));

        let outcome = install(root.path(), ManifestBrowser::Zen, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Written);
        let shared = ManifestBrowser::Firefox.manifest_path(root.path());
        assert_eq!(ManifestBrowser::Zen.manifest_path(root.path()), shared);
        assert_eq!(read_json(&shared)["allowed_extensions"][0], IDS.firefox);
        assert!(
            !ManifestBrowser::Zen
                .profile_dir(root.path())
                .join(ManifestBrowser::Zen.hosts_dir())
                .exists(),
            "nothing inside the fork's own profile"
        );
        let again = install(root.path(), ManifestBrowser::Zen, exe(), &IDS).expect("install");
        assert_eq!(again, Outcome::Unchanged);
    }

    #[test]
    fn identities_and_install_targets_map_both_ways() {
        for browser in ManifestBrowser::ALL {
            assert_eq!(
                ManifestBrowser::for_identity(browser.identity()),
                Some(browser)
            );
        }
        assert_eq!(
            ManifestBrowser::for_identity(KnownBrowser::UnverifiedChromium),
            None
        );
        assert_eq!(
            ManifestBrowser::for_identity(KnownBrowser::UnverifiedFirefox),
            None
        );
        assert!(ManifestBrowser::Chrome.verifiable());
        assert!(ManifestBrowser::Helium.verifiable());
        assert!(ManifestBrowser::Firefox.verifiable());
        assert_eq!(
            ManifestBrowser::Chromium.verifiable(),
            cfg!(target_os = "linux")
        );
        assert_eq!(
            ManifestBrowser::IceCat.verifiable(),
            cfg!(target_os = "linux")
        );
        for shared_signer in [ManifestBrowser::LibreWolf, ManifestBrowser::Floorp] {
            assert_eq!(shared_signer.verifiable(), !cfg!(windows));
        }
        for unpackaged in [ManifestBrowser::Zen, ManifestBrowser::Waterfox] {
            assert_eq!(unpackaged.verifiable(), !cfg!(target_os = "linux"));
        }
    }

    #[test]
    fn chrome_family_uses_allowed_origins() {
        for browser in ManifestBrowser::ALL
            .into_iter()
            .filter(|browser| !browser.is_gecko())
        {
            let json: serde_json::Value =
                serde_json::from_slice(&render(browser, exe(), &IDS)).expect("json");
            assert_eq!(
                json,
                serde_json::json!({
                    "name": "org.vaultkeeper.browser",
                    "description": "Vaultkeeper",
                    "type": "stdio",
                    "path": EXE,
                    "allowed_origins": [format!("chrome-extension://{}/", IDS.chrome)],
                })
            );
        }
    }

    #[test]
    fn firefox_family_uses_allowed_extensions() {
        for browser in ManifestBrowser::ALL
            .into_iter()
            .filter(|browser| browser.is_gecko())
        {
            let json: serde_json::Value =
                serde_json::from_slice(&render(browser, exe(), &IDS)).expect("json");
            assert_eq!(
                json,
                serde_json::json!({
                    "name": "org.vaultkeeper.browser",
                    "description": "Vaultkeeper",
                    "type": "stdio",
                    "path": EXE,
                    "allowed_extensions": ["browser-extension@vaultkeeper"],
                }),
                "{browser:?}"
            );
        }
    }

    #[test]
    fn render_is_deterministic_with_trailing_newline() {
        let first = render(ManifestBrowser::Chrome, exe(), &IDS);
        assert_eq!(first, render(ManifestBrowser::Chrome, exe(), &IDS));
        assert!(first.ends_with(b"}\n"));
        let text = String::from_utf8(first).expect("utf8");
        assert!(text.starts_with("{\n  \"name\": \"org.vaultkeeper.browser\",\n"));
    }

    #[cfg(not(windows))]
    #[test]
    fn writes_then_reports_unchanged() {
        let root = root_with(ManifestBrowser::Chrome);
        let first = install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        assert_eq!(first, Outcome::Written);
        let again = install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        assert_eq!(again, Outcome::Unchanged);
        let path = ManifestBrowser::Chrome.manifest_path(root.path());
        assert_eq!(
            fs::read(path).expect("manifest"),
            render(ManifestBrowser::Chrome, exe(), &IDS)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn restores_a_tampered_manifest() {
        let root = root_with(ManifestBrowser::Firefox);
        install(root.path(), ManifestBrowser::Firefox, exe(), &IDS).expect("install");
        let path = ManifestBrowser::Firefox.manifest_path(root.path());
        fs::write(&path, b"{\"path\":\"/tmp/evil\"}").expect("tamper");

        let outcome = install(root.path(), ManifestBrowser::Firefox, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Restored);
        assert_eq!(
            fs::read(&path).expect("manifest"),
            render(ManifestBrowser::Firefox, exe(), &IDS)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn a_changed_exe_path_counts_as_a_difference() {
        let root = root_with(ManifestBrowser::Chrome);
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        let moved = Path::new("/Users/someone/Vaultkeeper.app/Contents/MacOS/vaultkeeper");
        let outcome = install(root.path(), ManifestBrowser::Chrome, moved, &IDS).expect("install");
        assert_eq!(outcome, Outcome::Restored);
    }

    #[cfg(unix)]
    #[test]
    fn restores_a_manifest_with_loosened_mode() {
        let root = root_with(ManifestBrowser::Chrome);
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        let path = ManifestBrowser::Chrome.manifest_path(root.path());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");

        let outcome = install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Restored);
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[cfg(not(windows))]
    #[test]
    fn remove_deletes_and_tolerates_absence() {
        let root = root_with(ManifestBrowser::Chrome);
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        let path = ManifestBrowser::Chrome.manifest_path(root.path());
        remove(root.path(), ManifestBrowser::Chrome).expect("remove");
        assert!(!path.exists());
        remove(root.path(), ManifestBrowser::Chrome).expect("remove again");
        remove(root.path(), ManifestBrowser::Edge).expect("remove for an absent browser");
    }

    #[cfg(not(windows))]
    #[test]
    fn uninstalled_browser_gets_nothing_created() {
        let root = tempfile::tempdir().expect("directory");
        for browser in ManifestBrowser::ALL {
            assert!(!browser.installed(root.path()));
            let outcome = install(root.path(), browser, exe(), &IDS).expect("install");
            assert_eq!(outcome, Outcome::NotInstalled);
        }
        assert_eq!(fs::read_dir(root.path()).expect("read").count(), 0);
    }

    #[cfg(not(windows))]
    #[test]
    fn only_the_hosts_directory_is_created() {
        let root = root_with(ManifestBrowser::Chrome);
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        assert!(ManifestBrowser::Chrome.dir_under(root.path()).is_dir());
        assert!(!ManifestBrowser::Firefox.profile_dir(root.path()).exists());
        let leftovers: Vec<_> = fs::read_dir(ManifestBrowser::Chrome.dir_under(root.path()))
            .expect("read")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(leftovers, [MANIFEST_FILE]);
    }

    #[cfg(unix)]
    #[test]
    fn manifest_mode_is_0644() {
        let root = root_with(ManifestBrowser::Chrome);
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        let path = ManifestBrowser::Chrome.manifest_path(root.path());
        let mode = fs::metadata(path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_manifest_path_is_replaced_not_followed() {
        let root = root_with(ManifestBrowser::Chrome);
        let dir = ManifestBrowser::Chrome.dir_under(root.path());
        fs::create_dir(&dir).expect("hosts dir");
        let victim = root.path().join("victim.json");
        fs::write(&victim, b"untouched").expect("victim");
        let path = dir.join(MANIFEST_FILE);
        symlink(&victim, &path).expect("symlink");

        let outcome = install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Restored);
        assert_eq!(fs::read(&victim).expect("victim"), b"untouched");
        assert!(
            !fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        );
        assert_eq!(read_json(&path)["name"], HOST_NAME);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_identical_content_is_still_replaced() {
        let root = root_with(ManifestBrowser::Chrome);
        let dir = ManifestBrowser::Chrome.dir_under(root.path());
        fs::create_dir(&dir).expect("hosts dir");
        let elsewhere = root.path().join("copy.json");
        fs::write(&elsewhere, render(ManifestBrowser::Chrome, exe(), &IDS)).expect("copy");
        symlink(&elsewhere, dir.join(MANIFEST_FILE)).expect("symlink");

        let outcome = install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");

        assert_eq!(outcome, Outcome::Restored);
    }

    #[cfg(not(windows))]
    #[test]
    fn check_and_restore_covers_each_enabled_browser() {
        let root = root_with(ManifestBrowser::Chrome);
        fs::create_dir_all(ManifestBrowser::Firefox.profile_dir(root.path())).expect("firefox dir");
        install(root.path(), ManifestBrowser::Chrome, exe(), &IDS).expect("install");
        fs::write(ManifestBrowser::Chrome.manifest_path(root.path()), b"x").expect("tamper");

        let results = check_and_restore(
            root.path(),
            &[
                ManifestBrowser::Chrome,
                ManifestBrowser::Firefox,
                ManifestBrowser::Edge,
            ],
            exe(),
            &IDS,
        );

        let outcomes: Vec<_> = results
            .into_iter()
            .map(|(browser, outcome)| (browser, outcome.expect("outcome")))
            .collect();
        assert_eq!(
            outcomes,
            [
                (ManifestBrowser::Chrome, Outcome::Restored),
                (ManifestBrowser::Firefox, Outcome::Written),
                (ManifestBrowser::Edge, Outcome::NotInstalled),
            ]
        );
    }

    #[test]
    fn toast_text_names_the_browser() {
        assert_eq!(
            restored_toast(ManifestBrowser::Firefox).to_string(),
            "The browser connection file for Firefox was changed and has been restored"
        );
    }

    #[test]
    fn current_exe_is_absolute_and_canonical() {
        let path = current_exe_path().expect("exe");
        assert!(path.is_absolute());
        // Production skips `canonicalize` on Windows: it would add a `\\?\` prefix a browser
        // cannot spawn.
        #[cfg(windows)]
        assert!(!path.to_string_lossy().starts_with(r"\\?\"));
        #[cfg(not(windows))]
        assert_eq!(fs::canonicalize(&path).expect("canonical"), path);
    }

    #[test]
    fn default_ids_come_from_the_ids_module() {
        let defaults = ExtensionIds::default();
        assert_eq!(defaults.chrome, ids::CHROME_EXTENSION_ID);
        assert_eq!(defaults.firefox, ids::FIREFOX_EXTENSION_ID);
    }

    #[test]
    fn windows_registry_keys_and_manifest_paths_match_the_plan() {
        assert_eq!(
            ManifestBrowser::Chrome.registry_key(),
            r"Software\Google\Chrome\NativeMessagingHosts\org.vaultkeeper.browser"
        );
        assert_eq!(
            ManifestBrowser::Chromium.registry_key(),
            r"Software\Chromium\NativeMessagingHosts\org.vaultkeeper.browser"
        );
        // Chromium's forks fall back to Chrome's key (launch_context_win.cc), so they share it.
        for fork in [
            ManifestBrowser::Brave,
            ManifestBrowser::Vivaldi,
            ManifestBrowser::Opera,
            ManifestBrowser::Arc,
            ManifestBrowser::Helium,
        ] {
            assert_eq!(fork.registry_key(), ManifestBrowser::Chrome.registry_key());
            assert_eq!(
                fork.windows_manifest_path(Path::new("/data")),
                ManifestBrowser::Chrome.windows_manifest_path(Path::new("/data"))
            );
        }
        assert_eq!(
            ManifestBrowser::Edge.registry_key(),
            r"Software\Microsoft\Edge\NativeMessagingHosts\org.vaultkeeper.browser"
        );
        assert_eq!(
            ManifestBrowser::Firefox.registry_key(),
            r"Software\Mozilla\NativeMessagingHosts\org.vaultkeeper.browser"
        );
        // Firefox's forks keep its registry path (`NativeManifests.sys.mjs`), so they share it.
        for fork in [
            ManifestBrowser::LibreWolf,
            ManifestBrowser::Waterfox,
            ManifestBrowser::Zen,
            ManifestBrowser::Floorp,
            ManifestBrowser::IceCat,
        ] {
            assert_eq!(fork.registry_key(), ManifestBrowser::Firefox.registry_key());
            assert_eq!(
                fork.windows_manifest_path(Path::new("/data")),
                ManifestBrowser::Firefox.windows_manifest_path(Path::new("/data"))
            );
        }

        let data = Path::new("/data");
        assert_eq!(
            ManifestBrowser::Chrome.windows_manifest_path(data),
            PathBuf::from("/data/native-messaging/org.vaultkeeper.browser.chrome.json")
        );
        assert_eq!(
            ManifestBrowser::Firefox.windows_manifest_path(data),
            PathBuf::from("/data/native-messaging/org.vaultkeeper.browser.firefox.json")
        );
        assert_eq!(
            ManifestBrowser::Chromium.windows_manifest_path(data),
            PathBuf::from("/data/native-messaging/org.vaultkeeper.browser.chromium.json")
        );
        assert_eq!(
            ManifestBrowser::Edge.windows_manifest_path(data),
            PathBuf::from("/data/native-messaging/org.vaultkeeper.browser.edge.json")
        );
    }
}
