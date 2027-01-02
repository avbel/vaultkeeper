//! The Safari app extension inside our bundle: where it is, the App Group folder it shares with
//! the daemon, and its request to start the app without a window.

use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use vk_ipc::transport::Endpoint;

/// Set by the scripts that bundle the extension; a build without it has no Safari support.
#[cfg(target_os = "macos")]
const APP_GROUP: Option<&str> = option_env!("VAULTKEEPER_SAFARI_APP_GROUP");
#[cfg(target_os = "macos")]
const EXTENSION_EXE: &str = "PlugIns/VaultkeeperSafari.appex/Contents/MacOS/VaultkeeperSafari";
/// A folder of its own: the listener makes the socket's folder private, and the container itself
/// is the system's to manage.
#[cfg(target_os = "macos")]
const SHARED_DIR: &str = "ipc";
#[cfg(target_os = "macos")]
const SOCKET: &str = "browser.sock";
/// Written by `AppLauncher.swift`: macOS drops the arguments of an app that a sandboxed process
/// starts, so the extension cannot pass `tray`.
#[cfg(target_os = "macos")]
const LAUNCH_REQUEST: &str = "launch-tray";
/// Present while Safari is switched on. `AppLauncher.swift` reads it: with Safari off it must not
/// start the app, and no daemon may be running to say so.
#[cfg(target_os = "macos")]
const ENABLED: &str = "enabled";
/// A request older than this belongs to a launch that never happened; the user opened the app.
const LAUNCH_REQUEST_AGE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct SafariExtension {
    pub executable: PathBuf,
    pub socket: Endpoint,
}

/// `None` in a build without the extension, and outside macOS.
#[must_use]
pub fn extension() -> Option<SafariExtension> {
    #[cfg(target_os = "macos")]
    {
        Some(SafariExtension {
            executable: bundled_executable()?,
            socket: Endpoint::path(shared_dir()?.join(SOCKET)),
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[must_use]
pub fn is_bundled() -> bool {
    #[cfg(target_os = "macos")]
    {
        bundled_executable().is_some()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Tells the extension whether Safari is switched on.
pub fn publish_enabled(enabled: bool) {
    #[cfg(target_os = "macos")]
    if is_bundled()
        && (enabled || shared_dir_exists())
        && let Some(dir) = shared_dir()
        && let Err(error) = write_enabled(&dir, enabled)
    {
        tracing::warn!(%error, "cannot tell the Safari extension about its switch");
    }
    #[cfg(not(target_os = "macos"))]
    let _ = enabled;
}

#[cfg(target_os = "macos")]
fn write_enabled(dir: &Path, enabled: bool) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let flag = dir.join(ENABLED);
    if enabled {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        return std::fs::write(flag, b"");
    }
    match std::fs::remove_file(flag) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether Safari started this process and no window should open. Uses the request up.
#[must_use]
pub fn take_launch_request() -> bool {
    #[cfg(target_os = "macos")]
    {
        is_bundled()
            && shared_dir_exists()
            && shared_dir()
                .is_some_and(|dir| take_fresh(&dir.join(LAUNCH_REQUEST), SystemTime::now()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

#[cfg_attr(
    not(any(target_os = "macos", test)),
    allow(dead_code, reason = "Safari exists on macOS only")
)]
fn take_fresh(request: &Path, now: SystemTime) -> bool {
    let Ok(written) = std::fs::symlink_metadata(request).and_then(|meta| meta.modified()) else {
        return false;
    };
    if let Err(error) = std::fs::remove_file(request) {
        tracing::warn!(%error, "cannot remove the Safari launch request");
        return false;
    }
    now.duration_since(written)
        .is_ok_and(|age| age <= LAUNCH_REQUEST_AGE)
}

#[cfg(target_os = "macos")]
fn bundled_executable() -> Option<PathBuf> {
    APP_GROUP?;
    let contents = std::env::current_exe().ok()?.parent()?.parent()?.to_owned();
    Some(contents.join(EXTENSION_EXE)).filter(|exe| exe.is_file())
}

/// Whether Safari was ever switched on: [`shared_dir`] would create the folder just by asking.
#[cfg(target_os = "macos")]
fn shared_dir_exists() -> bool {
    APP_GROUP
        .zip(std::env::var_os("HOME"))
        .is_some_and(|(group, home)| {
            PathBuf::from(home)
                .join("Library/Group Containers")
                .join(group)
                .join(SHARED_DIR)
                .is_dir()
        })
}

/// Asks the system rather than building the path: the call also creates the container.
#[cfg(target_os = "macos")]
fn shared_dir() -> Option<PathBuf> {
    use objc2_foundation::{NSFileManager, NSString};
    let group = APP_GROUP?;
    let container = NSFileManager::defaultManager()
        .containerURLForSecurityApplicationGroupIdentifier(&NSString::from_str(group))
        .and_then(|url| url.path());
    if container.is_none() {
        tracing::warn!(group, "no App Group container for the Safari extension");
    }
    Some(PathBuf::from(container?.to_string()).join(SHARED_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn the_switch_is_published_as_a_file_and_taken_back() {
        let root = tempfile::tempdir().expect("temporary directory");
        let dir = root.path().join("ipc");
        write_enabled(&dir, false).expect("nothing to take back");
        write_enabled(&dir, true).expect("switched on");
        assert!(dir.join(ENABLED).is_file());
        write_enabled(&dir, false).expect("switched off");
        assert!(!dir.join(ENABLED).exists());
    }

    #[test]
    fn a_launch_request_counts_once_and_only_while_fresh() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let request = dir.path().join("launch-tray");
        let now = SystemTime::now();
        assert!(!take_fresh(&request, now), "nobody asked");

        std::fs::write(&request, b"").expect("request");
        assert!(take_fresh(&request, now + Duration::from_secs(5)));
        assert!(!request.exists());
        assert!(!take_fresh(&request, now), "used up");

        std::fs::write(&request, b"").expect("request");
        assert!(!take_fresh(&request, now + Duration::from_secs(60)));
        assert!(!request.exists(), "a stale request is cleared too");
    }
}
