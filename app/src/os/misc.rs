//! The small hooks: autostart, generator, SSH key tool, URL opener, file panels, the hotkey and SSH
//! agent controls (both owned by the daemon; the UI only validates and saves the setting).

use std::{path::PathBuf, str::FromStr};

#[cfg(target_os = "macos")]
use std::process::Command;

use vk_gen::generator::{
    PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
};
use vk_ipc::{UiNotice, transport::Endpoint};
use zeroize::Zeroizing;

use super::Notifier;
use crate::hooks::{
    Autostart, FileDialogs, GlobalHotkey, HookError, HookResult, PasswordGenerator,
    SshAgentControl, SshKeyTool, UrlOpener,
};

pub struct LaunchAgent;

impl Autostart for LaunchAgent {
    fn set_enabled(&self, enabled: bool) -> HookResult<()> {
        vk_platform::autostart::set_enabled(enabled).map_err(|error| {
            HookError::Failed(
                vk_i18n::msg("os-autostart-failed")
                    .with("error", super::reasons::platform_message(&error)),
            )
        })
    }

    fn is_enabled(&self) -> Option<bool> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        vk_platform::autostart::is_enabled()
            .inspect_err(|error| tracing::warn!(%error, "cannot read the autostart entry"))
            .ok()
    }
}

pub struct Generator;

impl PasswordGenerator for Generator {
    fn password(&self, options: &PasswordOptions) -> HookResult<Zeroizing<String>> {
        generate_password(options)
            .map_err(|error| HookError::Failed(crate::viewmodel::gen_error_text(&error)))
    }

    fn passphrase(&self, options: &PassphraseOptions) -> HookResult<Zeroizing<String>> {
        generate_passphrase(options)
            .map_err(|error| HookError::Failed(crate::viewmodel::gen_error_text(&error)))
    }
}

fn import_problem(error: &anyhow::Error) -> vk_i18n::Message {
    use vk_ssh::ImportError;
    match error.downcast_ref::<ImportError>() {
        Some(ImportError::NotAPrivateKey) => vk_i18n::msg("ssh-import-not-a-key"),
        Some(ImportError::UnsupportedFormat(format)) => {
            vk_i18n::msg("ssh-import-format").with("format", format.as_str())
        }
        Some(ImportError::UnsupportedAlgorithm(algorithm)) => {
            vk_i18n::msg("ssh-import-algorithm").with("algorithm", algorithm.as_str())
        }
        Some(ImportError::PassphraseRequired) => vk_i18n::msg("ssh-import-passphrase"),
        Some(ImportError::WrongPassphrase) => vk_i18n::msg("ssh-import-wrong-passphrase"),
        Some(ImportError::EncryptedPemUnsupported) => vk_i18n::msg("ssh-import-encrypted-pem")
            .with("command", "`ssh-keygen -p -N '' -f <key>`"),
        Some(ImportError::Malformed(kind)) => {
            vk_i18n::msg("ssh-import-malformed").with("kind", *kind)
        }
        Some(ImportError::Encode(_)) | None => error.to_string().into(),
    }
}

pub struct SshKeys;

impl SshKeyTool for SshKeys {
    fn generate(&self) -> HookResult<(Zeroizing<String>, String, String)> {
        vk_ssh::generate_ed25519().map_err(|error| {
            HookError::Failed(
                vk_i18n::msg("os-ssh-key-not-generated").with("error", error.to_string()),
            )
        })
    }

    fn import(&self, private_key: &str) -> HookResult<Option<(Zeroizing<String>, String, String)>> {
        vk_ssh::import_key(private_key, None)
            .map(Some)
            .map_err(|error| {
                HookError::Failed(
                    vk_i18n::msg("os-private-key-unusable").with("error", import_problem(&error)),
                )
            })
    }
}

/// Opens web links in the default browser; any other scheme (`file:`, custom app handlers) is
/// refused, since URIs come from vault items that other people may have shared.
pub struct BrowserOpener;

pub fn web_url(text: &str) -> HookResult<url::Url> {
    let url = url::Url::parse(text.trim())
        .map_err(|_| HookError::Failed(vk_i18n::msg("os-not-web-address").with("text", text)))?;
    if matches!(url.scheme(), "http" | "https") && url.host().is_some() {
        Ok(url)
    } else {
        Err(HookError::Failed(
            vk_i18n::msg("os-link-scheme").with("scheme", url.scheme()),
        ))
    }
}

impl UrlOpener for BrowserOpener {
    fn open(&self, url: &str) -> HookResult<()> {
        open_in_browser(&web_url(url)?)
    }
}

/// The default browser. [`web_url`] already limited the scheme to http/https.
#[cfg(target_os = "macos")]
pub fn open_in_browser(url: &url::Url) -> HookResult<()> {
    let mut child = Command::new("/usr/bin/open")
        .arg(url.as_str())
        .spawn()
        .map_err(|error| {
            HookError::Failed(vk_i18n::msg("os-link-not-opened").with("error", error.to_string()))
        })?;
    // Reaped off the UI thread; `open` returns as soon as it handed the URL over.
    std::thread::spawn(move || {
        if let Err(error) = child.wait() {
            tracing::debug!(%error, "open(1) wait failed");
        }
    });
    Ok(())
}

#[cfg(windows)]
pub fn open_in_browser(url: &url::Url) -> HookResult<()> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = std::ffi::OsStr::new(url.as_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated and lives for the call; a null owner window is fine for
    // "open", and ShellExecuteW reports failure by returning a value at most 32.
    let result = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            windows_sys::w!("open"),
            wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        )
    };
    if result as usize <= 32 {
        return Err(HookError::Failed(
            vk_i18n::msg("os-open-link-failed")
                .with("error", format!("ShellExecuteW: {}", result as usize)),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn open_in_browser(url: &url::Url) -> HookResult<()> {
    super::linux::open::open(url)
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub fn open_in_browser(url: &url::Url) -> HookResult<()> {
    let _ = url;
    Err(HookError::Unavailable("feature-opening-links"))
}

/// Native open/save panels (rfd; the FileChooser portal on Linux). They run modally on the main
/// thread, so the daemon is told while one is open: its hang watchdog must not kill a UI the user
/// is busy with.
pub struct FilePanels {
    pub notify: Notifier,
}

#[cfg(any(target_os = "macos", windows, target_os = "linux"))]
impl FilePanels {
    fn modal<T>(&self, show: impl FnOnce() -> T) -> T {
        (self.notify)(UiNotice::Modal(true));
        let picked = show();
        (self.notify)(UiNotice::Modal(false));
        picked
    }
}

impl FileDialogs for FilePanels {
    fn save_file(&self, suggested_name: &str) -> Option<PathBuf> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            #[cfg(target_os = "linux")]
            let show = || super::linux::file_dialog::save_file(suggested_name);
            #[cfg(not(target_os = "linux"))]
            let show = || {
                rfd::FileDialog::new()
                    .set_file_name(suggested_name)
                    .save_file()
            };
            self.modal(show)
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            let _ = suggested_name;
            None
        }
    }

    fn open_file(&self) -> Option<PathBuf> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            #[cfg(target_os = "linux")]
            let show = super::linux::file_dialog::open_file;
            #[cfg(not(target_os = "linux"))]
            let show = || rfd::FileDialog::new().pick_file();
            self.modal(show)
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            None
        }
    }

    fn pick_folder(&self) -> Option<PathBuf> {
        #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
        {
            #[cfg(target_os = "linux")]
            let show = super::linux::file_dialog::pick_folder;
            #[cfg(not(target_os = "linux"))]
            let show = || rfd::FileDialog::new().pick_folder();
            self.modal(show)
        }
        #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
        {
            None
        }
    }
}

/// The daemon registers the shortcut; here it is only checked, before the setting is saved.
pub struct HotkeyBinding {
    pub notify: Notifier,
}

impl GlobalHotkey for HotkeyBinding {
    fn register(&self, accelerator: &str) -> HookResult<()> {
        global_hotkey::hotkey::HotKey::from_str(accelerator)
            .map(drop)
            .map_err(|error| {
                HookError::Failed(vk_i18n::msg("os-not-shortcut").with("error", error.to_string()))
            })
    }

    fn pause(&self, recording: bool) {
        (self.notify)(UiNotice::ShortcutRecording(recording));
    }

    fn configure_system(&self) {
        (self.notify)(UiNotice::ConfigureShortcuts);
    }
}

/// The daemon starts and stops the agent when it re-reads the saved setting.
pub struct AgentSocket {
    pub endpoint: Endpoint,
    pub notify: Notifier,
}

impl SshAgentControl for AgentSocket {
    fn set_enabled(&self, _enabled: bool) -> HookResult<()> {
        Ok(())
    }

    fn socket_path(&self) -> String {
        self.endpoint.to_string()
    }

    fn forget_approvals(&self, cipher_id: Option<&str>) {
        (self.notify)(UiNotice::ForgetSshApproval(cipher_id.map(str::to_owned)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_links_open() {
        assert_eq!(
            web_url(" https://github.com/login ")
                .expect("https")
                .as_str(),
            "https://github.com/login"
        );
        assert!(web_url("http://vault.lan:8080/").is_ok());
        for refused in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ssh://host",
            "x-apple.systempreferences:com.apple.preference",
            "github.com",
            "",
        ] {
            assert!(web_url(refused).is_err(), "{refused}");
        }
    }

    fn binding() -> (
        HotkeyBinding,
        std::sync::Arc<std::sync::Mutex<Vec<UiNotice>>>,
    ) {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&sent);
        let notify: Notifier = std::sync::Arc::new(move |notice| {
            log.lock().expect("log").push(notice);
        });
        (HotkeyBinding { notify }, sent)
    }

    #[test]
    fn hotkeys_are_validated_with_the_daemon_parser() {
        let (binding, sent) = binding();
        assert!(binding.register("Cmd+Shift+Space").is_ok());
        assert!(binding.register("cmd+alt+k").is_ok());
        assert!(binding.register("Cmd+Nope").is_err());
        assert!(binding.register("").is_err());
        assert!(
            sent.lock().expect("log").is_empty(),
            "checking tells the daemon nothing"
        );
    }

    #[test]
    fn a_recording_pause_is_sent_to_the_daemon() {
        let (binding, sent) = binding();
        binding.pause(true);
        binding.pause(false);
        assert_eq!(
            *sent.lock().expect("log"),
            [
                UiNotice::ShortcutRecording(true),
                UiNotice::ShortcutRecording(false)
            ]
        );
    }

    #[test]
    fn generated_keys_import_back_to_the_same_fingerprint() {
        let (private, public, fingerprint) = SshKeys.generate().expect("generate");
        assert!(public.starts_with("ssh-ed25519 "));
        assert!(fingerprint.starts_with("SHA256:"));
        let (_, again_public, again_fingerprint) = SshKeys
            .import(&private)
            .expect("import")
            .expect("converted");
        assert_eq!((again_public, again_fingerprint), (public, fingerprint));
        assert!(SshKeys.import("not a key").is_err());
    }

    #[test]
    fn the_generator_follows_the_options() {
        let password = Generator
            .password(&PasswordOptions::default())
            .expect("password");
        assert_eq!(
            password.chars().count(),
            14,
            "the documented default length"
        );
        assert!(
            Generator
                .password(&PasswordOptions {
                    length: 2,
                    ..PasswordOptions::default()
                })
                .is_err()
        );
    }
}
