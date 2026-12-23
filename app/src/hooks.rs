//! Side effects the UI needs from the OS, behind small traits. [`crate::os`] wires them to
//! `vk-platform`, `vk-ssh`, AppKit and the daemon; `--mock` and the UI tests use the logging
//! stubs below.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use vk_gen::generator::{PassphraseOptions, PasswordOptions};
pub use vk_ipc::{
    ChainDto, ChainRequired, ChainState, GeneratedDto, SecurityReportDto, SiteIcon, SkippedDto,
};
use zeroize::Zeroizing;

use vk_vault::VaultService;

use crate::{
    autotype::Stroke,
    daemon::browser::{manifests::ManifestBrowser, pairing::PairingEntry, usage::Usage},
    mock::MockVault,
    settings::Settings,
};

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    /// The message key of the feature's name.
    #[error("{}", unavailable(.0).english())]
    Unavailable(&'static str),
    #[error("cancelled")]
    Cancelled,
    /// Its `Display` is for logs, so it stays English; the screen shows [`HookError::message`].
    #[error("{}", .0.english())]
    Failed(vk_i18n::Message),
}

impl HookError {
    /// For the screen; [`HookError::Failed`] stays translatable.
    #[must_use]
    pub fn message(&self) -> vk_i18n::Message {
        match self {
            Self::Unavailable(what) => unavailable(what),
            Self::Cancelled => vk_i18n::msg("hook-cancelled"),
            Self::Failed(message) => message.clone(),
        }
    }
}

fn unavailable(feature: &'static str) -> vk_i18n::Message {
    vk_i18n::msg("hook-unavailable").with("what", vk_i18n::msg(feature))
}

pub type HookResult<T> = Result<T, HookError>;

/// How a copy started. Only a desktop that asks the user first (the GNOME clipboard portal) makes
/// the caller wait.
pub enum CopyStart {
    Done(HookResult<()>),
    /// The outcome arrives later. `permission_dialog` says the wait is on GNOME's Remote Desktop
    /// dialog, which needs a switch the user would not guess.
    Waiting {
        outcome: std::sync::mpsc::Receiver<HookResult<()>>,
        permission_dialog: bool,
    },
}

pub trait Clipboard: Send + Sync {
    /// Puts a secret on the clipboard (concealed) and clears it after `clear_after` if it still
    /// holds this value.
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> HookResult<()>;
    /// Like [`Self::copy`], but hands a copy that waits on the user back instead of blocking.
    fn begin_copy(&self, text: &str, clear_after: Option<Duration>) -> CopyStart {
        CopyStart::Done(self.copy(text, clear_after))
    }
    /// Clears the clipboard now if it still holds the last value we copied.
    fn clear_if_ours(&self);
}

/// Touch ID, keyed by account so each account has its own Secure Enclave wrap. The user key never
/// passes through here: whoever holds the vault (the daemon) wraps and unwraps it.
pub trait Biometrics: Send + Sync {
    fn is_available(&self) -> bool;
    fn is_enrolled(&self, account_id: &str) -> bool;
    /// Wraps the unlocked vault's key for the active `account_id`; blocking. `parent_window` is the
    /// window the system prompt belongs to (Windows only).
    fn enroll(&self, account_id: &str, parent_window: Option<u64>) -> HookResult<()>;
    /// Shows the Touch ID prompt and unlocks the vault for `account_id`; blocking, so callers run
    /// it off the UI thread.
    fn unlock(&self, account_id: &str, parent_window: Option<u64>) -> HookResult<()>;
    fn unenroll(&self, account_id: &str) -> HookResult<()>;
}

/// Puts the bundled CLI on the shells' PATH (Zsh, plus Bash or fish when in use, on macOS).
pub trait ShellPath: Send + Sync {
    fn add_cli(&self);

    /// The startup file that already puts the CLI on PATH, for the Settings hint.
    fn configured_in(&self) -> Option<PathBuf>;
}

pub trait Autostart: Send + Sync {
    fn set_enabled(&self, enabled: bool) -> HookResult<()>;

    /// What the system says, for platforms where the user can switch the entry off outside the
    /// app; `None` leaves the stored setting as the truth.
    fn is_enabled(&self) -> Option<bool> {
        None
    }
}

/// Registers the Quick Panel accelerator. The integration calls `App::toggle_quick_panel` when it
/// fires and `App::lock` for ⌘⇧L.
pub trait GlobalHotkey: Send + Sync {
    fn register(&self, accelerator: &str) -> HookResult<()>;
    /// A Settings shortcut recorder started (`true`) or stopped waiting for a key; the daemon's
    /// hotkeys are off meanwhile, so a press of one reaches the recorder.
    fn pause(&self, recording: bool) {
        let _ = recording;
    }
    /// "Change in system settings…": the desktop's own shortcut dialog (Linux portal).
    fn configure_system(&self) {}
}

pub trait UrlOpener: Send + Sync {
    fn open(&self, url: &str) -> HookResult<()>;
}

/// Native file pickers. `None` means the user cancelled.
pub trait FileDialogs: Send + Sync {
    fn save_file(&self, suggested_name: &str) -> Option<PathBuf>;
    fn open_file(&self) -> Option<PathBuf>;
    fn pick_folder(&self) -> Option<PathBuf>;
}

pub trait PasswordGenerator: Send + Sync {
    fn password(&self, options: &PasswordOptions) -> HookResult<Zeroizing<String>>;
    fn passphrase(&self, options: &PassphraseOptions) -> HookResult<Zeroizing<String>>;
}

pub trait SettingsStore: Send + Sync {
    fn load(&self) -> Settings;
    /// The stored settings for a read-modify-write; an error when they exist but cannot be read.
    fn try_load(&self) -> HookResult<Settings> {
        Ok(self.load())
    }
    fn save(&self, settings: &Settings) -> HookResult<()>;
    /// True once after an unreadable settings file was reset to defaults (and kept aside), so the
    /// user is told about it a single time.
    fn take_reset_notice(&self) -> bool {
        false
    }
}

/// macOS activation policy: a Dock icon only while the Manager window is open.
pub trait DockIcon: Send + Sync {
    fn set_visible(&self, visible: bool);
    /// Brings the app to the front, so a window shown for a hotkey or tray click gets the keys.
    fn activate(&self) {}
    /// Brings the app to the front for a prompt shown over another app, keeping its other
    /// windows where they were among the other apps' windows.
    fn activate_for_prompt(&self) {
        self.activate();
    }
    /// Before a prompt closes: closing it brings forward the window that had the keys before it,
    /// until [`DockIcon::restore_window_order`] puts that window back.
    fn hold_window_order(&self) {}
    /// Only once the front went back to the other app: in Vaultkeeper, the window with the keys
    /// must stay in sight.
    fn restore_window_order(&self) {}
    /// Vaultkeeper keeps the front, and the window with the keys stays where it is.
    fn forget_window_order(&self) {}
    /// The last window closed: give up the front, so a windowless vaultkeeper is never the active
    /// app (the next Quick Panel hotkey would find nothing to type into).
    fn hide(&self) {}
}

pub trait SshAgentControl: Send + Sync {
    fn set_enabled(&self, enabled: bool) -> HookResult<()>;
    fn socket_path(&self) -> String;
    /// Asks the daemon to forget the remembered approval of one key, or of every key.
    fn forget_approvals(&self, _cipher_id: Option<&str>) {}
}

/// Browser integration state that lives outside the settings file: which browsers are installed
/// and the pairings in the daemon's `browsers.json`.
pub trait BrowserPairings: Send + Sync {
    fn installed(&self) -> Vec<ManifestBrowser>;
    fn paired(&self) -> Vec<PairingEntry>;
    /// When each paired browser last used the vault; `None` before the daemon recorded any.
    fn usage(&self) -> Option<Usage> {
        None
    }
    /// Removes the pairing with `public_key` (base64) and tells the daemon to drop its sessions.
    fn remove(&self, public_key: &str) -> HookResult<()>;
}

/// "New SSH key" support: `(private OpenSSH PEM, public key line, SHA256 fingerprint)`.
pub trait SshKeyTool: Send + Sync {
    fn generate(&self) -> HookResult<(Zeroizing<String>, String, String)>;
    /// Converts a pasted private key (OpenSSH, PKCS#8, RSA or EC PEM) to the stored OpenSSH form
    /// with its public key and fingerprint. `None` keeps the text as typed.
    fn import(&self, private_key: &str) -> HookResult<Option<(Zeroizing<String>, String, String)>> {
        let _ = private_key;
        Ok(None)
    }
}

/// Window placement that needs the screen list: the Quick Panel is centred on the cursor's screen
/// with its top at 22% of the screen height. `None` leaves placement to the OS.
pub trait WindowPlacement: Send + Sync {
    fn quick_panel_origin(&self, width: f32, height: f32) -> Option<slint::LogicalPosition>;
    /// A window centred on the cursor's screen. AppKit already centres new windows; Windows
    /// cascades them from the top-left, so only it needs this.
    fn centred_origin(&self, width: f32, height: f32) -> Option<slint::LogicalPosition> {
        let _ = (width, height);
        None
    }
}

pub trait Clock: Send + Sync {
    fn unix_now(&self) -> u64;
}

/// The daemon reads it and sends it with the Quick Panel commands, so one type serves both sides.
pub use vk_ipc::TypingTarget;

/// Runs on the UI thread once typing finished or stopped.
pub type AutoTypeDone = Box<dyn FnOnce(HookResult<()>)>;

/// Synthesized keystrokes into another app (Quick Panel ⌘⇧↩).
pub trait AutoType: Send + Sync {
    /// The frontmost app, `None` when it is vaultkeeper itself or unknown. Only `--mock` asks: the
    /// UI process activates itself before it sees a command, so the daemon reads the target
    /// there and sends it along.
    fn frontmost(&self) -> Option<TypingTarget>;
    /// Whether macOS lets this process post keystrokes (Accessibility). With `prompt`, macOS
    /// shows its own permission dialog when it does not.
    fn is_trusted(&self, prompt: bool) -> bool;
    /// What to tell the user when [`AutoType::is_trusted`] says no; `None` keeps the macOS
    /// Accessibility text.
    fn not_trusted_text(&self) -> Option<vk_i18n::Message> {
        None
    }
    /// Brings `target` back to the front, waits for it and types `strokes` without blocking the
    /// UI thread. Stops when `target` does not come forward or another app takes the front.
    fn start(&self, target: TypingTarget, strokes: Vec<Stroke>, done: AutoTypeDone);
    /// `focused`, a window of ours that has the keyboard focus, is about to close so that
    /// [`AutoType::start`] can type `strokes`. Wayland tells a client the active keyboard layout
    /// only while it has the focus, so this is the last moment Linux can read it. Returns why
    /// typing cannot work when that is already certain; the window then stays open and says so.
    fn before_focus_leaves(
        &self,
        _focused: &slint::Window,
        _strokes: &[Stroke],
    ) -> Option<vk_i18n::Message> {
        None
    }
    /// Stops typing that is still running (the vault locked); `done` reports it as cancelled.
    fn cancel(&self) {}
    /// The Quick Panel was dismissed without typing: bring `target` back to the front, like
    /// Spotlight does, unless the user already moved on to another app.
    fn give_focus_back(&self, target: &TypingTarget) {
        let _ = target;
    }
}

/// Progress of one security-key login, delivered in order and ended by exactly one `Done`.
#[derive(Debug)]
pub enum KeyEvent {
    /// Waiting for a key to be plugged in and touched.
    Touch,
    /// Several keys are plugged in: the one touched first is used.
    ChooseKey,
    /// The key wants its PIN, answered with [`KeyCeremony::enter_pin`]. `wrong` after a
    /// rejected PIN, with the attempts the key still allows when it says.
    Pin {
        wrong: bool,
        attempts_left: Option<u8>,
    },
    Done(HookResult<vk_webauthn::Assertion>),
}

pub type KeyEvents = tokio::sync::mpsc::UnboundedSender<KeyEvent>;

/// FIDO2 / U2F security keys answering a WebAuthn 2FA challenge (provider 7).
pub trait SecurityKeys: Send + Sync {
    /// Asks the keys to sign `options` for `origin` (the server's origin) and returns at once;
    /// progress and the outcome arrive on `events`. `parent` is the native handle of the window
    /// Windows parents its own prompt to; other platforms ignore it. `bluetooth` also looks for
    /// paired Bluetooth keys, where [`SecurityKeys::bluetooth_on_request`] says that is separate.
    fn sign(
        &self,
        options: vk_webauthn::RequestOptions,
        origin: String,
        parent: Option<u64>,
        bluetooth: bool,
        events: KeyEvents,
    ) -> HookResult<Box<dyn KeyCeremony>>;

    /// Bluetooth keys are only looked for when asked (a Bluetooth search can raise a system
    /// permission prompt); `false` where every transport is always used.
    fn bluetooth_on_request(&self) -> bool {
        false
    }
}

/// One running security-key request.
pub trait KeyCeremony {
    fn enter_pin(&self, pin: Zeroizing<String>);
    /// Stops waiting; the `Done` that follows reports [`HookError::Cancelled`].
    fn cancel(&self);
}

pub type IconLookup = std::pin::Pin<Box<dyn std::future::Future<Output = SiteIcon> + Send>>;

/// Website icons by host. The UI process asks the daemon, which fetches and caches them.
pub trait SiteIconSource: Send + Sync {
    fn fetch(&self, host: &str) -> IconLookup;
}

/// The daemon's protection chains; the UI process asks the daemon, whose probes are the real ones.
pub trait SecurityStatus: Send + Sync {
    fn report(&self) -> HookFuture<SecurityReportDto>;
}

pub type HookFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = HookResult<T>> + Send>>;

/// Passwords the daemon generated for web pages and still keeps because they were not saved.
pub trait GeneratedPasswords: Send + Sync {
    fn list(&self) -> HookFuture<Vec<GeneratedDto>>;
    fn reveal(&self, id: u64) -> HookFuture<Zeroizing<String>>;
    /// Saves the entry as a new login for its page; the entry is gone afterwards.
    fn save(&self, id: u64) -> HookFuture<()>;
    fn forget(&self, id: u64) -> HookFuture<()>;
}

#[derive(Clone)]
pub struct Hooks {
    pub clipboard: Arc<dyn Clipboard>,
    pub biometrics: Arc<dyn Biometrics>,
    pub autostart: Arc<dyn Autostart>,
    pub shell_path: Arc<dyn ShellPath>,
    pub hotkey: Arc<dyn GlobalHotkey>,
    pub opener: Arc<dyn UrlOpener>,
    pub files: Arc<dyn FileDialogs>,
    pub generator: Arc<dyn PasswordGenerator>,
    pub settings: Arc<dyn SettingsStore>,
    pub dock: Arc<dyn DockIcon>,
    pub ssh_agent: Arc<dyn SshAgentControl>,
    pub browsers: Arc<dyn BrowserPairings>,
    pub ssh_keys: Arc<dyn SshKeyTool>,
    pub placement: Arc<dyn WindowPlacement>,
    pub clock: Arc<dyn Clock>,
    pub autotype: Arc<dyn AutoType>,
    pub site_icons: Arc<dyn SiteIconSource>,
    pub security_keys: Arc<dyn SecurityKeys>,
    pub generated: Arc<dyn GeneratedPasswords>,
    pub security: Arc<dyn SecurityStatus>,
}

impl Hooks {
    /// Logging stubs for every side effect; `generator` and `ssh_keys` produce fake values.
    /// Touch ID enrols but never unlocks: there is no vault to unlock.
    #[must_use]
    pub fn logging() -> Self {
        Self::with_biometrics(Arc::new(LogBiometrics::default()))
    }

    /// [`Hooks::logging`] whose Touch ID works against `vault` like the daemon's does: enrol reads
    /// the vault's user key, unlock hands it back. `enrolled` accounts start enrolled.
    #[must_use]
    pub fn mock(vault: &Arc<MockVault>, enrolled: &[&str]) -> Self {
        let keys = enrolled
            .iter()
            .map(|&account| (account.to_owned(), crate::mock::mock_user_key(account)))
            .collect();
        Self::with_biometrics(Arc::new(LogBiometrics {
            enrolled: Mutex::new(keys),
            vault: Some(Arc::clone(vault)),
        }))
    }

    fn with_biometrics(biometrics: Arc<dyn Biometrics>) -> Self {
        Self {
            clipboard: Arc::new(LogClipboard),
            biometrics,
            autostart: Arc::new(LogAutostart),
            shell_path: Arc::new(LogShellPath),
            hotkey: Arc::new(LogHotkey),
            opener: Arc::new(LogOpener),
            files: Arc::new(LogFileDialogs),
            generator: Arc::new(crate::mock::MockGenerator::default()),
            settings: Arc::new(MemorySettings::default()),
            dock: Arc::new(LogDock),
            ssh_agent: Arc::new(LogSshAgent),
            browsers: Arc::new(LogBrowserPairings::default()),
            ssh_keys: Arc::new(crate::mock::MockSshKeys),
            placement: Arc::new(OsPlacement),
            clock: Arc::new(SystemClock),
            autotype: Arc::new(LogAutoType),
            site_icons: Arc::new(NoSiteIcons),
            security_keys: Arc::new(crate::mock::MockSecurityKey::default()),
            generated: Arc::new(MemoryGenerated::default()),
            security: Arc::new(NoSecurity),
        }
    }
}

/// `--mock` and the UI tests: entries live in memory, saving only removes them.
#[derive(Default)]
pub struct MemoryGenerated {
    pub entries: Arc<Mutex<Vec<(GeneratedDto, String)>>>,
}

impl MemoryGenerated {
    fn entries(&self) -> std::sync::MutexGuard<'_, Vec<(GeneratedDto, String)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl GeneratedPasswords for MemoryGenerated {
    fn list(&self) -> HookFuture<Vec<GeneratedDto>> {
        let list = self.entries().iter().map(|(dto, _)| dto.clone()).collect();
        Box::pin(async { Ok(list) })
    }

    fn reveal(&self, id: u64) -> HookFuture<Zeroizing<String>> {
        let found = self
            .entries()
            .iter()
            .find(|(dto, _)| dto.id == id)
            .map(|(_, password)| Zeroizing::new(password.clone()));
        Box::pin(async move { found.ok_or_else(|| HookError::Failed("not found".into())) })
    }

    fn save(&self, id: u64) -> HookFuture<()> {
        self.forget(id)
    }

    fn forget(&self, id: u64) -> HookFuture<()> {
        self.entries().retain(|(dto, _)| dto.id != id);
        Box::pin(async { Ok(()) })
    }
}

/// `--mock` and the UI tests: no chains, so Settings shows no security section.
pub struct NoSecurity;

impl SecurityStatus for NoSecurity {
    fn report(&self) -> HookFuture<SecurityReportDto> {
        Box::pin(async { Ok(SecurityReportDto::default()) })
    }
}

/// `--mock` and the UI tests stay offline: every host has no icon.
pub struct NoSiteIcons;

impl SiteIconSource for NoSiteIcons {
    fn fetch(&self, _host: &str) -> IconLookup {
        Box::pin(async { SiteIcon::Missing })
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }
}

struct OsPlacement;

impl WindowPlacement for OsPlacement {
    fn quick_panel_origin(&self, _width: f32, _height: f32) -> Option<slint::LogicalPosition> {
        None
    }
}

struct LogClipboard;

impl Clipboard for LogClipboard {
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> HookResult<()> {
        tracing::info!(
            chars = text.chars().count(),
            ?clear_after,
            "clipboard copy (stub)"
        );
        Ok(())
    }

    fn clear_if_ours(&self) {
        tracing::info!("clipboard clear_if_ours (stub)");
    }
}

/// Keeps enrolled user keys in memory so the mock's Touch ID flows work end to end.
#[derive(Default)]
struct LogBiometrics {
    enrolled: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    vault: Option<Arc<MockVault>>,
}

impl LogBiometrics {
    fn keys(&self) -> std::sync::MutexGuard<'_, HashMap<String, Zeroizing<Vec<u8>>>> {
        self.enrolled.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn vault_error(error: &vk_vault::Error) -> HookError {
    HookError::Failed(crate::viewmodel::error_text(error))
}

impl Biometrics for LogBiometrics {
    fn is_available(&self) -> bool {
        true
    }

    fn is_enrolled(&self, account_id: &str) -> bool {
        self.keys().contains_key(account_id)
    }

    fn enroll(&self, account_id: &str, _parent_window: Option<u64>) -> HookResult<()> {
        tracing::info!(account_id, "Touch ID enroll (stub)");
        let key = match &self.vault {
            Some(vault) => vault.user_key().map_err(|error| vault_error(&error))?,
            None => Zeroizing::new(Vec::new()),
        };
        self.keys().insert(account_id.to_owned(), key);
        Ok(())
    }

    fn unlock(&self, account_id: &str, _parent_window: Option<u64>) -> HookResult<()> {
        tracing::info!(account_id, "Touch ID unlock (stub)");
        let key = self
            .keys()
            .get(account_id)
            .cloned()
            .ok_or(HookError::Unavailable("feature-touch-id-enrolment"))?;
        let vault = self
            .vault
            .as_ref()
            .ok_or(HookError::Unavailable("feature-touch-id"))?;
        vault
            .unlock_with_user_key(key)
            .map_err(|error| vault_error(&error))
    }

    fn unenroll(&self, account_id: &str) -> HookResult<()> {
        tracing::info!(account_id, "Touch ID unenroll (stub)");
        self.keys().remove(account_id);
        Ok(())
    }
}

struct LogShellPath;

impl ShellPath for LogShellPath {
    fn add_cli(&self) {
        tracing::info!("add the CLI to PATH (stub)");
    }

    fn configured_in(&self) -> Option<PathBuf> {
        None
    }
}

struct LogAutostart;

impl Autostart for LogAutostart {
    fn set_enabled(&self, enabled: bool) -> HookResult<()> {
        tracing::info!(enabled, "autostart (stub)");
        Ok(())
    }
}

struct LogHotkey;

impl GlobalHotkey for LogHotkey {
    fn register(&self, accelerator: &str) -> HookResult<()> {
        tracing::info!(accelerator, "global hotkey register (stub)");
        Ok(())
    }
}

struct LogOpener;

impl UrlOpener for LogOpener {
    fn open(&self, url: &str) -> HookResult<()> {
        tracing::info!(url, "open URL (stub)");
        Ok(())
    }
}

struct LogFileDialogs;

impl FileDialogs for LogFileDialogs {
    fn save_file(&self, suggested_name: &str) -> Option<PathBuf> {
        tracing::info!(suggested_name, "save dialog (stub): cancelled");
        None
    }

    fn open_file(&self) -> Option<PathBuf> {
        tracing::info!("open dialog (stub): cancelled");
        None
    }

    fn pick_folder(&self) -> Option<PathBuf> {
        tracing::info!("folder dialog (stub): cancelled");
        None
    }
}

#[derive(Default)]
struct MemorySettings {
    saved: Mutex<Option<Settings>>,
}

impl SettingsStore for MemorySettings {
    fn load(&self) -> Settings {
        self.saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    fn save(&self, settings: &Settings) -> HookResult<()> {
        tracing::info!("settings saved (stub, in memory)");
        *self.saved.lock().unwrap_or_else(PoisonError::into_inner) = Some(settings.clone());
        Ok(())
    }
}

struct LogDock;

impl DockIcon for LogDock {
    fn set_visible(&self, visible: bool) {
        tracing::debug!(visible, "dock icon (stub)");
    }
}

/// Two fake pairings so the Settings section can be tried in `--mock` and in UI tests.
struct LogBrowserPairings {
    paired: Mutex<Vec<PairingEntry>>,
}

impl Default for LogBrowserPairings {
    fn default() -> Self {
        let entry = |browser, caller: &str, fingerprint: &str, added| PairingEntry {
            public_key: fingerprint.to_owned(),
            browser,
            caller: caller.to_owned(),
            added,
            fingerprint: fingerprint.to_owned(),
        };
        Self {
            paired: Mutex::new(vec![
                entry(
                    vk_ipc::browser::protocol::KnownBrowser::Firefox,
                    "browser-extension@vaultkeeper",
                    "A1B2-C3D4-E5F6-0718",
                    1,
                ),
                entry(
                    vk_ipc::browser::protocol::KnownBrowser::Chrome,
                    "chrome-extension://stub/",
                    "1F2E-3D4C-5B6A-7089",
                    2,
                ),
            ]),
        }
    }
}

impl BrowserPairings for LogBrowserPairings {
    fn installed(&self) -> Vec<ManifestBrowser> {
        vec![
            ManifestBrowser::Chrome,
            ManifestBrowser::Edge,
            ManifestBrowser::Brave,
            ManifestBrowser::Chromium,
            ManifestBrowser::Firefox,
        ]
    }

    fn paired(&self) -> Vec<PairingEntry> {
        self.paired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Firefox was used two hours ago; Chrome never, so it shows the unused hint.
    fn usage(&self) -> Option<Usage> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        Some(Usage {
            since: 1,
            used: [("A1B2-C3D4-E5F6-0718".to_owned(), now.saturating_sub(7200))].into(),
        })
    }

    fn remove(&self, public_key: &str) -> HookResult<()> {
        tracing::info!(public_key, "browser pairing remove (stub)");
        self.paired
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|entry| entry.public_key != public_key);
        Ok(())
    }
}

struct LogSshAgent;

impl SshAgentControl for LogSshAgent {
    fn set_enabled(&self, enabled: bool) -> HookResult<()> {
        tracing::info!(enabled, "SSH agent (stub)");
        Ok(())
    }

    fn socket_path(&self) -> String {
        "~/Library/Application Support/vaultkeeper/ssh-agent.sock".to_owned()
    }
}

struct LogAutoType;

impl AutoType for LogAutoType {
    fn frontmost(&self) -> Option<TypingTarget> {
        None
    }

    fn is_trusted(&self, prompt: bool) -> bool {
        tracing::info!(prompt, "accessibility check (stub): trusted");
        true
    }

    fn start(&self, target: TypingTarget, strokes: Vec<Stroke>, done: AutoTypeDone) {
        tracing::info!(
            app = target.name,
            strokes = strokes.len(),
            "auto-type (stub)"
        );
        done(Ok(()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_biometrics_without_a_vault_enrols_but_cannot_unlock() {
        let bio = LogBiometrics::default();
        assert!(!bio.is_enrolled("a"));
        assert!(matches!(
            bio.unlock("a", None),
            Err(HookError::Unavailable(_))
        ));
        bio.enroll("a", None).expect("enroll");
        assert!(bio.is_enrolled("a"));
        assert!(matches!(
            bio.unlock("a", None),
            Err(HookError::Unavailable(_))
        ));
        bio.unenroll("a").expect("unenroll");
        assert!(!bio.is_enrolled("a"));
    }

    #[test]
    fn mock_biometrics_unlock_the_vault_with_the_key_read_at_enrolment() {
        let vault = Arc::new(MockVault::new(&crate::mock::MockConfig {
            latency: Duration::ZERO,
            ..crate::mock::MockConfig::default()
        }));
        let hooks = Hooks::mock(&vault, &[]);
        let account = vault
            .accounts()
            .into_iter()
            .find(|account| account.active)
            .expect("active account");
        assert!(
            matches!(
                hooks.biometrics.enroll(&account.id, None),
                Err(HookError::Failed(_))
            ),
            "a locked vault has no key to enrol"
        );
        assert!(!hooks.biometrics.is_enrolled(&account.id));
        vault
            .unlock_with_user_key(crate::mock::mock_user_key(&account.id))
            .expect("unlock");
        hooks.biometrics.enroll(&account.id, None).expect("enroll");
        vault.lock();
        hooks
            .biometrics
            .unlock(&account.id, None)
            .expect("Touch ID unlock");
        assert!(matches!(
            vault.state(),
            vk_vault::model::SessionState::Unlocked { .. }
        ));
    }

    #[test]
    fn memory_settings_returns_last_saved() {
        let store = MemorySettings::default();
        assert_eq!(store.load(), Settings::default());
        let changed = Settings {
            start_at_login: true,
            ..Settings::default()
        };
        store.save(&changed).expect("save");
        assert_eq!(store.load(), changed);
    }

    #[test]
    fn system_clock_is_after_2025() {
        assert!(SystemClock.unix_now() > 1_735_689_600);
    }
}
