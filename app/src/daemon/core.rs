//! The headless daemon: vault, IPC server, SSH agent, lock timer, settings and the UI launcher.
//! The main-thread shell (tray, hotkey, power events) sits on top of it; tests drive it directly.
//!
//! Every method may be called from any thread. Background tasks hold an `Arc<Daemon>` until
//! [`Daemon::shutdown`] aborts them.

mod browser_glue;
mod cli_access;
mod ssh_watch;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use anyhow::Context;
use tokio::{
    runtime::Handle,
    sync::{Notify, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
};
use vk_ipc::transport::Endpoint;
use vk_ipc::{
    ClipboardHost, DaemonEvent, PeerCredentials, ServeOptions, ServerHandle, SshApprovalKind,
    SshDecision, SshPrompt, TouchIdBackend, TypingTarget, UiCommand, UiNotice,
};
use vk_platform::{network::NetworkEvent, power::PowerEvent};
use vk_ssh::{ApprovalKind, ApprovalRequest};
use vk_vault::{
    LastUnlock, SecretStore, Timings, Vault, VaultConfig, VaultService, model::SessionState,
};

use super::{
    browser::manifests::ManifestBrowser,
    device,
    hotkey_pause::{HotkeyIssues, HotkeyPause, PAUSE_LIMIT},
    launcher::{Hang, Launcher, judge, restart_after_exit},
    lock::{self, Activity, LockCheck, TimeoutRule},
    routing::Effect,
    site_icons::{IconHost, SiteIcons},
    ssh::{SshControl, purpose, remember_window, start_failure_message},
    target::{FrontmostApp, SystemFrontmost, outside},
    tray_sync::{self, TraySync},
    update,
};
use crate::{
    os::{
        ClipboardKeeper, DaemonBiometrics, Keeper, TouchId,
        layout::{self, SETTINGS_FILE},
        settings_file::SettingsFile,
    },
    settings::{LockTimeout, Settings, SshApproval},
};

/// Commands and approvals for the UI process; they wait here while none is connected.
const EVENT_QUEUE: usize = 32;
const NOTICE_QUEUE: usize = 16;
const APPROVAL_QUEUE: usize = 8;
/// How long shutdown waits for the killed UI process to be gone before an installer may replace
/// its exe.
#[cfg(windows)]
const UI_EXIT_WAIT: Duration = Duration::from_secs(3);
/// A UI whose main loop has not got to a command after this long is killed and restarted. Cold
/// starts measure well under a second; the margin covers a loaded machine.
const UI_HANG_AFTER: Duration = Duration::from_secs(20);

/// Who may connect to the IPC socket besides the uid check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peers {
    /// Production: only this executable.
    SameExecutable,
    /// Tests: any process of this user (the test binary plays the UI).
    AnyOfThisUser,
}

pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub secrets: Arc<dyn SecretStore>,
    pub timings: Timings,
    /// The binary to start as `--ui`; `None` never starts a UI process.
    pub ui_exe: Option<PathBuf>,
    pub peers: Peers,
    /// Enrolment and unlock for the UI, presence checks for SSH approvals.
    pub touch_id: Arc<dyn DaemonBiometrics>,
    /// The pasteboard the UI copies to; cleared on lock, logout, account switch and quit.
    pub clipboard: Arc<dyn ClipboardKeeper>,
    /// How long a started UI may leave a command unanswered before it is killed.
    pub ui_hang_after: Duration,
    /// Where the Quick Panel's auto-type goes, read when the hotkey or tray asks for the panel.
    pub frontmost: Arc<dyn FrontmostApp>,
    /// Check GitHub for releases and install them ([`super::update`]); only the real daemon.
    pub self_update: bool,
    /// Linux: hand each UI process its own socket pair instead of serving `ui.sock`; only the
    /// real daemon, since tests play the UI over the socket. macOS always serves `ui.sock` and
    /// Windows always hands over a pipe.
    pub inherit_ui_channel: bool,
}

impl DaemonConfig {
    #[must_use]
    pub fn new(data_dir: PathBuf, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            touch_id: Arc::new(TouchId::new(data_dir.clone())),
            clipboard: Keeper::system(&data_dir),
            data_dir,
            secrets,
            timings: Timings::default(),
            ui_exe: None,
            peers: Peers::SameExecutable,
            ui_hang_after: UI_HANG_AFTER,
            frontmost: Arc::new(SystemFrontmost),
            self_update: false,
            inherit_ui_channel: false,
        }
    }
}

#[derive(Default)]
struct SetupIssues {
    ssh_agent: Option<vk_i18n::Message>,
    hotkeys: HotkeyIssues,
    bindings: Option<HotkeyBindings>,
}

/// Who owns the shortcuts and what the desktop calls each; reported by the Linux backend only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyBindings {
    pub mode: vk_ipc::HotkeyMode,
    pub triggers: vk_ipc::PerSlot<String>,
}

/// The commands that map a window the user is about to type into.
#[cfg(target_os = "linux")]
const fn opens_a_window(command: &UiCommand) -> bool {
    matches!(
        command,
        UiCommand::ShowManager
            | UiCommand::ShowQuickPanel { .. }
            | UiCommand::ToggleQuickPanel { .. }
            | UiCommand::ShowUnlock
            | UiCommand::ShowLogin
            | UiCommand::ShowSettings
            | UiCommand::ShowGenerator
            | UiCommand::ShowNewSend { .. }
    )
}

/// What to queue for `command`. A UI that runs (or was started and has not connected yet) cannot
/// read the token from its environment, so the token goes as a command queued right before the
/// one that opens the window. With no UI yet the token stays pending and the launcher puts it in
/// the new process's environment; `take` is not even called then.
#[cfg(target_os = "linux")]
fn with_activation_token(
    command: UiCommand,
    ui_alive: bool,
    take: impl FnOnce() -> Option<String>,
) -> Vec<UiCommand> {
    if !ui_alive || !opens_a_window(&command) {
        return vec![command];
    }
    match take() {
        Some(token) => {
            tracing::debug!("activation token queued for the UI");
            vec![
                UiCommand::ActivationToken {
                    token: vk_ipc::ActivationToken::new(token),
                },
                command,
            ]
        }
        None => vec![command],
    }
}

fn hotkey_bindings_command(bindings: HotkeyBindings) -> UiCommand {
    UiCommand::HotkeyBindings {
        mode: bindings.mode,
        triggers: bindings.triggers,
    }
}

pub struct Daemon {
    vault: Arc<Vault>,
    runtime: Handle,
    data_dir: PathBuf,
    events: mpsc::Sender<DaemonEvent>,
    server: Mutex<Option<ServerHandle>>,
    launcher: Launcher,
    hang: HangWatch,
    settings: watch::Sender<Arc<Settings>>,
    hotkey_pause: HotkeyPause,
    /// What could not be set up, kept for a UI that starts later: nothing is spawned for it.
    setup_issues: Mutex<SetupIssues>,
    activity: Activity,
    lock_wake: Notify,
    /// Makes the backup schedule look again (vault change, settings change, wake).
    backup_wake: Notify,
    /// Ticks hourly so the tray notices a backup going stale while nothing else changes.
    backup_clock: watch::Sender<u64>,
    was_unlocked: AtomicBool,
    unlocked_once: AtomicBool,
    quitting: AtomicBool,
    ssh: SshControl,
    touch_id: Arc<dyn DaemonBiometrics>,
    clipboard: Arc<dyn ClipboardKeeper>,
    frontmost: Arc<dyn FrontmostApp>,
    /// The account the vault was last seen unlocked for; a change means lock, logout or switch.
    unlocked_as: Mutex<Option<Identity>>,
    /// What the lock timer was last woken for.
    last_unlock: Mutex<Option<LastUnlock>>,
    /// One Touch ID sheet at a time; concurrent sign requests wait their turn.
    presence: tokio::sync::Mutex<()>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    tray_sync: watch::Sender<TraySync>,
    browser: browser_glue::BrowserState,
    cli_access: cli_access::CliAccessState,
    site_icons: Arc<SiteIcons>,
    updater: Option<Arc<update::Updater>>,
    /// The real daemon, not a test one: only it restarts itself after a package upgrade.
    #[cfg(target_os = "linux")]
    self_update: bool,
    /// Set once an update was swapped in: the bundle to start again after shutdown.
    restart: Mutex<Option<PathBuf>>,
    /// The install path once it names another file than the running binary (a package manager
    /// upgraded under this daemon): the state "Updated". Only Linux ever sets it.
    upgraded: watch::Sender<Option<PathBuf>>,
    /// The upgrade is there but this daemon cannot start its replacement (`relaunch::Route`).
    manual_restart: AtomicBool,
    /// The restart is for a socket or program the sandbox pinned, not for a new Vaultkeeper.
    restart_reconnects: AtomicBool,
}

/// What the launcher needs to hand a UI process its channel: nothing on macOS, where the UI
/// connects to `ui.sock`; the sink for the server end of each spawned process's pipe on Windows;
/// on Linux the sink for its socket pair, or nothing when the UI connects to `ui.sock`
/// ([`DaemonConfig::inherit_ui_channel`]).
#[cfg(target_os = "macos")]
type UiLink = ();
#[cfg(windows)]
type UiLink = vk_ipc::UiSink;
#[cfg(target_os = "linux")]
type UiLink = Option<vk_ipc::UiSink>;

#[cfg(unix)]
async fn listen_socket(
    data_dir: &Path,
    vault: Arc<Vault>,
    queue: mpsc::Receiver<DaemonEvent>,
    options: ServeOptions,
) -> anyhow::Result<ServerHandle> {
    let ui_socket = layout::socket_path(&layout::ui_endpoint(data_dir))
        .context("the UI channel is not a socket file")?;
    vk_ipc::serve_with(ui_socket, vault, queue, options)
        .await
        .context("listen on the UI socket")
}

#[cfg(target_os = "macos")]
async fn listen_ui(
    data_dir: &Path,
    vault: Arc<Vault>,
    queue: mpsc::Receiver<DaemonEvent>,
    options: ServeOptions,
    _inherit: bool,
) -> anyhow::Result<(ServerHandle, UiLink)> {
    Ok((listen_socket(data_dir, vault, queue, options).await?, ()))
}

#[cfg(target_os = "linux")]
async fn listen_ui(
    data_dir: &Path,
    vault: Arc<Vault>,
    queue: mpsc::Receiver<DaemonEvent>,
    options: ServeOptions,
    inherit: bool,
) -> anyhow::Result<(ServerHandle, UiLink)> {
    if inherit {
        let (server, sink) = vk_ipc::serve_inherited(vault, queue, options);
        return Ok((server, Some(sink)));
    }
    Ok((listen_socket(data_dir, vault, queue, options).await?, None))
}

#[cfg(windows)]
#[allow(clippy::unused_async, reason = "keeps the macOS signature")]
async fn listen_ui(
    _data_dir: &Path,
    vault: Arc<Vault>,
    queue: mpsc::Receiver<DaemonEvent>,
    options: ServeOptions,
    _inherit: bool,
) -> anyhow::Result<(ServerHandle, UiLink)> {
    Ok(vk_ipc::serve_inherited(vault, queue, options))
}

#[cfg(target_os = "macos")]
fn launcher(ui_exe: Option<PathBuf>, (): UiLink) -> Launcher {
    Launcher::new(ui_exe)
}

#[cfg(windows)]
fn launcher(ui_exe: Option<PathBuf>, sink: UiLink) -> Launcher {
    Launcher::new(ui_exe).with_ui_sink(sink)
}

#[cfg(target_os = "linux")]
fn launcher(ui_exe: Option<PathBuf>, sink: UiLink) -> Launcher {
    let launcher = Launcher::new(ui_exe);
    match sink {
        Some(sink) => launcher.with_ui_sink(sink),
        None => launcher,
    }
}

fn updater(data_dir: &Path) -> Option<Arc<update::Updater>> {
    match update::Updater::new(data_dir) {
        Ok(updater) => Some(Arc::new(updater)),
        Err(error) => {
            tracing::warn!(error = format!("{error:#}"), "updates are off");
            None
        }
    }
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Daemon {
    /// Opens the vault, binds `ui.sock` and starts the SSH agent if enabled. Must run inside
    /// the Tokio runtime that will keep serving it.
    pub async fn start(config: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        let DaemonConfig {
            data_dir,
            secrets,
            timings,
            ui_exe,
            peers,
            touch_id,
            clipboard,
            ui_hang_after,
            frontmost,
            self_update,
            inherit_ui_channel,
        } = config;
        let runtime = Handle::current();
        let device = device::load_or_create(&data_dir).context("read the device id")?;
        let mut vault_config = VaultConfig::new(data_dir.clone(), device, runtime.clone());
        vault_config.timings = timings;
        let vault = Arc::new(Vault::open(vault_config, secrets).context("open the vault")?);
        let (events, queue) = mpsc::channel(EVENT_QUEUE);
        let (notices, notices_rx) = mpsc::channel(NOTICE_QUEUE);
        let site_icons = site_icons_of(&vault);
        let options = match peers {
            Peers::SameExecutable => ServeOptions::new().context("identify this executable")?,
            Peers::AnyOfThisUser => ServeOptions::with_verifier(|_: &PeerCredentials| true),
        }
        .with_notices(notices)
        .with_touch_id(Arc::clone(&touch_id) as Arc<dyn TouchIdBackend>)
        .with_clipboard(Arc::clone(&clipboard) as Arc<dyn ClipboardHost>)
        .with_site_icons(Arc::new(IconHost(Arc::clone(&site_icons))))
        .with_security(Arc::new(super::security::SecurityReports));
        let generated = crate::daemon::browser::generated::SharedGenerated::default();
        let options =
            options.with_generated(Arc::new(crate::daemon::browser::generated::GeneratedHost {
                vault: Arc::clone(&vault),
                store: Arc::clone(&generated),
            }));
        let (server, ui_link) = listen_ui(
            &data_dir,
            Arc::clone(&vault),
            queue,
            options,
            inherit_ui_channel,
        )
        .await?;
        let settings = read_settings(data_dir.join(SETTINGS_FILE)).await;
        vk_i18n::set_language(settings.language.as_deref());
        let updater = self_update.then(|| updater(&data_dir)).flatten();
        let (approvals, approvals_rx) = mpsc::channel(APPROVAL_QUEUE);
        let browser = browser_glue::BrowserState::new(&data_dir, generated);
        let daemon = Arc::new(Self {
            ssh: SshControl::new(layout::ssh_endpoint(&data_dir), approvals),
            unlocked_once: AtomicBool::new(false),
            was_unlocked: AtomicBool::new(false),
            settings: watch::Sender::new(Arc::new(settings)),
            hotkey_pause: HotkeyPause::new(PAUSE_LIMIT),
            vault,
            runtime,
            data_dir,
            events,
            server: Mutex::new(Some(server)),
            launcher: launcher(ui_exe, ui_link),
            hang: HangWatch::new(ui_hang_after),
            activity: Activity::new(),
            lock_wake: Notify::new(),
            backup_wake: Notify::new(),
            backup_clock: watch::Sender::new(0),
            quitting: AtomicBool::new(false),
            touch_id,
            clipboard,
            frontmost,
            unlocked_as: Mutex::new(None),
            last_unlock: Mutex::new(None),
            presence: tokio::sync::Mutex::new(()),
            tasks: Mutex::new(Vec::new()),
            setup_issues: Mutex::new(SetupIssues::default()),
            tray_sync: watch::Sender::new(TraySync::default()),
            browser,
            cli_access: cli_access::CliAccessState::default(),
            site_icons,
            updater,
            #[cfg(target_os = "linux")]
            self_update,
            restart: Mutex::new(None),
            upgraded: watch::Sender::new(None),
            manual_restart: AtomicBool::new(false),
            restart_reconnects: AtomicBool::new(false),
        });
        if daemon.settings().ssh_agent
            && let Err(error) = daemon.ssh.set_enabled(true)
        {
            daemon.ssh_start_failed(&error);
        }
        daemon.spawn_tasks(notices_rx, approvals_rx);
        daemon.reconcile_browser();
        daemon.reconcile_cli_access();
        Ok(daemon)
    }

    fn spawn_tasks(
        self: &Arc<Self>,
        notices: mpsc::Receiver<UiNotice>,
        approvals: mpsc::Receiver<ApprovalRequest>,
    ) {
        let tasks = [
            self.runtime.spawn(notices_loop(Arc::clone(self), notices)),
            self.runtime
                .spawn(state_loop(Arc::clone(self), self.vault.changes())),
            self.runtime.spawn(ssh_keys_loop(
                Arc::clone(self),
                self.vault.ssh_key_changes(),
            )),
            self.runtime
                .spawn(approvals_loop(Arc::clone(self), approvals)),
            self.runtime
                .spawn(ssh_watch::ssh_watch_loop(Arc::clone(self))),
            self.runtime.spawn(lock_timer(Arc::clone(self))),
            self.runtime.spawn(ssh_remembered_loop(Arc::clone(self))),
            self.runtime.spawn(super::backup::run(Arc::clone(self))),
            self.runtime.spawn(super::backup::clock(Arc::clone(self))),
            self.runtime
                .spawn(login_requests_loop(Arc::clone(self), self.vault.changes())),
        ];
        guard(&self.tasks).extend(tasks);
        if let Some(updater) = &self.updater {
            let task = self
                .runtime
                .spawn(update::run(Arc::clone(self), Arc::clone(updater)));
            guard(&self.tasks).push(task);
        }
        #[cfg(target_os = "linux")]
        if self.self_update {
            let task = self
                .runtime
                .spawn(update::upgraded::watch(Arc::clone(self)));
            guard(&self.tasks).push(task);
        }
    }

    #[must_use]
    pub const fn vault(&self) -> &Arc<Vault> {
        &self.vault
    }

    pub(super) const fn backup_wake(&self) -> &Notify {
        &self.backup_wake
    }

    pub(super) fn tick_backup_clock(&self) {
        self.backup_clock
            .send_modify(|tick| *tick = tick.wrapping_add(1));
    }

    /// Wakes the tray when a remembered SSH approval is made, forgotten or lapses.
    #[must_use]
    pub fn subscribe_ssh_approvals(&self) -> watch::Receiver<u64> {
        self.ssh.subscribe_approvals()
    }

    /// How many keys are approved without asking right now; none while the vault is locked or the
    /// SSH agent is off.
    #[must_use]
    pub fn ssh_remembered_count(&self) -> usize {
        if self.settings().ssh_agent && matches!(self.vault.state(), SessionState::Unlocked { .. })
        {
            self.ssh.remembered_keys().len()
        } else {
            0
        }
    }

    #[must_use]
    pub fn subscribe_backup_clock(&self) -> watch::Receiver<u64> {
        self.backup_clock.subscribe()
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The daemon's runtime, for Linux shell parts (tray, portals) that start from the main
    /// thread, which is outside it.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn runtime(&self) -> &Handle {
        &self.runtime
    }

    #[must_use]
    pub fn settings(&self) -> Arc<Settings> {
        Arc::clone(&self.settings.borrow())
    }

    /// Fires whenever the settings the daemon uses were re-read (hotkey, theme for the tray).
    #[must_use]
    pub fn subscribe_settings(&self) -> watch::Receiver<Arc<Settings>> {
        self.settings.subscribe()
    }

    /// `true` while a Settings shortcut recorder waits for a key: the global hotkeys are off.
    #[must_use]
    pub fn subscribe_hotkey_pause(&self) -> watch::Receiver<bool> {
        self.hotkey_pause.subscribe()
    }

    #[must_use]
    pub fn hotkeys_paused(&self) -> bool {
        self.hotkey_pause.is_paused()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn runtime_handle(&self) -> Handle {
        self.runtime.clone()
    }

    #[must_use]
    pub fn ui_connected(&self) -> bool {
        guard(&self.server)
            .as_ref()
            .is_some_and(ServerHandle::is_ui_connected)
    }

    /// `None` when this daemon does not update itself (tests, a build outside a bundle).
    #[must_use]
    pub fn subscribe_update(&self) -> Option<watch::Receiver<update::Status>> {
        self.updater.as_ref().map(|updater| updater.subscribe())
    }

    /// Whether an automatic update may restart the app now: the vault is not unlocked and no
    /// window is open, so nobody is in the middle of using it.
    #[must_use]
    pub fn quiet_for_update(&self) -> bool {
        update::quiet(
            &self.vault.state(),
            self.ui_connected() || self.launcher.is_running(),
        )
    }

    #[must_use]
    pub fn upgraded(&self) -> Option<PathBuf> {
        self.upgraded.borrow().clone()
    }

    #[must_use]
    pub fn subscribe_upgraded(&self) -> watch::Receiver<Option<PathBuf>> {
        self.upgraded.subscribe()
    }

    /// The flags are stored before the watch is woken, since the tray redraws on that change; a
    /// changed flag wakes it even when the install path is the same.
    #[cfg(any(target_os = "linux", all(test, unix)))]
    pub(crate) fn mark_upgraded(&self, install: PathBuf, manual: bool, reconnects: bool) {
        let manual_changed = self.manual_restart.swap(manual, Ordering::SeqCst) != manual;
        let reconnects_changed =
            self.restart_reconnects.swap(reconnects, Ordering::SeqCst) != reconnects;
        self.upgraded.send_if_modified(|current| {
            update::upgraded::record(current, install) || manual_changed || reconnects_changed
        });
    }

    #[must_use]
    pub fn restart_reconnects(&self) -> bool {
        self.restart_reconnects.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn manual_restart(&self) -> bool {
        self.manual_restart.load(Ordering::SeqCst)
    }

    /// The install path can vanish after the state was set (an uninstall); quitting then would
    /// end in a failed relaunch, so the state is dropped instead.
    fn restart_into_upgrade(&self) {
        let Some(install) = self.upgraded() else {
            return;
        };
        if self.manual_restart() {
            tracing::warn!(
                "this daemon cannot start its replacement; quit and start Vaultkeeper again"
            );
            return;
        }
        if install.exists() {
            self.restart_for_update(install);
        } else {
            tracing::warn!(path = %install.display(), "the updated binary is gone; not restarting");
            self.upgraded.send_replace(None);
        }
    }

    /// The new app is in place: quit the event loop so `run` shuts down and starts `bundle`.
    pub fn restart_for_update(&self, bundle: PathBuf) {
        *guard(&self.restart) = Some(bundle);
        if let Err(error) = slint::invoke_from_event_loop(|| {
            if let Err(error) = slint::quit_event_loop() {
                tracing::error!(%error, "cannot quit the event loop for the update");
            }
        }) {
            tracing::error!(%error, "cannot reach the event loop for the update");
        }
    }

    /// Runs the verified setup exe once the daemon has shut down (Windows).
    #[cfg(windows)]
    pub fn run_update_installer(&self, setup: &Path) -> anyhow::Result<()> {
        let updater = self.updater.as_ref().context("updates are off")?;
        updater.run_installer(setup)
    }

    /// The bundle to start after shutdown, if an update was installed.
    #[must_use]
    pub fn restart_after_shutdown(&self) -> Option<PathBuf> {
        guard(&self.restart).clone()
    }

    #[must_use]
    pub fn ssh_agent_running(&self) -> bool {
        self.ssh.is_running()
    }

    #[must_use]
    pub const fn ssh_socket(&self) -> &Endpoint {
        self.ssh.endpoint()
    }

    /// The app in front now, for auto-type from the Quick Panel; `None` when it is vaultkeeper
    /// (this daemon or its UI process) or unknown. Call it before the effect that starts or
    /// shows the UI, which comes forward.
    #[must_use]
    pub fn typing_target(&self) -> Option<TypingTarget> {
        // 0 for "no child" matches nothing: `outside` never accepts pid 0.
        let own = [std::process::id(), self.launcher.child_pid().unwrap_or(0)];
        outside(self.frontmost.frontmost(), &own)
    }

    /// [`Daemon::typing_target`] from a Tokio task: the system source may wait for the main
    /// thread, so it runs on a blocking thread.
    async fn typing_target_off_main(self: &Arc<Self>) -> Option<TypingTarget> {
        let daemon = Arc::clone(self);
        match tokio::task::spawn_blocking(move || daemon.typing_target()).await {
            Ok(target) => target,
            Err(error) => {
                tracing::warn!(%error, "cannot read the frontmost app");
                None
            }
        }
    }

    /// Runs one routed effect; a user action, so it also counts as activity for the lock timer.
    pub fn apply(self: &Arc<Self>, effect: Effect) {
        self.activity.touch();
        match effect {
            Effect::Show(command) => self.send_command(command),
            Effect::Lock => self.vault.lock(),
            Effect::Sync => self.sync_from_tray(),
            Effect::SwitchAccount(id) => {
                if let Err(error) = self.vault.switch_account(&id) {
                    tracing::warn!(%error, "account switch failed");
                }
            }
            Effect::Update => {
                if let Some(updater) = &self.updater {
                    updater.clicked();
                }
            }
            Effect::RestartUpdated => {
                self.restart_into_upgrade();
            }
            Effect::ForgetSshApprovals => self.ssh.forget_approvals(),
            // The shell quits its event loop and then calls `shutdown`.
            Effect::Quit => {}
        }
    }

    /// A UI process already running toasts the result; none is started just for that.
    fn sync_from_tray(self: &Arc<Self>) {
        if !tray_sync::start(&self.tray_sync) {
            return;
        }
        let daemon = Arc::clone(self);
        drop(self.runtime.spawn(async move {
            let account = daemon.vault.active_account_id();
            let result = daemon.vault.sync().await;
            let error = tray_sync::finish(&daemon.tray_sync, account, &result);
            if daemon.ui_connected() {
                daemon.send_command(UiCommand::SyncFinished { error });
            }
        }));
    }

    #[must_use]
    pub fn tray_sync(&self) -> TraySync {
        self.tray_sync.borrow().clone()
    }

    #[must_use]
    pub fn subscribe_tray_sync(&self) -> watch::Receiver<TraySync> {
        self.tray_sync.subscribe()
    }

    fn send_command(self: &Arc<Self>, command: UiCommand) {
        if command == UiCommand::ShowSettings {
            self.replay_setup_issues();
        }
        #[cfg(target_os = "linux")]
        {
            if command != UiCommand::ShowSettings
                && opens_a_window(&command)
                && !self.ui_connected()
            {
                self.replay_hotkey_state();
            }
        }
        #[cfg(target_os = "linux")]
        let queue = {
            let ui_alive = self.ui_connected() || self.launcher.is_running();
            with_activation_token(command, ui_alive, crate::os::linux::activation::take)
        };
        #[cfg(not(target_os = "linux"))]
        let queue = [command];
        for command in queue {
            self.send(|seq| DaemonEvent::Command { seq, command });
        }
    }

    /// Queues the event `numbered` builds with its number, makes sure a UI process is on its
    /// way to read it, and that it answers in time.
    fn send(self: &Arc<Self>, numbered: impl FnOnce(u64) -> DaemonEvent) -> bool {
        let (seq, no_activate) = {
            // Numbering and queueing under one lock keeps the queue in number order with no
            // gaps, which `ui_exited` relies on.
            let mut sent = guard(&self.hang.sent);
            let seq = *sent + 1;
            let event = numbered(seq);
            let no_activate = matches!(
                &event,
                DaemonEvent::BrowserPrompt {
                    prompt: vk_ipc::BrowserPrompt::Save { .. }
                        | vk_ipc::BrowserPrompt::AddAddress { .. }
                        | vk_ipc::BrowserPrompt::Passkey { .. },
                    ..
                }
            );
            if let Err(error) = self.events.try_send(event) {
                tracing::warn!(%error, "UI event dropped");
                return false;
            }
            *sent = seq;
            (seq, no_activate)
        };
        self.ensure_ui(no_activate);
        if !no_activate && let Some(pid) = self.launcher.child_pid() {
            // The daemon holds the foreground right (hotkey or tray click); the UI may only take
            // the foreground for its window if the daemon grants it first.
            crate::os::ui_window::allow_foreground(pid);
        }
        if self.launcher.can_start() {
            drop(self.runtime.spawn(watch_answer(Arc::clone(self), seq)));
        }
        true
    }

    fn queued_events(&self) -> u64 {
        let queued = self.events.max_capacity() - self.events.capacity();
        u64::try_from(queued).unwrap_or(u64::MAX)
    }

    fn ensure_ui(self: &Arc<Self>, no_activate: bool) {
        if self.quitting.load(Ordering::SeqCst) {
            return;
        }
        let _runtime = self.runtime.enter();
        let daemon = Arc::clone(self);
        self.launcher.ensure(
            self.ui_connected(),
            !self.unlocked_once.load(Ordering::SeqCst),
            no_activate,
            move |ran_for| daemon.ui_exited(ran_for),
        );
    }

    fn ui_exited(self: &Arc<Self>, ran_for: Duration) {
        // What the old UI took from the queue went with it and counts as answered; otherwise
        // its watchers would kill the next UI, which never gets those events.
        let queued = {
            let sent = guard(&self.hang.sent);
            let queued = self.queued_events();
            self.hang
                .acked
                .fetch_max(sent.saturating_sub(queued), Ordering::SeqCst);
            queued
        };
        self.hang.modal.store(false, Ordering::SeqCst);
        self.launcher.exited();
        let quitting = self.quitting.load(Ordering::SeqCst);
        let killed = self.hang.respawn.swap(false, Ordering::SeqCst);
        if restart_after_exit(queued > 0, ran_for, quitting) || (killed && !quitting) {
            tracing::debug!("starting a new UI process after the last one left");
            self.ensure_ui(true);
        }
    }

    async fn reload_settings(self: &Arc<Self>) {
        let fresh = read_settings(self.data_dir.join(SETTINGS_FILE)).await;
        self.apply_settings(fresh);
        self.reload_browser_pairings().await;
    }

    fn apply_settings(self: &Arc<Self>, fresh: Settings) {
        // Before the watchers wake: the tray writes its menu in the new language then.
        vk_i18n::set_language(fresh.language.as_deref());
        let previous = self.settings.send_replace(Arc::new(fresh));
        let current = self.settings();
        if previous.ssh_agent != current.ssh_agent {
            let _runtime = self.runtime.enter();
            guard(&self.setup_issues).ssh_agent = None;
            match self.ssh.set_enabled(current.ssh_agent) {
                // `ssh_key_changes` fires only on the next vault change, so load the keys now.
                Ok(true) => {
                    let daemon = Arc::clone(self);
                    drop(
                        self.runtime
                            .spawn(async move { daemon.ssh.refresh(&daemon.vault).await }),
                    );
                }
                Ok(false) => {}
                Err(error) => self.ssh_start_failed(&error),
            }
        }
        if current.ssh_approval == SshApproval::Always {
            self.ssh.forget_approvals();
        }
        if TimeoutRule::from(&*previous) != TimeoutRule::from(&*current) {
            self.lock_wake.notify_one();
        }
        if previous.cli_access != current.cli_access {
            self.reconcile_cli_access();
        }
        if browser_settings_changed(&previous, &current) {
            self.reconcile_browser();
        }
        if previous.backup != current.backup {
            self.backup_wake.notify_one();
        }
    }

    fn ssh_start_failed(self: &Arc<Self>, error: &anyhow::Error) {
        let message = start_failure_message(error);
        tracing::warn!(message = message.english(), error = ?error, "SSH agent not started");
        guard(&self.setup_issues).ssh_agent = Some(message.clone());
        if self.ui_connected() {
            self.send_command(UiCommand::SshAgentFailed { message });
        }
    }

    /// Called with what the last (re)binding of the global shortcuts left refused. A connected UI
    /// hears about it at once; otherwise Settings gets it when it opens.
    pub fn report_hotkeys(self: &Arc<Self>, issues: HotkeyIssues) {
        let changed = std::mem::replace(&mut guard(&self.setup_issues).hotkeys, issues) != issues;
        if (changed || issues.any()) && self.ui_connected() {
            self.send_command(UiCommand::HotkeyIssues { refused: issues });
        }
    }

    /// Called when the portal's shortcut list changes or the backend is found missing.
    pub fn report_hotkey_bindings(self: &Arc<Self>, bindings: HotkeyBindings) {
        let changed = guard(&self.setup_issues)
            .bindings
            .replace(bindings.clone())
            .as_ref()
            != Some(&bindings);
        if changed && self.ui_connected() {
            self.send_command(hotkey_bindings_command(bindings));
        }
    }

    /// Settings is about to open in a UI that may have started after the failure.
    fn replay_setup_issues(self: &Arc<Self>) {
        let ssh_agent = guard(&self.setup_issues).ssh_agent.clone();
        self.replay_hotkey_state();
        self.send(|seq| DaemonEvent::Command {
            seq,
            command: UiCommand::SshRemembered {
                keys: self.ssh.remembered_keys(),
            },
        });
        if let Some(message) = ssh_agent {
            self.send(|seq| DaemonEvent::Command {
                seq,
                command: UiCommand::SshAgentFailed { message },
            });
        }
    }

    /// A UI that started after the shortcuts were bound has not heard how, and its windows open
    /// Settings on their own (the lock screen's link, Ctrl+,) without asking the daemon.
    fn replay_hotkey_state(self: &Arc<Self>) {
        let (hotkeys, bindings) = {
            let issues = guard(&self.setup_issues);
            (issues.hotkeys, issues.bindings.clone())
        };
        if let Some(bindings) = bindings {
            self.send(|seq| DaemonEvent::Command {
                seq,
                command: hotkey_bindings_command(bindings),
            });
        }
        if hotkeys.any() {
            self.send(|seq| DaemonEvent::Command {
                seq,
                command: UiCommand::HotkeyIssues { refused: hotkeys },
            });
        }
    }

    pub fn power_event(&self, event: PowerEvent) {
        match event {
            PowerEvent::WillSleep => {
                self.vault.on_sleep();
                self.forget_browser_approvals();
            }
            PowerEvent::DidWake => {
                self.vault.on_wake();
                // Tokio's timers stop while asleep; the wall clock decides on wake.
                self.lock_wake.notify_one();
                self.backup_wake.notify_one();
                self.clipboard.recheck();
            }
            PowerEvent::ScreenLocked => self.forget_browser_approvals(),
            PowerEvent::ScreenUnlocked => {}
            PowerEvent::SessionEnding => {
                // The session is ending and this process dies with it: flush the background
                // worker and lock now, rather than running the full shutdown, which needs the
                // UI and the event loop.
                self.vault.on_sleep();
                self.vault.lock();
                self.clipboard.clear_if_ours();
                vk_platform::power::session_end_handled();
                return;
            }
        }
        if lock::locks_on(event, self.settings().lock_on_sleep) {
            tracing::info!(?event, "locking on sleep / screen lock");
            self.vault.lock();
        }
    }

    /// A usable path (new connection or another interface) lets an offline vault retry now.
    pub fn network_event(&self, event: NetworkEvent) {
        if retries_on(event) {
            self.vault.on_network_change();
        }
    }

    pub fn note_activity(&self) {
        self.activity.touch();
    }

    /// Tray Quit and SIGTERM: lock, clear our copy, stop the agent, tell the UI to exit, remove
    /// the sockets.
    pub async fn shutdown(&self) {
        self.quitting.store(true, Ordering::SeqCst);
        self.vault.lock();
        self.clipboard.clear_if_ours();
        self.ssh.stop();
        self.stop_browser();
        self.cli_access.stop();
        let server = guard(&self.server).take();
        if let Some(server) = server {
            server.shutdown().await;
        }
        // A UI that is hung never reads the Shutdown it was just sent.
        self.launcher.kill();
        // The installer replaces the exe the UI process runs from.
        #[cfg(windows)]
        self.launcher.stopped(UI_EXIT_WAIT).await;
        for task in guard(&self.tasks).drain(..) {
            task.abort();
        }
    }

    fn on_state(self: &Arc<Self>) {
        let state = self.vault.state();
        self.forget_browser_choices_on_account_change(&state);
        let identity = match &state {
            SessionState::Unlocked { server, email } => Some(Identity {
                server: server.clone(),
                email: email.clone(),
            }),
            SessionState::Locked { .. } | SessionState::LoggedOut => None,
        };
        let unlocked = identity.is_some();
        let previous = std::mem::replace(&mut *guard(&self.unlocked_as), identity.clone());
        // `changes` is a watch: lock + switch + unlock may arrive as one Unlocked → Unlocked.
        if left_session(previous.as_ref(), identity.as_ref()) {
            self.clipboard.clear_if_ours();
            self.ssh.forget_approvals();
            self.forget_browser_approvals();
            self.site_icons.clear();
        }
        if matches!(state, SessionState::LoggedOut) {
            self.clear_browser_saves();
        }
        let was = self.was_unlocked.swap(unlocked, Ordering::SeqCst);
        if unlocked && !was {
            self.unlocked_once.store(true, Ordering::SeqCst);
            self.activity.touch();
            self.browser_unlocked();
        }
        if !unlocked && was {
            self.ssh.forget_approvals();
            self.ssh.clear();
        }
        // After the activity above. Not from `was_unlocked`: an unlock and a lock in quick
        // succession arrive here as no change at all.
        let unlock = self.vault.last_unlock();
        if std::mem::replace(&mut *guard(&self.last_unlock), unlock) != unlock {
            self.lock_wake.notify_one();
        }
        // Unlocks, finished syncs and backups all change the vault; the schedule re-reads it.
        self.backup_wake.notify_one();
    }

    /// Answers one request of the SSH agent; public so tests can stand in for the agent.
    #[doc(hidden)]
    pub async fn approve(self: &Arc<Self>, request: ApprovalRequest) {
        let ApprovalRequest { kind, mut reply } = request;
        let approved = match kind {
            ApprovalKind::List => self.approve_list(&mut reply).await,
            ApprovalKind::Sign {
                cipher_id,
                process_name,
                is_forwarding,
                namespace,
            } => {
                let prompt = SignPrompt {
                    cipher_id,
                    process: process_name,
                    purpose: purpose(namespace.as_deref(), is_forwarding),
                    is_forwarding,
                };
                self.approve_sign(prompt, &mut reply).await
            }
        };
        if reply.send(approved).is_err() {
            tracing::debug!("the SSH agent gave up on the approval");
        }
    }

    /// The agent asks only while it holds no keys (before the first unlock, after a lock, log
    /// out or switch). While locked, unlocking is the consent; logged out there is nothing to
    /// unlock, so the empty list is answered without a prompt.
    async fn approve_list(self: &Arc<Self>, reply: &mut oneshot::Sender<bool>) -> bool {
        match self.vault.state() {
            SessionState::LoggedOut => true,
            // Just unlocked, before the key refresh ran: load them so the list is not empty.
            SessionState::Unlocked { .. } => {
                self.ssh.refresh(&self.vault).await;
                true
            }
            SessionState::Locked { .. } => {
                self.send_command(UiCommand::UnlockInTray);
                self.wait_unlocked(reply).await
            }
        }
    }

    async fn wait_unlocked(&self, reply: &mut oneshot::Sender<bool>) -> bool {
        let mut changes = self.vault.changes();
        loop {
            if matches!(self.vault.state(), SessionState::Unlocked { .. }) {
                // Load the keys before the agent answers the list, instead of racing the
                // `ssh_key_changes` loop.
                self.ssh.refresh(&self.vault).await;
                return true;
            }
            tokio::select! {
                moved = changes.changed() => if moved.is_err() { return false },
                () = reply.closed() => return false,
            }
        }
    }

    async fn approve_sign(
        self: &Arc<Self>,
        request: SignPrompt,
        reply: &mut oneshot::Sender<bool>,
    ) -> bool {
        let Some(cipher_id) = request.cipher_id else {
            return false;
        };
        // Before the turn: a key the user marked "Use without approval" must not wait behind
        // another key's open prompt. It skips the biometric check too, by the user's choice.
        if self
            .vault
            .ssh_skips_approval(&cipher_id, request.is_forwarding)
        {
            tracing::info!(
                cipher_id,
                process = request.process.as_deref().unwrap_or("unknown"),
                forwarded = request.is_forwarding,
                "SSH key used without approval"
            );
            return true;
        }
        // Parallel connections (`git fetch` in several repos, an IDE's background git) ask for
        // the same key at once; each waits here, so one "remember" answers the rest.
        let _turn = tokio::select! {
            turn = self.ssh.sign_turn() => turn,
            () = reply.closed() => return false,
        };
        let unlocked = matches!(self.vault.state(), SessionState::Unlocked { .. });
        if unlocked && self.ssh.is_remembered(&cipher_id, request.is_forwarding) {
            return true;
        }
        let label = self.ssh.label(&cipher_id);
        let return_to = self.typing_target_off_main().await;
        let prompt = SshPrompt {
            kind: SshApprovalKind::Sign,
            process: request
                .process
                .map_or_else(|| vk_i18n::msg("name-unknown-process"), Into::into),
            pid: None,
            key_name: label.as_ref().map_or_else(
                || vk_i18n::msg("name-ssh-key"),
                |label| label.name.as_str().into(),
            ),
            // A key without a label cannot be shown to be unprotected.
            reprompt: label.as_ref().is_none_or(|label| label.reprompt),
            fingerprint: label.map_or_default(|label| label.fingerprint),
            cipher_id: cipher_id.clone(),
            purpose: request.purpose,
            return_to,
        };
        let (decision_tx, decision) = oneshot::channel();
        if !self.send(|seq| DaemonEvent::SshApproval {
            seq,
            prompt,
            reply: decision_tx,
        }) {
            return false;
        }
        let decision = tokio::select! {
            decision = decision => decision.unwrap_or(SshDecision::DENY),
            () = reply.closed() => SshDecision::DENY,
        };
        if !decision.approved {
            return false;
        }
        // The UI's "approved" alone cannot sign: with the setting on, the daemon asks for the
        // finger itself, for this request only.
        if self.settings().ssh_touch_id && !self.confirm_presence(reply).await {
            return false;
        }
        // Keys are cleared on lock, but a lock may land while the prompt is up.
        if !matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            tracing::warn!("SSH approval arrived while the vault is locked; denied");
            return false;
        }
        let settings = self.settings();
        if settings.ssh_approval == SshApproval::AllowRemember
            && let Some(window) = remember_window(
                decision.remember,
                settings.lock_timeout == LockTimeout::Never,
            )
        {
            self.ssh.remember(cipher_id, request.is_forwarding, window);
        }
        true
    }

    /// Touch ID for one approved sign request. Gives up when the agent stops waiting.
    async fn confirm_presence(&self, reply: &mut oneshot::Sender<bool>) -> bool {
        let _turn = tokio::select! {
            turn = self.presence.lock() => turn,
            () = reply.closed() => return false,
        };
        if reply.is_closed() {
            return false;
        }
        let touch_id = Arc::clone(&self.touch_id);
        let checked =
            tokio::task::spawn_blocking(move || touch_id.authenticate("approve an SSH signature"))
                .await;
        match checked {
            Ok(Ok(())) => true,
            Ok(Err(failure)) => {
                tracing::info!(%failure, "Touch ID refused the SSH approval");
                false
            }
            Err(error) => {
                tracing::error!(%error, "Touch ID task failed");
                false
            }
        }
    }
}

fn browser_settings_changed(previous: &Settings, current: &Settings) -> bool {
    previous.browser_integration != current.browser_integration
        || previous.browser_unverified != current.browser_unverified
        || previous.browser_safari != current.browser_safari
        || ManifestBrowser::ALL
            .into_iter()
            .any(|browser| browser.switch(previous) != browser.switch(current))
}

/// Losing the network needs nothing: the next request finds out on its own.
const fn retries_on(event: NetworkEvent) -> bool {
    matches!(event, NetworkEvent::Usable)
}

/// Who the vault is unlocked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    server: url::Url,
    email: String,
}

/// Whether the session that was unlocked ended: locked, logged out or switched to another account.
fn left_session(previous: Option<&Identity>, now: Option<&Identity>) -> bool {
    previous.is_some() && previous != now
}

struct SignPrompt {
    cipher_id: Option<String>,
    process: Option<String>,
    purpose: Option<vk_i18n::Message>,
    is_forwarding: bool,
}

async fn read_settings(path: PathBuf) -> Settings {
    tokio::task::spawn_blocking(move || SettingsFile::read(&path))
        .await
        .unwrap_or_default()
}

async fn notices_loop(daemon: Arc<Daemon>, mut notices: mpsc::Receiver<UiNotice>) {
    while let Some(notice) = notices.recv().await {
        match notice {
            UiNotice::SettingsChanged => daemon.reload_settings().await,
            UiNotice::Activity => daemon.activity.touch(),
            UiNotice::Alive(seq) => {
                daemon.hang.acked.fetch_max(seq, Ordering::SeqCst);
            }
            UiNotice::Modal(open) => daemon.hang.modal.store(open, Ordering::SeqCst),
            UiNotice::ShortcutRecording(_) | UiNotice::Disconnected => {
                daemon.hotkey_pause.on_notice(&notice);
            }
            UiNotice::ConfigureShortcuts => super::hotkey::configure_system_shortcuts(),
            UiNotice::ForgetSshApproval(Some(cipher_id)) => daemon.ssh.forget_key(&cipher_id),
            UiNotice::ForgetSshApproval(None) => daemon.ssh.forget_approvals(),
        }
    }
}

async fn state_loop(daemon: Arc<Daemon>, mut changes: watch::Receiver<u64>) {
    loop {
        daemon.on_state();
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Raises the UI when a login request appears that it was not told about yet; answered,
/// expired and already announced requests raise nothing.
async fn login_requests_loop(daemon: Arc<Daemon>, mut changes: watch::Receiver<u64>) {
    let mut announced = std::collections::HashSet::new();
    loop {
        let current: std::collections::HashSet<Arc<str>> = daemon
            .vault
            .auth_requests()
            .into_iter()
            .map(|request| request.id)
            .collect();
        if has_new_request(&announced, &current) {
            daemon.send_command(UiCommand::ShowLoginRequests);
        }
        announced = current;
        if changes.changed().await.is_err() {
            return;
        }
    }
}

fn has_new_request(
    announced: &std::collections::HashSet<Arc<str>>,
    current: &std::collections::HashSet<Arc<str>>,
) -> bool {
    current.iter().any(|id| !announced.contains(id))
}

/// Settings lists the remembered keys, so it hears of every change while a UI is connected.
async fn ssh_remembered_loop(daemon: Arc<Daemon>) {
    let mut changes = daemon.ssh.subscribe_approvals();
    while changes.changed().await.is_ok() {
        if daemon.ui_connected() {
            daemon.send_command(UiCommand::SshRemembered {
                keys: daemon.ssh.remembered_keys(),
            });
        }
    }
}

async fn ssh_keys_loop(daemon: Arc<Daemon>, mut changes: watch::Receiver<u64>) {
    loop {
        daemon.ssh.refresh(&daemon.vault).await;
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Each request waits on the user in its own task; they all end with this loop.
async fn approvals_loop(daemon: Arc<Daemon>, mut approvals: mpsc::Receiver<ApprovalRequest>) {
    let mut waiting = JoinSet::new();
    loop {
        tokio::select! {
            request = approvals.recv() => match request {
                Some(request) => {
                    let daemon = Arc::clone(&daemon);
                    waiting.spawn(async move { daemon.approve(request).await });
                }
                None => return,
            },
            Some(joined) = waiting.join_next() => {
                if let Err(error) = joined && error.is_panic() {
                    tracing::error!(%error, "SSH approval task panicked");
                }
            }
        }
    }
}

/// Sleeps until the lock deadline, never on a periodic tick. Only `lock_wake` makes it look
/// early (unlock, settings change, wake from sleep), always after the activity it needs was
/// recorded; it does not follow vault changes itself, which raced the state loop's activity
/// update and could lock right after an unlock.
async fn lock_timer(daemon: Arc<Daemon>) {
    loop {
        let check = lock::look(
            daemon.vault.last_unlock(),
            TimeoutRule::from(&*daemon.settings()),
            &daemon.activity,
            SystemTime::now(),
        );
        let wait = match check {
            LockCheck::LockNow => {
                tracing::info!("lock timeout reached");
                daemon.vault.lock();
                continue;
            }
            LockCheck::LogOutNow => {
                tracing::info!("lock timeout reached; logging out");
                if let Err(error) = daemon.vault.logout().await {
                    tracing::warn!(%error, "the log out after the lock timeout left something behind");
                }
                continue;
            }
            LockCheck::After(wait) => Some(wait),
            LockCheck::Never => None,
        };
        tokio::select! {
            () = sleep_or_forever(wait) => {}
            () = daemon.lock_wake.notified() => {}
        }
    }
}

/// Kills the UI when its main loop has not got to event `seq` in time, then a new one starts.
async fn watch_answer(daemon: Arc<Daemon>, seq: u64) {
    loop {
        tokio::time::sleep(daemon.hang.after).await;
        if daemon.quitting.load(Ordering::SeqCst) {
            return;
        }
        let acked = daemon.hang.acked.load(Ordering::SeqCst);
        match judge(acked, seq, daemon.hang.modal.load(Ordering::SeqCst)) {
            Hang::Answered => return,
            Hang::Wait => {}
            Hang::Kill => {
                daemon.hang.respawn.store(true, Ordering::SeqCst);
                if !daemon.launcher.kill() {
                    daemon.hang.respawn.store(false, Ordering::SeqCst);
                }
                return;
            }
        }
    }
}

/// Event numbers that tell a hung UI process from a slow one.
struct HangWatch {
    after: Duration,
    /// The number of the last event queued for the UI; numbers start at 1.
    sent: Mutex<u64>,
    /// Every event up to this number was answered by some UI's main loop, or went with a UI
    /// that exited.
    acked: AtomicU64,
    modal: AtomicBool,
    /// The watchdog killed the UI: start a new one when it is reaped.
    respawn: AtomicBool,
}

impl HangWatch {
    const fn new(after: Duration) -> Self {
        Self {
            after,
            sent: Mutex::new(0),
            acked: AtomicU64::new(0),
            modal: AtomicBool::new(false),
            respawn: AtomicBool::new(false),
        }
    }
}

/// Icons are fetched through the unlocked account's server only.
fn site_icons_of(vault: &Arc<Vault>) -> Arc<SiteIcons> {
    let vault = Arc::clone(vault);
    SiteIcons::new(move || match vault.state() {
        SessionState::Unlocked { server, .. } => Some(server),
        SessionState::Locked { .. } | SessionState::LoggedOut => None,
    })
}

pub(super) async fn sleep_or_forever(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every browser setting restarts the reconciliation; anything else does not.
    #[test]
    fn every_browser_switch_counts_as_a_browser_settings_change() {
        let changes: [fn(&mut Settings); 16] = [
            |s| s.browser_integration = !s.browser_integration,
            |s| s.browser_unverified = !s.browser_unverified,
            |s| s.browser_chrome = !s.browser_chrome,
            |s| s.browser_edge = !s.browser_edge,
            |s| s.browser_firefox = !s.browser_firefox,
            |s| s.browser_brave = !s.browser_brave,
            |s| s.browser_vivaldi = !s.browser_vivaldi,
            |s| s.browser_opera = !s.browser_opera,
            |s| s.browser_arc = !s.browser_arc,
            |s| s.browser_helium = !s.browser_helium,
            |s| s.browser_chromium = !s.browser_chromium,
            |s| s.browser_librewolf = !s.browser_librewolf,
            |s| s.browser_waterfox = !s.browser_waterfox,
            |s| s.browser_zen = !s.browser_zen,
            |s| s.browser_floorp = !s.browser_floorp,
            |s| s.browser_icecat = !s.browser_icecat,
        ];
        let previous = Settings::default();
        for (index, change) in changes.into_iter().enumerate() {
            let mut current = previous.clone();
            change(&mut current);
            assert!(
                browser_settings_changed(&previous, &current),
                "change {index}"
            );
        }
        let unrelated = Settings {
            browser_autofill: !previous.browser_autofill,
            ..previous.clone()
        };
        assert!(!browser_settings_changed(&previous, &unrelated));
    }

    fn who(email: &str) -> Identity {
        Identity {
            server: url::Url::parse("https://vault.example").expect("url"),
            email: email.to_owned(),
        }
    }

    #[cfg(target_os = "linux")]
    mod activation_token {
        use super::*;

        fn token_command() -> UiCommand {
            UiCommand::ActivationToken {
                token: vk_ipc::ActivationToken::new("tok".to_owned()),
            }
        }

        #[test]
        fn a_running_ui_gets_the_token_right_before_the_window_command() {
            for command in [
                UiCommand::ShowManager,
                UiCommand::ShowQuickPanel { target: None },
                UiCommand::ToggleQuickPanel { target: None },
                UiCommand::ShowSettings,
                UiCommand::ShowGenerator,
            ] {
                let queue = with_activation_token(command.clone(), true, || Some("tok".to_owned()));
                assert_eq!(queue, vec![token_command(), command]);
            }
        }

        #[test]
        fn a_command_that_opens_no_window_leaves_the_token_pending() {
            for command in [
                UiCommand::ReloadSettings,
                UiCommand::Toast {
                    text: "x".into(),
                    error: false,
                },
            ] {
                let queue = with_activation_token(command.clone(), true, || {
                    panic!("the token must stay pending")
                });
                assert_eq!(queue, vec![command]);
            }
        }

        #[test]
        fn with_no_ui_yet_the_token_stays_for_the_process_the_launcher_starts() {
            let command = UiCommand::ShowQuickPanel { target: None };
            let queue = with_activation_token(command.clone(), false, || {
                panic!("the token must stay pending")
            });
            assert_eq!(queue, vec![command]);
        }

        #[test]
        fn a_press_without_a_token_queues_only_its_command() {
            let command = UiCommand::ShowGenerator;
            assert_eq!(
                with_activation_token(command.clone(), true, || None),
                vec![command]
            );
        }
    }

    #[test]
    fn only_a_usable_network_triggers_a_retry() {
        assert!(retries_on(NetworkEvent::Usable));
        assert!(!retries_on(NetworkEvent::Unusable));
    }

    #[test]
    fn lock_logout_and_switch_end_the_session_but_unlock_does_not() {
        let alice = who("alice@example.com");
        let bob = who("bob@example.com");
        assert!(left_session(Some(&alice), None), "lock or logout");
        assert!(
            left_session(Some(&alice), Some(&bob)),
            "switch seen as one tick"
        );
        assert!(!left_session(None, Some(&alice)), "unlock");
        assert!(!left_session(Some(&alice), Some(&alice)), "same session");
        assert!(!left_session(None, None), "stays locked");
    }

    #[test]
    fn remembered_browser_logins_end_on_logout_or_switch_but_not_on_lock_or_start() {
        use super::browser_glue::forgets_choices;

        let alice = who("alice@example.com");
        let bob = who("bob@example.com");
        assert!(forgets_choices(Some(&alice), None), "logout");
        assert!(forgets_choices(None, None), "logged out at start");
        assert!(forgets_choices(Some(&alice), Some(&bob)), "switch");
        assert!(
            !forgets_choices(Some(&alice), Some(&alice)),
            "lock or unlock"
        );
        assert!(!forgets_choices(None, Some(&alice)), "first account seen");
    }
}

#[cfg(test)]
mod login_request_tests {
    use std::collections::HashSet;

    use super::*;

    fn ids(list: &[&str]) -> HashSet<Arc<str>> {
        list.iter().copied().map(Arc::from).collect()
    }

    #[test]
    fn only_a_request_not_announced_before_raises_the_ui() {
        assert!(has_new_request(&ids(&[]), &ids(&["a"])));
        assert!(!has_new_request(&ids(&["a"]), &ids(&["a"])));
        assert!(
            !has_new_request(&ids(&["a", "b"]), &ids(&["b"])),
            "an answered one went away"
        );
        assert!(has_new_request(&ids(&["a"]), &ids(&["a", "b"])));
        assert!(!has_new_request(&ids(&["a"]), &ids(&[])));
    }
}
