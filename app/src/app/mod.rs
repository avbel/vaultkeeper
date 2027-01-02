//! UI controller. Lives on the Slint thread in an `Rc`; every Slint callback holds only a `Weak`
//! to it, so dropping a window's handle really frees the window.
//!
//! Borrow rule: never hold a `RefCell` borrow across `Exec::spawn` (its continuation may run
//! inline) or across `invoke_*` calls into Slint.

mod auth;
mod autotype_ctl;
mod browser;
mod commands;
mod copy;
mod device_login;
mod duo;
mod file_pick;
mod generated_list;
mod generator;
mod live_text;
mod login_requests;
mod manager;
mod manager_assign;
mod manager_batch;
mod manager_detail;
mod manager_edit;
mod manager_emergency;
mod manager_emergency_vault;
mod manager_history;
mod manager_new_folder;
mod manager_report;
mod manager_send;
mod manager_share;
mod manager_trash;
mod master_password;
mod quick;
mod reprompt;
mod security_ctl;
mod security_key;
mod settings_backup;
mod settings_browser;
mod settings_ctl;
mod settings_hotkeys;
mod sidebar_ctl;
mod site_icons;
mod ssh;
mod ssh_remembered;
mod ticker;
mod tray;
mod unlock;

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::{Rc, Weak},
    sync::Arc,
    time::{Duration, Instant},
};

use slint::{ComponentHandle, Global, SharedString};
use vk_i18n::Message;
use vk_vault::{VaultService, model::SessionState};

pub use browser::BrowserPromptRequest;
pub use commands::UiCommand;
pub use security_ctl::note_start;
pub use ssh::SshApprovalRequest;

use crate::{
    exec::Exec,
    hooks::Hooks,
    settings::{Settings, ThemeChoice},
    ui::{
        BrowserPairPrompt, BrowserPicker, BrowserSavePrompt, GeneratorWindow, I18n, LockWindow,
        ManagerWindow, QuickPanel, SecurityNotice, SettingsWindow, SshPrompt, Theme, ThemeMode,
        TrayIcon,
    },
};

use self::{
    auth::LoginState, browser::BrowserQueue, generator::GeneratorCore, manager::Manager,
    quick::Quick, site_icons::SiteIcons, ssh::SshQueue, ticker::Ticker,
};

/// Builds a Slint callback that upgrades the app's `Weak` and runs `$body`, or returns
/// `$default` once the app is gone.
macro_rules! handler {
    ($app:expr, $default:expr, |$this:ident $(, $arg:ident)*| $body:expr) => {{
        let weak = ::std::rc::Weak::clone(&$app.me);
        move |$($arg),*| match weak.upgrade() {
            Some($this) => $body,
            None => $default,
        }
    }};
    ($app:expr, |$this:ident $(, $arg:ident)*| $body:expr) => {
        handler!($app, (), |$this $(, $arg)*| $body)
    };
}
pub(crate) use handler;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    None,
    Manager,
    QuickPanel,
    /// The Manager's New Send form, filled from `App::new_send_prefill`.
    NewSend,
}

/// What an unlock opens. A form the tray opened set no target, and someone who just signed in
/// for the first time wants the Manager; an "Add account" form is excluded because the vault can
/// become unlocked another way while it is open.
fn window_after_unlock(target: Target, quick_open: bool, first_sign_in: bool) -> Target {
    match target {
        Target::NewSend => Target::NewSend,
        Target::QuickPanel => Target::QuickPanel,
        _ if quick_open => Target::QuickPanel,
        Target::Manager => Target::Manager,
        Target::None if first_sign_in => Target::Manager,
        Target::None => Target::None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    LoggedOut,
    Locked(SharedString),
    Unlocked(SharedString),
}

impl Phase {
    fn of(state: &SessionState) -> Self {
        match state {
            SessionState::LoggedOut => Self::LoggedOut,
            SessionState::Locked { server, email } => Self::Locked(account_key(server, email)),
            SessionState::Unlocked { server, email } => Self::Unlocked(account_key(server, email)),
        }
    }

    fn account(&self) -> Option<&SharedString> {
        match self {
            Self::LoggedOut => None,
            Self::Locked(account) | Self::Unlocked(account) => Some(account),
        }
    }
}

fn account_key(server: &url::Url, email: &str) -> SharedString {
    format!("{email}@{server}").into()
}

pub const OFFLINE_TOAST: &str = "Offline mode — showing cached vault";
pub const SYNCED_TOAST: &str = "Vault synced";
pub const SETTINGS_RESET_NOTICE: &str =
    "Settings could not be read and were reset; the old file is kept as settings.json.broken";

pub struct App<S: VaultService> {
    vault: Arc<S>,
    exec: Exec,
    hooks: Hooks,
    me: Weak<Self>,
    /// Unix time at start; the UI clock (`Clock.now`) counts seconds from here.
    epoch: u64,
    settings: RefCell<Settings>,
    phase: RefCell<Phase>,
    target: Cell<Target>,
    /// What `vaultkeeper send` put in the New Send form that waits for the unlock.
    new_send_prefill: RefCell<Option<crate::send_view::NewSendPrefill>>,
    last_sync: Cell<Option<u64>>,
    /// `(label, clears at unix time, total seconds)` of the last copy.
    clip: RefCell<Option<(Message, u64, i32)>>,
    /// The toast of a copy that is still waiting on the desktop; no other copy starts meanwhile.
    copy_waiting: RefCell<Option<Message>>,
    /// A Share is creating its Send; outlives a Manager window closed meanwhile.
    share_in_flight: Cell<bool>,
    manager: RefCell<Option<Manager>>,
    quick: RefCell<Option<Quick>>,
    lock_window: RefCell<Option<LockWindow>>,
    failed_unlocks: Cell<i32>,
    /// No unlock since the app started: "Require master password on app start" hides Touch ID.
    first_unlock: Cell<bool>,
    /// A Touch ID prompt runs; a second one is never started next to it.
    touch_id_in_flight: Cell<bool>,
    /// A native file picker is open; see [`file_pick`].
    file_dialog: Rc<file_pick::DialogGate>,
    /// The backup a restore asks the password for.
    restore_file: RefCell<Option<PathBuf>>,
    /// A right-away Touch ID prompt runs with no window open, and what to show if it fails.
    right_away: Cell<Option<unlock::UnlockView>>,
    /// A right-away attempt was cancelled or failed and its lock view is still open.
    right_away_declined: Cell<bool>,
    login: RefCell<Option<LoginState>>,
    settings_window: RefCell<Option<SettingsWindow>>,
    generator_window: RefCell<Option<GeneratorWindow>>,
    generator: RefCell<GeneratorCore>,
    /// Debounces saving the generator options while the length slider is dragged.
    generator_save: slint::Timer,
    ssh: RefCell<SshQueue>,
    ssh_prompt: RefCell<Option<SshPrompt>>,
    login_requests: RefCell<login_requests::LoginRequests>,
    browser: RefCell<BrowserQueue>,
    browser_pair_prompt: RefCell<Option<BrowserPairPrompt>>,
    browser_save_prompt: RefCell<Option<BrowserSavePrompt>>,
    browser_picker: RefCell<Option<BrowserPicker>>,
    ticker: Ticker,
    site_icons: SiteIcons,
    tray: RefCell<Option<TrayIcon>>,
    /// A sync started by the UI is in flight (the list shows skeleton rows while empty).
    syncing: Cell<bool>,
    /// Number of the newest password report run; only its answer is applied. Kept here rather
    /// than per window so a late answer never lands in a newer window or another account.
    report_run: Cell<u64>,
    /// Debounces the re-run of a shown report after the vault changed.
    report_refresh: slint::Timer,
    on_last_window_closed: RefCell<Option<Box<dyn Fn()>>>,
    /// Re-prompt items whose master password was confirmed since the last lock.
    reprompt_verified: RefCell<std::collections::HashSet<vk_vault::model::ItemId>>,
    reprompt_pending: RefCell<Option<(vk_vault::model::ItemId, reprompt::Pending)>>,
    /// The app in front when the daemon last asked for the Quick Panel, until the panel takes it.
    typing_target: RefCell<Option<crate::hooks::TypingTarget>>,
    /// Keystrokes are being typed into another app; counted like a window so the UI process
    /// does not exit under them.
    autotyping: Cell<bool>,
    /// A message for the next window that shows (auto-type outcomes, the Accessibility hint).
    pending_notice: RefCell<Option<Message>>,
    /// Messages on screen, to show again in another language.
    live_texts: RefCell<Vec<live_text::LiveText>>,
    /// Why the daemon could not start the SSH agent; shown under the toggle until it is used again.
    ssh_notice: RefCell<Option<Message>>,
    /// The SSH keys approved without asking again, as the daemon last reported.
    ssh_remembered: RefCell<Vec<vk_ipc::SshRememberedKey>>,
    /// Shortcuts the OS refused (Quick Panel, Generator), as the daemon last reported.
    hotkey_issues: Cell<settings_hotkeys::Issues>,
    /// Who owns the shortcuts and what the desktop calls them (Linux), as the daemon last reported.
    hotkey_bindings: RefCell<settings_hotkeys::Bindings>,
    /// The protection chains the daemon last reported, for the Settings summary and list.
    security: RefCell<crate::hooks::SecurityReportDto>,
    /// Number of the newest security check, so only its answer is applied.
    security_seq: Cell<u64>,
    /// The error text a failed security check put into Settings, to clear only that one.
    security_error: RefCell<Option<Message>>,
}

impl<S: VaultService> App<S> {
    pub fn new(vault: Arc<S>, exec: Exec, hooks: Hooks) -> Rc<Self> {
        let settings = hooks.settings.load();
        vk_i18n::set_language(settings.language.as_deref());
        crate::os::ui_window::set_capture_exclusion(settings.hide_from_capture);
        let settings_generator = settings.generator.clone();
        let epoch = hooks.clock.unix_now();
        let phase = Phase::of(&vault.state());
        Rc::new_cyclic(|me| Self {
            vault,
            exec,
            hooks,
            me: Weak::clone(me),
            epoch,
            settings: RefCell::new(settings),
            phase: RefCell::new(phase),
            target: Cell::new(Target::None),
            new_send_prefill: RefCell::new(None),
            last_sync: Cell::new(None),
            clip: RefCell::new(None),
            copy_waiting: RefCell::new(None),
            share_in_flight: Cell::new(false),
            manager: RefCell::new(None),
            quick: RefCell::new(None),
            lock_window: RefCell::new(None),
            failed_unlocks: Cell::new(0),
            first_unlock: Cell::new(true),
            touch_id_in_flight: Cell::new(false),
            file_dialog: Rc::default(),
            restore_file: RefCell::default(),
            right_away: Cell::new(None),
            right_away_declined: Cell::new(false),
            login: RefCell::new(None),
            settings_window: RefCell::new(None),
            generator_window: RefCell::new(None),
            generator: RefCell::new(GeneratorCore::from_prefs(&settings_generator)),
            generator_save: slint::Timer::default(),
            report_run: Cell::new(0),
            report_refresh: slint::Timer::default(),
            ssh: RefCell::new(SshQueue::default()),
            ssh_prompt: RefCell::new(None),
            login_requests: RefCell::default(),
            browser: RefCell::new(BrowserQueue::default()),
            browser_pair_prompt: RefCell::new(None),
            browser_save_prompt: RefCell::new(None),
            browser_picker: RefCell::new(None),
            ticker: Ticker::default(),
            site_icons: SiteIcons::default(),
            tray: RefCell::new(None),
            syncing: Cell::new(false),
            on_last_window_closed: RefCell::new(None),
            reprompt_verified: RefCell::new(std::collections::HashSet::new()),
            reprompt_pending: RefCell::new(None),
            typing_target: RefCell::new(None),
            autotyping: Cell::new(false),
            pending_notice: RefCell::new(None),
            live_texts: RefCell::default(),
            ssh_notice: RefCell::new(None),
            ssh_remembered: RefCell::new(Vec::new()),
            hotkey_issues: Cell::new(settings_hotkeys::Issues::default()),
            hotkey_bindings: RefCell::default(),
            security: RefCell::default(),
            security_seq: Cell::new(0),
            security_error: RefCell::default(),
        })
    }

    #[must_use]
    pub fn vault(&self) -> &Arc<S> {
        &self.vault
    }

    /// The `--ui` process learns from the daemon whether an unlock already happened.
    pub fn set_first_unlock(&self, first_unlock: bool) {
        self.first_unlock.set(first_unlock);
        self.refresh_lock_window();
    }

    /// Registers the global hotkey and, unless `tray_only`, shows the window for the current
    /// state. With "Ask to unlock on start" a tray-only start still shows the lock screen.
    pub fn start(&self, tray_only: bool) {
        let hotkey = self.settings.borrow().hotkey.clone();
        if let Err(error) = self.hooks.hotkey.register(&hotkey) {
            tracing::warn!(%error, "global hotkey not registered");
        }
        let ask_unlock = self.settings.borrow().ask_unlock_on_start;
        if matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            self.sync_now();
        }
        let unlocked = matches!(self.vault.state(), SessionState::Unlocked { .. });
        if !tray_only {
            self.open_vault();
        } else if ask_unlock && !unlocked {
            self.ask_unlock_on_start();
        }
    }

    /// Re-reads vault state after any change: production wires `VaultService::changes` here,
    /// and every UI-initiated operation calls it when it finishes.
    pub fn on_vault_changed(&self) {
        let state = self.vault.state();
        let phase = Phase::of(&state);
        let previous = self.phase.replace(phase.clone());
        self.update_tray(&state);
        self.refresh_login_requests(false);
        if previous == phase {
            self.refresh_open_views();
            return;
        }
        let switched = previous.account() != phase.account();
        let had_window = self.manager.borrow().is_some() || self.quick.borrow().is_some();
        // The daemon's timeout can log out while no window is open; none opens for that.
        let logged_out = self.is_logged_out(&previous);
        let used = had_window
            || self.lock_window.borrow().is_some()
            || self.settings_window.borrow().is_some()
            || self.target.get() != Target::None;
        if switched || matches!(phase, Phase::LoggedOut) {
            self.clear_account_ui();
        } else if matches!(phase, Phase::Locked(_)) {
            self.on_locked();
        }
        match phase {
            Phase::LoggedOut if logged_out && !used => {}
            Phase::LoggedOut => self.show_login_for_state(),
            Phase::Locked(_) => {
                self.show_lock_if_needed(if logged_out {
                    used
                } else {
                    had_window || switched
                });
            }
            Phase::Unlocked(_) => self.on_unlocked(),
        }
    }

    /// The account of `previous` is gone from this computer, as opposed to locked or switched
    /// away from.
    fn is_logged_out(&self, previous: &Phase) -> bool {
        previous.account().is_some_and(|account| {
            !self.vault.accounts().iter().any(|known| {
                known.logged_in && account_key(&known.server, &known.email) == *account
            })
        })
    }

    fn refresh_open_views(&self) {
        if matches!(*self.phase.borrow(), Phase::Unlocked(_)) {
            self.report_vault_changed();
            self.refresh_manager();
            self.refresh_quick();
        }
        if self.generator_window.borrow().is_some() {
            self.refresh_unsaved();
        }
        self.refresh_lock_window();
    }

    fn on_unlocked(&self) {
        self.first_unlock.set(false);
        self.forget_declined_touch_id();
        self.failed_unlocks.set(0);
        self.close_lock_window();
        // The daemon announces a new session before the login reply reaches the form, and a form
        // the tray opened set no target; someone who just signed in wants the Manager. "Add
        // account" is excluded: the vault can become unlocked another way while that form is open.
        let first_sign_in = self
            .login
            .borrow()
            .as_ref()
            .is_some_and(|login| !login.is_add_account());
        self.close_login();
        let quick_open = self.quick.borrow().is_some();
        match window_after_unlock(self.target.replace(Target::None), quick_open, first_sign_in) {
            Target::QuickPanel => self.open_quick_panel(),
            Target::Manager => self.open_manager(),
            Target::NewSend => self.open_new_send(self.new_send_prefill.take()),
            // Nothing asked for a window (unlock at login): stay in the tray.
            Target::None => {}
        }
        self.show_next_ssh_prompt();
        self.show_next_browser_prompt();
        self.show_pending_notices();
        self.sync_now();
    }

    /// Lock keeps the account but drops every decrypted view.
    fn on_locked(&self) {
        let had_window = self.manager.borrow().is_some() || self.quick.borrow().is_some();
        self.close_manager();
        self.forget_report_runs();
        self.close_quick_panel();
        self.forget_site_icons();
        self.deny_all_ssh();
        self.deny_all_browser();
        self.forget_reprompts();
        self.close_password_change();
        self.hooks.autotype.cancel();
        if had_window && self.target.get() == Target::None {
            self.set_target(Target::Manager);
        }
    }

    /// Logout or account switch: nothing from the previous account may stay in the UI.
    fn clear_account_ui(&self) {
        self.on_locked();
        self.new_send_prefill.replace(None);
        self.generator.borrow_mut().clear();
        self.refresh_generator_views();
        self.hooks.clipboard.clear_if_ours();
        self.clip.replace(None);
        self.last_sync.set(None);
        self.failed_unlocks.set(0);
        self.close_settings();
    }

    fn show_lock_if_needed(&self, force: bool) {
        if force || self.target.get() != Target::None || self.lock_window.borrow().is_some() {
            self.close_login();
            self.open_lock_window();
        }
    }

    /// What the next unlock opens. Any other target gives up a New Send form that waits, so the
    /// text and password `vaultkeeper send` gave it do not stay in memory.
    fn set_target(&self, target: Target) {
        if target != Target::NewSend {
            self.new_send_prefill.replace(None);
        }
        self.target.set(target);
    }

    /// Opens what the current state allows: Manager, lock screen or login.
    pub fn open_vault(&self) {
        match self.vault.state() {
            SessionState::Unlocked { .. } => self.open_manager(),
            SessionState::Locked { .. } => {
                self.set_target(Target::Manager);
                self.request_unlock(unlock::UnlockView::LockWindow);
            }
            SessionState::LoggedOut => {
                self.set_target(Target::Manager);
                self.show_login_for_state();
            }
        }
    }

    /// For the global hotkey and the tray's "Quick search".
    pub fn toggle_quick_panel(&self) {
        if self.quick.borrow().is_some() {
            self.dismiss_quick_panel();
            return;
        }
        match self.vault.state() {
            SessionState::Unlocked { .. } => self.open_quick_panel(),
            SessionState::Locked { .. } => {
                self.set_target(Target::QuickPanel);
                self.request_unlock(unlock::UnlockView::QuickPanel);
            }
            SessionState::LoggedOut => {
                self.set_target(Target::QuickPanel);
                self.show_login_for_state();
            }
        }
    }

    /// For ⌘⇧L and the tray. Locking is synchronous in the vault.
    pub fn lock(&self) {
        if matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            self.vault.lock();
        }
        self.on_vault_changed();
    }

    pub fn sync_now(&self) {
        self.syncing.set(true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.sync().await },
            handler!(self, |app, result| app.on_synced(result)),
        );
    }

    fn on_synced(&self, result: vk_vault::Result<()>) {
        self.syncing.set(false);
        match result {
            Ok(()) => self.last_sync.set(Some(self.hooks.clock.unix_now())),
            Err(error) => {
                tracing::warn!(%error, "sync failed");
                if self.vault.is_offline() {
                    self.toast(vk_i18n::msg("toast-offline"), false);
                } else if !matches!(error, vk_vault::Error::Locked | vk_vault::Error::LoggedOut) {
                    // A lock or logout that raced the sync is not a failure worth showing.
                    self.toast(
                        vk_i18n::msg("sync-failed")
                            .with("error", crate::viewmodel::error_text(&error)),
                        true,
                    );
                }
            }
        }
        self.on_vault_changed();
    }

    /// ⌘Q and the tray's Quit: ends the event loop (the UI process exits).
    pub fn quit(&self) {
        if let Err(error) = slint::quit_event_loop() {
            tracing::error!(%error, "cannot quit the event loop");
        }
    }

    fn ui_now(&self) -> i32 {
        i32::try_from(self.hooks.clock.unix_now().saturating_sub(self.epoch)).unwrap_or(i32::MAX)
    }

    /// Shows a toast in the most relevant open vault window; errors are also logged.
    pub fn toast(&self, message: impl Into<Message>, error: bool) {
        let message = message.into();
        if error {
            tracing::warn!(text = message.english(), "error toast");
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            self.show_text(
                &manager.window,
                ManagerWindow::get_toast_text,
                ManagerWindow::set_toast_text,
                message,
            );
            manager.window.set_toast_error(error);
            manager.window.set_toast_shown(true);
            return;
        }
        if let Some(quick) = self.quick.borrow().as_ref() {
            self.show_text(
                &quick.window,
                QuickPanel::get_toast_text,
                QuickPanel::set_toast_text,
                message,
            );
            quick.window.set_toast_error(error);
            quick.window.set_toast_shown(true);
        }
    }

    /// Tells the user once that an unreadable settings file was reset, as soon as a window can
    /// show it.
    pub fn show_pending_notices(&self) {
        let has_window = self.manager.borrow().is_some() || self.quick.borrow().is_some();
        if has_window && self.hooks.settings.take_reset_notice() {
            self.toast(vk_i18n::msg("toast-settings-reset"), true);
        }
        let notice = has_window.then(|| self.pending_notice.take()).flatten();
        if let Some(notice) = notice {
            self.toast(notice, true);
        }
    }

    /// Applies the theme mode, text size and shortcut hints to a window's `Theme` global. System mode leaves
    /// `Theme.system-dark` bound to the OS scheme, so it keeps following live changes.
    fn apply_theme<C>(&self, component: &C)
    where
        C: ComponentHandle,
        for<'a> I18n<'a>: Global<'a, C>,
        for<'a> Theme<'a>: Global<'a, C>,
        for<'a> SecurityNotice<'a>: Global<'a, C>,
    {
        crate::i18n::bind(&component.global::<I18n>());
        let settings = self.settings.borrow();
        let theme = component.global::<Theme>();
        theme.set_mode(theme_mode(settings.theme));
        theme.set_portal_scheme(crate::system_scheme::current().slint_code());
        theme.set_scale(settings.text_scale.factor());
        theme.set_site_icons(settings.show_site_icons);
        theme.set_show_shortcuts(settings.show_shortcuts);
        theme.set_biometric_label(vk_i18n::t(crate::os::BIOMETRIC_LABEL).into());
        component
            .global::<SecurityNotice>()
            .set_overridden(security_ctl::start_overridden());
    }

    pub(crate) fn apply_theme_everywhere(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            self.apply_theme(&manager.window);
        }
        if let Some(quick) = self.quick.borrow().as_ref() {
            self.apply_theme(&quick.window);
        }
        if let Some(window) = self.lock_window.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(login) = self.login.borrow().as_ref() {
            self.apply_theme(&login.window);
        }
        if let Some(window) = self.settings_window.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.generator_window.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.ssh_prompt.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.browser_pair_prompt.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.browser_save_prompt.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.browser_picker.borrow().as_ref() {
            self.apply_theme(window);
        }
        if let Some(window) = self.login_requests.borrow().window() {
            self.apply_theme(&window);
        }
    }

    /// Persists and applies a theme choice from the Settings window.
    pub fn set_theme(&self, theme: ThemeChoice) {
        self.update_settings(|settings| settings.theme = theme);
        self.apply_theme_everywhere();
    }

    // Windows exposed for the integration step and the UI tests.

    #[must_use]
    pub fn manager_window(&self) -> Option<ManagerWindow> {
        self.manager
            .borrow()
            .as_ref()
            .map(|manager| manager.window.clone_strong())
    }

    #[must_use]
    pub fn quick_panel(&self) -> Option<QuickPanel> {
        self.quick
            .borrow()
            .as_ref()
            .map(|quick| quick.window.clone_strong())
    }

    #[must_use]
    pub fn lock_window(&self) -> Option<LockWindow> {
        self.lock_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn login_request_window(&self) -> Option<crate::ui::LoginRequestPrompt> {
        self.login_requests.borrow().window()
    }

    #[must_use]
    pub fn login_window(&self) -> Option<crate::ui::LoginWindow> {
        self.login
            .borrow()
            .as_ref()
            .map(|login| login.window.clone_strong())
    }

    #[must_use]
    pub fn settings_window(&self) -> Option<SettingsWindow> {
        self.settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn generator_window(&self) -> Option<GeneratorWindow> {
        self.generator_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn browser_picker(&self) -> Option<BrowserPicker> {
        self.browser_picker
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn browser_save_prompt(&self) -> Option<BrowserSavePrompt> {
        self.browser_save_prompt
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn browser_pair_prompt(&self) -> Option<BrowserPairPrompt> {
        self.browser_pair_prompt
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn ssh_prompt(&self) -> Option<SshPrompt> {
        self.ssh_prompt
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
    }

    #[must_use]
    pub fn totp_timer_running(&self) -> bool {
        self.ticker.running()
    }

    /// Strings currently held by Rust-side view state (rows, sidebar, detail, edit form,
    /// attachments, generator history), for tests that check account data does not leak.
    #[must_use]
    pub fn view_strings(&self) -> Vec<String> {
        let mut strings = Vec::new();
        if let Some(manager) = self.manager.borrow().as_ref() {
            strings.extend(manager.strings());
        }
        if let Some(quick) = self.quick.borrow().as_ref() {
            strings.extend(quick.rows.visible_strings());
        }
        strings.extend(self.generator.borrow().strings());
        strings
    }
}

const fn theme_mode(choice: ThemeChoice) -> ThemeMode {
    match choice {
        ThemeChoice::System => ThemeMode::System,
        ThemeChoice::Light => ThemeMode::Light,
        ThemeChoice::Dark => ThemeMode::Dark,
    }
}

/// Drops a window handle on the next event-loop turn instead of inside its own callback.
fn retire<T: 'static>(handle: T) {
    slint::Timer::single_shot(Duration::ZERO, move || drop(handle));
}

/// A window shown for the first time may get its native window only on a later event-loop turn;
/// until then neither the foreground nor the capture exclusion can be applied, so the first
/// Quick Panel took no keystrokes on Windows.
const FRONT_RETRY: Duration = Duration::from_millis(30);
const FRONT_ATTEMPTS: u32 = 10;

fn show<C: ComponentHandle + 'static>(component: &C, what: &str) {
    if let Err(error) = component.show() {
        tracing::error!(%error, what, "cannot show window");
        return;
    }
    if !bring_to_front(component.window()) {
        retry_until_front(
            component.as_weak(),
            what.to_owned(),
            FRONT_ATTEMPTS,
            bring_to_front,
        );
    }
}

/// A prompt shown over another app (Quick Panel, SSH approval, autofill picker): it takes the
/// keyboard without bringing Vaultkeeper's other windows forward.
fn show_prompt<C: ComponentHandle + 'static>(component: &C, what: &str) {
    show(component, what);
    if !crate::os::ui_window::take_keyboard_as_prompt(component.window()) {
        let attempts =
            crate::os::ui_window::PROMPT_ACTIVATION_WAIT.as_millis() / FRONT_RETRY.as_millis();
        retry_until_front(
            component.as_weak(),
            what.to_owned(),
            u32::try_from(attempts).unwrap_or(FRONT_ATTEMPTS).max(1),
            crate::os::ui_window::take_keyboard_as_prompt,
        );
    }
}

fn bring_to_front(window: &slint::Window) -> bool {
    crate::os::ui_window::exclude_from_capture(window);
    crate::os::ui_window::bring_to_front(window)
}

fn retry_until_front<C: ComponentHandle + 'static>(
    weak: slint::Weak<C>,
    what: String,
    attempts: u32,
    step: fn(&slint::Window) -> bool,
) {
    retry_from(weak, what, attempts, step, Instant::now());
}

fn retry_from<C: ComponentHandle + 'static>(
    weak: slint::Weak<C>,
    what: String,
    attempts: u32,
    step: fn(&slint::Window) -> bool,
    since: Instant,
) {
    slint::Timer::single_shot(FRONT_RETRY, move || {
        let Some(component) = weak.upgrade() else {
            return;
        };
        if !component.window().is_visible() {
            return;
        }
        let waited_ms = since.elapsed().as_millis();
        if step(component.window()) {
            tracing::info!(what, waited_ms, "window brought to the front on a retry");
        } else if attempts > 1 {
            retry_from(weak, what, attempts - 1, step, since);
        } else {
            tracing::warn!(what, waited_ms, "cannot bring the window to the front");
        }
    });
}

fn hide<C: ComponentHandle>(component: &C) {
    if let Err(error) = component.hide() {
        tracing::warn!(%error, "cannot hide window");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_sign_in_opens_the_manager_when_nothing_else_asked() {
        assert_eq!(
            window_after_unlock(Target::None, false, true),
            Target::Manager
        );
    }

    #[test]
    fn an_add_account_form_alone_opens_nothing_when_the_vault_unlocks_elsewhere() {
        assert_eq!(
            window_after_unlock(Target::None, false, false),
            Target::None
        );
    }

    #[test]
    fn an_explicit_target_or_an_open_panel_wins() {
        assert_eq!(
            window_after_unlock(Target::Manager, false, false),
            Target::Manager
        );
        assert_eq!(
            window_after_unlock(Target::QuickPanel, false, true),
            Target::QuickPanel
        );
        assert_eq!(
            window_after_unlock(Target::None, true, false),
            Target::QuickPanel
        );
        assert_eq!(
            window_after_unlock(Target::NewSend, true, false),
            Target::NewSend,
            "a Send asked for by its hotkey or the CLI"
        );
    }
}
