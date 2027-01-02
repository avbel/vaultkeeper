//! Lock screen, login (with 2FA and new-device steps) and account switching.

use crate::ui::QuickPanel;
use std::{sync::Arc, time::Duration};

use slint::{CloseRequestResponse, ComponentHandle, ModelRc, SharedString, Timer, VecModel};
use url::Url;
use vk_i18n::Message;
use vk_vault::{
    DuoPrompt, TwoFactorProvider, VaultService,
    model::{AccountView, LoginRequest, LoginStep, SessionState, TwoFactorAnswer},
};
use zeroize::Zeroizing;

use super::{
    App, duo, handler, hide, retire,
    security_key::{KeyLogin, key_label},
    show,
};
use crate::{
    last_login::{self, LastLogin},
    server_url,
    ui::{LockWindow, LoginWindow},
    viewmodel::{self, LoginError, account_rows, host, initial},
};

/// Typing pauses this long before the server URL is probed.
const PROBE_DEBOUNCE: Duration = Duration::from_millis(600);

pub(super) struct LoginState {
    pub(super) window: LoginWindow,
    probe_timer: Timer,
    /// Kept between the credential step and the 2FA / device steps.
    pub(super) pending: Option<(Url, String, Zeroizing<String>)>,
    pub(super) providers: Vec<TwoFactorProvider>,
    /// The current round's Duo prompts.
    pub(super) duo: Vec<DuoPrompt>,
    /// "Open Duo" asked for a fresh round; its prompt goes to the browser.
    pub(super) open_duo_on_next_round: bool,
    pub(super) key: KeyLogin,
    /// "Log in with device" runs: the two-step and new-device answers go to `device_login`.
    pub(super) device: bool,
    /// Asks every few seconds whether the other device approved.
    pub(super) device_poll: Timer,
    pub(super) device_in_flight: bool,
    /// Account to return to on Cancel (adding a further account).
    previous: Option<Arc<str>>,
    /// Opened by "Add account" from a live session, as opposed to a sign-in with nothing else
    /// asked for; `previous` cannot tell them apart, since a tray-opened form is cancellable too.
    adding: bool,
}

impl LoginState {
    pub(super) const fn is_add_account(&self) -> bool {
        self.adding
    }
}

fn provider_label(provider: TwoFactorProvider) -> Option<String> {
    match provider {
        TwoFactorProvider::Authenticator => Some(vk_i18n::t("auth-provider-authenticator")),
        TwoFactorProvider::Email => Some(vk_i18n::t("auth-provider-email")),
        TwoFactorProvider::RecoveryCode => Some(vk_i18n::t("auth-provider-recovery-code")),
        TwoFactorProvider::WebAuthn => Some(key_label()),
        TwoFactorProvider::YubiKey => Some(vk_i18n::t("auth-provider-yubikey")),
        TwoFactorProvider::Duo => Some(vk_i18n::t("auth-provider-duo")),
        TwoFactorProvider::OrganizationDuo => Some(vk_i18n::t("auth-provider-duo-org")),
        TwoFactorProvider::Remember => None,
    }
}

fn provider_hint(provider: TwoFactorProvider) -> String {
    match provider {
        TwoFactorProvider::YubiKey => vk_i18n::t("auth-hint-yubikey"),
        TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo => vk_i18n::t("auth-hint-duo"),
        _ => String::new(),
    }
}

impl<S: VaultService> App<S> {
    fn active_account(&self) -> Option<AccountView> {
        self.vault
            .accounts()
            .into_iter()
            .find(|account| account.active)
    }

    pub(super) fn open_lock_window(&self) {
        if self.lock_window.borrow().is_none() {
            let window = match LockWindow::new() {
                Ok(window) => window,
                Err(error) => {
                    tracing::error!(%error, "cannot create the lock window");
                    return;
                }
            };
            self.apply_theme(&window);
            self.bind_lock(&window);
            *self.lock_window.borrow_mut() = Some(window);
        }
        self.refresh_lock_window();
        let window = self
            .lock_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            show(&window, "lock");
        }
    }

    pub(super) fn refresh_lock_window(&self) {
        let Some(window) = self
            .lock_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
        else {
            return;
        };
        let state = self.vault.state();
        let accounts = self.vault.accounts();
        if let SessionState::Locked { server, email } = &state {
            if window.get_server() != host(server) || window.get_email() != email {
                // They are about the account shown before.
                window.set_info_text(SharedString::new());
                window.set_error_text(SharedString::new());
            }
            window.set_server(host(server).into());
            window.set_email(email.as_str().into());
            window.set_initial(initial(email).into());
        }
        window.set_biometric_available(self.touch_id_enrolled());
        self.refresh_pin_mode();
        if let SessionState::Locked { email, .. } = &state {
            window.set_avatar_color(viewmodel::avatar_color(email));
        }
        window.set_accounts(ModelRc::new(VecModel::from(account_rows(
            &accounts, &state,
        ))));
    }

    fn bind_lock(&self, window: &LockWindow) {
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                // Closed without unlocking: what the unlock would have opened is not wanted
                // any more, so a later unlock (an SSH request's) does not bring it up.
                app.set_target(super::Target::None);
                app.close_lock_window();
                app.deny_ssh_waiting_for_unlock();
                app.deny_browser_waiting_for_unlock();
                CloseRequestResponse::HideWindow
            }
        ));
        window.on_unlock(handler!(self, |app, password| app
            .unlock(Zeroizing::new(password.to_string()))));
        window.on_unlock_pin(handler!(self, |app, pin| app
            .unlock_pin(Zeroizing::new(pin.to_string()))));
        window.on_unlock_biometric(handler!(self, |app| {
            app.unlock_touch_id();
        }));
        window.on_request_hint(handler!(self, |app| app.request_lock_hint()));
        window.on_logout_confirmed(handler!(self, |app| app.logout()));
        window.on_open_settings(handler!(self, |app| app.open_settings()));
        window.on_switch_account(handler!(self, |app, index| app.switch_account_at(index)));
        window.on_add_account(handler!(self, |app| app.add_account()));
    }

    pub(super) fn close_lock_window(&self) {
        self.forget_declined_touch_id();
        if let Some(window) = self.lock_window.borrow_mut().take() {
            hide(&window);
            retire(window);
            self.window_closed();
        }
    }

    fn set_lock_busy(&self, busy: bool) {
        if let Some(window) = self.lock_window.borrow().as_ref() {
            window.set_busy(busy);
        }
        if let Some(quick) = self.quick.borrow().as_ref() {
            quick.window.set_unlock_busy(busy);
        }
    }

    /// "Ask to unlock on start": the lock screen opens and Touch ID is offered once right away,
    /// unless the master password is required on app start. Success leaves the app in the tray.
    /// With "Unlock with Touch ID right away" the lock screen opens only if Touch ID fails.
    pub(super) fn ask_unlock_on_start(&self) {
        if matches!(self.vault.state(), SessionState::LoggedOut) {
            self.show_login_for_state();
            return;
        }
        // A right-away prompt already on screen keeps the target it was started for, and a New
        // Send form `vaultkeeper send` asked for still opens after this unlock.
        if !self.right_away_pending() && self.target.get() != super::Target::NewSend {
            self.set_target(super::Target::None);
        }
        if self.touch_id_right_away() {
            self.request_unlock(super::unlock::UnlockView::LockWindow);
            return;
        }
        self.open_lock_window();
        if self.touch_id_enrolled() {
            self.unlock_touch_id();
        }
    }

    /// Touch ID is offered when enrolled, except before the first unlock since the app started
    /// while "Require master password on app start" is on.
    pub(super) fn touch_id_enrolled(&self) -> bool {
        let password_first =
            self.first_unlock.get() && self.settings.borrow().require_master_password_on_start;
        !password_first
            && self.hooks.biometrics.is_available()
            && self
                .active_account()
                .is_some_and(|account| self.hooks.biometrics.is_enrolled(&account.id))
    }

    /// The active account has a PIN, unless "Require master password on app start" keeps the
    /// first unlock since the app started for the password, as it does for Touch ID.
    pub(super) fn pin_available(&self) -> bool {
        let password_first =
            self.first_unlock.get() && self.settings.borrow().require_master_password_on_start;
        !password_first
            && self
                .active_account()
                .is_some_and(|account| account.pin_unlock)
    }

    pub(super) fn refresh_pin_mode(&self) {
        self.apply_pin_mode(self.pin_available());
    }

    /// The field takes the PIN by default once it becomes available, and the password when not.
    fn apply_pin_mode(&self, available: bool) {
        if let Some(window) = self.lock_window.borrow().as_ref()
            && window.get_pin_available() != available
        {
            window.set_pin_available(available);
            window.set_pin_mode(available);
        }
        if let Some(quick) = self.quick.borrow().as_ref()
            && quick.window.get_pin_available() != available
        {
            quick.window.set_pin_available(available);
            quick.window.set_pin_mode(available);
        }
    }

    pub(super) fn unlock_pin(&self, pin: Zeroizing<String>) {
        if pin.is_empty() {
            return;
        }
        self.set_lock_busy(true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.unlock_with_pin(pin).await },
            handler!(self, |app, result| app.pin_unlocked(result)),
        );
    }

    fn pin_unlocked(&self, result: vk_vault::Result<()>) {
        self.set_lock_busy(false);
        let Err(error) = result else {
            self.on_vault_changed();
            return;
        };
        let attempts = self.failed_unlocks.get() + 1;
        self.failed_unlocks.set(attempts);
        let text = match &error {
            vk_vault::Error::InvalidPin { attempts_left } => {
                vk_i18n::msg("auth-wrong-pin").with("count", i64::from(*attempts_left))
            }
            other => viewmodel::error_text(other),
        };
        if matches!(error, vk_vault::Error::PinUnavailable) {
            self.apply_pin_mode(false);
        }
        self.show_unlock_error(text, attempts);
    }

    fn show_unlock_error(&self, message: Message, attempts: i32) {
        if let Some(window) = self.lock_window.borrow().as_ref() {
            self.show_text(
                window,
                LockWindow::get_error_text,
                LockWindow::set_error_text,
                message.clone(),
            );
            window.set_failed_attempts(attempts);
            window.set_password(SharedString::new());
        }
        if let Some(quick) = self.quick.borrow().as_ref() {
            self.show_text(
                &quick.window,
                QuickPanel::get_unlock_error,
                QuickPanel::set_unlock_error,
                message,
            );
            quick.window.set_password(SharedString::new());
        }
    }

    pub(super) fn unlock(&self, password: Zeroizing<String>) {
        if password.is_empty() {
            return;
        }
        self.set_lock_busy(true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.unlock_with_password(password).await },
            handler!(self, |app, result| app.unlocked(result)),
        );
    }

    fn unlocked(&self, result: vk_vault::Result<()>) {
        self.set_lock_busy(false);
        if let Err(error) = result {
            let attempts = self.failed_unlocks.get() + 1;
            self.failed_unlocks.set(attempts);
            let text = match error {
                vk_vault::Error::InvalidPassword => vk_i18n::msg("auth-wrong-password-attempt")
                    .with("attempts", i64::from(attempts)),
                other => viewmodel::error_text(&other),
            };
            self.show_unlock_error(text, attempts);
            return;
        }
        self.on_vault_changed();
    }

    /// Starts the Touch ID prompt; `false` when none was started. One prompt at a time: a
    /// request while one is on screen is left to that prompt.
    pub(super) fn unlock_touch_id(&self) -> bool {
        if self.touch_id_in_flight.get() {
            return false;
        }
        let Some(account) = self.active_account() else {
            return false;
        };
        self.touch_id_in_flight.set(true);
        self.set_lock_busy(true);
        let biometrics = Arc::clone(&self.hooks.biometrics);
        let parent = self.prompt_parent_window();
        self.exec.spawn_blocking(
            move || biometrics.unlock(&account.id, parent),
            handler!(self, |app, result| app.touch_id_unlocked(result)),
        );
        true
    }

    /// The window the Hello dialog belongs to: the Quick Panel while it is up, else the lock
    /// window.
    fn prompt_parent_window(&self) -> Option<u64> {
        let quick = self.quick.borrow();
        let lock = self.lock_window.borrow();
        let window = match (quick.as_ref(), lock.as_ref()) {
            (Some(quick), _) => quick.window.window(),
            (None, Some(lock)) => lock.window(),
            (None, None) => return None,
        };
        crate::os::ui_window::window_handle(window)
    }

    fn touch_id_unlocked(&self, result: crate::hooks::HookResult<()>) {
        self.touch_id_in_flight.set(false);
        self.set_lock_busy(false);
        if self.finish_right_away(&result) {
            return;
        }
        match result {
            Ok(()) => self.on_vault_changed(),
            Err(error) => self.show_touch_id_error(&error),
        }
    }

    pub(super) fn show_touch_id_error(&self, error: &crate::hooks::HookError) {
        let attempts = self.failed_unlocks.get();
        self.show_unlock_error(
            vk_i18n::msg("auth-biometric-failed")
                .with("biometric", vk_i18n::msg(crate::os::BIOMETRIC_LABEL))
                .with("error", error.message()),
            attempts,
        );
    }

    pub(super) fn logout(&self) {
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.logout().await },
            handler!(self, |app, result| {
                if let Err(error) = result {
                    app.toast(viewmodel::error_text(&error), true);
                }
                app.on_vault_changed();
            }),
        );
    }

    pub(super) fn switch_account_at(&self, index: i32) {
        let Some(account) = usize::try_from(index)
            .ok()
            .and_then(|index| self.vault.accounts().into_iter().nth(index))
        else {
            return;
        };
        self.switch_account(&account.id);
    }

    pub fn switch_account(&self, account_id: &str) {
        let already_active = self
            .active_account()
            .is_some_and(|account| account.id.as_ref() == account_id);
        if already_active {
            return;
        }
        if let Err(error) = self.vault.switch_account(account_id) {
            self.toast(viewmodel::error_text(&error), true);
            return;
        }
        self.on_vault_changed();
    }

    /// "Add account": the login screen opens prefilled with the current server, with Cancel.
    pub(super) fn add_account(&self) {
        self.leave_for_login(self.active_account());
        if let Some(login) = self.login.borrow_mut().as_mut() {
            login.adding = true;
        }
    }

    /// Opens the login screen over the active account, which is locked; Cancel returns to it.
    fn leave_for_login(&self, previous: Option<AccountView>) {
        self.vault.begin_add_account();
        *self.phase.borrow_mut() = super::Phase::of(&SessionState::LoggedOut);
        self.clear_account_ui();
        self.close_lock_window();
        let server = previous
            .as_ref()
            .map(|account| server_url::display(&account.server));
        self.open_login(server.as_deref(), previous.map(|account| account.id));
        self.update_tray(&SessionState::LoggedOut);
    }

    /// The master password changed and the server wants more than the new one (a two-step code)
    /// to let this device back in: the login continues from there.
    pub(super) fn log_in_with_new_password(&self, password: Zeroizing<String>) {
        let Some(account) = self.active_account() else {
            return;
        };
        let (server, email) = (account.server.clone(), account.email.to_string());
        self.leave_for_login(Some(account));
        let Some(window) = self.login_window() else {
            return;
        };
        window.set_email(email.as_str().into());
        self.show_text(
            &window,
            LoginWindow::get_info_text,
            LoginWindow::set_info_text,
            vk_i18n::msg("password-change-log-in"),
        );
        if let Some(login) = self.login.borrow_mut().as_mut() {
            login.pending = Some((server, email, password));
        }
        self.run_login(None, None);
    }

    /// Login for `LoggedOut`: prefilled from a logged-out active account, cancellable when
    /// another logged-in account exists.
    pub(super) fn show_login_for_state(&self) {
        if self.login.borrow().is_some() {
            return;
        }
        self.close_lock_window();
        let accounts = self.vault.accounts();
        let prefill = accounts
            .iter()
            .find(|account| account.active)
            .map(|account| server_url::display(&account.server));
        let previous = accounts
            .iter()
            .find(|account| account.logged_in && !account.active)
            .map(|account| Arc::clone(&account.id));
        let remembered = self
            .settings
            .borrow()
            .last_login
            .as_deref()
            .and_then(last_login::open);
        // The remembered email belongs to the remembered server only.
        let (server, email) = match (prefill, remembered) {
            (None, Some(last)) => (Some(last.server), Some(last.email)),
            (Some(server), Some(last)) if last.server == server => (Some(server), Some(last.email)),
            (server, _) => (server, None),
        };
        self.open_login(server.as_deref(), previous);
        if let (Some(email), Some(window)) = (email, self.login_window()) {
            window.set_email(email.into());
        }
    }

    fn open_login(&self, server: Option<&str>, previous: Option<Arc<str>>) {
        self.close_login();
        let window = match LoginWindow::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the login window");
                return;
            }
        };
        self.apply_theme(&window);
        let mut servers: Vec<String> = self
            .vault
            .accounts()
            .iter()
            .map(|account| server_url::display(&account.server))
            .collect();
        servers.sort();
        servers.dedup();
        let suggestions: Vec<SharedString> = servers.into_iter().map(SharedString::from).collect();
        window.set_server_suggestions(ModelRc::new(VecModel::from(suggestions)));
        let prefilled = server.and_then(|server| {
            window.set_server(server.into());
            self.validate_server(&window, server)
        });
        window.set_can_cancel(previous.is_some());
        self.bind_login(&window);
        show(&window, "login");
        *self.login.borrow_mut() = Some(LoginState {
            window,
            probe_timer: Timer::default(),
            pending: None,
            providers: Vec::new(),
            duo: Vec::new(),
            open_duo_on_next_round: false,
            key: KeyLogin::default(),
            device: false,
            device_poll: Timer::default(),
            device_in_flight: false,
            previous,
            adding: false,
        });
        if let Some(url) = prefilled {
            self.probe_server(url);
        }
    }

    fn server_edited(&self, text: &str) {
        let Some(window) = self.login_window() else {
            return;
        };
        let url = self.validate_server(&window, text);
        window.set_server_probe(SharedString::new());
        let guard = self.login.borrow();
        let Some(login) = guard.as_ref() else {
            return;
        };
        login.probe_timer.stop();
        if let Some(url) = url {
            login.probe_timer.start(
                slint::TimerMode::SingleShot,
                PROBE_DEBOUNCE,
                handler!(self, |app| app.probe_server(url.clone())),
            );
        }
    }

    fn probe_server(&self, url: Url) {
        let vault = Arc::clone(&self.vault);
        let probed = url.clone();
        self.exec.spawn(
            async move { vault.probe_server(&probed).await },
            handler!(self, |app, result| app.server_probed(&url, &result)),
        );
    }

    /// Ignores the answer when the field moved on to another URL meanwhile.
    fn server_probed(&self, url: &Url, result: &vk_vault::Result<vk_vault::model::ServerProbe>) {
        let Some(window) = self.login_window() else {
            return;
        };
        let current = server_url::normalize(&window.get_server())
            .ok()
            .map(|server| server.url);
        if current.as_ref() != Some(url) {
            return;
        }
        let (text, ok) = viewmodel::probe_text(result);
        self.show_text(
            &window,
            LoginWindow::get_server_probe,
            LoginWindow::set_server_probe,
            text,
        );
        window.set_server_probe_ok(ok);
    }

    pub(super) fn close_login(&self) {
        let taken = self.login.borrow_mut().take();
        if let Some(mut login) = taken {
            login.device_poll.stop();
            if login.device {
                self.vault.cancel_device_login();
            }
            login.key.cancel();
            hide(&login.window);
            retire(login);
            self.window_closed();
        }
    }

    fn bind_login(&self, window: &LoginWindow) {
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                app.close_login();
                CloseRequestResponse::HideWindow
            }
        ));
        window.on_server_edited(handler!(self, |app, text| app.server_edited(&text)));
        window.on_submit_credentials(handler!(self, |app| app.submit_credentials()));
        window.on_submit_two_factor(handler!(self, |app| app.submit_second_step(true)));
        window.on_submit_new_device(handler!(self, |app| app.submit_second_step(false)));
        window.on_send_email_code(handler!(self, |app| app.send_email_code()));
        window.on_provider_selected(handler!(self, |app, _index| app.update_provider_hint()));
        window.on_use_key(handler!(self, |app| app.retry_key(false)));
        window.on_use_bluetooth_key(handler!(self, |app| app.retry_key(true)));
        window.on_open_duo(handler!(self, |app| app.open_duo()));
        window.on_submit_key_pin(handler!(self, |app| app.submit_key_pin()));
        window.on_login_with_device(handler!(self, |app| app.start_device_login()));
        window.on_request_hint(handler!(self, |app| app.request_login_hint()));
        window.on_back(handler!(self, |app| {
            app.cancel_key();
            app.cancel_device_login();
            if let Some(login) = app.login.borrow_mut().as_mut() {
                login.pending = None;
                login.open_duo_on_next_round = false;
                login.key.bluetooth_on_next_challenge = false;
                login.window.set_step(0);
                login.window.set_error_text(SharedString::new());
            }
        }));
        window.on_cancel(handler!(self, |app| app.cancel_login()));
    }

    fn submit_credentials(&self) {
        let Some(window) = self.login_window() else {
            return;
        };
        let server = match server_url::normalize(&window.get_server()) {
            Ok(server) => server.url,
            Err(error) => {
                self.show_text(
                    &window,
                    LoginWindow::get_server_error,
                    LoginWindow::set_server_error,
                    error.message(),
                );
                return;
            }
        };
        let email = window.get_email().trim().to_owned();
        let password = Zeroizing::new(window.get_password().to_string());
        if email.is_empty() || password.is_empty() {
            self.show_text(
                &window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-enter-credentials"),
            );
            return;
        }
        window.set_password(SharedString::new());
        window.set_info_text(SharedString::new());
        self.remember_last_login(&server, &email);
        if let Some(login) = self.login.borrow_mut().as_mut() {
            login.pending = Some((server, email, password));
        }
        self.run_login(None, None);
    }

    fn submit_second_step(&self, two_factor: bool) {
        let Some(window) = self.login_window() else {
            return;
        };
        let code = window.get_code().trim().to_owned();
        if code.is_empty() {
            self.show_text(
                &window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-enter-code"),
            );
            return;
        }
        if two_factor {
            let provider = self.login.borrow().as_ref().and_then(|login| {
                usize::try_from(window.get_provider_index())
                    .ok()
                    .and_then(|index| login.providers.get(index).copied())
            });
            let Some(provider) = provider else {
                return;
            };
            let code = if duo::is_duo(provider) {
                let Some(token) = duo::answer_token(&code) else {
                    self.show_text(
                        &window,
                        LoginWindow::get_error_text,
                        LoginWindow::set_error_text,
                        vk_i18n::msg("auth-paste-duo-url"),
                    );
                    return;
                };
                token
            } else {
                code
            };
            let answer = TwoFactorAnswer {
                provider,
                code,
                remember: window.get_remember(),
            };
            self.run_login(Some(answer), None);
        } else {
            self.run_login(None, Some(code));
        }
    }

    /// The server and email the form was last sent with, prefilled next time.
    pub(super) fn remember_last_login(&self, server: &Url, email: &str) {
        let typed = LastLogin {
            server: server_url::display(server),
            email: email.to_owned(),
        };
        if let Some(sealed) = last_login::seal(&typed) {
            self.update_settings(|settings| settings.last_login = Some(sealed));
        }
    }

    pub(super) fn run_login(
        &self,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) {
        if self
            .login
            .borrow()
            .as_ref()
            .is_some_and(|login| login.device)
        {
            if let Some(window) = self.login_window() {
                window.set_busy(true);
                window.set_error_text(SharedString::new());
            }
            self.spawn_device_login(two_factor, new_device_otp);
            return;
        }
        let request = self.login.borrow().as_ref().and_then(|login| {
            login
                .pending
                .as_ref()
                .map(|(server, email, password)| LoginRequest {
                    server: server.clone(),
                    email: email.clone(),
                    password: password.clone(),
                })
        });
        let Some(request) = request else {
            return;
        };
        if let Some(window) = self.login_window() {
            window.set_busy(true);
            window.set_error_text(SharedString::new());
            window.set_server_error(SharedString::new());
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.login(request, two_factor, new_device_otp).await },
            handler!(self, |app, result| app.login_result(result)),
        );
    }

    pub(super) fn login_result(&self, result: vk_vault::Result<LoginStep>) {
        let Some(window) = self.login_window() else {
            return;
        };
        window.set_busy(false);
        if !matches!(result, Ok(LoginStep::DeviceApprovalPending)) {
            self.stop_device_poll();
        }
        match result {
            Ok(LoginStep::DeviceApprovalPending) => {
                window.set_error_text(SharedString::new());
                window.set_server_error(SharedString::new());
            }
            Ok(LoginStep::Done) => {
                if let Some(login) = self.login.borrow_mut().as_mut() {
                    login.pending = None;
                    login.device = false;
                }
                self.set_target(super::Target::Manager);
                self.on_vault_changed();
            }
            Ok(LoginStep::TwoFactorRequired {
                providers,
                webauthn,
                duo,
            }) => self.show_two_factor(&window, providers, webauthn, duo),
            Ok(LoginStep::NewDeviceOtpRequired) => {
                window.set_code(SharedString::new());
                window.set_step(2);
            }
            Err(error) => {
                self.show_login_error(&window, &error);
                // What was asked of the failed round must not happen on a later one.
                if let Some(login) = self.login.borrow_mut().as_mut() {
                    login.open_duo_on_next_round = false;
                    login.key.bluetooth_on_next_challenge = false;
                }
                let polling = window.get_step() == super::device_login::DEVICE_STEP;
                let fatal = !matches!(error, vk_vault::Error::Api(_)) || window.get_step() == 0;
                if fatal {
                    self.cancel_device_login();
                    window.set_step(0);
                    if let Some(login) = self.login.borrow_mut().as_mut() {
                        login.pending = None;
                    }
                } else if polling {
                    // A passing network failure: keep asking.
                    self.resume_device_poll();
                }
            }
        }
    }

    /// The security key goes first when offered, as in the Bitwarden clients. A later round of
    /// the same login (a key retry, "Open Duo") keeps the provider the user is on.
    fn show_two_factor(
        &self,
        window: &LoginWindow,
        providers: Vec<TwoFactorProvider>,
        webauthn: Option<String>,
        duo: Vec<DuoPrompt>,
    ) {
        let first_round = matches!(window.get_step(), 0 | super::device_login::DEVICE_STEP);
        let key_usable = KeyLogin::accepts(webauthn.as_deref());
        let mut supported: Vec<TwoFactorProvider> = providers
            .into_iter()
            .filter(|provider| provider_label(*provider).is_some())
            .filter(|provider| *provider != TwoFactorProvider::WebAuthn || key_usable)
            .filter(|provider| {
                !duo::is_duo(*provider) || duo::prompt_url(&duo, *provider).is_some()
            })
            .collect();
        supported.sort_by_key(|provider| *provider != TwoFactorProvider::WebAuthn);
        if supported.is_empty() {
            self.show_text(
                window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-unsupported-2fa"),
            );
            window.set_step(0);
            return;
        }
        let kept = if first_round {
            None
        } else {
            self.login.borrow().as_ref().and_then(|login| {
                let index = usize::try_from(window.get_provider_index()).ok()?;
                let previous = login.providers.get(index)?;
                supported.iter().position(|provider| provider == previous)
            })
        };
        window.set_providers(provider_labels(&supported));
        window.set_provider_index(
            kept.and_then(|index| i32::try_from(index).ok())
                .unwrap_or(0),
        );
        window.set_code(SharedString::new());
        window.set_step(1);
        if let Some(login) = self.login.borrow_mut().as_mut() {
            login.providers = supported;
            login.duo = duo;
        }
        self.update_provider_hint();
        self.key_challenge_received(webauthn, first_round);
        self.duo_round_received();
    }

    /// Inline validation while typing; returns the normalized URL when valid.
    fn validate_server(&self, window: &LoginWindow, text: &str) -> Option<Url> {
        window.set_server_error(SharedString::new());
        window.set_server_warning(SharedString::new());
        match server_url::normalize(text) {
            Ok(server) => {
                if let Some(warning) = server.warning_text() {
                    self.show_text(
                        window,
                        LoginWindow::get_server_warning,
                        LoginWindow::set_server_warning,
                        warning,
                    );
                }
                Some(server.url)
            }
            Err(server_url::ServerUrlError::Empty) => None,
            Err(error) => {
                self.show_text(
                    window,
                    LoginWindow::get_server_error,
                    LoginWindow::set_server_error,
                    error.message(),
                );
                None
            }
        }
    }

    pub(super) fn relocalize_login(&self) {
        let guard = self.login.borrow();
        let Some(login) = guard.as_ref() else {
            return;
        };
        let index = login.window.get_provider_index();
        login
            .window
            .set_providers(provider_labels(&login.providers));
        login.window.set_provider_index(index);
        let selected = usize::try_from(index)
            .ok()
            .and_then(|index| login.providers.get(index).copied());
        login
            .window
            .set_provider_hint(selected.map_or_else(String::new, provider_hint).into());
    }

    fn update_provider_hint(&self) {
        let guard = self.login.borrow();
        let Some(login) = guard.as_ref() else {
            return;
        };
        let selected = usize::try_from(login.window.get_provider_index())
            .ok()
            .and_then(|index| login.providers.get(index).copied());
        login
            .window
            .set_email_provider_selected(selected == Some(TwoFactorProvider::Email));
        login
            .window
            .set_duo_selected(selected.is_some_and(duo::is_duo));
        login
            .window
            .set_provider_hint(selected.map_or_else(String::new, provider_hint).into());
        drop(guard);
        self.key_provider_changed();
    }

    fn send_email_code(&self) {
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.send_email_code().await },
            handler!(self, |app, result| {
                if let (Err(error), Some(window)) = (result, app.login_window()) {
                    app.show_text(
                        &window,
                        LoginWindow::get_error_text,
                        LoginWindow::set_error_text,
                        viewmodel::error_text(&error),
                    );
                }
            }),
        );
    }

    fn cancel_login(&self) {
        let previous = self
            .login
            .borrow()
            .as_ref()
            .and_then(|login| login.previous.clone());
        let Some(previous) = previous else {
            return;
        };
        self.close_login();
        if let Err(error) = self.vault.switch_account(&previous) {
            tracing::warn!(%error, "cannot return to the previous account");
        }
        self.set_target(super::Target::Manager);
        self.on_vault_changed();
    }
}

impl<S: VaultService> App<S> {
    pub(super) fn show_login_error(&self, window: &LoginWindow, error: &vk_vault::Error) {
        match viewmodel::login_error(error) {
            LoginError::Server(message) => self.show_text(
                window,
                LoginWindow::get_server_error,
                LoginWindow::set_server_error,
                message,
            ),
            LoginError::General(message) => self.show_text(
                window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                message,
            ),
        }
    }
}

fn provider_labels(providers: &[TwoFactorProvider]) -> ModelRc<SharedString> {
    let labels: Vec<SharedString> = providers
        .iter()
        .filter_map(|provider| provider_label(*provider))
        .map(SharedString::from)
        .collect();
    ModelRc::new(VecModel::from(labels))
}
