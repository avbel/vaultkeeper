//! Settings window: each control writes the setting, persists it and applies its side effect.

use std::sync::Arc;

use slint::{CloseRequestResponse, ComponentHandle, ModelRc, SharedString, VecModel};
use vk_vault::{VaultService, model::AccountEncryption};

use super::{App, handler, hide, retire, show};
use crate::{
    os::shell_path,
    settings::{
        CLIPBOARD_OPTIONS, LOCK_OPTIONS, LockTimeout, Settings, SshApproval, TextScale,
        ThemeChoice, TrayIconChoice, option_at, option_index,
    },
    ui::SettingsWindow,
    viewmodel::{self, host},
};

/// The tray icon is a menu bar icon on macOS and a tray icon on Windows and Linux.
#[must_use]
pub fn tray_icon_label() -> String {
    vk_i18n::t(if cfg!(not(target_os = "macos")) {
        "settings-tray-icon-label"
    } else {
        "settings-menu-bar-icon-label"
    })
}

fn cli_path_setup() -> String {
    shell_path::exe_dir().map_or_else(String::new, |directory| shell_path::export_line(&directory))
}

fn cli_path_hint_for(startup_file: Option<&str>) -> String {
    startup_file.map_or_else(
        || vk_i18n::t("settings-cli-path-hint"),
        |startup_file| vk_i18n::t1("settings-cli-path-hint-configured", "file", startup_file),
    )
}

/// `path` with the home directory shown as `~`.
fn tilde_path(path: &std::path::Path, home: Option<&std::ffi::OsStr>) -> String {
    home.filter(|home| !home.is_empty())
        .and_then(|home| path.strip_prefix(home).ok())
        .map_or_else(
            || path.display().to_string(),
            |relative| format!("~/{}", relative.display()),
        )
}

/// Where a wrong translation is reported.
const ISSUES_URL: &str = "https://github.com/avbel/vaultkeeper/issues";

/// "System", then every shipped language under its own name.
fn fill_languages(window: &SettingsWindow, chosen: Option<&str>) {
    let mut names = vec![SharedString::from(vk_i18n::t(
        "settings-appearance-language-system",
    ))];
    names.extend(vk_i18n::choices().map(|locale| SharedString::from(locale.name)));
    window.set_language_options(ModelRc::new(VecModel::from(names)));
    let index = chosen
        .and_then(|code| vk_i18n::choices().position(|locale| locale.code == code))
        .and_then(|index| i32::try_from(index + 1).ok())
        .unwrap_or(0);
    window.set_language_index(index);
    window.set_language_unverified(!vk_i18n::active_verified());
}

impl<S: VaultService> App<S> {
    fn cli_path_hint(&self) -> String {
        let home = std::env::var_os("HOME");
        let startup_file = self
            .hooks
            .shell_path
            .configured_in()
            .map(|path| tilde_path(&path, home.as_deref()));
        cli_path_hint_for(startup_file.as_deref())
    }

    pub fn open_settings(&self) {
        let existing = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = existing {
            self.fill_biometric(&window);
            self.recheck_security();
            show(&window, "settings");
            return;
        }
        let window = match SettingsWindow::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the settings window");
                return;
            }
        };
        self.apply_theme(&window);
        self.fill_settings(&window);
        self.bind_settings(&window);
        show(&window, "settings");
        *self.settings_window.borrow_mut() = Some(window);
        self.recheck_security();
    }

    pub(super) fn close_settings(&self) {
        let window = self.settings_window.borrow_mut().take();
        if let Some(window) = window {
            self.end_recording(&window);
            hide(&window);
            retire(window);
            self.window_closed();
        }
    }

    /// Names the server software on the General tab once the server answers, and whether it
    /// takes the V2 upgrade.
    fn probe_settings_server(&self, window: &SettingsWindow, server: url::Url) {
        window.set_server_software(vk_i18n::t("settings-checking").into());
        window.set_server_takes_upgrade(false);
        let shown = window.get_server();
        let vault = Arc::clone(&self.vault);
        let window = window.as_weak();
        self.exec.spawn(
            async move { vault.probe_server(&server).await },
            move |result| {
                // A check started for the account shown before a switch answers too late.
                let Some(window) = window.upgrade().filter(|w| w.get_server() == shown) else {
                    return;
                };
                window.set_server_software(
                    viewmodel::server_software_text(&result).to_string().into(),
                );
                window.set_server_takes_upgrade(
                    result.is_ok_and(|probe| probe.supports_v2_upgrade()),
                );
            },
        );
    }

    pub(super) fn fill_settings(&self, window: &SettingsWindow) {
        let settings = self.settings.borrow().clone();
        let account = self
            .vault
            .accounts()
            .into_iter()
            .find(|account| account.active);
        window.set_server(
            account
                .as_ref()
                .map_or_else(String::new, |account| host(&account.server))
                .into(),
        );
        let encryption = account.as_ref().and_then(|a| a.encryption);
        window.set_encryption(viewmodel::account_encryption_text(encryption).into());
        let unlocked = matches!(
            self.vault.state(),
            vk_vault::model::SessionState::Unlocked { .. }
        );
        window.set_upgrade_eligible(unlocked && encryption == Some(AccountEncryption::V1));
        window.set_app_version(env!("CARGO_PKG_VERSION").into());
        if let Some(account) = &account {
            self.probe_settings_server(window, account.server.clone());
        }
        fill_languages(window, settings.language.as_deref());
        window.set_theme_index(settings.theme.index());
        window.set_tray_icon_index(settings.tray_icon.index());
        window.set_tray_icon_label(tray_icon_label().into());
        window.set_capture_exclusion_available(cfg!(windows));
        window.set_hide_from_capture(settings.hide_from_capture);
        window.set_scale_index(settings.text_scale.index());
        let lock_labels: Vec<SharedString> = LOCK_OPTIONS
            .iter()
            .map(|option| option.label().into())
            .collect();
        window.set_lock_options(ModelRc::new(VecModel::from(lock_labels)));
        window.set_lock_index(option_index(&LOCK_OPTIONS, &settings.lock_timeout));
        window.set_lock_timer(settings.lock_timeout != LockTimeout::Never);
        window.set_logout_on_timeout(settings.logout_on_timeout);
        window.set_lock_on_sleep(settings.lock_on_sleep);
        window.set_check_exposed_passwords(settings.check_exposed_passwords);
        window.set_check_site_breaches(settings.check_site_breaches);
        let clip_labels: Vec<SharedString> = CLIPBOARD_OPTIONS
            .iter()
            .map(|option| option.label().into())
            .collect();
        window.set_clipboard_options(ModelRc::new(VecModel::from(clip_labels)));
        window.set_clipboard_index(option_index(&CLIPBOARD_OPTIONS, &settings.clipboard_clear));
        window.set_start_at_login(self.reconcile_start_at_login(settings.start_at_login));
        window.set_auto_update(settings.auto_update);
        window.set_updates_managed_note(updates_managed_note().into());
        if cfg!(target_os = "linux") {
            window.set_auto_update_description(vk_i18n::t("settings-auto-update-linux").into());
        }
        window.set_ask_unlock_on_start(settings.ask_unlock_on_start);
        window.set_require_master_password(settings.require_master_password_on_start);
        self.fill_biometric(window);
        window.set_unlocked(matches!(
            self.vault.state(),
            vk_vault::model::SessionState::Unlocked { .. }
        ));
        window.set_ssh_agent(settings.ssh_agent);
        window.set_ssh_notice(
            self.ssh_notice
                .borrow()
                .as_ref()
                .map_or_default(ToString::to_string)
                .into(),
        );
        window.set_cli_access(settings.cli_access);
        window.set_cli_sends(settings.cli_sends);
        window.set_cli_path_setup(cli_path_setup().into());
        window.set_cli_path_hint(self.cli_path_hint().into());
        let socket = self.hooks.ssh_agent.socket_path();
        window.set_ssh_hint(ssh_hint().into());
        window.set_ssh_config(ssh_config_lines(&socket).into());
        window.set_ssh_socket(socket.into());
        self.show_remembered_keys(window);
        window.set_ssh_approval_index(i32::from(
            settings.ssh_approval == SshApproval::AllowRemember,
        ));
        window.set_ssh_biometric(settings.ssh_touch_id);
        window.set_biometric_right_away(settings.touch_id_right_away);
        window.set_show_site_icons(settings.show_site_icons);
        window.set_show_shortcuts(settings.show_shortcuts);
        super::settings_hotkeys::show_hotkeys(
            window,
            &settings,
            self.hotkey_issues.get(),
            &self.hotkey_bindings.borrow(),
        );
        self.fill_browser_settings(window, &settings);
        self.fill_backup_settings(window, &settings);
        self.fill_security(window);
    }

    /// Availability can change between openings (Hello is off over RDP and on a locked session),
    /// so it is read again each time the window is shown.
    fn fill_biometric(&self, window: &SettingsWindow) {
        let biometrics = &self.hooks.biometrics;
        let account = self
            .vault
            .accounts()
            .into_iter()
            .find(|account| account.active);
        window.set_hide_missing_biometric(cfg!(not(target_os = "macos")));
        window.set_no_biometric_platform(cfg!(target_os = "linux"));
        window.set_biometric_available(biometrics.is_available());
        window.set_biometric_enrolled(
            account
                .as_ref()
                .is_some_and(|account| biometrics.is_enrolled(&account.id)),
        );
        window.set_pin_enabled(account.is_some_and(|account| account.pin_unlock));
    }

    fn bind_ssh_settings(&self, window: &SettingsWindow) {
        window.on_ssh_agent_toggled(handler!(self, |app, enabled| {
            app.ssh_notice.take();
            if let Some(window) = app.settings_window() {
                window.set_ssh_notice(SharedString::new());
            }
            app.update_settings(|settings| settings.ssh_agent = enabled);
            app.report(app.hooks.ssh_agent.set_enabled(enabled));
            app.refresh_status();
        }));
        window.on_copy_ssh_config(handler!(self, false, |app| {
            let lines =
                zeroize::Zeroizing::new(ssh_config_lines(&app.hooks.ssh_agent.socket_path()));
            app.copy_text(vk_i18n::msg("settings-copy-ssh-config"), &lines)
        }));
        window.on_copy_socket(handler!(self, false, |app| {
            let path = zeroize::Zeroizing::new(app.hooks.ssh_agent.socket_path());
            app.copy_text(vk_i18n::msg("settings-copy-socket-path"), &path)
        }));
        window.on_ssh_approval_selected(handler!(self, |app, index| {
            let approval = if index == 1 {
                SshApproval::AllowRemember
            } else {
                SshApproval::Always
            };
            app.update_settings(|settings| settings.ssh_approval = approval);
        }));
        window.on_forget_ssh_key(handler!(self, |app, cipher_id| {
            app.hooks
                .ssh_agent
                .forget_approvals(Some(cipher_id.as_str()));
        }));
        window.on_forget_all_ssh_keys(handler!(self, |app| {
            app.hooks.ssh_agent.forget_approvals(None);
        }));
        window.on_ssh_biometric_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.ssh_touch_id = enabled);
            app.refresh_edit_settings();
        }));
    }

    fn bind_settings(&self, window: &SettingsWindow) {
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                app.close_settings();
                CloseRequestResponse::HideWindow
            }
        ));
        window.on_language_selected(handler!(self, |app, index| app.choose_language(index)));
        window.on_open_link(handler!(self, |app, url| {
            app.report(app.hooks.opener.open(&url));
        }));
        window.on_report_translation(handler!(self, |app| {
            app.report(app.hooks.opener.open(ISSUES_URL));
        }));
        window.on_theme_selected(handler!(self, |app, index| {
            if let Some(theme) = ThemeChoice::from_index(index) {
                app.set_theme(theme);
            }
        }));
        window.on_tray_icon_selected(handler!(self, |app, index| {
            if let Some(choice) = TrayIconChoice::from_index(index) {
                app.update_settings(|settings| settings.tray_icon = choice);
                app.refresh_tray_icon();
            }
        }));
        window.on_scale_selected(handler!(self, |app, index| {
            if let Some(scale) = TextScale::from_index(index) {
                app.update_settings(|settings| settings.text_scale = scale);
                app.apply_theme_everywhere();
                // Icons are decoded at the row size, which follows the text size.
                app.forget_site_icons();
                app.schedule_site_icons();
            }
        }));
        self.bind_lock_settings(window);
        window.on_hide_from_capture_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.hide_from_capture = enabled);
            crate::os::ui_window::set_capture_exclusion(enabled);
        }));
        window.on_check_exposed_passwords_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.check_exposed_passwords = enabled);
            app.report_setting_changed(enabled);
        }));
        window.on_check_site_breaches_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.check_site_breaches = enabled);
            app.report_setting_changed(enabled);
        }));
        window.on_clipboard_selected(handler!(self, |app, index| {
            if let Some(clear) = option_at(&CLIPBOARD_OPTIONS, index) {
                app.update_settings(|settings| settings.clipboard_clear = clear);
            }
        }));
        window.on_start_at_login_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.start_at_login = enabled);
            app.report(app.hooks.autostart.set_enabled(enabled));
        }));
        window.on_auto_update_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.auto_update = enabled);
        }));
        window.on_ask_unlock_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.ask_unlock_on_start = enabled);
        }));
        window.on_require_master_password_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.require_master_password_on_start = enabled);
        }));
        window.on_biometric_enroll(handler!(self, |app| app.enroll_touch_id()));
        window.on_biometric_remove(handler!(self, |app| app.remove_touch_id()));
        window.on_pin_set(handler!(self, |app, pin, repeat| app.set_pin(&pin, &repeat)));
        window.on_pin_remove(handler!(self, |app| app.remove_pin()));
        window.on_upgrade_encryption(handler!(self, |app, password| {
            app.upgrade_encryption(&password);
        }));
        self.bind_ssh_settings(window);
        self.bind_cli_settings(window);
        window.on_biometric_right_away_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.touch_id_right_away = enabled);
        }));
        window.on_site_icons_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.show_site_icons = enabled);
            app.apply_theme_everywhere();
            app.site_icons_changed();
        }));
        window.on_shortcuts_toggled(handler!(self, |app, shown| {
            app.update_settings(|settings| settings.show_shortcuts = shown);
            app.apply_theme_everywhere();
        }));
        self.bind_hotkeys(window);
        self.bind_browser_settings(window);
        self.bind_backup_settings(window);
        self.bind_master_password(window);
        self.bind_security(window);
    }

    fn bind_lock_settings(&self, window: &SettingsWindow) {
        window.on_lock_selected(handler!(self, |app, index| {
            if let Some(timeout) = option_at(&LOCK_OPTIONS, index) {
                app.update_settings(|settings| settings.lock_timeout = timeout);
                if let Some(window) = app.settings_window() {
                    window.set_lock_timer(timeout != LockTimeout::Never);
                }
            }
        }));
        window.on_logout_on_timeout_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.logout_on_timeout = enabled);
        }));
        window.on_lock_on_sleep_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.lock_on_sleep = enabled);
        }));
    }

    fn bind_cli_settings(&self, window: &SettingsWindow) {
        window.on_cli_access_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.cli_access = enabled);
            if enabled {
                app.hooks.shell_path.add_cli();
                if let Some(window) = app.settings_window.borrow().as_ref() {
                    window.set_cli_path_hint(app.cli_path_hint().into());
                }
            }
        }));
        window.on_cli_sends_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.cli_sends = enabled);
        }));
        window.on_copy_cli_path_setup(handler!(self, false, |app| {
            let command = zeroize::Zeroizing::new(cli_path_setup());
            app.copy_text(vk_i18n::msg("settings-copy-cli-command"), &command)
        }));
    }

    /// `index` in the language list of [`fill_languages`].
    fn choose_language(&self, index: i32) {
        let language = usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_sub(1))
            .and_then(|index| vk_i18n::choices().nth(index))
            .map(|locale| locale.code.to_owned());
        self.update_settings(|settings| settings.language.clone_from(&language));
        if vk_i18n::set_language(language.as_deref()) {
            self.relocalize();
        }
    }

    /// Re-reads the store after the daemon changed it and applies what is visible.
    pub(super) fn reload_settings(&self) {
        let fresh = self.hooks.settings.load();
        let relabel = vk_i18n::set_language(fresh.language.as_deref());
        *self.settings.borrow_mut() = fresh;
        if relabel {
            self.relocalize();
        }
        self.refresh_edit_settings();
        self.apply_theme_everywhere();
        self.site_icons_changed();
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            self.fill_settings(&window);
        }
    }

    /// The desktop's own startup settings can switch the entry off (`Hidden=true`); the stored
    /// flag follows, and the entry the user turned off is left as it is.
    fn reconcile_start_at_login(&self, stored: bool) -> bool {
        match self.hooks.autostart.is_enabled() {
            Some(actual) if actual != stored => {
                self.update_settings(|settings| settings.start_at_login = actual);
                actual
            }
            _ => stored,
        }
    }

    /// Applies `change` to what is stored now, not to this process's copy: the daemon and
    /// `vaultkeeper security accept` write the same file, and their fields must survive.
    pub(super) fn update_settings(&self, change: impl FnOnce(&mut Settings)) {
        match self.hooks.settings.try_load() {
            Ok(mut stored) => {
                change(&mut stored);
                let saved = self.hooks.settings.save(&stored);
                *self.settings.borrow_mut() = stored;
                self.report(saved);
            }
            Err(error) => {
                // Writing our copy would drop whatever the unreadable file holds.
                tracing::warn!(%error, "settings not saved: the stored file cannot be read");
                change(&mut self.settings.borrow_mut());
                self.report(Err(error));
            }
        }
    }

    pub(super) fn report(&self, result: crate::hooks::HookResult<()>) {
        if let Some(window) = self.settings_window.borrow().as_ref() {
            self.show_text(
                window,
                SettingsWindow::get_error_text,
                SettingsWindow::set_error_text,
                result
                    .err()
                    .map_or_else(|| "".into(), |error| error.message()),
            );
        }
    }

    fn enroll_touch_id(&self) {
        let account = self
            .vault
            .accounts()
            .into_iter()
            .find(|account| account.active);
        let unlocked = matches!(
            self.vault.state(),
            vk_vault::model::SessionState::Unlocked { .. }
        );
        let (Some(account), true) = (account, unlocked) else {
            self.report(Err(crate::hooks::HookError::Failed(
                vk_i18n::msg("settings-biometric-unlock-to-enroll")
                    .with("biometric", vk_i18n::msg(crate::os::BIOMETRIC_LABEL)),
            )));
            return;
        };
        let biometrics = Arc::clone(&self.hooks.biometrics);
        let parent = self
            .settings_window
            .borrow()
            .as_ref()
            .and_then(|window| crate::os::ui_window::window_handle(window.window()));
        self.exec.spawn_blocking(
            move || biometrics.enroll(&account.id, parent),
            handler!(self, |app, result| app.touch_id_changed(result)),
        );
    }

    fn remove_touch_id(&self) {
        let Some(account) = self
            .vault
            .accounts()
            .into_iter()
            .find(|account| account.active)
        else {
            return;
        };
        let result = self.hooks.biometrics.unenroll(&account.id);
        self.touch_id_changed(result);
    }

    fn set_pin(&self, pin: &str, repeat: &str) {
        let Some(window) = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
        else {
            return;
        };
        let problem = match pin.chars().count() {
            _ if pin != repeat => Some("settings-pin-mismatch"),
            0..4 => Some("settings-pin-too-short"),
            65.. => Some("settings-pin-too-long"),
            _ => None,
        };
        if let Some(problem) = problem {
            self.show_text(
                &window,
                SettingsWindow::get_pin_error,
                SettingsWindow::set_pin_error,
                vk_i18n::msg(problem),
            );
            return;
        }
        window.set_pin_error(SharedString::new());
        window.set_pin_busy(true);
        let pin = zeroize::Zeroizing::new(pin.to_owned());
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.set_pin(pin).await },
            handler!(self, |app, result| app.pin_changed(&result, true)),
        );
    }

    fn remove_pin(&self) {
        if let Some(window) = self.settings_window.borrow().as_ref() {
            window.set_pin_busy(true);
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.remove_pin().await },
            handler!(self, |app, result| app.pin_changed(&result, false)),
        );
    }

    fn upgrade_encryption(&self, password: &str) {
        let Some(window) = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
        else {
            return;
        };
        if password.is_empty() {
            self.show_text(
                &window,
                SettingsWindow::get_upgrade_error,
                SettingsWindow::set_upgrade_error,
                vk_i18n::msg("error-invalid-password"),
            );
            return;
        }
        window.set_upgrade_error(SharedString::new());
        window.set_upgrade_busy(true);
        let password = zeroize::Zeroizing::new(password.to_owned());
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.upgrade_encryption(password).await },
            handler!(self, |app, result| app.encryption_upgraded(&result)),
        );
    }

    fn encryption_upgraded(&self, result: &vk_vault::Result<()>) {
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = &window {
            window.set_upgrade_busy(false);
            match result {
                Ok(()) => {
                    window.set_upgrade_editing(false);
                    window.set_upgrade_password(SharedString::new());
                    window.set_relogin_notice(true);
                    self.fill_settings(window);
                }
                Err(error) => {
                    self.show_text(
                        window,
                        SettingsWindow::get_upgrade_error,
                        SettingsWindow::set_upgrade_error,
                        crate::viewmodel::error_text(error),
                    );
                }
            }
        }
        if result.is_ok() {
            // With Settings closed meanwhile, the toast is the only place for the warning.
            let message = if window.is_some() {
                vk_i18n::msg("settings-general-upgraded")
            } else {
                vk_i18n::msg("settings-general-upgraded-relogin")
            };
            self.toast(message, false);
        }
    }

    fn pin_changed(&self, result: &vk_vault::Result<()>, set: bool) {
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = &window {
            window.set_pin_busy(false);
            match result {
                Ok(()) => {
                    window.set_pin_editing(false);
                    window.set_new_pin(SharedString::new());
                    window.set_repeat_pin(SharedString::new());
                    window.set_pin_enabled(set);
                }
                Err(error) => self.show_text(
                    window,
                    SettingsWindow::get_pin_error,
                    SettingsWindow::set_pin_error,
                    crate::viewmodel::error_text(error),
                ),
            }
        }
        if result.is_ok() {
            self.toast(
                vk_i18n::msg(if set {
                    "settings-pin-saved"
                } else {
                    "settings-pin-removed"
                }),
                false,
            );
        }
        self.refresh_lock_window();
    }

    fn touch_id_changed(&self, result: crate::hooks::HookResult<()>) {
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            self.fill_settings(&window);
        }
        if let Err(error) = &result {
            tracing::warn!(%error, "Touch ID change failed");
        }
        self.report(result);
        self.refresh_lock_window();
    }
}

fn ssh_hint() -> String {
    if cfg!(windows) {
        vk_i18n::t("settings-windows-ssh-hint")
    } else {
        String::new()
    }
}

/// `~/.ssh/config` lines that send every host's key requests to the agent. The path is quoted
/// because "Application Support" has a space; ssh expands a leading `~` inside the quotes.
fn ssh_config_lines(socket: &str) -> String {
    format!("Host *\n    IdentityAgent \"{socket}\"")
}

/// "Managed by Homebrew — run brew upgrade vaultkeeper" for a package-manager install, else empty.
fn updates_managed_note() -> String {
    let kind = vk_platform::install_kind::cached();
    match (kind.manager(), kind.upgrade_command()) {
        (Some(manager), Some(command)) => vk_i18n::t2(
            "settings-updates-managed",
            "manager",
            manager,
            "command",
            command,
        ),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_hint_names_the_pipe_workarounds() {
        let hint = vk_i18n::t("settings-windows-ssh-hint");
        assert!(hint.contains("C:/Windows/System32/OpenSSH/ssh.exe"));
        assert!(hint.contains("npiperelay"));
    }

    #[test]
    fn cli_path_hint_names_the_startup_file_that_has_the_line() {
        assert!(cli_path_hint_for(None).starts_with("Copy and paste this command"));
        assert!(
            cli_path_hint_for(Some("~/.zshrc"))
                .starts_with("~/.zshrc already puts vaultkeeper on PATH")
        );
    }

    #[test]
    fn tilde_path_shortens_only_paths_under_home() {
        let home = Some(std::ffi::OsStr::new("/Users/me"));
        assert_eq!(
            tilde_path(std::path::Path::new("/Users/me/.zshrc"), home),
            "~/.zshrc"
        );
        assert_eq!(
            tilde_path(std::path::Path::new("/etc/zshrc"), home),
            "/etc/zshrc"
        );
        assert_eq!(
            tilde_path(std::path::Path::new("/Users/me/.zshrc"), None),
            "/Users/me/.zshrc"
        );
    }

    #[test]
    fn ssh_config_lines_quote_the_socket_path() {
        assert_eq!(
            ssh_config_lines("/Users/me/Library/Application Support/vaultkeeper/ssh-agent.sock"),
            "Host *\n    IdentityAgent \"/Users/me/Library/Application Support/vaultkeeper/ssh-agent.sock\""
        );
    }
}
