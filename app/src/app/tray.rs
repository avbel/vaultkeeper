//! Tray icon (Slint `SystemTrayIcon`) and its menu.

use slint::{ModelRc, SharedString, VecModel};
use vk_vault::{VaultService, model::SessionState};

use super::{App, handler};
use crate::{
    ui::{I18n, TrayIcon},
    viewmodel::{self, host, local_time, tray_sync_title},
};

impl<S: VaultService> App<S> {
    /// Creates the tray icon; it lives as long as the app. Not used in headless tests.
    pub fn install_tray(&self) {
        let tray = match TrayIcon::new() {
            Ok(tray) => tray,
            Err(error) => {
                tracing::error!(%error, "cannot create the tray icon");
                return;
            }
        };
        crate::i18n::bind(&tray.global::<I18n>());
        tray.on_quick_search(handler!(self, |app| app.toggle_quick_panel()));
        tray.on_open_vault(handler!(self, |app| app.open_vault()));
        tray.on_generator(handler!(self, |app| app.open_generator_window()));
        tray.on_settings(handler!(self, |app| app.open_settings()));
        tray.on_lock_toggle(handler!(self, |app| app.tray_lock_toggle()));
        tray.on_sync_now(handler!(self, |app| app.tray_sync_now()));
        tray.on_switch_account(handler!(self, |app, index| app.switch_account_at(index)));
        tray.on_quit(handler!(self, |app| app.quit()));
        if let Err(error) = tray.show() {
            tracing::error!(%error, "cannot show the tray icon");
        }
        crate::daemon::tray::apply_choice(&tray, self.settings.borrow().tray_icon);
        crate::daemon::tray::follow_taskbar(&tray);
        *self.tray.borrow_mut() = Some(tray);
        self.update_tray(&self.vault.state());
    }

    pub(super) fn refresh_tray_icon(&self) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            crate::daemon::tray::apply_choice(tray, self.settings.borrow().tray_icon);
        }
    }

    pub fn tray_lock_toggle(&self) {
        match self.vault.state() {
            SessionState::Unlocked { .. } => self.lock(),
            SessionState::Locked { .. } | SessionState::LoggedOut => self.open_vault(),
        }
    }

    pub(super) fn update_tray(&self, state: &SessionState) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            tray.set_locked(!matches!(state, SessionState::Unlocked { .. }));
            tray.set_logged_in(!matches!(state, SessionState::LoggedOut));
        }
        self.refresh_tray_sync(false, None);
        self.refresh_accounts_menu();
    }

    /// The daemon's tray does the same in `daemon::tray`; this one serves `--mock`.
    fn tray_sync_now(&self) {
        self.refresh_tray_sync(true, None);
        let vault = std::sync::Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.sync().await },
            handler!(self, |app, result| {
                let error = result.as_ref().err().map(viewmodel::error_text);
                app.refresh_tray_sync(false, error.as_deref());
                app.sync_finished(error.as_deref());
            }),
        );
    }

    fn refresh_tray_sync(&self, running: bool, failed: Option<&str>) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            tray.set_syncing(running);
            tray.set_sync_title(
                tray_sync_title(
                    self.vault.last_sync().map(local_time),
                    chrono::Local::now().naive_local(),
                    failed,
                )
                .into(),
            );
        }
    }

    /// Account lists of the tray submenu, the Manager switcher and the lock screen.
    pub(super) fn refresh_accounts_menu(&self) {
        let accounts = self.vault.accounts();
        if let Some(tray) = self.tray.borrow().as_ref() {
            let labels: Vec<SharedString> = accounts
                .iter()
                .map(|account| {
                    let mark = if account.active { "✓ " } else { "" };
                    format!("{mark}{} @ {}", account.email, host(&account.server)).into()
                })
                .collect();
            tray.set_accounts(ModelRc::new(VecModel::from(labels)));
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            let state = self.vault.state();
            manager.window.set_accounts(ModelRc::new(VecModel::from(
                crate::viewmodel::account_rows(&accounts, &state),
            )));
            if let Some(active) = accounts.iter().find(|account| account.active) {
                manager
                    .window
                    .set_account_email(active.email.as_ref().into());
                manager.window.set_account_host(host(&active.server).into());
                manager
                    .window
                    .set_account_initial(crate::viewmodel::initial(&active.email).into());
                manager
                    .window
                    .set_account_color(crate::viewmodel::avatar_color(&active.email));
            }
        }
    }
}
