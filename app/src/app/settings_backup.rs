//! Settings → Backup: the schedule (stored in `settings.json`, run by the daemon), the backup
//! password (stored in the vault, encrypted with the user key), "Back up now" and the one-off
//! export.

use std::{path::PathBuf, sync::Arc};

use slint::{ComponentHandle, SharedString};
use vk_vault::{
    VaultService,
    model::{BackupMode, BackupOutcome, BackupRequest, SessionState},
};
use zeroize::Zeroizing;

use super::{App, handler};
use crate::{
    backup::{BackupSchedule, KEEP_MAX, KEEP_MIN, password_problem, status_text},
    settings::Settings,
    ui::{BackupState, SettingsWindow},
    viewmodel::{error_text, local_time},
};

type Outcome = vk_vault::Result<BackupOutcome>;

/// What "Back up now" or an export reports under the buttons.
fn outcome_text(outcome: &BackupOutcome) -> String {
    if outcome.unchanged {
        return "Nothing changed since the last backup".to_owned();
    }
    let saved = match &outcome.attachments_file {
        Some(zip) => format!("Saved {} and {}", outcome.file.display(), zip.display()),
        None => format!("Saved {}", outcome.file.display()),
    };
    if outcome.skipped_items + outcome.skipped_attachments == 0 {
        return saved;
    }
    format!(
        "{saved}. Left out: {} items and {} attachments that could not be read",
        outcome.skipped_items, outcome.skipped_attachments
    )
}

impl<S: VaultService> App<S> {
    pub(super) fn fill_backup_settings(&self, window: &SettingsWindow, settings: &Settings) {
        let state = window.global::<BackupState>();
        let backup = &settings.backup;
        state.set_unlocked(matches!(self.vault.state(), SessionState::Unlocked { .. }));
        state.set_enabled(backup.enabled);
        state.set_folder(
            backup
                .folder
                .as_deref()
                .map(|folder| folder.display().to_string())
                .unwrap_or_default()
                .into(),
        );
        state.set_schedule_index(backup.schedule.index());
        state.set_keep_min(i32::from(KEEP_MIN));
        state.set_keep_max(i32::from(KEEP_MAX));
        state.set_keep(i32::try_from(backup.keep()).unwrap_or(i32::from(KEEP_MAX)));
        self.show_backup_status(&state);
    }

    fn show_backup_status(&self, state: &BackupState<'_>) {
        match self.vault.backup_status() {
            Ok(status) => {
                let now = local_time(std::time::SystemTime::now());
                let (text, failed) = status_text(&status, now);
                state.set_password_set(status.password_set);
                state.set_status(text.into());
                state.set_status_is_error(failed);
            }
            Err(error) => {
                state.set_password_set(false);
                state.set_status(error_text(&error).into());
                state.set_status_is_error(false);
            }
        }
    }

    pub(super) fn bind_backup_settings(&self, window: &SettingsWindow) {
        let state = window.global::<BackupState>();
        state.on_enabled_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.backup.enabled = enabled);
        }));
        state.on_schedule_selected(handler!(self, |app, index| {
            app.update_settings(|settings| {
                settings.backup.schedule = BackupSchedule::from_index(index);
            });
        }));
        state.on_keep_changed(handler!(self, |app, keep| {
            let keep = u16::try_from(keep)
                .unwrap_or(KEEP_MIN)
                .clamp(KEEP_MIN, KEEP_MAX);
            app.update_settings(|settings| settings.backup.keep = keep);
        }));
        state.on_choose_folder(handler!(self, |app| app.choose_backup_folder()));
        state.on_save_password(handler!(self, |app, master, password, repeat| {
            app.save_backup_password(&master, &password, &repeat);
        }));
        state.on_remove_password(handler!(self, |app, master| {
            app.change_backup_password(&master, None);
        }));
        state.on_back_up_now(handler!(self, |app| app.back_up_now()));
        state.on_export_vault(handler!(self, |app, master, password, repeat| {
            app.export_vault(&master, &password, &repeat);
        }));
    }

    fn with_backup_state(&self, apply: impl FnOnce(&BackupState<'_>)) {
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            apply(&window.global::<BackupState>());
        }
    }

    fn choose_backup_folder(&self) {
        self.pick_file(
            |files| files.pick_folder(),
            |app, folder| {
                app.update_settings(|settings| settings.backup.folder = Some(folder.clone()));
                app.with_backup_state(|state| {
                    state.set_folder(folder.display().to_string().into());
                });
            },
        );
    }

    fn save_backup_password(&self, master: &str, password: &str, repeat: &str) {
        if let Some(problem) = password_problem(password, repeat) {
            self.with_backup_state(|state| state.set_password_error(problem.into()));
            return;
        }
        self.change_backup_password(master, Some(Zeroizing::new(password.to_owned())));
    }

    fn change_backup_password(&self, master: &str, password: Option<Zeroizing<String>>) {
        if master.is_empty() {
            self.with_backup_state(|state| {
                state.set_password_error("Enter your master password".into());
            });
            return;
        }
        self.with_backup_state(|state| {
            state.set_password_error(SharedString::new());
            state.set_busy(true);
        });
        let master = Zeroizing::new(master.to_owned());
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.set_backup_password(master, password).await },
            handler!(self, |app, result| app.backup_password_changed(&result)),
        );
    }

    fn backup_password_changed(&self, result: &vk_vault::Result<()>) {
        self.with_backup_state(|state| {
            state.set_busy(false);
            match result {
                Ok(()) => {
                    state.set_password_editing(false);
                    state.set_master_password(SharedString::new());
                    state.set_new_password(SharedString::new());
                    state.set_repeat_password(SharedString::new());
                    self.show_backup_status(state);
                }
                Err(error) => state.set_password_error(error_text(error).into()),
            }
        });
    }

    fn back_up_now(&self) {
        let backup = self.settings.borrow().backup.clone();
        let Some(folder) = backup.folder.clone() else {
            return;
        };
        self.run_backup(BackupRequest {
            folder,
            mode: BackupMode::Scheduled {
                keep: backup.keep(),
            },
        });
    }

    fn export_vault(&self, master: &str, password: &str, repeat: &str) {
        let problem = if master.is_empty() {
            Some("Enter your master password")
        } else {
            password_problem(password, repeat)
        };
        if let Some(problem) = problem {
            self.with_backup_state(|state| state.set_export_error(problem.into()));
            return;
        }
        let master = Zeroizing::new(master.to_owned());
        let password = Zeroizing::new(password.to_owned());
        self.pick_file(
            |files| files.pick_folder(),
            move |app, folder: PathBuf| {
                app.with_backup_state(|state| state.set_export_error(SharedString::new()));
                app.run_backup(BackupRequest {
                    folder,
                    mode: BackupMode::Export {
                        master_password: master,
                        password,
                    },
                });
            },
        );
    }

    fn run_backup(&self, request: BackupRequest) {
        let export = matches!(request.mode, BackupMode::Export { .. });
        self.with_backup_state(|state| {
            state.set_busy(true);
            state.set_export_result(SharedString::new());
        });
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.backup(request).await },
            handler!(self, |app, result| app.backup_finished(&result, export)),
        );
    }

    fn backup_finished(&self, result: &Outcome, export: bool) {
        self.with_backup_state(|state| {
            state.set_busy(false);
            match (result, export) {
                (Ok(outcome), true) => {
                    state.set_exporting(false);
                    state.set_export_master_password(SharedString::new());
                    state.set_export_password(SharedString::new());
                    state.set_export_repeat(SharedString::new());
                    state.set_export_result(outcome_text(outcome).into());
                }
                (Ok(outcome), false) => state.set_export_result(outcome_text(outcome).into()),
                (Err(error), true) => state.set_export_error(error_text(error).into()),
                (Err(error), false) => {
                    state.set_export_result(format!("Backup failed: {}", error_text(error)).into());
                }
            }
            self.show_backup_status(state);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome() -> BackupOutcome {
        BackupOutcome {
            file: PathBuf::from("/b/x.json"),
            attachments_file: None,
            items: 3,
            skipped_items: 0,
            attachments: 0,
            skipped_attachments: 0,
            unchanged: false,
        }
    }

    #[test]
    fn the_result_names_the_files_and_what_was_left_out() {
        assert_eq!(outcome_text(&outcome()), "Saved /b/x.json");
        let full = BackupOutcome {
            attachments_file: Some(PathBuf::from("/b/x_attachments.zip")),
            skipped_attachments: 2,
            ..outcome()
        };
        assert_eq!(
            outcome_text(&full),
            "Saved /b/x.json and /b/x_attachments.zip. Left out: 0 items and 2 attachments that could not be read"
        );
        let same = BackupOutcome {
            unchanged: true,
            ..outcome()
        };
        assert_eq!(outcome_text(&same), "Nothing changed since the last backup");
    }
}
