//! Settings → Backup: the schedule (stored in `settings.json`, run by the daemon), the backup
//! password (stored in the vault, encrypted with the user key), "Back up now", the one-off
//! export and the restore.

use std::{path::PathBuf, sync::Arc};

use slint::{ComponentHandle, SharedString};
use vk_vault::{
    Error, VaultService,
    model::{
        BackupMode, BackupOutcome, BackupRequest, RestoreOutcome, RestoreRequest, SessionState,
    },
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
        return vk_i18n::t("settings-backup-unchanged");
    }
    let file = outcome.file.display().to_string();
    let saved = match &outcome.attachments_file {
        Some(zip) => vk_i18n::t2(
            "settings-backup-saved-both",
            "file",
            file.as_str(),
            "attachments",
            zip.display().to_string(),
        ),
        None => vk_i18n::t1("settings-backup-saved-one", "file", file.as_str()),
    };
    if outcome.skipped_items + outcome.skipped_attachments == 0 {
        return saved;
    }
    vk_i18n::t3(
        "settings-backup-left-out",
        "saved",
        saved.as_str(),
        "items",
        i64::try_from(outcome.skipped_items).unwrap_or(i64::MAX),
        "attachments",
        i64::try_from(outcome.skipped_attachments).unwrap_or(i64::MAX),
    )
}

/// What a restore reports under the buttons.
fn restore_text(outcome: &RestoreOutcome) -> String {
    let mut parts = vec![vk_i18n::t3(
        "settings-backup-restored",
        "items",
        i64::try_from(outcome.restored).unwrap_or(i64::MAX),
        "folders",
        i64::try_from(outcome.folders_created).unwrap_or(i64::MAX),
        "attachments",
        i64::try_from(outcome.attachments).unwrap_or(i64::MAX),
    )];
    if outcome.already_present > 0 {
        parts.push(vk_i18n::t1(
            "settings-backup-already-present",
            "count",
            i64::try_from(outcome.already_present).unwrap_or(i64::MAX),
        ));
    }
    if outcome.in_trash > 0 {
        parts.push(vk_i18n::t1(
            "settings-backup-in-trash",
            "count",
            i64::try_from(outcome.in_trash).unwrap_or(i64::MAX),
        ));
    }
    if outcome.skipped_items + outcome.skipped_attachments > 0 {
        parts.push(vk_i18n::t2(
            "settings-backup-restore-left-out",
            "items",
            i64::try_from(outcome.skipped_items).unwrap_or(i64::MAX),
            "attachments",
            i64::try_from(outcome.skipped_attachments).unwrap_or(i64::MAX),
        ));
    }
    if outcome.attachments_missing {
        parts.push(vk_i18n::t("settings-backup-attachments-missing"));
    }
    let summary = parts.join(". ");
    match &outcome.stopped {
        Some(reason) => vk_i18n::t2(
            "settings-backup-restore-stopped",
            "reason",
            reason.as_str(),
            "summary",
            summary.as_str(),
        ),
        None => summary,
    }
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
        state.on_restore_backup(handler!(self, |app| app.choose_restore_file()));
        state.on_restore_with_password(handler!(self, |app, password| {
            app.restore_with_password(&password);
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
                state.set_password_error(vk_i18n::t("settings-backup-enter-master").into());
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
            Some(vk_i18n::t("settings-backup-enter-master"))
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
                    state.set_export_result(
                        vk_i18n::t1("settings-backup-failed", "error", error_text(error)).into(),
                    );
                }
            }
            self.show_backup_status(state);
        });
    }
}

impl<S: VaultService> App<S> {
    fn choose_restore_file(&self) {
        self.pick_file(
            |files| files.open_file(),
            |app, file| {
                app.with_backup_state(|state| {
                    state.set_restore_asking(false);
                    state.set_export_result(SharedString::new());
                });
                app.run_restore(file, None);
            },
        );
    }

    fn restore_with_password(&self, password: &str) {
        let Some(file) = self.restore_file.borrow().clone() else {
            return;
        };
        if password.is_empty() {
            self.with_backup_state(|state| {
                state.set_restore_error(vk_i18n::t("settings-backup-enter-password").into());
            });
            return;
        }
        self.run_restore(file, Some(Zeroizing::new(password.to_owned())));
    }

    fn run_restore(&self, file: PathBuf, password: Option<Zeroizing<String>>) {
        let typed = password.is_some();
        self.restore_file.replace(Some(file.clone()));
        self.with_backup_state(|state| {
            state.set_busy(true);
            state.set_restore_error(SharedString::new());
        });
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move {
                vault
                    .restore_backup(RestoreRequest { file, password })
                    .await
            },
            handler!(self, |app, result| app.restore_finished(&result, typed)),
        );
    }

    fn restore_finished(&self, result: &vk_vault::Result<RestoreOutcome>, typed: bool) {
        let file_name = self
            .restore_file
            .borrow()
            .as_deref()
            .and_then(|file| file.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !matches!(result, Err(Error::InvalidPassword)) {
            self.restore_file.replace(None);
        }
        self.with_backup_state(|state| {
            state.set_busy(false);
            match result {
                Ok(outcome) => {
                    state.set_restore_asking(false);
                    state.set_restore_password(SharedString::new());
                    state.set_export_result(restore_text(outcome).into());
                }
                Err(Error::InvalidPassword) => {
                    state.set_restore_asking(true);
                    state.set_restore_file(file_name.into());
                    state.set_restore_error(
                        vk_i18n::t(if typed {
                            "settings-backup-wrong-password"
                        } else {
                            "settings-backup-password-required"
                        })
                        .into(),
                    );
                }
                Err(error) => {
                    state.set_restore_asking(false);
                    state.set_restore_password(SharedString::new());
                    state.set_export_result(
                        vk_i18n::t1("settings-backup-restore-failed", "error", error_text(error))
                            .into(),
                    );
                }
            }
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
    fn the_restore_result_says_what_was_added_skipped_and_why_it_stopped() {
        let plain = RestoreOutcome {
            restored: 12,
            folders_created: 2,
            attachments: 3,
            ..RestoreOutcome::default()
        };
        assert_eq!(
            restore_text(&plain),
            "Restored 12 items, 2 folders and 3 attachments"
        );
        let full = RestoreOutcome {
            already_present: 30,
            in_trash: 1,
            skipped_items: 2,
            skipped_attachments: 1,
            attachments_missing: true,
            stopped: Some("the vault was locked".to_owned()),
            ..plain
        };
        assert_eq!(
            restore_text(&full),
            "Restore stopped because the vault was locked; run it again to continue. Restored 12 \
             items, 2 folders and 3 attachments. Already in the vault: 30. In the trash: 1 \
             (restore them from there). Left out: 2 items and 1 attachments that could not be \
             read or matched. The attachments zip was not found next to the backup under its original \
             name"
        );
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
