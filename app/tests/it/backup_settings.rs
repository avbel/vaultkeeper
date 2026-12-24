//! Settings → Backup over the mock vault: the schedule settings, the backup password, "Back up
//! now" and the one-off export.

use crate::common;

use std::path::PathBuf;

use common::{Setup, click, enabled, harness, set_size, settings_tab, type_into};
use slint::ComponentHandle as _;
use vaultkeeper::{
    backup::BackupSchedule,
    hooks::SettingsStore as _,
    mock::{MOCK_BACKUP_PASSWORD, MOCK_MASTER_PASSWORD, MockCall},
    ui::{BackupState, SettingsWindow},
};

fn open(h: &common::Harness) -> SettingsWindow {
    h.app.open_settings();
    let window = h.app.settings_window().expect("settings window");
    set_size(&window, 520.0, 6000.0);
    settings_tab(&window, "Backup");
    window
}

fn set_folder(h: &common::Harness, folder: &str) {
    *h.files.folder.lock().expect("lock") = Some(PathBuf::from(folder));
}

#[test]
fn the_schedule_settings_are_saved() {
    let h = harness(Setup::default());
    let window = open(&h);
    let state = window.global::<BackupState>();
    assert_eq!(state.get_folder(), "");
    assert_eq!(state.get_keep(), 7);
    assert_eq!(state.get_status(), "Set a backup password to start");

    click(&window, "Back up automatically");
    set_folder(&h, "/Volumes/USB/Backups");
    click(&window, "Choose the backup folder");
    state.invoke_schedule_selected(0);
    state.invoke_keep_changed(14);
    let saved = h.settings.load().backup;
    assert!(saved.enabled);
    assert_eq!(saved.folder, Some(PathBuf::from("/Volumes/USB/Backups")));
    assert_eq!(saved.schedule, BackupSchedule::Daily);
    assert_eq!(saved.keep, 14);
    assert_eq!(state.get_folder(), "/Volumes/USB/Backups");
}

#[test]
fn the_password_needs_the_master_password_and_a_matching_repeat() {
    let h = harness(Setup::default());
    let window = open(&h);
    let state = window.global::<BackupState>();
    assert!(
        !enabled(&window, "Back up now"),
        "no password or folder yet"
    );
    click(&window, "Set the backup password");
    type_into(&window, "Master password", MOCK_MASTER_PASSWORD);
    type_into(&window, "Backup password", "long enough 1");
    type_into(&window, "Repeat backup password", "long enough 2");
    click(&window, "Save password");
    assert_eq!(state.get_password_error(), "The two passwords differ");

    type_into(&window, "Repeat backup password", "long enough 1");
    type_into(&window, "Master password", "wrong");
    click(&window, "Save password");
    assert_eq!(state.get_password_error(), "Wrong master password");
    assert!(!state.get_password_set());

    type_into(&window, "Master password", MOCK_MASTER_PASSWORD);
    click(&window, "Save password");
    assert!(state.get_password_set());
    assert!(!state.get_password_editing());
    assert_eq!(
        state.get_master_password(),
        "",
        "the form forgets what was typed"
    );
    assert_eq!(state.get_status(), "No backup yet");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::SetBackupPassword { set: true })
    );
}

#[test]
fn back_up_now_uses_the_chosen_folder() {
    let h = harness(Setup::default());
    let window = open(&h);
    let state = window.global::<BackupState>();
    set_folder(&h, "/backups");
    click(&window, "Choose the backup folder");
    state.invoke_save_password(
        MOCK_MASTER_PASSWORD.into(),
        "long enough 1".into(),
        "long enough 1".into(),
    );
    assert!(enabled(&window, "Back up now"));
    click(&window, "Back up now");
    assert!(h.vault.calls().contains(&MockCall::Backup {
        folder: PathBuf::from("/backups"),
        export: false,
    }));
    assert_eq!(state.get_export_result(), saved_in("/backups"));
    assert!(state.get_status().starts_with("Last backup today, "));
    assert!(!state.get_busy());
}

#[test]
fn an_export_checks_both_passwords_then_asks_for_a_folder() {
    let h = harness(Setup::default());
    let window = open(&h);
    let state = window.global::<BackupState>();
    click(&window, "Export vault…");
    type_into(
        &window,
        "Master password for the export",
        MOCK_MASTER_PASSWORD,
    );
    type_into(&window, "Export file password", "short");
    type_into(&window, "Repeat export file password", "short");
    click(&window, "Choose folder and export…");
    assert_eq!(state.get_export_error(), "Use at least 8 characters");

    type_into(&window, "Export file password", "export password");
    type_into(&window, "Repeat export file password", "export password");
    // A cancelled folder dialog exports nothing.
    click(&window, "Choose folder and export…");
    assert!(
        !h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Backup { .. }))
    );

    set_folder(&h, "/exports");
    click(&window, "Choose folder and export…");
    assert!(h.vault.calls().contains(&MockCall::Backup {
        folder: PathBuf::from("/exports"),
        export: true,
    }));
    assert!(!state.get_exporting());
    assert_eq!(state.get_export_password(), "");
    assert_eq!(state.get_export_result(), saved_in("/exports"));
}

#[test]
fn a_restore_asks_for_the_password_only_when_the_file_needs_one() {
    let h = harness(Setup::default());
    let window = open(&h);
    let state = window.global::<BackupState>();
    let restored = |file: &str| {
        h.vault.calls().contains(&MockCall::RestoreBackup {
            file: PathBuf::from(file),
        })
    };

    *h.files.open.lock().expect("lock") = Some(PathBuf::from("/b/bitwarden_export.json"));
    click(&window, "Choose a backup to restore");
    assert!(restored("/b/bitwarden_export.json"));
    assert!(!state.get_restore_asking());
    assert_eq!(
        state.get_export_result(),
        "Restored 3 items, 1 folders and 0 attachments. Already in the vault: 2"
    );

    *h.files.open.lock().expect("lock") = Some(PathBuf::from("/b/protected.json"));
    click(&window, "Choose a backup to restore");
    assert!(state.get_restore_asking());
    assert_eq!(state.get_restore_file(), "protected.json");
    assert_eq!(
        state.get_restore_error(),
        "Enter the password this backup was saved with"
    );
    assert!(!restored("/b/protected.json"));

    type_into(&window, "Backup file password", "wrong");
    click(&window, "Restore");
    assert_eq!(state.get_restore_error(), "Wrong password for this backup");

    type_into(&window, "Backup file password", MOCK_BACKUP_PASSWORD);
    click(&window, "Restore");
    assert!(restored("/b/protected.json"));
    assert!(!state.get_restore_asking());
    assert_eq!(
        state.get_restore_password(),
        "",
        "the form forgets the password"
    );
    assert!(!state.get_busy());
}

/// The mock joins with the platform separator, so Windows shows `/backups\vaultkeeper-backup.json`.
fn saved_in(folder: &str) -> String {
    format!(
        "Saved {}",
        PathBuf::from(folder)
            .join("vaultkeeper-backup.json")
            .display()
    )
}
