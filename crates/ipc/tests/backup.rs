//! The backup calls through `RemoteVault`: status, the password change and both run modes.

#![cfg(unix)]

mod common;

use std::{
    path::PathBuf,
    time::{Duration, UNIX_EPOCH},
};

use common::{Daemon, FakeVault, LAST_SYNC_UNIX, PASSWORD, locked, unlocked};
use vk_vault::{
    Error, VaultService,
    model::{BackupMode, BackupRequest, RestoreOutcome, RestoreRequest},
};
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_calls_cross_the_socket() {
    let daemon = Daemon::start(FakeVault::new(unlocked(), 3)).await;
    let (vault, _events) = daemon.connect().await;
    let vault = std::sync::Arc::new(vault);

    let status = tokio::task::spawn_blocking({
        let vault = std::sync::Arc::clone(&vault);
        move || vault.backup_status()
    })
    .await
    .expect("task")
    .expect("status");
    assert!(status.password_set);
    assert_eq!(
        status.last_success,
        Some(UNIX_EPOCH + Duration::from_secs(LAST_SYNC_UNIX))
    );

    let wrong = vault
        .set_backup_password(Zeroizing::new("nope".into()), None)
        .await
        .expect_err("wrong master password");
    assert!(matches!(wrong, Error::InvalidPassword), "{wrong:?}");
    vault
        .set_backup_password(
            Zeroizing::new(PASSWORD.into()),
            Some(Zeroizing::new("backup pw".into())),
        )
        .await
        .expect("set");

    let folder = PathBuf::from("/Volumes/USB stick/Backups");
    let outcome = vault
        .backup(BackupRequest {
            folder: folder.clone(),
            mode: BackupMode::Scheduled { keep: 5 },
        })
        .await
        .expect("backup");
    assert_eq!(outcome.file, folder.join("backup.json"));
    assert_eq!(
        outcome.attachments_file,
        Some(folder.join("backup_attachments.zip"))
    );
    assert_eq!((outcome.items, outcome.skipped_items), (12, 1));
    assert_eq!((outcome.attachments, outcome.skipped_attachments), (2, 0));
    vault
        .backup(BackupRequest {
            folder: folder.clone(),
            mode: BackupMode::Export {
                master_password: Zeroizing::new(PASSWORD.into()),
                password: Zeroizing::new("export pw".into()),
            },
        })
        .await
        .expect("export");
    assert_eq!(
        daemon.fake.log(),
        [
            "set_backup_password backup pw",
            "backup /Volumes/USB stick/Backups scheduled 5",
            "backup /Volumes/USB stick/Backups export export pw",
        ]
    );

    daemon.fake.set_state(locked());
    let refused = vault
        .backup(BackupRequest {
            folder,
            mode: BackupMode::Scheduled { keep: 5 },
        })
        .await
        .expect_err("locked");
    assert!(matches!(refused, Error::Locked), "{refused:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_crosses_the_socket_with_its_path_and_password() {
    let daemon = Daemon::start(FakeVault::new(unlocked(), 3)).await;
    let (vault, _events) = daemon.connect().await;
    let file = PathBuf::from("/Volumes/USB stick/Backups/vaultkeeper-backup.json");
    let outcome = vault
        .restore_backup(RestoreRequest {
            file: file.clone(),
            password: Some(Zeroizing::new("backup pw".into())),
        })
        .await
        .expect("restore");
    assert_eq!(
        outcome,
        RestoreOutcome {
            restored: 7,
            folders_created: 1,
            attachments: 2,
            already_present: 30,
            in_trash: 1,
            skipped_items: 0,
            skipped_attachments: 1,
            attachments_missing: false,
            stopped: Some("the vault was locked".to_owned()),
        }
    );
    vault
        .restore_backup(RestoreRequest {
            file,
            password: None,
        })
        .await
        .expect("restore without a password");
    assert_eq!(
        daemon.fake.log(),
        [
            "restore /Volumes/USB stick/Backups/vaultkeeper-backup.json backup pw",
            "restore /Volumes/USB stick/Backups/vaultkeeper-backup.json -",
        ]
    );
}
