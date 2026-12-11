//! Restore through Vaultkeeper itself against a real Vaultwarden: a scheduled backup of one account
//! (items, a folder, an attachment) restored into a second, empty account, then restored again.

#![cfg(feature = "vw-it")]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

mod support;

use std::sync::Arc;

use support::{KdfChoice, TestAccount, TestVault, drafts, env, register};
use vk_vault::{
    Error, VaultService,
    model::{BackupMode, BackupRequest, CopyField, Filter, ItemSummary, RestoreRequest},
};
use zeroize::Zeroizing;

const BACKUP_PASSWORD: &str = "restore backup password";
const SCAN: &[u8] = b"%PDF-1.7 restore scan";

fn names(items: &Arc<[ItemSummary]>) -> Vec<String> {
    let mut names: Vec<String> = items.iter().map(|item| item.name.to_string()).collect();
    names.sort();
    names
}

fn find<'a>(items: &'a Arc<[ItemSummary]>, name: &str) -> &'a ItemSummary {
    items.iter().find(|item| &*item.name == name).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_restores_into_an_empty_account_and_a_second_restore_adds_nothing() {
    let env = env();
    let source_account = register(&env, KdfChoice::Pbkdf2).await;
    let source = TestVault::new();
    source.login(&env.vw, &source_account).await;
    let folder = source.vault.create_folder("Money").await.unwrap();
    let mut login = drafts::login("Restore login", "ada", "s3cret!");
    login.folder_id = Some(folder.id.clone());
    let login = source.vault.save(None, login).await.unwrap();
    source
        .vault
        .save(None, drafts::card("Restore card"))
        .await
        .unwrap();
    source
        .vault
        .save(None, drafts::note("Restore note"))
        .await
        .unwrap();
    let scan = source.data_dir.join("passport scan.pdf");
    std::fs::write(&scan, SCAN).unwrap();
    source.vault.upload_attachment(&login, scan).await.unwrap();
    source.vault.sync().await.unwrap();

    let folder_path = source.data_dir.join("backups");
    std::fs::create_dir_all(&folder_path).unwrap();
    source
        .vault
        .set_backup_password(
            Zeroizing::new(source_account.password.clone()),
            Some(Zeroizing::new(BACKUP_PASSWORD.into())),
        )
        .await
        .unwrap();
    let backup = source
        .vault
        .backup(BackupRequest {
            folder: folder_path,
            mode: BackupMode::Scheduled { keep: 3 },
        })
        .await
        .unwrap();
    assert!(backup.attachments_file.is_some());

    let target_account = register(&env, KdfChoice::Pbkdf2).await;
    let target = TestVault::new();
    target.login(&env.vw, &target_account).await;
    let request = |password: Option<&str>| RestoreRequest {
        file: backup.file.clone(),
        password: password.map(|password| Zeroizing::new(password.to_owned())),
    };
    let unopened = target
        .vault
        .restore_backup(request(None))
        .await
        .unwrap_err();
    assert!(matches!(unopened, Error::InvalidPassword), "{unopened:?}");
    let wrong = target
        .vault
        .restore_backup(request(Some("wrong")))
        .await
        .unwrap_err();
    assert!(matches!(wrong, Error::InvalidPassword), "{wrong:?}");

    let first = target
        .vault
        .restore_backup(request(Some(BACKUP_PASSWORD)))
        .await
        .unwrap();
    assert_eq!(
        (first.restored, first.folders_created, first.attachments),
        (3, 1, 1),
        "{first:?}"
    );
    assert_eq!(
        (
            first.skipped_items,
            first.skipped_attachments,
            first.stopped
        ),
        (0, 0, None)
    );

    // What the restore saved locally matches what the server has after a fresh sync.
    target.vault.sync().await.unwrap();
    let items = target.vault.search("", &Filter::default()).unwrap();
    assert_eq!(
        names(&items),
        ["Restore card", "Restore login", "Restore note"]
    );
    let restored = find(&items, "Restore login");
    assert_eq!(
        target
            .vault
            .reveal(&restored.id, CopyField::Password)
            .unwrap()
            .as_str(),
        "s3cret!"
    );
    let folders = target.vault.folders().unwrap();
    assert_eq!(folders.len(), 1);
    assert_eq!(&*folders[0].name, "Money");
    assert_eq!(restored.folder_id.as_deref(), Some(&*folders[0].id));
    let attachments = target.vault.attachments(&restored.id).unwrap();
    assert_eq!(attachments.len(), 1);
    assert_eq!(&*attachments[0].file_name, "passport scan.pdf");
    let downloaded = target.data_dir.join("downloaded.pdf");
    target
        .vault
        .download_attachment(&restored.id, &attachments[0].id, downloaded.clone())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&downloaded).unwrap(), SCAN);
    assert!(
        !names(&items)
            .iter()
            .any(|name| name.starts_with("Vaultkeeper backup attachments")),
        "the zip password note is not restored"
    );

    let second = target
        .vault
        .restore_backup(request(Some(BACKUP_PASSWORD)))
        .await
        .unwrap();
    assert_eq!(
        (second.restored, second.folders_created, second.attachments),
        (0, 0, 0)
    );
    assert_eq!(second.already_present, 3, "{second:?}");

    // A permanently deleted item comes back; one in the trash is only reported.
    let note = find(&items, "Restore note").id.clone();
    let card = find(&items, "Restore card").id.clone();
    target.vault.trash(&note).await.unwrap();
    target.vault.trash(&card).await.unwrap();
    target.vault.delete_permanently(&card).await.unwrap();
    let third = target
        .vault
        .restore_backup(request(Some(BACKUP_PASSWORD)))
        .await
        .unwrap();
    assert_eq!(
        (third.restored, third.already_present, third.in_trash),
        (1, 1, 1),
        "{third:?}"
    );
    target.vault.sync().await.unwrap();
    let live = target.vault.search("", &Filter::default()).unwrap();
    assert_eq!(names(&live), ["Restore card", "Restore login"]);
}

/// Files exported by a real Bitwarden client, restored by Vaultkeeper. Opt-in: set
/// `VK_BITWARDEN_EXPORTS_DIR` to a folder holding `bw export` output from one account of this
/// Vaultwarden (plain.json, protected.json, restricted.json, withfiles.zip) and accounts.json with
/// that account's `email`, `password` and the `exportPassword` of protected.json.
#[tokio::test(flavor = "multi_thread")]
async fn exports_made_by_the_bitwarden_cli_restore() {
    let Some(dir) = std::env::var_os("VK_BITWARDEN_EXPORTS_DIR").map(std::path::PathBuf::from)
    else {
        return;
    };
    let env = env();
    let accounts: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("accounts.json")).unwrap()).unwrap();
    let text = |key: &str| accounts[key].as_str().unwrap().to_owned();
    let export_password = text("exportPassword");
    let restore = |file: &str, password: Option<&str>| RestoreRequest {
        file: dir.join(file),
        password: password.map(|password| Zeroizing::new(password.to_owned())),
    };

    for (file, password) in [
        ("plain.json", None),
        ("protected.json", Some(export_password.as_str())),
        ("withfiles.zip", None),
    ] {
        let account = register(&env, KdfChoice::Pbkdf2).await;
        let target = TestVault::new();
        target.login(&env.vw, &account).await;
        let outcome = target
            .vault
            .restore_backup(restore(file, password))
            .await
            .unwrap();
        assert_eq!(
            (outcome.restored, outcome.folders_created),
            (4, 1),
            "{file}: {outcome:?}"
        );
        assert_eq!(
            (outcome.skipped_items, outcome.stopped.as_deref()),
            (0, None),
            "{file}"
        );
        target.vault.sync().await.unwrap();
        let items = target.vault.search("", &Filter::default()).unwrap();
        let login = find(&items, "Interop login");
        assert_eq!(
            target
                .vault
                .reveal(&login.id, CopyField::Password)
                .unwrap()
                .as_str(),
            "s3cret!",
            "{file}"
        );
        let attachments = target.vault.attachments(&login.id).unwrap();
        if file == "withfiles.zip" {
            assert_eq!(outcome.attachments, 1);
            assert_eq!(&*attachments[0].file_name, "receiptv2.pdf");
        } else {
            assert_eq!(attachments.len(), 0, "{file}");
        }
        let again = target
            .vault
            .restore_backup(restore(file, password))
            .await
            .unwrap();
        assert_eq!(
            (again.restored, again.already_present),
            (0, 4),
            "{file}: {again:?}"
        );
    }

    let stranger = register(&env, KdfChoice::Pbkdf2).await;
    let other = TestVault::new();
    other.login(&env.vw, &stranger).await;
    let refused = other
        .vault
        .restore_backup(restore("restricted.json", None))
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, Error::Backup(message) if message.contains("another account")),
        "{refused:?}"
    );

    let owner = TestAccount {
        email: text("email"),
        password: text("password"),
        ..stranger
    };
    let own = TestVault::new();
    own.login(&env.vw, &owner).await;
    let outcome = own
        .vault
        .restore_backup(restore("restricted.json", None))
        .await
        .unwrap();
    assert_eq!(
        (outcome.restored, outcome.already_present),
        (0, 4),
        "{outcome:?}"
    );
}
