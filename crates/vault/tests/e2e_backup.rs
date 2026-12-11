//! A backup of a real Vaultwarden account, attachments downloaded through the server. Set
//! `VK_BACKUP_INTEROP_DIR` to keep the files there with the credentials of a second, empty account,
//! for checking a `bw import` and a zip tool by hand (docs/USAGE.md, "Restoring").

#![cfg(feature = "vw-it")]
#![allow(clippy::unwrap_used)]

mod support;

use std::io::Read;

use support::{KdfChoice, TestVault, drafts, env, register};
use vk_vault::{
    VaultService,
    model::{BackupMode, BackupRequest},
};
use zeroize::Zeroizing;

const BACKUP_PASSWORD: &str = "interop backup password";
const SCAN: &[u8] = b"%PDF-1.7 interop scan";

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_of_a_real_account_holds_its_items_and_attachments() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let vault = &test.vault;
    let login = vault
        .save(None, drafts::login("Interop login", "ada", "s3cret!"))
        .await
        .unwrap();
    vault
        .save(None, drafts::card("Interop card"))
        .await
        .unwrap();
    vault
        .save(None, drafts::note("Interop note"))
        .await
        .unwrap();
    let source = test.data_dir.join("passport scan.pdf");
    std::fs::write(&source, SCAN).unwrap();
    vault.upload_attachment(&login, source).await.unwrap();
    vault.sync().await.unwrap();

    let folder = std::env::var_os("VK_BACKUP_INTEROP_DIR")
        .map_or_else(|| test.data_dir.join("backups"), std::path::PathBuf::from);
    std::fs::create_dir_all(&folder).unwrap();
    vault
        .set_backup_password(
            Zeroizing::new(account.password.clone()),
            Some(Zeroizing::new(BACKUP_PASSWORD.into())),
        )
        .await
        .unwrap();
    let outcome = vault
        .backup(BackupRequest {
            folder: folder.clone(),
            mode: BackupMode::Scheduled { keep: 3 },
        })
        .await
        .unwrap();
    assert_eq!((outcome.items, outcome.skipped_items), (3, 0));
    assert_eq!((outcome.attachments, outcome.skipped_attachments), (1, 0));

    let zip_path = outcome.attachments_file.clone().unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&zip_path).unwrap()).unwrap();
    let name = format!("{}/passport scan.pdf", login.0);
    assert!(zip.by_name(&name).is_err(), "encrypted");
    let file = std::fs::read_to_string(&outcome.file).unwrap();
    assert!(!file.contains("s3cret"), "the JSON is encrypted");

    if std::env::var_os("VK_BACKUP_INTEROP_DIR").is_some() {
        let target = register(&env, KdfChoice::Pbkdf2).await;
        let notes = serde_json::json!({
            "server": env.vw.as_str(),
            "json": outcome.file,
            "zip": zip_path,
            "backupPassword": BACKUP_PASSWORD,
            "importEmail": target.email,
            "importPassword": target.password,
        });
        std::fs::write(folder.join("interop.json"), notes.to_string()).unwrap();
        // The zip password is checked by hand with a zip tool, from the note the import creates.
        return;
    }
    // zip 9 refuses to open an AES entry without a password; older versions failed the read.
    let mut sink = Vec::new();
    let read = zip
        .by_index(0)
        .map_err(|error| error.to_string())
        .and_then(|mut entry| {
            entry
                .read_to_end(&mut sink)
                .map_err(|error| error.to_string())
        });
    assert!(read.is_err(), "no password, no plaintext");
    assert_eq!(sink.len(), 0);
}
