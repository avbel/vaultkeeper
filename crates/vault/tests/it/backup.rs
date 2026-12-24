//! Backups and exports against a wiremock server: the files a Bitwarden import and a zip tool
//! would read, checked with vk-crypto and the zip reader rather than the code that wrote them.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::common;

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use common::{Fake, PASSWORD, logged_in};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vk_api::models::{Attachment, Cipher};
use vk_crypto::{EncString, Kdf, MasterKey, SymmetricKey, enc_buffer};
use vk_vault::{
    Error, VaultService,
    model::{BackupMode, BackupRequest},
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};
use zeroize::Zeroizing;

const BACKUP_PASSWORD: &str = "backup password 1";
const SCAN: &[u8] = b"%PDF-1.7 scanned passport";

fn folder() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vk-backup-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A login with one attachment; the server answers its info and download routes.
async fn login_with_attachment(fake: &Fake) -> Cipher {
    let mut cipher = fake.login("item-1", "Passport scan", "s3cret");
    let item_key = item_key(&cipher, &fake.user_key);
    let file_key = SymmetricKey::generate();
    let wrapped = EncString::encrypt(&file_key.to_bytes(), &item_key)
        .unwrap()
        .to_string();
    let body = enc_buffer::encrypt_bytes(&file_key, SCAN).unwrap();
    let name = EncString::encrypt(b"passport.pdf", &item_key)
        .unwrap()
        .to_string();
    cipher.attachments = Some(vec![Attachment {
        id: "att-1".into(),
        url: None,
        file_name: Some(name.clone()),
        key: Some(wrapped.clone()),
        size: Some(body.len().to_string()),
        size_name: None,
    }]);
    Mock::given(method("GET"))
        .and(path("/api/ciphers/item-1/attachment/att-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "att-1",
            "url": format!("{}/attachments/item-1/att-1?token=t", fake.server.uri()),
            "fileName": name,
            "key": wrapped,
            "size": body.len().to_string(),
        })))
        .mount(&fake.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/attachments/item-1/att-1"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&fake.server)
        .await;
    cipher
}

fn item_key(cipher: &Cipher, user_key: &SymmetricKey) -> SymmetricKey {
    let bytes = cipher
        .key
        .as_deref()
        .unwrap()
        .parse::<EncString>()
        .unwrap()
        .decrypt(user_key)
        .unwrap();
    SymmetricKey::from_bytes(&bytes).unwrap()
}

/// Opens the file the way Bitwarden's importer does: the KDF over the salt text, stretched.
fn open_export(file: &Path, password: &str) -> Value {
    let envelope: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    assert_eq!(envelope["encrypted"], true);
    assert_eq!(envelope["passwordProtected"], true);
    let kdf = Kdf::from_wire(
        u8::try_from(envelope["kdfType"].as_u64().unwrap()).unwrap(),
        u32::try_from(envelope["kdfIterations"].as_u64().unwrap()).unwrap(),
        None,
        None,
    )
    .unwrap();
    let salt = envelope["salt"].as_str().unwrap();
    let key = MasterKey::derive_with_salt(password.as_bytes(), salt.as_bytes(), &kdf)
        .unwrap()
        .stretch();
    let data = envelope["data"]
        .as_str()
        .unwrap()
        .parse::<EncString>()
        .unwrap()
        .decrypt_string(&key)
        .unwrap();
    serde_json::from_str(&data).unwrap()
}

async fn set_password(vault: &impl VaultService) {
    vault
        .set_backup_password(
            Zeroizing::new(PASSWORD.into()),
            Some(Zeroizing::new(BACKUP_PASSWORD.into())),
        )
        .await
        .unwrap();
}

fn scheduled(dir: &Path, keep: u32) -> BackupRequest {
    BackupRequest {
        folder: dir.to_owned(),
        mode: BackupMode::Scheduled { keep },
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_backup_writes_an_importable_json_and_an_encrypted_zip() {
    let fake = Fake::start().await;
    let cipher = login_with_attachment(&fake).await;
    let harness = logged_in(&fake, vec![cipher, fake.login("item-2", "Mail", "pw2")]).await;
    let vault = &harness.vault;
    let dir = folder();
    set_password(vault).await;

    let outcome = vault.backup(scheduled(&dir, 3)).await.unwrap();
    assert_eq!(outcome.items, 2);
    assert_eq!((outcome.attachments, outcome.skipped_attachments), (1, 0));
    assert!(!outcome.unchanged);
    let names = files_in(&dir);
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        names
            .iter()
            .all(|name| name.starts_with("vaultkeeper-backup_user@example.com-127.0.0.1-"))
    );
    assert_eq!(outcome.file.parent(), Some(dir.as_path()));

    let export = open_export(&outcome.file, BACKUP_PASSWORD);
    assert_eq!(export["encrypted"], false);
    let items = export["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "two items and the zip's password note");
    let login = items.iter().find(|item| item["id"] == "item-1").unwrap();
    assert_eq!(login["login"]["password"], "s3cret");
    let note = items
        .iter()
        .find(|item| {
            item["name"]
                .as_str()
                .unwrap()
                .starts_with("Vaultkeeper backup attachments")
        })
        .unwrap();
    let zip_password = note["fields"][0]["value"].as_str().unwrap();
    assert_eq!(zip_password.len(), 32);
    assert_ne!(zip_password, BACKUP_PASSWORD);

    let zip_path = outcome.attachments_file.clone().unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&zip_path).unwrap()).unwrap();
    assert_eq!(zip.len(), 1);
    assert!(
        zip.by_name("item-1/passport.pdf").is_err(),
        "the entry is encrypted"
    );
    let mut plain = Vec::new();
    zip.by_name_decrypt("item-1/passport.pdf", zip_password.as_bytes())
        .unwrap()
        .read_to_end(&mut plain)
        .unwrap();
    assert_eq!(plain, SCAN);

    let status = vault.backup_status().unwrap();
    assert!(status.password_set);
    assert!(status.last_success.is_some());
    assert_eq!(status.last_error, None);

    // Nothing changed: no second copy.
    let again = vault.backup(scheduled(&dir, 3)).await.unwrap();
    assert!(again.unchanged);
    assert_eq!(files_in(&dir), names);

    // No plaintext or part file was left anywhere we wrote.
    let temp = harness
        .dir
        .join("accounts")
        .join(common::USER_ID)
        .join("tmp");
    assert!(std::fs::read_dir(&temp).map_or(true, |mut entries| entries.next().is_none()));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A login with one attachment whose download answers `status`.
async fn login_with_failing_attachment(fake: &Fake, status: u16) -> Cipher {
    let mut cipher = fake.login("item-9", "Broken scan", "pw");
    let item_key = item_key(&cipher, &fake.user_key);
    let name = EncString::encrypt(b"scan.pdf", &item_key)
        .unwrap()
        .to_string();
    let wrapped = EncString::encrypt(&SymmetricKey::generate().to_bytes(), &item_key)
        .unwrap()
        .to_string();
    cipher.attachments = Some(vec![Attachment {
        id: "att-9".into(),
        url: None,
        file_name: Some(name.clone()),
        key: Some(wrapped.clone()),
        size: Some("100".into()),
        size_name: None,
    }]);
    Mock::given(method("GET"))
        .and(path("/api/ciphers/item-9/attachment/att-9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "att-9",
            "url": format!("{}/attachments/item-9/att-9?token=t", fake.server.uri()),
            "fileName": name,
            "key": wrapped,
            "size": "100",
        })))
        .mount(&fake.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/attachments/item-9/att-9"))
        .respond_with(ResponseTemplate::new(status))
        .mount(&fake.server)
        .await;
    cipher
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_run_that_loses_the_server_writes_nothing_and_stays_due() {
    let fake = Fake::start().await;
    let cipher = login_with_failing_attachment(&fake, 503).await;
    let harness = logged_in(&fake, vec![cipher]).await;
    let vault = &harness.vault;
    let dir = folder();
    set_password(vault).await;
    let error = vault.backup(scheduled(&dir, 3)).await.unwrap_err();
    assert!(matches!(error, Error::Offline), "{error:?}");
    assert_eq!(
        files_in(&dir),
        Vec::<String>::new(),
        "no partial set is published"
    );
    let status = vault.backup_status().unwrap();
    assert_eq!(status.last_success, None, "still due");
    assert_eq!(
        status.last_error, None,
        "a lost connection is retried, not a failure"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_attachment_is_counted_and_keeps_older_sets() {
    let fake = Fake::start().await;
    let cipher = login_with_failing_attachment(&fake, 404).await;
    let harness = logged_in(&fake, vec![cipher]).await;
    let vault = &harness.vault;
    let dir = folder();
    set_password(vault).await;
    // An older complete set of this account, which a worse run must not prune away.
    let id_hash = Sha256::digest(common::USER_ID.as_bytes());
    let tag = format!(
        "user@example.com-127.0.0.1-{}-{:02x}{:02x}{:02x}{:02x}",
        fake.url().port().unwrap(),
        id_hash[0],
        id_hash[1],
        id_hash[2],
        id_hash[3]
    );
    let old_set = format!("vaultkeeper-backup_{tag}_20200101-000000.json");
    std::fs::write(dir.join(&old_set), b"{}").unwrap();
    let first = vault.backup(scheduled(&dir, 1)).await.unwrap();
    assert_eq!((first.attachments, first.skipped_attachments), (0, 1));
    assert!(first.attachments_file.is_none(), "nothing readable, no zip");
    let status = vault.backup_status().unwrap();
    assert_eq!(status.skipped, 1);
    assert!(status.last_success.is_some());
    let older = files_in(&dir);
    assert_eq!(older.len(), 2, "{older:?}");
    assert!(
        older.contains(&old_set),
        "kept: this run left out more than the last one"
    );

    // Same data: nothing new is written for the same lasting gap.
    assert!(vault.backup(scheduled(&dir, 1)).await.unwrap().unchanged);
    assert_eq!(files_in(&dir), older);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_the_newest_sets_and_a_new_password_writes_a_new_copy() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("item-1", "Mail", "pw")]).await;
    let vault = &harness.vault;
    let dir = folder();
    std::fs::write(dir.join("unrelated.txt"), b"keep me").unwrap();
    set_password(vault).await;
    let first = vault.backup(scheduled(&dir, 1)).await.unwrap();
    assert!(first.attachments_file.is_none(), "no attachments, no zip");

    // A new password invalidates the copy in the folder even though the data is the same, and
    // makes a new backup due at once.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    vault
        .set_backup_password(
            Zeroizing::new(PASSWORD.into()),
            Some(Zeroizing::new("second password".into())),
        )
        .await
        .unwrap();
    assert_eq!(vault.backup_status().unwrap().last_success, None);
    let second = vault.backup(scheduled(&dir, 1)).await.unwrap();
    assert!(!second.unchanged);
    assert_eq!(
        files_in(&dir),
        [
            "unrelated.txt".to_owned(),
            second
                .file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ]
    );
    open_export(&second.file, "second password");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_needs_the_master_password_and_an_existing_folder() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("item-1", "Mail", "pw")]).await;
    let vault = &harness.vault;
    let dir = folder();
    let export = |master: &str, folder: PathBuf| BackupRequest {
        folder,
        mode: BackupMode::Export {
            master_password: Zeroizing::new(master.into()),
            password: Zeroizing::new("export pw".into()),
        },
    };

    let wrong = vault
        .backup(export("wrong", dir.clone()))
        .await
        .unwrap_err();
    assert!(matches!(wrong, Error::InvalidPassword), "{wrong:?}");
    let missing = vault
        .backup(export(PASSWORD, dir.join("unplugged")))
        .await
        .unwrap_err();
    assert!(matches!(missing, Error::Backup(_)), "{missing:?}");
    assert!(
        !dir.join("unplugged").exists(),
        "a missing folder is never created"
    );
    assert_eq!(files_in(&dir), Vec::<String>::new());

    let done = vault.backup(export(PASSWORD, dir.clone())).await.unwrap();
    let name = done
        .file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(name.starts_with("vaultkeeper-export_"), "{name}");
    assert_eq!(
        open_export(&done.file, "export pw")["items"][0]["name"],
        "Mail"
    );
    // An export is not a scheduled backup: the status is untouched.
    assert_eq!(vault.backup_status().unwrap().last_success, None);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scheduled_backup_without_a_password_is_a_recorded_failure() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("item-1", "Mail", "pw")]).await;
    let vault = &harness.vault;
    let dir = folder();
    let error = vault.backup(scheduled(&dir, 3)).await.unwrap_err();
    assert!(matches!(error, Error::Backup(_)), "{error:?}");
    let status = vault.backup_status().unwrap();
    assert!(!status.password_set);
    assert!(status.last_error.is_some());

    let refused = vault
        .set_backup_password(
            Zeroizing::new("not it".into()),
            Some(Zeroizing::new(BACKUP_PASSWORD.into())),
        )
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");

    vault.lock();
    let locked = vault.backup(scheduled(&dir, 3)).await.unwrap_err();
    assert!(matches!(locked, Error::Locked), "{locked:?}");
    assert_eq!(files_in(&dir), Vec::<String>::new());
    std::fs::remove_dir_all(dir).unwrap();
}
