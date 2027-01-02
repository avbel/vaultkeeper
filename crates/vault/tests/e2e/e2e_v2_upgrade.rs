//! Upgrading a V1 account to V2 from Vaultkeeper (Settings → Upgrade) against the e2e
//! Vaultwarden (scripts/e2e.sh): every item, folder, Send and attachment reads the same before
//! and after, on this device and on a fresh one, and the server holds what official clients
//! write (personal items as sealed blobs, organization items untouched).

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::support;

use std::{collections::BTreeMap, path::Path, sync::Arc};

use chrono::{DateTime, Utc};
use serde_json::Value;
use support::{
    KdfChoice, TestAccount, TestVault, create_org, drafts, enc, env, eventually, raw_session,
    register,
    server_proxy::{RotationFault, ServerProxy},
    unix_now, wait_until,
};
use vk_api::key_rotation::FORCE_UPGRADE_V2_ENCRYPTION;
use vk_crypto::{EncString, SymmetricKey};
use vk_vault::{
    NewPasskey, PasskeyTarget, UnsupportedEncryption, Vault, VaultService,
    model::{
        AccountEncryption, BackupMode, BackupRequest, Filter, FolderView, ItemData, ItemDraft,
        ItemId, ItemSummary, RecordData, RecordKind, SendDraft, SessionState,
    },
};
use zeroize::Zeroizing;

const PIN: &str = "2468";
const RP_ID: &str = "passkey.example";

/// What one item shows, from the list to its attachments' contents.
#[derive(PartialEq, Eq)]
struct ItemState {
    summary: ItemSummary,
    draft: ItemDraft,
    /// Each date as an instant: the server writes microseconds, a sealed item milliseconds.
    history: Vec<(Zeroizing<String>, DateTime<Utc>)>,
    attachments: BTreeMap<String, Vec<u8>>,
}

#[derive(PartialEq, Eq)]
struct VaultState {
    items: BTreeMap<String, ItemState>,
    folders: Vec<FolderView>,
    sends: Vec<(String, SendDraft)>,
    passkeys: Vec<(String, Vec<u8>, String, bool)>,
}

impl VaultState {
    /// Names what differs, as the states hold secrets and print nothing.
    fn assert_same(&self, expected: &Self, place: &str) {
        let names = |state: &Self| state.items.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(self), names(expected), "{place}: the items listed");
        for (name, item) in &expected.items {
            let seen = &self.items[name];
            assert!(seen.summary == item.summary, "{place}: {name}'s summary");
            assert!(seen.draft == item.draft, "{place}: {name}'s fields");
            assert!(
                seen.history == item.history,
                "{place}: {name}'s password history"
            );
            assert!(
                seen.attachments == item.attachments,
                "{place}: {name}'s attachments"
            );
        }
        assert_eq!(self.folders, expected.folders, "{place}: the folders");
        assert!(self.sends == expected.sends, "{place}: the Sends");
        assert_eq!(self.passkeys, expected.passkeys, "{place}: the passkeys");
    }
}

async fn read_state(vault: &Vault, work: &Path) -> VaultState {
    let mut summaries: BTreeMap<Arc<str>, ItemSummary> = BTreeMap::new();
    for filter in [
        Filter::default(),
        Filter {
            archive: true,
            ..Filter::default()
        },
        Filter {
            trash: true,
            ..Filter::default()
        },
    ] {
        for summary in vault.search("", &filter).unwrap().iter() {
            summaries.insert(Arc::clone(&summary.id.0), summary.clone());
        }
    }
    let mut items = BTreeMap::new();
    for summary in summaries.into_values() {
        let id = summary.id.clone();
        let mut draft = vault.draft(&id).unwrap();
        // The upgrade rewrites every personal item, so the server dates them anew.
        draft.revision_date = None;
        let mut attachments = BTreeMap::new();
        for attachment in vault.attachments(&id).unwrap() {
            let target = work.join(format!("{}-{}", id.0, attachment.id));
            vault
                .download_attachment(&id, &attachment.id, target.clone())
                .await
                .unwrap();
            attachments.insert(
                attachment.file_name.to_string(),
                std::fs::read(&target).unwrap(),
            );
            std::fs::remove_file(&target).unwrap();
        }
        items.insert(
            summary.name.to_string(),
            ItemState {
                history: vault
                    .password_history(&id)
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.password, entry.last_used.parse().unwrap()))
                    .collect(),
                summary,
                draft,
                attachments,
            },
        );
    }
    let sends = vault
        .sends()
        .unwrap()
        .into_iter()
        .map(|send| {
            let draft = vault.send_draft(&send.id).unwrap();
            (send.name.to_string(), draft)
        })
        .collect();
    let passkeys = vault
        .passkeys_for(RP_ID)
        .unwrap()
        .into_iter()
        .map(|found| {
            (
                found.summary.name.to_string(),
                found.credential_id,
                found.user_name,
                found.discoverable,
            )
        })
        .collect();
    VaultState {
        items,
        folders: vault.folders().unwrap(),
        sends,
        passkeys,
    }
}

fn record(name: &str, kind: RecordKind, values: &[&str]) -> ItemDraft {
    let values = values
        .iter()
        .map(|value| Zeroizing::new((*value).to_owned()))
        .collect();
    drafts::base(
        name,
        ItemData::Record(RecordData::from_values(kind, values)),
    )
}

/// A login from before item keys: its fields and its attachment key under the user key.
async fn create_keyless_login(
    server: &support::RawSession,
    account: &TestAccount,
    name: &str,
) -> String {
    let request = vk_api::models::CipherRequest {
        r#type: 1,
        name: Some(enc(name, &account.user_key)),
        notes: Some(enc("from an old client", &account.user_key)),
        login: Some(vk_api::models::Login {
            username: Some(enc("legacy-user", &account.user_key)),
            password: Some(enc("legacy-pass", &account.user_key)),
            ..vk_api::models::Login::default()
        }),
        ..vk_api::models::CipherRequest::default()
    };
    server
        .client
        .create_cipher(&server.token, &request, &[])
        .await
        .unwrap()
        .id
}

fn attach(work: &Path, name: &str, contents: &[u8]) -> std::path::PathBuf {
    let source = work.join(name);
    std::fs::write(&source, contents).unwrap();
    source
}

fn is_blob(cipher: &vk_api::models::Cipher) -> bool {
    cipher.extra.get("data").and_then(Value::as_str).is_some() && cipher.name.is_none()
}

/// The user's request (2026-12-21): an account upgraded here keeps everything, here and when a
/// fresh Vaultkeeper signs in to it; PIN unlock keeps working; other sessions stay signed in.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_upgraded_here_keeps_every_item_here_and_on_a_fresh_device() {
    let env = env();
    let account = register(&env, KdfChoice::Argon2id).await;
    let mut test = TestVault::new();
    test.login(&env.vw, &account).await;
    let vault = &test.vault;
    let server = raw_session(&env, &account).await;
    let work = test.data_dir.join("work");
    std::fs::create_dir_all(&work).unwrap();

    // Every kind of item, in every place an item can be.
    let folder = vault.create_folder("Work").await.unwrap();
    let mut keyed = drafts::login("Keyed login", "alice", "first-pass");
    keyed.folder_id = Some(Arc::clone(&folder.id));
    keyed.favorite = true;
    keyed.reprompt = true;
    let keyed = vault.save(None, keyed).await.unwrap();
    let mut edit = vault.draft(&keyed).unwrap();
    if let ItemData::Login { password, .. } = &mut edit.data {
        *password = Zeroizing::new("second-pass".into());
    }
    vault.save(Some(keyed.clone()), edit).await.unwrap();
    vault
        .upload_attachment(&keyed, attach(&work, "keyed.txt", b"under the item key"))
        .await
        .unwrap();

    let keyless = ItemId(Arc::from(
        create_keyless_login(&server, &account, "Keyless login").await,
    ));
    vault.sync().await.unwrap();
    vault
        .upload_attachment(&keyless, attach(&work, "legacy.txt", b"under the user key"))
        .await
        .unwrap();
    let stored = server.cipher(&keyless.0).await;
    assert!(stored.key.is_none(), "the old-style item has no item key");
    assert_eq!(stored.attachments.as_deref().map(<[_]>::len), Some(1));

    vault
        .save_passkey(
            PasskeyTarget::New {
                name: "Passkey site".to_owned(),
                username: "anne".to_owned(),
                uri: format!("https://{RP_ID}"),
            },
            NewPasskey {
                credential_id: vec![0xc3; 16],
                key_pkcs8: Zeroizing::new(b"pkcs8 stand-in".to_vec()),
                rp_id: RP_ID.to_owned(),
                rp_name: "Passkey".to_owned(),
                user_handle: b"handle".to_vec(),
                user_name: "anne".to_owned(),
                user_display_name: "Anne".to_owned(),
                discoverable: true,
            },
        )
        .await
        .unwrap();
    for draft in [
        drafts::note("Secure note"),
        drafts::card("Card"),
        drafts::identity("Identity"),
        drafts::ssh("SSH key"),
        record(
            "Bank account",
            RecordKind::BankAccount,
            &["Bank", "Ada", "12345678"],
        ),
        record(
            "Driver's license",
            RecordKind::DriversLicense,
            &["D-1234", "Ada"],
        ),
        record("Passport", RecordKind::Passport, &["P-9876", "Ada"]),
    ] {
        vault.save(None, draft).await.unwrap();
    }
    let archived = vault
        .save(None, drafts::note("Archived note"))
        .await
        .unwrap();
    vault.archive(&archived).await.unwrap();
    let trashed = vault
        .save(None, drafts::login("Trashed login", "bob", "gone"))
        .await
        .unwrap();
    vault.trash(&trashed).await.unwrap();

    let (org_id, collection_id) = create_org(&env, &server, &account.email).await;
    vault.sync().await.unwrap();
    let mut shared = drafts::login("Shared login", "team", "org-pass");
    shared.organization_id = Some(org_id.as_str().into());
    shared.collection_ids = vec![collection_id.as_str().into()];
    let shared = vault.save(None, shared).await.unwrap();

    let now = i64::try_from(unix_now()).unwrap();
    vault
        .save_send(
            None,
            SendDraft {
                name: "Door code".into(),
                text: Zeroizing::new("4711".into()),
                hidden: true,
                notes: Zeroizing::new("for the plumber".into()),
                deletion_date: now + 3 * 86_400,
                expiration_date: None,
                max_access_count: Some(3),
                hide_email: false,
                disabled: false,
                password: None,
                has_password: false,
            },
        )
        .await
        .unwrap();
    vault.set_pin(Zeroizing::new(PIN.into())).await.unwrap();
    vault.sync().await.unwrap();

    let mut before = read_state(vault, &work).await;
    assert_eq!(before.items.len(), 13);
    // The upgrade gives the old-style item its own key, the one change a summary may show.
    let keyless_flag = &mut before
        .items
        .get_mut("Keyless login")
        .unwrap()
        .summary
        .keyless;
    assert!(std::mem::replace(keyless_flag, false));
    let org_before = serde_json::to_value(server.cipher(&shared.0).await).unwrap();

    // The upgrade.
    vault
        .upgrade_encryption(Zeroizing::new(account.password.clone()))
        .await
        .unwrap();

    assert!(matches!(vault.state(), SessionState::Unlocked { .. }));
    let active = vault.accounts().into_iter().find(|a| a.active).unwrap();
    assert_eq!(
        active.encryption,
        Some(AccountEncryption::V2 {
            security_version: Some(2)
        })
    );
    let new_key = SymmetricKey::from_bytes(&vault.user_key().unwrap()).unwrap();
    assert!(new_key.is_cose());

    // The server holds the V2 format; the session from before the upgrade still works.
    let after_sync = server.client.sync(&server.token).await.unwrap();
    assert!(after_sync.profile.account_keys.is_some());
    for cipher in &after_sync.ciphers {
        if cipher.organization_id.is_some() {
            continue;
        }
        assert!(is_blob(cipher), "{} is not a sealed blob", cipher.id);
        let item_key: EncString = cipher.key.as_deref().unwrap().parse().unwrap();
        assert!(
            item_key.unwrap_key(&new_key).is_ok(),
            "{}'s item key",
            cipher.id
        );
    }
    let org_after = after_sync
        .ciphers
        .iter()
        .find(|cipher| cipher.id == *shared.0)
        .unwrap();
    assert_eq!(
        serde_json::to_value(org_after).unwrap(),
        org_before,
        "organization items are left as they are"
    );
    let upgraded_keyless = after_sync
        .ciphers
        .iter()
        .find(|cipher| cipher.id == *keyless.0)
        .unwrap();
    assert!(
        upgraded_keyless.key.is_some(),
        "the old-style item got an item key"
    );

    read_state(vault, &work)
        .await
        .assert_same(&before, "this device after the upgrade");

    // The PIN set before the upgrade opens the upgraded account, then holds its new key.
    vault.lock();
    vault
        .unlock_with_pin(Zeroizing::new(PIN.into()))
        .await
        .unwrap();
    assert_eq!(*vault.user_key().unwrap(), *new_key.to_bytes());

    // Without the upgrade token, only a PIN that now holds the new key still opens the account.
    vault.lock();
    let user_id = vault.accounts().into_iter().find(|a| a.active).unwrap().id;
    let record_path = test.account_dir(&user_id).join("account.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    assert!(
        record
            .as_object_mut()
            .unwrap()
            .remove("upgradeToken")
            .is_some(),
        "the upgrade keeps its token in the account record"
    );
    std::fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();
    test.restart();
    let vault = &test.vault;
    vault
        .unlock_with_pin(Zeroizing::new(PIN.into()))
        .await
        .unwrap();
    assert_eq!(*vault.user_key().unwrap(), *new_key.to_bytes());
    vault.sync().await.unwrap();
    read_state(vault, &work)
        .await
        .assert_same(&before, "this device after a PIN unlock");

    // New writes are blobs under the new key.
    let written = vault
        .save(None, drafts::login("After upgrade", "carol", "fresh"))
        .await
        .unwrap();
    assert!(is_blob(&server.cipher(&written.0).await));
    vault.delete_permanently(&written).await.unwrap();

    // A fresh Vaultkeeper signs in to the upgraded account and reads the same vault.
    let fresh = TestVault::new();
    fresh.login(&env.vw, &account).await;
    let fresh_work = fresh.data_dir.join("work");
    std::fs::create_dir_all(&fresh_work).unwrap();
    read_state(&fresh.vault, &fresh_work)
        .await
        .assert_same(&before, "a fresh device");
}

fn encryption(vault: &Vault) -> Option<AccountEncryption> {
    vault
        .accounts()
        .into_iter()
        .find(|account| account.active)
        .unwrap()
        .encryption
}

/// The user's decision (2026-12-21): like official clients, the upgrade starts by itself after
/// a master-password unlock when the server's `force-upgrade-v2-encryption` flag asks for it,
/// and never after a PIN unlock or without the flag. Vaultwarden doesn't serve the flag, so a
/// proxy adds it.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_flag_upgrades_after_a_password_unlock_but_not_after_a_pin_unlock() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let test = TestVault::new();
    let vault = &test.vault;

    // Without the flag, the check after login reads the config and leaves the account V1.
    test.login(&proxy.url(), &account).await;
    wait_until(|| proxy.config_reads() == 1).await;
    vault.sync().await.unwrap();
    assert_eq!(encryption(vault), Some(AccountEncryption::V1));

    // A PIN unlock never asks, even with the flag on.
    vault.set_pin(Zeroizing::new(PIN.into())).await.unwrap();
    vault.lock();
    proxy.set_flag(true);
    vault
        .unlock_with_pin(Zeroizing::new(PIN.into()))
        .await
        .unwrap();
    vault.sync().await.unwrap();
    assert_eq!(proxy.config_reads(), 1);
    assert_eq!(encryption(vault), Some(AccountEncryption::V1));

    // A master-password unlock with the flag on upgrades in the background.
    vault.lock();
    vault
        .unlock_with_password(Zeroizing::new(account.password.clone()))
        .await
        .unwrap();
    eventually(|| {
        let upgraded = matches!(encryption(vault), Some(AccountEncryption::V2 { .. }));
        async move { upgraded.then_some(()) }
    })
    .await;
    assert!(matches!(vault.state(), SessionState::Unlocked { .. }));
    let server = raw_session(&env, &account).await;
    let profile = server.client.sync(&server.token).await.unwrap().profile;
    assert!(profile.account_keys.is_some(), "the server holds V2 keys");

    // The PIN from before still opens the account.
    vault.lock();
    vault
        .unlock_with_pin(Zeroizing::new(PIN.into()))
        .await
        .unwrap();
}

fn password(account: &TestAccount) -> Zeroizing<String> {
    Zeroizing::new(account.password.clone())
}

fn account_record(test: &TestVault) -> Value {
    let user_id = test
        .vault
        .accounts()
        .into_iter()
        .find(|account| account.active)
        .unwrap()
        .id;
    let path = test.account_dir(&user_id).join("account.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The new key of the upgrade this device sent, from the token in its account record.
fn pending_key(test: &TestVault, account: &TestAccount) -> SymmetricKey {
    let record = account_record(test);
    let wrapped = record["upgradeToken"]["wrappedUserKey2"].as_str().unwrap();
    wrapped
        .parse::<EncString>()
        .unwrap()
        .unwrap_key(&account.user_key)
        .unwrap()
}

fn assert_unfinished(result: vk_vault::Result<impl std::fmt::Debug>) {
    let error = result.unwrap_err();
    assert!(
        matches!(
            error,
            vk_vault::Error::UnsupportedEncryption(UnsupportedEncryption::UpgradeUnfinished)
        ),
        "{error:?}"
    );
}

fn assert_syncing(result: vk_vault::Result<impl std::fmt::Debug>) {
    let error = result.unwrap_err();
    assert!(
        matches!(
            error,
            vk_vault::Error::UnsupportedEncryption(UnsupportedEncryption::UpgradeSyncing)
        ),
        "{error:?}"
    );
}

fn is_v2(vault: &Vault) -> bool {
    matches!(encryption(vault), Some(AccountEncryption::V2 { .. }))
}

/// Vaultwarden saves the rotated rows one by one and answers a database error with the same 400
/// as a refusal, so after a failed request this device can't tell how much the server took:
/// writes wait, and the retry keeps the key the first attempt sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_upgrade_blocks_writes_and_the_retry_keeps_its_key() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let vault = &test.vault;
    let server = raw_session(&env, &account).await;
    let folder = vault.create_folder("Work").await.unwrap();
    let item = vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::NotSent(500));
    vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap_err();
    assert_eq!(encryption(vault), Some(AccountEncryption::V1));
    assert_unfinished(vault.create_folder("Later").await);
    assert_unfinished(vault.save(None, drafts::login("Other", "bob", "pw")).await);
    let pending = pending_key(&test, &account);
    assert!(pending.is_cose());

    // A mistyped password on the retry keeps the key: an attempt without an answer may still
    // be writing under it.
    let typo = vault
        .upgrade_encryption(Zeroizing::new("not the password".into()))
        .await
        .unwrap_err();
    assert!(matches!(typo, vk_vault::Error::InvalidPassword), "{typo:?}");
    assert_eq!(pending_key(&test, &account).to_bytes(), pending.to_bytes());

    // As if an earlier attempt stopped after saving the folder under the new key.
    server
        .api(
            &env,
            reqwest::Method::PUT,
            &format!("api/folders/{}", folder.id),
            serde_json::json!({ "name": EncString::encrypt_text("Work", &pending).unwrap().to_string() }),
        )
        .await;

    // Refused, but with the folder above under its key: the key stays, and writes still wait.
    proxy.fail_next_rotation(RotationFault::NotSent(400));
    vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap_err();
    assert_unfinished(vault.create_folder("Later").await);
    assert_eq!(pending_key(&test, &account).to_bytes(), pending.to_bytes());

    vault.upgrade_encryption(password(&account)).await.unwrap();
    assert!(is_v2(vault));
    assert_eq!(*vault.user_key().unwrap(), *pending.to_bytes());
    vault.sync().await.unwrap();
    assert_eq!(
        vault
            .folders()
            .unwrap()
            .iter()
            .map(|folder| folder.name.to_string())
            .collect::<Vec<_>>(),
        ["Work"]
    );
    assert_eq!(vault.draft(&item).unwrap().name, "Site");
    vault.create_folder("Later").await.unwrap();
}

/// The server took the upgrade but its answer never arrived: the sync right after finds the
/// account on this device's new key and switches to it.
#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_whose_answer_was_lost_still_finishes() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let vault = &test.vault;
    let item = vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::AppliedButFailed);
    vault.upgrade_encryption(password(&account)).await.unwrap();
    assert!(is_v2(vault));
    assert_eq!(
        *vault.user_key().unwrap(),
        *pending_key(&test, &account).to_bytes()
    );
    assert_eq!(vault.draft(&item).unwrap().name, "Site");
    vault.create_folder("Later").await.unwrap();
}

/// The app stopped after the server took the upgrade and before this device learned of it: the
/// next master-password unlock finishes it, flag or not.
#[tokio::test(flavor = "multi_thread")]
async fn an_upgrade_cut_short_by_a_restart_finishes_at_the_next_unlock() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let mut test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let item = test
        .vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::AppliedThenSyncsFail);
    test.vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap_err();
    assert_eq!(encryption(&test.vault), Some(AccountEncryption::V1));
    assert_unfinished(test.vault.create_folder("Later").await);
    let pending = pending_key(&test, &account);

    test.restart();
    proxy.refuse_syncs(false);
    let vault = &test.vault;
    vault
        .unlock_with_password(password(&account))
        .await
        .unwrap();
    eventually(|| {
        let upgraded = is_v2(vault);
        async move { upgraded.then_some(()) }
    })
    .await;
    assert_eq!(*vault.user_key().unwrap(), *pending.to_bytes());
    assert_eq!(vault.draft(&item).unwrap().name, "Site");
    vault.create_folder("Later").await.unwrap();
    assert!(
        account_record(&test)["upgradedAt"].is_u64(),
        "the switch is recorded"
    );
}

/// A scheduled backup that ran during the upgrade saves its state, with the backup password
/// sealed under the V1 key, over the one the switch re-sealed: the next backup still opens it.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_password_sealed_under_the_old_key_still_opens_after_the_upgrade() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let vault = &test.vault;
    vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();
    vault
        .set_backup_password(
            password(&account),
            Some(Zeroizing::new("backup-pass".into())),
        )
        .await
        .unwrap();
    let user_id = vault.accounts().into_iter().find(|a| a.active).unwrap().id;
    let state_path = test
        .data_dir
        .join("backups")
        .join(format!("{user_id}.json"));
    let sealed_under_v1 = std::fs::read(&state_path).unwrap();

    vault.upgrade_encryption(password(&account)).await.unwrap();
    assert!(is_v2(vault));
    assert_ne!(
        std::fs::read(&state_path).unwrap(),
        sealed_under_v1,
        "the switch re-sealed the backup password"
    );
    std::fs::write(&state_path, &sealed_under_v1).unwrap();

    let folder = test.data_dir.join("backup-out");
    std::fs::create_dir_all(&folder).unwrap();
    let outcome = vault
        .backup(BackupRequest {
            folder,
            mode: BackupMode::Scheduled { keep: 3 },
        })
        .await
        .unwrap();
    assert_eq!(outcome.items, 1);
}

/// A refusal the server answered before writing anything (here a body over a proxy's limit)
/// leaves nothing under the attempt's key: the key goes, and the account stays writable.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_upgrade_that_wrote_nothing_leaves_the_account_writable() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let vault = &test.vault;
    vault.create_folder("Work").await.unwrap();
    vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::NotSent(413));
    vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap_err();
    assert_eq!(encryption(vault), Some(AccountEncryption::V1));
    assert!(account_record(&test).get("upgradeToken").is_none());
    vault.create_folder("Later").await.unwrap();

    vault.upgrade_encryption(password(&account)).await.unwrap();
    assert!(is_v2(vault));
}

/// The server took the upgrade but no sync followed (the network dropped): the vault in memory
/// and on disk is still the V1 one. It reads with the old key, also after a restart, and nothing
/// is written from it (a Send's seed would go back under the old key) until a sync replaces it.
#[tokio::test(flavor = "multi_thread")]
async fn items_read_after_the_switch_before_any_sync_and_after_a_restart() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let mut test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let folder = test.vault.create_folder("Work").await.unwrap();
    let mut draft = drafts::login("Site", "alice", "s3cret");
    draft.folder_id = Some(Arc::clone(&folder.id));
    let item = test.vault.save(None, draft).await.unwrap();
    let before = test.vault.draft(&item).unwrap();
    let credential = vec![0xa7; 16];
    let passkey = test
        .vault
        .save_passkey(
            PasskeyTarget::New {
                name: "Passkey site".to_owned(),
                username: "anne".to_owned(),
                uri: format!("https://{RP_ID}"),
            },
            NewPasskey {
                credential_id: credential.clone(),
                key_pkcs8: Zeroizing::new(b"pkcs8 stand-in".to_vec()),
                rp_id: RP_ID.to_owned(),
                rp_name: "Passkey".to_owned(),
                user_handle: b"handle".to_vec(),
                user_name: "anne".to_owned(),
                user_display_name: "Anne".to_owned(),
                discoverable: true,
            },
        )
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::SucceededThenSyncsFail);
    test.vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap();
    assert!(is_v2(&test.vault));
    assert!(test.vault.draft(&item).unwrap() == before, "read in memory");
    assert_syncing(test.vault.create_folder("Later").await);
    // A passkey sign-in only fails to store its counter.
    test.vault
        .set_passkey_counter(&passkey, &credential, 7)
        .await
        .unwrap();

    test.restart();
    let vault = &test.vault;
    vault
        .unlock_with_password(password(&account))
        .await
        .unwrap();
    assert!(
        vault.draft(&item).unwrap() == before,
        "read from vault.json"
    );
    assert_eq!(vault.folders().unwrap()[0].name.as_ref(), "Work");
    assert_syncing(vault.create_folder("Later").await);

    // "Upgrade" again finishes it with the sync.
    proxy.refuse_syncs(false);
    vault.upgrade_encryption(password(&account)).await.unwrap();
    vault.create_folder("Later").await.unwrap();
    let synced = vault.draft(&item).unwrap();
    assert_ne!(
        synced.revision_date, before.revision_date,
        "rotated on the server"
    );
    let content = |draft: ItemDraft| ItemDraft {
        revision_date: None,
        ..draft
    };
    assert!(content(synced) == content(before), "read from the V2 vault");
}

/// Logging out while an upgrade is unfinished keeps its key: the server may hold rows only it
/// opens. Signing back in finishes the upgrade with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unfinished_upgrade_survives_a_log_out_and_finishes_after_the_next_login() {
    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let proxy = ServerProxy::start(&env.vw, FORCE_UPGRADE_V2_ENCRYPTION).await;
    let test = TestVault::new();
    test.login(&proxy.url(), &account).await;
    let vault = &test.vault;
    let item = vault
        .save(None, drafts::login("Site", "alice", "s3cret"))
        .await
        .unwrap();

    proxy.fail_next_rotation(RotationFault::NotSent(500));
    vault
        .upgrade_encryption(password(&account))
        .await
        .unwrap_err();
    let pending = pending_key(&test, &account);
    vault.logout().await.unwrap();

    test.login(&proxy.url(), &account).await;
    eventually(|| {
        let upgraded = is_v2(vault);
        async move { upgraded.then_some(()) }
    })
    .await;
    assert_eq!(*vault.user_key().unwrap(), *pending.to_bytes());
    assert_eq!(vault.draft(&item).unwrap().name, "Site");
}
