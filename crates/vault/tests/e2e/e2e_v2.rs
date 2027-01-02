//! V2 (COSE) accounts against the e2e Vaultwarden (scripts/e2e.sh): accounts built from the
//! sdk-internal user vectors, whose `decrypted` values are what the vault must show. Personal
//! items are written as sealed blobs (Release B), checked here against the server's own JSON.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::support;

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use support::{
    KdfChoice, RawSession, TestAccount, TestVault, V2Account, create_org_with, decrypt, drafts,
    env, eventually, mail_count, names, org_key, proxy::Proxy, raw_session, register, register_v2,
    server_cipher_key, unix_now, vector_account_keys, vector_text, vector_user_key, wait_until,
};
use vk_crypto::{
    ContentKey, DataEnvelope, DataEnvelopeNamespace, EncString, Kdf, MasterKey, PublicKey,
    SymmetricKey,
};
use vk_vault::{
    Error, UnsupportedEncryption, Vault, VaultService,
    model::{
        CopyField, EmergencyAccessType, EmergencyGrant, EmergencyReply, EmergencyRequest,
        EmergencyStatus, Filter, ItemId, LoginStep, SendDraft, SessionState,
    },
};
use vk_vault::{NewPasskey, PasskeyTarget};
use zeroize::Zeroizing;

const VECTORS: [&str; 2] = ["v2-pbkdf2-blob", "v2-argon2id-blob"];

fn decrypted<'a>(account: &'a V2Account, index: usize, pointer: &str) -> &'a str {
    vector_text(
        &account.vector,
        &format!("/vault/ciphers/{index}/decrypted{pointer}"),
    )
}

fn find(vault: &Vault, name: &str) -> ItemId {
    vault
        .search("", &Filter::default())
        .unwrap()
        .iter()
        .find(|item| &*item.name == name)
        .unwrap_or_else(|| panic!("{name} is listed"))
        .id
        .clone()
}

/// The item key of a personal cipher: type 7 under a V2 user key.
fn item_key(cipher: &vk_api::models::Cipher, user_key: &SymmetricKey) -> SymmetricKey {
    cipher
        .key
        .as_deref()
        .unwrap()
        .parse::<EncString>()
        .unwrap()
        .unwrap_key(user_key)
        .unwrap()
}

/// The server's copy of a blob cipher, opened as another client would: the content of
/// `{"version": "1", "content": …}` as JSON.
fn open_blob(cipher: &vk_api::models::Cipher, user_key: &SymmetricKey) -> Value {
    let data = cipher
        .extra
        .get("data")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("not a blob: {:?}", cipher.extra.keys().collect::<Vec<_>>()));
    let data: Value = serde_json::from_str(data).unwrap();
    assert_eq!(data["format_version"], 1);
    let item = item_key(cipher, user_key);
    let cek = ContentKey::unwrap(
        &data["wrapped_cek"].as_str().unwrap().parse().unwrap(),
        &item,
    )
    .unwrap();
    let envelope: DataEnvelope = data["envelope"].as_str().unwrap().parse().unwrap();
    let blob: Value = envelope
        .unseal(DataEnvelopeNamespace::VaultItem, &cek)
        .unwrap();
    assert_eq!(blob["version"], "1");
    assert!(
        cipher.login.is_none() && cipher.notes.is_none() && cipher.fields.is_none(),
        "a blob cipher keeps nothing outside its data"
    );
    blob["content"].clone()
}

/// Steps 1 to 5 of plan §7.2: login and unlock, list, search and reveal, PIN and offline unlock,
/// folders and Sends, for each KDF.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_account_reads_its_vault_and_writes_folders_and_sends() {
    let env = env();
    for vector in VECTORS {
        let v2 = register_v2(&env, vector).await;
        let proxy = Proxy::start(&env.vw).await;
        let mut test = TestVault::new();
        test.login(&proxy.url(), &v2.account).await;
        let vault = &test.vault;

        // Read: every blob cipher of the vector, with its decrypted values.
        let mut listed = names(vault);
        listed.sort();
        let mut expected: Vec<String> = (0..2)
            .map(|index| decrypted(&v2, index, "/name").to_owned())
            .collect();
        expected.sort();
        assert_eq!(listed, expected, "{vector}");
        let keyed = find(vault, decrypted(&v2, 0, "/name"));
        assert_eq!(
            &*vault.reveal(&keyed, CopyField::Password).unwrap(),
            decrypted(&v2, 0, "/login/password")
        );
        assert_eq!(
            &*vault.reveal(&keyed, CopyField::Username).unwrap(),
            decrypted(&v2, 0, "/login/username")
        );
        let found = vault.search("keyed", &Filter::default()).unwrap();
        assert_eq!(found.len(), 1);
        let draft = vault.draft(&keyed).unwrap();
        assert_eq!(draft.notes.as_str(), decrypted(&v2, 0, "/notes"));
        let folders = vault.folders().unwrap();
        assert!(
            folders
                .iter()
                .any(|folder| folder.id.as_ref() == v2.folder_id && &*folder.name == "Test Folder"),
            "{folders:?}"
        );

        // Folders: type 7 under the user key, as official clients write them.
        let server = raw_session(&env, &v2.account).await;
        let created = vault.create_folder("Made by Vaultkeeper").await.unwrap();
        vault
            .rename_folder(&created.id, "Renamed by Vaultkeeper")
            .await
            .unwrap();
        let sync = server.client.sync(&server.token).await.unwrap();
        let stored = sync
            .folders
            .iter()
            .find(|folder| *folder.id == *created.id)
            .unwrap();
        assert!(stored.name.starts_with("7."), "{}", stored.name);
        assert_eq!(
            decrypt(Some(&stored.name), &v2.account.user_key),
            "Renamed by Vaultkeeper"
        );

        // Sends: the vector's own (argon2id only) reads, and a new one has a type-7 seed.
        if let Some(send) = v2.vector["vault"]["sends"].get(0) {
            let name = vector_text(send, "/decrypted/name");
            let listed = vault.sends().unwrap();
            let theirs = listed.iter().find(|item| &*item.name == name).unwrap();
            assert_eq!(
                vault.send_draft(&theirs.id).unwrap().text.as_str(),
                vector_text(send, "/decrypted/text/text")
            );
        }
        let now = i64::try_from(unix_now()).unwrap();
        let ours = vault
            .save_send(
                None,
                SendDraft {
                    name: "V2 note".into(),
                    text: Zeroizing::new("sent from a V2 account".into()),
                    hidden: false,
                    notes: Zeroizing::default(),
                    deletion_date: now + 86_400,
                    expiration_date: None,
                    max_access_count: None,
                    hide_email: false,
                    disabled: false,
                    password: None,
                    has_password: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            vault.send_draft(&ours.id).unwrap().text.as_str(),
            "sent from a V2 account"
        );
        let sync = server.client.sync(&server.token).await.unwrap();
        let stored = sync.sends.iter().find(|send| *send.id == *ours.id).unwrap();
        assert!(stored.key.starts_with("7."), "{}", stored.key);

        // PIN unlock, then an offline unlock from the cache.
        vault.set_pin(Zeroizing::new("2468".into())).await.unwrap();
        vault.lock();
        vault
            .unlock_with_pin(Zeroizing::new("2468".into()))
            .await
            .unwrap();
        assert_eq!(names(vault).len(), 2);
        proxy.stop();
        test.restart();
        let vault = &test.vault;
        assert!(matches!(vault.state(), SessionState::Locked { .. }));
        vault
            .unlock_with_password(Zeroizing::new(v2.account.password.clone()))
            .await
            .unwrap();
        assert_eq!(
            &*vault
                .reveal(
                    &find(vault, decrypted(&v2, 0, "/name")),
                    CopyField::Password
                )
                .unwrap(),
            decrypted(&v2, 0, "/login/password")
        );
    }
}

/// Step 6: a V2 member reads and writes organization items, which stay in the legacy format.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_member_reads_and_writes_organization_items() {
    let env = env();
    let v2 = register_v2(&env, VECTORS[0]).await;
    let server = raw_session(&env, &v2.account).await;
    let public = STANDARD
        .decode(vector_text(&v2.vector, "/rawCryptographicState/publicKey"))
        .unwrap();
    let wrapped = PublicKey::from_spki_der(&public)
        .unwrap()
        .encrypt(support::ORG_KEY)
        .unwrap()
        .to_string();
    let (org_id, collection_id) = create_org_with(&env, &server, &v2.account.email, &wrapped).await;

    let test = TestVault::new();
    test.login(&env.vw, &v2.account).await;
    let vault = &test.vault;
    let mut draft = drafts::login("Team wiki", "team", "wiki-pass");
    draft.organization_id = Some(org_id.as_str().into());
    draft.collection_ids = vec![collection_id.as_str().into()];
    let wiki = vault.save(None, draft).await.unwrap();
    let stored = server.cipher(&wiki.0).await;
    let key = server_cipher_key(&stored, &org_key());
    assert_eq!(decrypt(stored.name.as_deref(), &key), "Team wiki");

    let mut edit = vault.draft(&wiki).unwrap();
    edit.name = "Team wiki (edited)".into();
    vault.save(Some(wiki.clone()), edit).await.unwrap();
    let stored = server.cipher(&wiki.0).await;
    assert_eq!(decrypt(stored.name.as_deref(), &key), "Team wiki (edited)");
    assert_eq!(
        &*vault.reveal(&wiki, CopyField::Password).unwrap(),
        "wiki-pass"
    );
}

/// Step 7: a new device logs in with a V2 session's approval and opens the vault.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_session_approves_a_device_login() {
    let env = env();
    let v2 = register_v2(&env, VECTORS[0]).await;
    let approver = TestVault::new();
    approver.login(&env.vw, &v2.account).await;

    // Vaultwarden takes login requests only from devices that logged in to the account before.
    let requester = TestVault::new();
    requester.login(&env.vw, &v2.account).await;
    requester.vault.logout().await.unwrap();
    requester
        .vault
        .start_device_login(env.vw.clone(), v2.account.email.clone())
        .await
        .unwrap();
    // A sync fetches the requests too, should the websocket announcement be missed.
    eventually(|| async {
        let _ = approver.vault.sync().await;
        (!approver.vault.auth_requests().is_empty()).then_some(())
    })
    .await;
    let request = approver.vault.auth_requests().remove(0);
    approver
        .vault
        .answer_auth_request(&request.id, true)
        .await
        .unwrap();
    let step = eventually(|| async {
        match requester.vault.device_login(None, None).await.unwrap() {
            LoginStep::DeviceApprovalPending => None,
            step => Some(step),
        }
    })
    .await;
    assert_eq!(step, LoginStep::Done);
    assert_eq!(
        &*requester
            .vault
            .reveal(
                &find(&requester.vault, decrypted(&v2, 0, "/name")),
                CopyField::Password
            )
            .unwrap(),
        decrypted(&v2, 0, "/login/password")
    );
}

async fn overview(vault: &impl VaultService) -> vk_vault::model::EmergencyOverview {
    match vault.emergency(EmergencyRequest::Overview).await.unwrap() {
        EmergencyReply::Overview(overview) => overview,
        _ => panic!("expected an overview"),
    }
}

fn only(grants: &[EmergencyGrant]) -> &EmergencyGrant {
    assert_eq!(grants.len(), 1, "exactly one grant");
    &grants[0]
}

/// The invitation mail carries a link whose query holds `id` and `token`.
async fn invite_link_token(env: &support::Env, to: &str, before: u64) -> (String, String) {
    let search = eventually(|| async {
        let mut url = env.mailpit.join("api/v1/search").unwrap();
        url.query_pairs_mut()
            .append_pair("query", &format!("to:\"{to}\""));
        let found: Value = env
            .http
            .get(url)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (found["messages_count"].as_u64().unwrap_or(0) > before).then_some(found)
    })
    .await;
    let id = search["messages"][0]["ID"].as_str().unwrap();
    let message: Value = env
        .http
        .get(env.mailpit.join(&format!("api/v1/message/{id}")).unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = message["Text"].as_str().unwrap();
    let link = text
        .split_whitespace()
        .find(|word| word.contains("token="))
        .unwrap_or_else(|| panic!("no link in mail: {text}"))
        .trim_matches(|c| c == '<' || c == '>' || c == '(' || c == ')');
    let query = link.split('?').nth(1).unwrap();
    let pair = |name: &str| {
        query
            .split('&')
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no {name} in {link}"))
            .to_owned()
    };
    (pair("id"), pair("token"))
}

/// Invite, accept, confirm, request and approve a view grant; returns its id.
async fn approved_view_grant(
    env: &support::Env,
    grantor: &Vault,
    grantee: &Vault,
    grantee_email: &str,
) -> Arc<str> {
    let before = mail_count(env, grantee_email).await;
    grantor
        .emergency(EmergencyRequest::Invite {
            email: grantee_email.to_owned(),
            access: EmergencyAccessType::View,
            wait_time_days: 1,
        })
        .await
        .unwrap();
    let (id, token) = invite_link_token(env, grantee_email, before).await;
    grantee
        .emergency(EmergencyRequest::Accept {
            id: Arc::from(id.as_str()),
            token,
        })
        .await
        .unwrap();
    let grant_id = Arc::clone(&only(&overview(grantor).await.trusted).id);
    let EmergencyReply::Fingerprint(phrase) = grantor
        .emergency(EmergencyRequest::Fingerprint {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap()
    else {
        panic!("expected a fingerprint");
    };
    grantor
        .emergency(EmergencyRequest::Confirm {
            id: Arc::clone(&grant_id),
            fingerprint: phrase,
        })
        .await
        .unwrap();
    assert_eq!(
        only(&overview(grantee).await.granted).status,
        EmergencyStatus::Confirmed
    );
    grantee
        .emergency(EmergencyRequest::Initiate {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap();
    grantor
        .emergency(EmergencyRequest::Approve {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap();
    grant_id
}

async fn view(grantee: &Vault, grant_id: &Arc<str>) -> Vec<String> {
    let EmergencyReply::Vault(vault) = grantee
        .emergency(EmergencyRequest::View {
            id: Arc::clone(grant_id),
        })
        .await
        .unwrap()
    else {
        panic!("expected a vault");
    };
    assert_eq!(vault.unreadable, 0);
    vault
        .items
        .into_iter()
        .map(|item| item.draft.name)
        .collect()
}

/// Step 8: emergency view works both ways between a V1 and a V2 account.
#[tokio::test(flavor = "multi_thread")]
async fn emergency_view_works_between_v1_and_v2_accounts() {
    let env = env();
    let v2 = register_v2(&env, VECTORS[0]).await;
    let v1 = register(&env, KdfChoice::Pbkdf2).await;
    let v2_vault = TestVault::new();
    let v1_vault = TestVault::new();
    v2_vault.login(&env.vw, &v2.account).await;
    v1_vault.login(&env.vw, &v1).await;
    v1_vault
        .vault
        .save(None, drafts::login("Family bank", "grantor", "hunter2"))
        .await
        .unwrap();

    // A V1 grantee reads the V2 grantor's sealed items.
    let grant = approved_view_grant(&env, &v2_vault.vault, &v1_vault.vault, &v1.email).await;
    let mut seen = view(&v1_vault.vault, &grant).await;
    seen.sort();
    let mut expected: Vec<String> = (0..2)
        .map(|index| decrypted(&v2, index, "/name").to_owned())
        .collect();
    expected.sort();
    assert_eq!(seen, expected);

    // And a V2 grantee reads a V1 grantor's items.
    let grant =
        approved_view_grant(&env, &v1_vault.vault, &v2_vault.vault, &v2.account.email).await;
    assert_eq!(view(&v2_vault.vault, &grant).await, ["Family bank"]);

    // Like official clients, a V1 grantor is not upgraded: the grantee's key would be lost.
    let refused = v1_vault
        .vault
        .upgrade_encryption(Zeroizing::new(v1.password.clone()))
        .await;
    assert!(
        matches!(
            refused,
            Err(Error::UnsupportedEncryption(
                UnsupportedEncryption::UpgradeBlocked(vk_vault::UpgradeBlocker::EmergencyAccess)
            ))
        ),
        "{refused:?}"
    );
}

/// A V1 account whose RSA key pair is the vector's, so that a later upgrade to the vector's V2
/// state keeps the public key, as the server requires.
async fn register_v1_with_vector_keys(env: &support::Env, vector: &Value) -> TestAccount {
    let email = support::unique_email("upgrade");
    let password = format!("pw-{}", uuid::Uuid::new_v4().simple());
    let kdf = Kdf::from_wire(0, 600_000, None, None).unwrap();
    let master = MasterKey::derive(password.as_bytes(), &email, &kdf).unwrap();
    let hash = master.server_hash(password.as_bytes());
    let user_key = SymmetricKey::generate();
    let protected = EncString::encrypt(&user_key.to_bytes(), &master.stretch()).unwrap();
    let private_der = STANDARD
        .decode(vector_text(vector, "/rawCryptographicState/privateKey"))
        .unwrap();
    let private_key = EncString::encrypt(&private_der, &user_key).unwrap();
    let token = env
        .http
        .post(
            env.vw
                .join("identity/accounts/register/send-verification-email")
                .unwrap(),
        )
        .json(&json!({ "email": email, "name": "E2E" }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let response = env
        .http
        .post(env.vw.join("identity/accounts/register/finish").unwrap())
        .json(&json!({
            "email": email,
            "masterPasswordHash": hash,
            "key": protected.to_string(),
            "kdf": 0,
            "kdfIterations": 600_000,
            "keys": {
                "encryptedPrivateKey": private_key.to_string(),
                "publicKey": vector_text(vector, "/rawCryptographicState/publicKey"),
            },
            "emailVerificationToken": token.trim().trim_matches('"'),
        }))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "{}",
        response.text().await.unwrap()
    );
    TestAccount {
        email,
        password,
        hash,
        user_key,
        kdf,
    }
}

/// What an official client does when it upgrades a V1 account: `rotate-user-keys` with the new
/// V2 state and an upgrade token, which keeps the other sessions logged in.
async fn upgrade_to_v2(
    env: &support::Env,
    session: &RawSession,
    account: &TestAccount,
    vector: &Value,
) -> SymmetricKey {
    let new_key = vector_user_key(vector);
    let master =
        MasterKey::derive(account.password.as_bytes(), &account.email, &account.kdf).unwrap();
    let wrapped = EncString::encrypt(&new_key.to_bytes(), &master.stretch()).unwrap();
    let key_id = vector_text(vector, "/rawCryptographicState/userKeyId");
    let keys = vector_account_keys(vector);
    session
        .api(
            env,
            reqwest::Method::POST,
            "api/accounts/key-management/rotate-user-keys",
            json!({
                "wrappedAccountCryptographicState": {
                    "publicKeyEncryptionKeyPair": keys["publicKeyEncryptionKeyPair"],
                    "signatureKeyPair": keys["signatureKeyPair"],
                    "securityState": keys["securityState"],
                },
                "unlockData": {
                    "emergencyAccessUnlockData": [],
                    "organizationAccountRecoveryUnlockData": [],
                    "passkeyUnlockData": [],
                    "deviceKeyUnlockData": [],
                    "v2UpgradeToken": {
                        "wrappedUserKey1": EncString::wrap_key(&new_key, &account.user_key).unwrap().to_string(),
                        "wrappedUserKey2": EncString::wrap_key(&account.user_key, &new_key).unwrap().to_string(),
                    },
                },
                "accountData": {"ciphers": [], "folders": [], "sends": []},
                "unlockMethodData": {
                    "unlockMethod": 1,
                    "masterPasswordUnlockData": {
                        "salt": account.email,
                        "kdf": {"kdfType": 0, "iterations": 600_000},
                        "masterKeyWrappedUserKey": wrapped.to_string(),
                        "containedKeyId": key_id,
                    },
                    "keyConnectorKeyWrappedUserKey": null,
                },
                "newUserKeyId": key_id,
            }),
        )
        .await;
    new_key
}

/// Step 10 and review R3: another client upgrades the account to V2 while this one is unlocked
/// with a PIN set. The next sync locks the vault, the PIN no longer opens it and is forgotten, and
/// the master password unlocks the upgraded account.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_upgrade_elsewhere_locks_the_vault_and_forgets_the_pin() {
    let env = env();
    let vector = support::load_vector(VECTORS[0]);
    let account = register_v1_with_vector_keys(&env, &vector).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let vault = &test.vault;
    vault.set_pin(Zeroizing::new("1357".into())).await.unwrap();

    // The account is empty, so the upgrade has no items to carry over.
    let other = raw_session(&env, &account).await;
    let new_key = upgrade_to_v2(&env, &other, &account, &vector).await;

    // The server's push may get there first, also while this sync waits for its reply, which is
    // then dropped as `Ok`; either way the vault locks.
    let synced = vault.sync().await;
    assert!(
        matches!(
            synced,
            Ok(())
                | Err(
                    Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)
                        | Error::Locked
                )
        ),
        "{synced:?}"
    );
    assert!(matches!(vault.state(), SessionState::Locked { .. }));

    // When the server's push locked the vault first, the cached keys are still the old ones: the
    // PIN opens it once, and the sync that follows sees the new keys and locks it again.
    let by_pin = vault.unlock_with_pin(Zeroizing::new("1357".into())).await;
    match by_pin {
        Err(Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)) => {}
        Ok(()) => {
            let synced = vault.sync().await;
            assert!(
                matches!(
                    synced,
                    Err(
                        Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)
                            | Error::Locked
                    )
                ),
                "{synced:?}"
            );
            wait_until(|| matches!(vault.state(), SessionState::Locked { .. })).await;
        }
        other => panic!("{other:?}"),
    }
    let again = vault.unlock_with_pin(Zeroizing::new("1357".into())).await;
    assert!(matches!(again, Err(Error::PinUnavailable)), "{again:?}");

    vault
        .unlock_with_password(Zeroizing::new(account.password.clone()))
        .await
        .unwrap();
    // The upgraded account writes its personal items as blobs under the new user key.
    let id = vault
        .save(None, drafts::login("After upgrade", "u", "p"))
        .await
        .unwrap();
    let stored = raw_session(&env, &account).await.cipher(&id.0).await;
    assert_eq!(open_blob(&stored, &new_key)["name"], "After upgrade");
    vault.create_folder("Still works").await.unwrap();
}

/// Step 11 (Release B): personal items of a V2 account are created, edited, given attachments
/// and passkeys, and moved to an organization; the server's copy is a blob another client opens.
#[tokio::test(flavor = "multi_thread")]
async fn a_v2_account_writes_its_personal_items_as_blobs() {
    let env = env();
    let v2 = register_v2(&env, VECTORS[0]).await;
    let test = TestVault::new();
    test.login(&env.vw, &v2.account).await;
    let vault = &test.vault;
    let server = raw_session(&env, &v2.account).await;
    let user_key = &v2.account.user_key;

    // Create.
    let mut draft = drafts::login("Blob login", "blob-user", "first-pass");
    draft.notes = Zeroizing::new("blob notes".into());
    let created = vault.save(None, draft).await.unwrap();
    let stored = server.cipher(&created.0).await;
    let content = open_blob(&stored, user_key);
    assert_eq!(content["name"], "Blob login");
    assert_eq!(content["notes"], "blob notes");
    assert_eq!(content["typeData"]["type"], "login");
    assert_eq!(content["typeData"]["username"], "blob-user");
    assert_eq!(content["typeData"]["password"], "first-pass");
    assert_eq!(
        &*vault.reveal(&created, CopyField::Password).unwrap(),
        "first-pass"
    );

    // Edit one of the vector's own items: the old password moves to the history.
    let keyed = find(vault, decrypted(&v2, 0, "/name"));
    let mut edit = vault.draft(&keyed).unwrap();
    if let vk_vault::model::ItemData::Login { password, .. } = &mut edit.data {
        *password = Zeroizing::new("edited-pass".into());
    }
    edit.name = "Edited by Vaultkeeper".into();
    vault.save(Some(keyed.clone()), edit).await.unwrap();
    let content = open_blob(&server.cipher(&keyed.0).await, user_key);
    assert_eq!(content["name"], "Edited by Vaultkeeper");
    assert_eq!(content["typeData"]["password"], "edited-pass");
    assert_eq!(
        content["passwordHistory"][0]["password"],
        decrypted(&v2, 0, "/login/password")
    );
    vault.sync().await.unwrap();
    assert_eq!(
        &*vault.reveal(&keyed, CopyField::Password).unwrap(),
        "edited-pass"
    );

    // Attach: the file key and name stay type 2 under the item key; the item stays a blob.
    let work = test.data_dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let source = work.join("blob.txt");
    std::fs::write(&source, b"attached to a blob").unwrap();
    vault.upload_attachment(&created, source).await.unwrap();
    let stored = server.cipher(&created.0).await;
    assert_eq!(open_blob(&stored, user_key)["name"], "Blob login");
    let attachment = &stored.attachments.as_deref().unwrap()[0];
    assert_eq!(
        decrypt(
            attachment.file_name.as_deref(),
            &item_key(&stored, user_key)
        ),
        "blob.txt"
    );
    let target = work.join("back.txt");
    vault
        .download_attachment(&created, &attachment.id, target.clone())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"attached to a blob");

    // A passkey, then its signature counter.
    let credential = [0xb2; 16];
    let passkey_item = vault
        .save_passkey(
            PasskeyTarget::New {
                name: "Passkey site".to_owned(),
                username: "anne".to_owned(),
                uri: "https://passkey.example".to_owned(),
            },
            NewPasskey {
                credential_id: credential.to_vec(),
                key_pkcs8: Zeroizing::new(b"pkcs8 stand-in".to_vec()),
                rp_id: "passkey.example".to_owned(),
                rp_name: "Passkey".to_owned(),
                user_handle: b"handle".to_vec(),
                user_name: "anne".to_owned(),
                user_display_name: "Anne".to_owned(),
                discoverable: true,
            },
        )
        .await
        .unwrap();
    let passkey = |content: &Value| content["typeData"]["fido2Credentials"][0].clone();
    let content = open_blob(&server.cipher(&passkey_item.0).await, user_key);
    assert_eq!(passkey(&content)["counter"], 0);
    assert_eq!(passkey(&content)["discoverable"], true);
    assert_eq!(passkey(&content)["rpId"], "passkey.example");
    vault
        .set_passkey_counter(&passkey_item, &credential, 7)
        .await
        .unwrap();
    let content = open_blob(&server.cipher(&passkey_item.0).await, user_key);
    assert_eq!(passkey(&content)["counter"], 7);
    assert_eq!(vault.passkeys_for("passkey.example").unwrap().len(), 1);

    // Moving a blob item into an organization writes it field by field under the org key.
    let public = STANDARD
        .decode(vector_text(&v2.vector, "/rawCryptographicState/publicKey"))
        .unwrap();
    let wrapped = PublicKey::from_spki_der(&public)
        .unwrap()
        .encrypt(support::ORG_KEY)
        .unwrap()
        .to_string();
    let (org_id, collection_id) = create_org_with(&env, &server, &v2.account.email, &wrapped).await;
    vault.sync().await.unwrap();
    vault
        .assign_collections(&created, &org_id, vec![collection_id.as_str().into()])
        .await
        .unwrap();
    let shared = server.cipher(&created.0).await;
    assert_eq!(shared.organization_id.as_deref(), Some(org_id.as_str()));
    let key = server_cipher_key(&shared, &org_key());
    assert_eq!(decrypt(shared.name.as_deref(), &key), "Blob login");
    assert_eq!(
        &*vault.reveal(&created, CopyField::Password).unwrap(),
        "first-pass"
    );
}
