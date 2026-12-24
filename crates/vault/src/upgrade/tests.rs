use vk_api::{
    key_rotation::{EmergencyAccessKey, OrganizationRecoveryKey},
    models::{Attachment, KdfParams, MasterPasswordUnlock},
};
use vk_crypto::{ContentFormat, EncString, Kdf, MasterKey, PrivateKey, PublicKey, SymmetricKey};

use super::*;
use crate::{
    keys::{KeyRing, decrypt_text},
    store::KnownState,
    testutil::{self, vectors},
};

const PASSWORD: &str = "correct horse battery staple";
const SALT: &str = "user@example.com";
const ITERATIONS: u32 = 5_000;

struct Account {
    user_key: SymmetricKey,
    ring: KeyRing,
    private_der: Vec<u8>,
}

impl Account {
    /// A V1 account with the RSA key pair of the sdk-internal V1 vector.
    fn new() -> Self {
        let user_key = SymmetricKey::generate();
        let ring = KeyRing::build(copy(&user_key), None, &[], None).unwrap();
        let v1 = vectors::load("users/v1-pbkdf2-password.json");
        let private_der = STANDARD
            .decode(vectors::text(&v1, "/rawCryptographicState/privateKey"))
            .unwrap();
        Self {
            user_key,
            ring,
            private_der,
        }
    }

    fn master_key() -> MasterKey {
        let kdf = Kdf::from_wire(0, ITERATIONS, None, None).unwrap();
        MasterKey::derive_with_salt(PASSWORD.as_bytes(), SALT.as_bytes(), &kdf).unwrap()
    }

    fn sync(&self, ciphers: Vec<Cipher>, folders: Vec<Folder>) -> SyncResponse {
        let mut sync = testutil::sync(ciphers, folders);
        sync.profile.private_key = Some(
            EncString::encrypt(&self.private_der, &self.user_key)
                .unwrap()
                .to_string(),
        );
        let wrapped = EncString::encrypt(&self.user_key.to_bytes(), &Self::master_key().stretch())
            .unwrap()
            .to_string();
        sync.user_decryption = Some(UserDecryption {
            master_password_unlock: Some(MasterPasswordUnlock {
                kdf: KdfParams {
                    kdf_type: 0,
                    iterations: ITERATIONS,
                    memory: None,
                    parallelism: None,
                },
                salt: SALT.to_owned(),
                master_key_wrapped_user_key: Some(wrapped),
                master_key_encrypted_user_key: None,
            }),
            user_key_id: None,
        });
        sync
    }
}

fn copy(key: &SymmetricKey) -> SymmetricKey {
    SymmetricKey::from_bytes(&key.to_bytes()).unwrap()
}

fn password() -> Zeroizing<String> {
    Zeroizing::new(PASSWORD.to_owned())
}

fn build_ok(account: &Account, sync: &SyncResponse) -> Upgrade {
    build(
        &account.user_key,
        None,
        &password(),
        sync,
        &KeyRotationData::default(),
    )
    .unwrap()
}

/// A rotated item as the server stores it, for the blob reader.
fn stored(rotated: &RotatedCipher) -> Cipher {
    let mut value = serde_json::to_value(&rotated.request).unwrap();
    value["id"] = Value::String(rotated.id.clone());
    value["revisionDate"] = Value::String("2026-12-21T00:00:00Z".into());
    serde_json::from_value(value).unwrap()
}

fn v2_ring(switch: &Switch) -> KeyRing {
    KeyRing::build(copy(&switch.user_key), Some(&switch.private_key), &[], None)
        .unwrap()
        .with_state(switch.verified)
}

fn rejected(result: Result<Upgrade>) -> UpgradeBlocker {
    match result {
        Err(Error::UnsupportedEncryption(UnsupportedEncryption::UpgradeBlocked(blocker))) => {
            blocker
        }
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("the upgrade was not refused"),
    }
}

#[test]
fn the_new_account_state_is_a_verified_v2_state_on_the_same_key_pair() {
    let account = Account::new();
    let upgrade = build_ok(&account, &account.sync(Vec::new(), Vec::new()));
    let switch = &upgrade.switch;

    assert!(switch.user_key.is_cose());
    assert_eq!(
        switch.verified,
        KnownState {
            v2: true,
            security_version: Some(2),
        }
    );
    let private = PrivateKey::from_pkcs8_der(&account.private_der).unwrap();
    let pair = switch
        .account_keys
        .public_key_encryption_key_pair
        .as_ref()
        .unwrap();
    assert_eq!(
        STANDARD
            .decode(pair.public_key.as_deref().unwrap())
            .unwrap(),
        private.public_key().to_spki_der().unwrap()
    );
    let opened = parse(&switch.private_key)
        .unwrap()
        .decrypt_as(&switch.user_key, ContentFormat::Pkcs8)
        .unwrap();
    assert_eq!(opened.as_slice(), account.private_der.as_slice());
    assert_eq!(
        switch
            .account_keys
            .signature_key_pair
            .as_ref()
            .and_then(|pair| pair.signature_algorithm.as_deref()),
        Some("mldsa44")
    );
}

#[test]
fn the_master_password_unlock_data_wraps_the_new_key_with_the_server_salt_and_kdf() {
    let account = Account::new();
    let upgrade = build_ok(&account, &account.sync(Vec::new(), Vec::new()));
    let unlock = &upgrade.body.unlock_method_data;
    let data = &unlock.master_password_unlock_data;

    assert_eq!(unlock.unlock_method, 1);
    assert_eq!(data.salt, SALT);
    assert_eq!(data.kdf.iterations, ITERATIONS);
    let opened = Account::master_key()
        .decrypt_user_key(&parse(&data.master_key_wrapped_user_key).unwrap())
        .unwrap();
    assert_eq!(opened.to_bytes(), upgrade.switch.user_key.to_bytes());
    let key_id = upgrade.switch.user_key.key_id().unwrap().to_string();
    assert_eq!(key_id.len(), 32);
    assert_eq!(data.contained_key_id.as_deref(), Some(key_id.as_str()));
    assert_eq!(
        upgrade.body.new_user_key_id.as_deref(),
        Some(key_id.as_str())
    );
    assert_eq!(upgrade.body.old_user_key_id, None);
    assert_eq!(
        upgrade.switch.master_key_wrapped,
        data.master_key_wrapped_user_key
    );
}

#[test]
fn the_upgrade_token_holds_each_key_under_the_other() {
    let account = Account::new();
    let upgrade = build_ok(&account, &account.sync(Vec::new(), Vec::new()));
    let token = &upgrade.switch.token;

    let v2 = parse(&token.wrapped_user_key2)
        .unwrap()
        .unwrap_key(&account.user_key)
        .unwrap();
    assert_eq!(v2.to_bytes(), upgrade.switch.user_key.to_bytes());
    let v1 = parse(&token.wrapped_user_key1)
        .unwrap()
        .unwrap_key(&upgrade.switch.user_key)
        .unwrap();
    assert_eq!(v1.to_bytes(), account.user_key.to_bytes());
    assert_eq!(
        upgrade.body.unlock_data.v2_upgrade_token.as_ref(),
        Some(token)
    );
}

#[test]
fn every_personal_item_becomes_a_blob_the_new_key_opens_and_org_items_stay_out() {
    let account = Account::new();
    let ring = &account.ring;
    let mut keyed_login = testutil::login("keyed", "Keyed login", "alice", "s3cret", ring);
    keyed_login.favorite = true;
    keyed_login.reprompt = 1;
    keyed_login.folder_id = Some("folder-1".into());
    keyed_login.archived_date = Some("2026-12-01T10:00:00.000Z".into());
    let legacy = testutil::legacy_login("legacy", "Legacy login", "old-pass", ring);
    let mut org = testutil::note("org-note", "Org note", ring);
    org.organization_id = Some("org-1".into());
    let ciphers = vec![
        keyed_login,
        legacy,
        testutil::note("note", "A note", ring),
        testutil::card("card", "A card", ring),
        testutil::identity("identity", "An identity", "a@example.com", ring),
        testutil::ssh("ssh", "An SSH key", ring),
        org,
    ];
    let upgrade = build_ok(&account, &account.sync(ciphers, Vec::new()));
    let new_ring = v2_ring(&upgrade.switch);
    let rotated = &upgrade.body.account_data.ciphers;

    let ids: Vec<&str> = rotated.iter().map(|cipher| cipher.id.as_str()).collect();
    assert_eq!(ids, ["keyed", "legacy", "note", "card", "identity", "ssh"]);
    for cipher in rotated {
        assert!(cipher.request.data.is_some(), "{} is not sealed", cipher.id);
        assert!(
            cipher.request.name.is_none(),
            "{} keeps its name",
            cipher.id
        );
        assert!(cipher.request.last_known_revision_date.is_none());
        let projected = blob::project(&stored(cipher), &new_ring)
            .unwrap()
            .expect("a blob");
        let key = new_ring.cipher_key(&projected).unwrap();
        assert!(
            !decrypt_text(projected.name.as_deref(), &key)
                .unwrap()
                .is_empty()
        );
    }

    let keyed = &rotated[0];
    assert!(keyed.request.favorite);
    assert_eq!(keyed.request.reprompt, 1);
    assert_eq!(keyed.request.folder_id.as_deref(), Some("folder-1"));
    assert_eq!(
        keyed.request.archived_date.as_deref(),
        Some("2026-12-01T10:00:00.000Z")
    );
    let projected = blob::project(&stored(keyed), &new_ring).unwrap().unwrap();
    let key = new_ring.cipher_key(&projected).unwrap();
    let login = projected.login.unwrap();
    assert_eq!(
        decrypt_text(login.password.as_deref(), &key)
            .unwrap()
            .as_str(),
        "s3cret"
    );

    let legacy = blob::project(&stored(&rotated[1]), &new_ring)
        .unwrap()
        .unwrap();
    assert!(
        rotated[1].request.key.is_some(),
        "a keyless item gets an item key"
    );
    let key = new_ring.cipher_key(&legacy).unwrap();
    assert_eq!(
        decrypt_text(legacy.name.as_deref(), &key).unwrap().as_str(),
        "Legacy login"
    );
    assert_eq!(
        decrypt_text(legacy.login.unwrap().password.as_deref(), &key)
            .unwrap()
            .as_str(),
        "old-pass"
    );
}

#[test]
fn attachments_of_an_item_without_a_key_move_under_its_new_item_key() {
    let account = Account::new();
    let mut legacy = testutil::legacy_login("legacy", "Legacy", "pw", &account.ring);
    let attachment = testutil::attachment("att-1", "notes.txt", &account.user_key);
    let file_key = parse(attachment.key.as_deref().unwrap())
        .unwrap()
        .decrypt(&account.user_key)
        .unwrap();
    legacy.attachments = Some(vec![attachment]);
    let (mut keyed, item_key) = testutil::keyed("keyed", 2, "Keyed", &account.ring);
    keyed.secure_note = Some(vk_api::models::SecureNote::default());
    keyed.attachments = Some(vec![testutil::attachment("att-2", "a.pdf", &item_key)]);
    let upgrade = build_ok(&account, &account.sync(vec![legacy, keyed], Vec::new()));
    let rotated = &upgrade.body.account_data.ciphers;

    let new_item_key = parse(rotated[0].request.key.as_deref().unwrap())
        .unwrap()
        .unwrap_key(&upgrade.switch.user_key)
        .unwrap();
    let moved = &rotated[0].attachments2.as_ref().unwrap()["att-1"];
    assert_eq!(
        decrypt_text(Some(&moved.file_name), &new_item_key)
            .unwrap()
            .as_str(),
        "notes.txt"
    );
    let moved_key = parse(&moved.key).unwrap().decrypt(&new_item_key).unwrap();
    assert_eq!(moved_key.as_slice(), file_key.as_slice());
    assert!(
        rotated[1].attachments2.is_none(),
        "attachment keys under an item key stay as they are"
    );
    let rewrapped = parse(rotated[1].request.key.as_deref().unwrap())
        .unwrap()
        .unwrap_key(&upgrade.switch.user_key)
        .unwrap();
    assert_eq!(rewrapped.to_bytes(), item_key.to_bytes());
}

#[test]
fn folders_and_sends_move_under_the_new_key() {
    let account = Account::new();
    let folder = testutil::folder("folder-1", "Work", &account.ring);
    let mut sync = account.sync(Vec::new(), vec![folder]);
    let send_seed = [7u8; 16];
    sync.sends = vec![SendItem {
        id: "send-1".into(),
        access_id: "access".into(),
        r#type: 0,
        name: Some("2.kept|as|is".into()),
        key: EncString::encrypt_octets(&send_seed, &account.user_key)
            .unwrap()
            .to_string(),
        revision_date: "2026-12-01T10:00:00Z".into(),
        deletion_date: "2026-12-08T10:00:00Z".into(),
        ..SendItem::default()
    }];
    let upgrade = build_ok(&account, &sync);
    let new_key = &upgrade.switch.user_key;
    let data = &upgrade.body.account_data;

    assert_eq!(data.folders[0].id, "folder-1");
    assert_eq!(
        decrypt_text(Some(&data.folders[0].name), new_key)
            .unwrap()
            .as_str(),
        "Work"
    );
    let send = &data.sends[0];
    assert_eq!(send["id"], "send-1");
    assert_eq!(send["name"], "2.kept|as|is");
    assert_eq!(send["deletionDate"], "2026-12-08T10:00:00Z");
    let opened = parse(send["key"].as_str().unwrap())
        .unwrap()
        .decrypt(new_key)
        .unwrap();
    assert_eq!(opened.as_slice(), send_seed);
}

#[test]
fn a_trusted_device_gets_the_new_key_under_its_public_key() {
    let account = Account::new();
    let device = PrivateKey::generate().unwrap();
    let der = device.public_key().to_spki_der().unwrap();
    let rotation = KeyRotationData {
        trusted_device_key_data: vec![
            RotateableKeyset {
                id: "device-1".into(),
                encrypted_public_key: Some(
                    EncString::encrypt(&der, &account.user_key)
                        .unwrap()
                        .to_string(),
                ),
                encrypted_user_key: Some("4.old".into()),
            },
            RotateableKeyset {
                id: "device-without-keys".into(),
                encrypted_public_key: None,
                encrypted_user_key: None,
            },
        ],
        ..KeyRotationData::default()
    };
    let sync = account.sync(Vec::new(), Vec::new());
    let upgrade = build(&account.user_key, None, &password(), &sync, &rotation).unwrap();
    let devices = &upgrade.body.unlock_data.device_key_unlock_data;

    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, "device-1");
    let user_key = parse(&devices[0].encrypted_user_key)
        .unwrap()
        .decrypt_with_private_key(&device)
        .unwrap();
    assert_eq!(
        user_key.as_slice(),
        upgrade.switch.user_key.to_bytes().as_slice()
    );
    let public = parse(&devices[0].encrypted_public_key)
        .unwrap()
        .decrypt_as(&upgrade.switch.user_key, ContentFormat::SpkiPublicKey)
        .unwrap();
    assert!(PublicKey::from_spki_der(&public).is_ok());
    assert_eq!(public.as_slice(), der.as_slice());
}

#[test]
fn a_wrong_master_password_builds_nothing() {
    let account = Account::new();
    let sync = account.sync(Vec::new(), Vec::new());
    let result = build(
        &account.user_key,
        None,
        &Zeroizing::new("wrong".to_owned()),
        &sync,
        &KeyRotationData::default(),
    );
    assert!(matches!(result, Err(Error::InvalidPassword)));
}

#[test]
fn the_accounts_upstream_skips_are_refused() {
    let account = Account::new();
    let sync = account.sync(Vec::new(), Vec::new());
    let with = |rotation: KeyRotationData| {
        rejected(build(
            &account.user_key,
            None,
            &password(),
            &sync,
            &rotation,
        ))
    };
    assert_eq!(
        with(KeyRotationData {
            organization_password_reset_key_data: vec![OrganizationRecoveryKey {
                organization_id: "org".into(),
            }],
            ..KeyRotationData::default()
        }),
        UpgradeBlocker::AccountRecovery
    );
    assert_eq!(
        with(KeyRotationData {
            emergency_access_key_data: vec![EmergencyAccessKey { id: "ea".into() }],
            ..KeyRotationData::default()
        }),
        UpgradeBlocker::EmergencyAccess
    );

    let mut no_password = sync.clone();
    no_password.user_decryption = Some(UserDecryption::default());
    assert_eq!(
        rejected(build(
            &account.user_key,
            None,
            &password(),
            &no_password,
            &KeyRotationData::default()
        )),
        UpgradeBlocker::NoMasterPassword
    );

    let mut old = testutil::legacy_login("old", "Old", "pw", &account.ring);
    old.attachments = Some(vec![Attachment {
        key: None,
        ..testutil::attachment("att", "old.txt", &account.user_key)
    }]);
    assert_eq!(
        rejected(build(
            &account.user_key,
            None,
            &password(),
            &account.sync(vec![old], Vec::new()),
            &KeyRotationData::default()
        )),
        UpgradeBlocker::OldAttachments
    );

    let mut broken = sync;
    broken.profile.private_key = Some(
        EncString::encrypt(b"not a key", &SymmetricKey::generate())
            .unwrap()
            .to_string(),
    );
    assert_eq!(
        rejected(build(
            &account.user_key,
            None,
            &password(),
            &broken,
            &KeyRotationData::default()
        )),
        UpgradeBlocker::PrivateKeyUnreadable
    );
}

#[test]
fn an_item_that_does_not_decrypt_blocks_the_upgrade() {
    let account = Account::new();
    let other = KeyRing::build(SymmetricKey::generate(), None, &[], None).unwrap();
    let foreign = testutil::login("foreign", "Foreign", "u", "p", &other);
    let result = build(
        &account.user_key,
        None,
        &password(),
        &account.sync(vec![foreign], Vec::new()),
        &KeyRotationData::default(),
    );
    assert_eq!(rejected(result), UpgradeBlocker::ItemsUnreadable);
}

#[test]
fn an_item_with_a_date_the_blob_cannot_hold_blocks_the_upgrade() {
    let account = Account::new();
    let mut login = testutil::login("odd", "Odd date", "u", "p", &account.ring);
    if let Some(history) = login.password_history.as_mut() {
        history[0].last_used_date = "yesterday".into();
    }
    let result = build(
        &account.user_key,
        None,
        &password(),
        &account.sync(vec![login], Vec::new()),
        &KeyRotationData::default(),
    );
    assert_eq!(rejected(result), UpgradeBlocker::ItemNotConvertible);
}

#[test]
fn a_login_with_an_unverified_address_blocks_the_upgrade() {
    let account = Account::new();
    let mut login = testutil::login("odd", "No checksum", "u", "p", &account.ring);
    login.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri_checksum = None;
    let result = build(
        &account.user_key,
        None,
        &password(),
        &account.sync(vec![login], Vec::new()),
        &KeyRotationData::default(),
    );
    assert!(
        matches!(&result, Err(Error::UnverifiedAddress(name)) if name.0 == "No checksum"),
        "names the login to fix"
    );
}

fn send_under(key: &SymmetricKey, seed: &[u8]) -> SendItem {
    SendItem {
        id: "send-1".into(),
        access_id: "access".into(),
        r#type: 0,
        key: EncString::encrypt_octets(seed, key).unwrap().to_string(),
        revision_date: "2026-12-01T10:00:00Z".into(),
        deletion_date: "2026-12-08T10:00:00Z".into(),
        ..SendItem::default()
    }
}

/// Vaultwarden saves rotated rows one by one, so a failed attempt can leave the account on the
/// V1 key with some rows under the new key: an item sealed, a keyless item's attachments moved,
/// a folder and a Send re-keyed. The retry keeps that key and takes every row as it finds it.
#[test]
fn a_retry_keeps_the_pending_key_and_takes_the_rows_an_interrupted_attempt_rotated() {
    let account = Account::new();
    let ring = &account.ring;
    let keyed = testutil::login("keyed", "Keyed login", "alice", "s3cret", ring);
    let mut legacy = testutil::legacy_login("legacy", "Legacy", "pw", ring);
    let attachment = testutil::attachment("att-1", "notes.txt", &account.user_key);
    let file_key = parse(attachment.key.as_deref().unwrap())
        .unwrap()
        .decrypt(&account.user_key)
        .unwrap();
    legacy.attachments = Some(vec![attachment]);
    let folder = testutil::folder("folder-1", "Work", ring);
    let send_seed = [9u8; 16];
    let mut sync = account.sync(vec![keyed, legacy.clone()], vec![folder.clone()]);
    sync.sends = vec![send_under(&account.user_key, &send_seed)];
    let first = build_ok(&account, &sync);
    let pending = &first.switch.user_key;
    let done = &first.body.account_data;

    let moved = &done.ciphers[1].attachments2.as_ref().unwrap()["att-1"];
    let mut half_moved = legacy;
    let half_moved_attachment = &mut half_moved.attachments.as_mut().unwrap()[0];
    half_moved_attachment.key = Some(moved.key.clone());
    half_moved_attachment.file_name = Some(moved.file_name.clone());
    let mut half_rotated = account.sync(
        vec![stored(&done.ciphers[0]), half_moved],
        vec![Folder {
            name: done.folders[0].name.clone(),
            ..folder
        }],
    );
    half_rotated.sends = vec![send_under(pending, &send_seed)];

    let retry = build(
        &account.user_key,
        Some(pending),
        &password(),
        &half_rotated,
        &KeyRotationData::default(),
    )
    .unwrap();

    assert_eq!(retry.switch.user_key.to_bytes(), pending.to_bytes());
    assert_eq!(retry.body.new_user_key_id, first.body.new_user_key_id);
    let new_ring = v2_ring(&retry.switch);
    let rotated = &retry.body.account_data.ciphers;
    for cipher in rotated {
        let projected = blob::project(&stored(cipher), &new_ring).unwrap().unwrap();
        let key = new_ring.cipher_key(&projected).unwrap();
        assert!(
            !decrypt_text(projected.name.as_deref(), &key)
                .unwrap()
                .is_empty()
        );
    }
    let item_key = |cipher: &RotatedCipher| {
        parse(cipher.request.key.as_deref().unwrap())
            .unwrap()
            .unwrap_key(pending)
            .unwrap()
            .to_bytes()
    };
    assert_eq!(
        item_key(&rotated[1]),
        item_key(&done.ciphers[1]),
        "a keyless item gets the same item key on every attempt"
    );
    let again = &rotated[1].attachments2.as_ref().unwrap()["att-1"];
    let item_key = SymmetricKey::from_bytes(&item_key(&rotated[1])).unwrap();
    assert_eq!(
        parse(&again.key)
            .unwrap()
            .decrypt(&item_key)
            .unwrap()
            .as_slice(),
        file_key.as_slice()
    );
    let data = &retry.body.account_data;
    assert_eq!(
        decrypt_text(Some(&data.folders[0].name), pending)
            .unwrap()
            .as_str(),
        "Work"
    );
    let seed = parse(data.sends[0]["key"].as_str().unwrap())
        .unwrap()
        .decrypt(pending)
        .unwrap();
    assert_eq!(seed.as_slice(), send_seed);
}

#[test]
fn a_sealed_item_blocks_the_upgrade_unless_it_is_under_the_pending_key() {
    let account = Account::new();
    let note = testutil::note("note", "A note", &account.ring);
    let first = build_ok(&account, &account.sync(vec![note], Vec::new()));
    let sealed = account.sync(
        vec![stored(&first.body.account_data.ciphers[0])],
        Vec::new(),
    );

    let without = build(
        &account.user_key,
        None,
        &password(),
        &sealed,
        &KeyRotationData::default(),
    );
    assert_eq!(rejected(without), UpgradeBlocker::ItemNotConvertible);
    let other = SymmetricKey::generate_xaes_256_gcm();
    let under_another = build(
        &account.user_key,
        Some(&other),
        &password(),
        &sealed,
        &KeyRotationData::default(),
    );
    assert_eq!(rejected(under_another), UpgradeBlocker::ItemsUnreadable);
}

/// Whether a failed attempt may be retried with a new key: only when no row the server writes
/// before the user row is under the old attempt's key.
#[test]
fn rows_under_an_earlier_attempts_key_are_found_and_nothing_else() {
    let account = Account::new();
    let ring = &account.ring;
    let legacy = {
        let mut legacy = testutil::legacy_login("legacy", "Legacy", "pw", ring);
        legacy.attachments = Some(vec![testutil::attachment(
            "att-1",
            "notes.txt",
            &account.user_key,
        )]);
        legacy
    };
    let note = testutil::note("note", "A note", ring);
    let folder = testutil::folder("folder-1", "Work", ring);
    let sync = account.sync(vec![legacy.clone(), note], vec![folder.clone()]);
    let no_keysets = KeyRotationData::default();
    let first = build_ok(&account, &sync);
    let pending = &first.switch.user_key;
    let done = &first.body.account_data;

    assert!(
        !holds_rows_under(pending, &sync, &no_keysets),
        "nothing written yet"
    );

    let folder_moved = account.sync(
        Vec::new(),
        vec![Folder {
            name: done.folders[0].name.clone(),
            ..folder
        }],
    );
    assert!(holds_rows_under(pending, &folder_moved, &no_keysets));

    let sealed = account.sync(vec![stored(&done.ciphers[1])], Vec::new());
    assert!(holds_rows_under(pending, &sealed, &no_keysets));

    let moved = &done.ciphers[0].attachments2.as_ref().unwrap()["att-1"];
    let mut half_moved = legacy;
    half_moved.attachments.as_mut().unwrap()[0].key = Some(moved.key.clone());
    let attachment_moved = account.sync(vec![half_moved], Vec::new());
    assert!(holds_rows_under(pending, &attachment_moved, &no_keysets));

    let mut send_moved = account.sync(Vec::new(), Vec::new());
    send_moved.sends = vec![send_under(pending, &[3u8; 16])];
    assert!(holds_rows_under(pending, &send_moved, &no_keysets));

    let device_moved = KeyRotationData {
        trusted_device_key_data: vec![RotateableKeyset {
            id: "device-1".into(),
            encrypted_public_key: Some(
                EncString::encrypt_as(b"spki", pending, ContentFormat::SpkiPublicKey)
                    .unwrap()
                    .to_string(),
            ),
            encrypted_user_key: None,
        }],
        ..KeyRotationData::default()
    };
    let empty = account.sync(Vec::new(), Vec::new());
    assert!(holds_rows_under(pending, &empty, &device_moved));
    assert!(!holds_rows_under(pending, &empty, &no_keysets));
}

/// Vaultwarden refuses a cipher whose `data` passes `MAX_CIPHER_DATA_LENGTH`; refused here, the
/// upgrade sends nothing instead of a request the server turns down every time.
#[test]
fn an_item_too_large_for_the_server_blocks_the_upgrade() {
    let account = Account::new();
    let with_notes = |length: usize| {
        let mut item = testutil::legacy_login("item", "Item", "pw", &account.ring);
        item.notes = Some(
            EncString::encrypt_text(&"x".repeat(length), &account.user_key)
                .unwrap()
                .to_string(),
        );
        account.sync(vec![item], Vec::new())
    };
    let upgrade = |sync: &SyncResponse| {
        build(
            &account.user_key,
            None,
            &password(),
            sync,
            &KeyRotationData::default(),
        )
    };

    let fits = upgrade(&with_notes(100_000)).unwrap();
    let data = fits.body.account_data.ciphers[0]
        .request
        .data
        .as_ref()
        .unwrap();
    assert!(data.len() > 100_000 && data.len() < 500_000);
    assert_eq!(
        rejected(upgrade(&with_notes(400_000))),
        UpgradeBlocker::ItemNotConvertible
    );
}
