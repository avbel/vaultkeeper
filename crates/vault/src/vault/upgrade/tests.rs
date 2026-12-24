use vk_crypto::EncString;

use super::*;
use crate::keys::copy_key;

fn token(old_key: &SymmetricKey, new_key: &SymmetricKey) -> V2UpgradeToken {
    V2UpgradeToken {
        wrapped_user_key1: EncString::wrap_key(old_key, new_key).unwrap().to_string(),
        wrapped_user_key2: EncString::wrap_key(new_key, old_key).unwrap().to_string(),
    }
}

fn record_with(token: Option<&V2UpgradeToken>, upgraded_at: Option<u64>) -> AccountRecord {
    serde_json::from_value(serde_json::json!({
        "id": "user-1",
        "server": "https://vault.example.com",
        "email": "a@example.com",
        "kdf": { "kind": 0, "iterations": 600_000 },
        "key": "2.a|b|c",
        "upgradeToken": token,
        "upgradedAt": upgraded_at,
    }))
    .unwrap()
}

#[test]
fn the_token_opens_the_new_key_only_for_the_v1_key_it_was_made_from() {
    let old_key = SymmetricKey::generate();
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    let token = token(&old_key, &new_key);

    let opened = upgraded_key(&old_key, &token).unwrap();
    assert_eq!(opened.to_bytes(), new_key.to_bytes());
    assert!(upgraded_key(&SymmetricKey::generate(), &token).is_none());
    assert!(
        upgraded_key(&new_key, &token).is_none(),
        "a V2 key upgrades nothing"
    );
}

#[test]
fn a_token_whose_halves_disagree_opens_nothing() {
    let old_key = SymmetricKey::generate();
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    let mismatched = V2UpgradeToken {
        wrapped_user_key1: EncString::wrap_key(&SymmetricKey::generate(), &new_key)
            .unwrap()
            .to_string(),
        ..token(&old_key, &new_key)
    };
    assert!(upgraded_key(&old_key, &mismatched).is_none());

    let not_v2 = SymmetricKey::generate();
    assert!(upgraded_key(&old_key, &token(&old_key, &not_v2)).is_none());
}

#[test]
fn the_retired_key_is_the_v1_key_under_the_current_one() {
    let old_key = SymmetricKey::generate();
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    let record = record_with(Some(&token(&old_key, &new_key)), Some(1));

    let retired = retired_user_key(&record, &new_key).unwrap();
    assert_eq!(retired.to_bytes(), old_key.to_bytes());
    assert!(retired_user_key(&record_with(None, None), &new_key).is_none());
}

#[test]
fn the_token_goes_thirty_days_after_the_switch_and_never_before_it() {
    let token = token(
        &SymmetricKey::generate(),
        &SymmetricKey::generate_xaes_256_gcm(),
    );
    let switched_at = 1_000_000;
    let thirty_days = 30 * 24 * 60 * 60;

    let mut recent = record_with(Some(&token), Some(switched_at));
    assert!(!retire_old_upgrade_token(
        &mut recent,
        switched_at + thirty_days
    ));
    assert!(recent.upgrade_token.is_some());

    let mut old = record_with(Some(&token), Some(switched_at));
    assert!(retire_old_upgrade_token(
        &mut old,
        switched_at + thirty_days + 1
    ));
    assert!(old.upgrade_token.is_none());
    assert!(old.upgraded_at.is_none());

    let mut unsettled = record_with(Some(&token), None);
    assert!(!retire_old_upgrade_token(&mut unsettled, u64::MAX));
    assert!(
        unsettled.upgrade_token.is_some(),
        "an unfinished upgrade keeps its token"
    );
}

/// An unlocked vault on `user_key`, with no server behind it.
fn unlocked_vault(user_key: SymmetricKey) -> (crate::Vault, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("vk-upgrade-{}", uuid::Uuid::new_v4()));
    let account_dir = dir.join("accounts").join(crate::testutil::USER_ID);
    std::fs::create_dir_all(&account_dir).unwrap();
    let entry = serde_json::json!({
        "id": crate::testutil::USER_ID, "server": "https://example.com", "email": "a@example.com"
    });
    std::fs::write(
        dir.join("accounts.json"),
        serde_json::json!({ "accounts": [entry] }).to_string(),
    )
    .unwrap();
    std::fs::write(
        account_dir.join("account.json"),
        serde_json::json!({
            "id": crate::testutil::USER_ID, "server": "https://example.com", "email": "a@example.com",
            "kdf": {"kind": 0, "iterations": 600_000}, "key": "unused"
        })
        .to_string(),
    )
    .unwrap();
    let config = crate::VaultConfig::new(
        dir.clone(),
        vk_api::DeviceInfo {
            identifier: uuid::Uuid::new_v4(),
            name: "test".into(),
            device_type: 7,
        },
        tokio::runtime::Handle::current(),
    );
    let vault = crate::Vault::open(config, Arc::new(crate::MemorySecretStore::new())).unwrap();
    let keys = crate::keys::KeyRing::build(user_key, None, &[], None).unwrap();
    let data = crate::index::VaultData::build(crate::testutil::sync(Vec::new(), Vec::new()), &keys);
    vault.inner.write_state().active.as_mut().unwrap().unlocked =
        Some(super::super::Unlocked::new(keys, data));
    (vault, dir)
}

/// Encrypted under the V1 key and sent after the switch, it would be data no key opens.
#[tokio::test]
async fn a_request_prepared_before_the_switch_is_never_sent() {
    let (vault, dir) = unlocked_vault(SymmetricKey::generate());
    let ctx = vault.inner.unlocked_ctx().unwrap();
    vault.inner.key_generation.fetch_add(1, Ordering::SeqCst);

    let sent = std::sync::atomic::AtomicBool::new(false);
    let result = vault
        .inner
        .call(&ctx, |_, _| async {
            sent.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;
    assert!(matches!(result, Err(Error::Conflict)), "{result:?}");
    assert!(!sent.load(Ordering::SeqCst));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A generated password the browser daemon keeps sealed for a day opens after the switch.
#[tokio::test]
async fn what_was_sealed_under_the_v1_key_still_opens_after_the_switch() {
    let old_key = SymmetricKey::generate();
    let (vault, dir) = unlocked_vault(copy_key(&old_key).unwrap());
    let (account, sealed) = vault.seal_local(b"generated").unwrap();
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    {
        let mut state = vault.inner.write_state();
        let active = state.active.as_mut().unwrap();
        active.unlocked.as_mut().unwrap().keys = Arc::new(
            crate::keys::KeyRing::build(copy_key(&new_key).unwrap(), None, &[], None).unwrap(),
        );
        active.record.upgrade_token = Some(token(&old_key, &new_key));
    }

    assert_eq!(
        vault.open_local(&account, &sealed).unwrap().as_slice(),
        b"generated"
    );
    vault
        .inner
        .write_state()
        .active
        .as_mut()
        .unwrap()
        .record
        .upgrade_token = None;
    assert!(vault.open_local(&account, &sealed).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

fn assert_unfinished<T>(result: Result<T>) {
    match result {
        Err(Error::UnsupportedEncryption(UnsupportedEncryption::UpgradeUnfinished)) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("not refused"),
    }
}

/// A write that took its context before the token was saved, and waits on `sync_lock` while the
/// upgrade runs, must not go out under the old key afterwards; a new one is refused outright.
#[tokio::test]
async fn saving_the_token_refuses_what_was_prepared_under_the_old_key_before_it() {
    let old_key = SymmetricKey::generate();
    let (vault, dir) = unlocked_vault(copy_key(&old_key).unwrap());
    let prepared = vault.inner.writable_ctx().unwrap();
    let new_key = SymmetricKey::generate_xaes_256_gcm();

    vault
        .inner
        .save_upgrade_token(&prepared, Some(token(&old_key, &new_key)))
        .await
        .unwrap();

    let sent = vault.inner.call(&prepared, |_, _| async { Ok(()) }).await;
    assert!(matches!(sent, Err(Error::Conflict)), "{sent:?}");
    assert_unfinished(vault.inner.writable_ctx());
    std::fs::remove_dir_all(dir).unwrap();
}

/// Both hand out the user key, which an unfinished upgrade is replacing.
#[tokio::test]
async fn handing_out_the_user_key_waits_for_an_unfinished_upgrade() {
    let old_key = SymmetricKey::generate();
    let (vault, dir) = unlocked_vault(copy_key(&old_key).unwrap());
    let ctx = vault.inner.unlocked_ctx().unwrap();
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    vault
        .inner
        .save_upgrade_token(&ctx, Some(token(&old_key, &new_key)))
        .await
        .unwrap();

    assert_unfinished(vault.inner.answer_auth_request("request-1", true).await);
    assert_unfinished(
        vault
            .inner
            .emergency(crate::model::EmergencyRequest::Confirm {
                id: "grant-1".into(),
                fingerprint: "phrase".into(),
            })
            .await,
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// A commitment to the V1 key left behind would report the user's own V2 key as a server's.
#[tokio::test(flavor = "multi_thread")]
async fn the_switch_confirms_a_device_login() {
    let old_key = SymmetricKey::generate();
    let (vault, dir) = unlocked_vault(copy_key(&old_key).unwrap());
    let unconfirmed = || {
        let state = vault.inner.read_state();
        state
            .active
            .as_ref()
            .unwrap()
            .record
            .unconfirmed_key
            .clone()
    };
    vault
        .inner
        .write_state()
        .active
        .as_mut()
        .unwrap()
        .record
        .unconfirmed_key = Some(crate::store::key_commitment(&old_key));
    let new_key = SymmetricKey::generate_xaes_256_gcm();
    let ctx = vault.inner.unlocked_ctx().unwrap();
    vault
        .inner
        .switch_to(
            &ctx,
            crate::upgrade::Switch {
                user_key: copy_key(&new_key).unwrap(),
                master_key_wrapped: "unused".into(),
                private_key: "unused".into(),
                account_keys: vk_api::models::AccountKeys::default(),
                verified: crate::store::KnownState::default(),
                token: token(&old_key, &new_key),
            },
        )
        .await
        .unwrap();
    assert_eq!(unconfirmed(), None);
    std::fs::remove_dir_all(dir).unwrap();
}
