//! PIN unlock and login with device (both sides) against the wiremock Vaultwarden stand-in.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::common;

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{EMAIL, Fake, USER_ID, harness, logged_in, names, wait_until};
use serde_json::{Value, json};
use vk_crypto::{EncString, PrivateKey, PublicKey};
use vk_gen::fingerprint_phrase;
use vk_vault::{
    DeviceLoginProblem, Error, SealedFileStore, SecretStore, VaultService, model::LoginStep,
    model::SessionState,
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_string_contains, method, path},
};
use zeroize::Zeroizing;

const REQUEST_ID: &str = "0f6c8e7a-4f2a-4a4e-9d0b-2e1c3b5a6d70";

fn pin(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn pin_key() -> String {
    format!("{USER_ID}.pin_unlock")
}

fn active_has_pin(vault: &impl VaultService) -> bool {
    vault
        .accounts()
        .iter()
        .any(|account| account.active && account.pin_unlock)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pin_unlocks_and_a_wrong_one_counts_down() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("c1", "GitHub", "pw")]).await;
    let vault = &harness.vault;
    assert!(!active_has_pin(vault));

    vault.set_pin(pin("2468")).await.unwrap();
    assert!(active_has_pin(vault));
    let stored = harness
        .memory
        .as_ref()
        .unwrap()
        .get(&pin_key())
        .unwrap()
        .unwrap();
    let text = String::from_utf8(stored.to_vec()).unwrap();
    assert!(!text.contains("2468"), "the PIN itself is never stored");
    vault.lock();

    assert!(matches!(
        vault.unlock_with_pin(pin("1111")).await,
        Err(Error::InvalidPin { attempts_left: 4 })
    ));
    assert!(matches!(
        vault.unlock_with_pin(pin("1112")).await,
        Err(Error::InvalidPin { attempts_left: 3 })
    ));
    vault.unlock_with_pin(pin("2468")).await.unwrap();
    assert!(matches!(vault.state(), SessionState::Unlocked { .. }));
    assert_eq!(names(vault), ["GitHub"]);

    // A success resets the count: four more misses still leave one try.
    vault.lock();
    for left in (1..=4).rev() {
        assert!(matches!(
            vault.unlock_with_pin(pin("0000")).await,
            Err(Error::InvalidPin { attempts_left }) if attempts_left == left
        ));
    }
    vault.unlock_with_pin(pin("2468")).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn five_wrong_pins_turn_pin_unlock_off() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![]).await;
    let vault = &harness.vault;
    vault.set_pin(pin("2468")).await.unwrap();
    vault.lock();

    for _ in 0..4 {
        assert!(matches!(
            vault.unlock_with_pin(pin("9999")).await,
            Err(Error::InvalidPin { .. })
        ));
    }
    assert!(matches!(
        vault.unlock_with_pin(pin("9999")).await,
        Err(Error::PinUnavailable)
    ));
    assert!(!active_has_pin(vault));
    assert!(
        harness
            .memory
            .as_ref()
            .unwrap()
            .get(&pin_key())
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        vault.unlock_with_pin(pin("2468")).await,
        Err(Error::PinUnavailable)
    ));
    vault
        .unlock_with_password(Zeroizing::new(common::PASSWORD.into()))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pin_needs_an_unlocked_vault_and_four_characters_and_can_be_removed() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![]).await;
    let vault = &harness.vault;
    assert!(vault.set_pin(pin("123")).await.is_err());
    assert!(!active_has_pin(vault));

    vault.set_pin(pin("1234")).await.unwrap();
    vault.remove_pin().await.unwrap();
    assert!(!active_has_pin(vault));
    assert!(
        harness
            .memory
            .as_ref()
            .unwrap()
            .get(&pin_key())
            .unwrap()
            .is_none()
    );

    vault.lock();
    assert!(matches!(
        vault.set_pin(pin("1234")).await,
        Err(Error::Locked)
    ));
    assert!(matches!(
        vault.unlock_with_pin(pin("1234")).await,
        Err(Error::PinUnavailable)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn logging_out_deletes_the_pin() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![]).await;
    harness.vault.set_pin(pin("2468")).await.unwrap();
    harness.vault.logout().await.unwrap();
    assert!(
        harness
            .memory
            .as_ref()
            .unwrap()
            .get(&pin_key())
            .unwrap()
            .is_none()
    );
}

/// An answered request carries its response date, as both servers send it.
fn auth_request(public_key: &str, approved: Option<bool>, key: Option<&str>) -> Value {
    let now = chrono::Utc::now().to_rfc3339();
    json!({
        "id": REQUEST_ID,
        "publicKey": public_key,
        "requestDeviceType": "Android",
        "requestIpAddress": "192.0.2.7",
        "key": key,
        "masterPasswordHash": null,
        "creationDate": now,
        "responseDate": approved.map(|_| &now),
        "requestApproved": approved,
        "object": "auth-request"
    })
}

/// The public key this device sent with its request.
async fn posted_public_key(fake: &Fake) -> String {
    let posted = &fake.requests_to("/api/auth-requests").await[0];
    let body: Value = serde_json::from_slice(&posted.body).unwrap();
    body["publicKey"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_login_waits_for_approval_then_logs_in_with_the_sent_key() {
    let fake = Fake::start().await;
    fake.mount_sync(vec![fake.login("c1", "GitHub", "pw")])
        .await;
    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request("x", None, None)))
        .mount(&fake.server)
        .await;
    let harness = harness();
    let vault = &harness.vault;

    let fingerprint = vault
        .start_device_login(fake.url(), EMAIL.to_owned())
        .await
        .unwrap();
    let public_key = posted_public_key(&fake).await;
    let der = STANDARD.decode(&public_key).unwrap();
    assert_eq!(fingerprint, fingerprint_phrase(EMAIL, &der));

    let response = format!("/api/auth-requests/{REQUEST_ID}/response");
    Mock::given(method("GET"))
        .and(path(response.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &public_key,
            None,
            None,
        )))
        .up_to_n_times(1)
        .mount(&fake.server)
        .await;
    assert_eq!(
        vault.device_login(None, None).await.unwrap(),
        LoginStep::DeviceApprovalPending
    );

    let sealed = PublicKey::from_spki_der(&der)
        .unwrap()
        .encrypt(&fake.user_key.to_bytes())
        .unwrap()
        .to_string();
    Mock::given(method("GET"))
        .and(path(response.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &public_key,
            Some(true),
            Some(&sealed),
        )))
        .mount(&fake.server)
        .await;
    assert_eq!(
        vault.device_login(None, None).await.unwrap(),
        LoginStep::Done
    );
    assert_eq!(names(vault), ["GitHub"]);
    assert_unconfirmed(vault).await;

    let grant = &fake.requests_to("/identity/connect/token").await[0];
    let form = String::from_utf8_lossy(&grant.body);
    assert!(
        form.contains(&format!("authRequest={REQUEST_ID}")),
        "{form}"
    );
    let code = fake.requests_to("/api/auth-requests").await[0].body.clone();
    let code: Value = serde_json::from_slice(&code).unwrap();
    assert!(
        form.contains(&format!(
            "password={}",
            code["accessCode"].as_str().unwrap()
        )),
        "the access code stands in for the password hash"
    );
    // The account keeps the master-key-wrapped key, so the password still unlocks offline.
    vault.lock();
    vault
        .unlock_with_password(Zeroizing::new(common::PASSWORD.into()))
        .await
        .unwrap();
    vault.user_key().unwrap();
    vault.set_pin(pin("1234")).await.unwrap();
}

/// Nothing may be written or enrolled under a key the master password has not confirmed.
async fn assert_unconfirmed(vault: &impl VaultService) {
    fn refused<T>(result: &vk_vault::Result<T>) -> bool {
        matches!(
            result,
            Err(Error::DeviceLogin(DeviceLoginProblem::Unconfirmed))
        )
    }
    assert!(refused(&vault.create_folder("Work").await));
    assert!(refused(&vault.set_pin(pin("1234")).await));
    assert!(refused(&vault.user_key()));
}

/// Logs in with a device request the server answered itself, with a key of its own.
async fn log_in_with_a_server_made_key(
    fake: &Fake,
    vault: &impl VaultService,
) -> vk_vault::Result<LoginStep> {
    let der = start_requested_login(fake, vault).await;
    let sealed = PublicKey::from_spki_der(&der)
        .unwrap()
        .encrypt(&vk_crypto::SymmetricKey::generate().to_bytes())
        .unwrap()
        .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &STANDARD.encode(&der),
            Some(true),
            Some(&sealed),
        )))
        .mount(&fake.server)
        .await;
    vault.device_login(None, None).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_login_key_that_opens_no_item_is_refused() {
    let fake = Fake::start().await;
    fake.mount_sync(vec![fake.login("c1", "GitHub", "pw")])
        .await;
    let harness = harness();
    let step = log_in_with_a_server_made_key(&fake, &harness.vault).await;
    assert!(
        matches!(step, Err(Error::DeviceLogin(DeviceLoginProblem::WrongKey))),
        "{step:?}"
    );
    assert_eq!(harness.vault.accounts().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_made_device_login_key_never_gets_past_the_master_password() {
    // An emptied vault gives the first check nothing to try the key on.
    let fake = Fake::start().await;
    fake.mount_sync(Vec::new()).await;
    let harness = harness();
    let vault = &harness.vault;
    assert_eq!(
        log_in_with_a_server_made_key(&fake, vault).await.unwrap(),
        LoginStep::Done
    );
    assert_unconfirmed(vault).await;

    let mismatch = |result: &vk_vault::Result<()>| {
        matches!(
            result,
            Err(Error::DeviceLogin(DeviceLoginProblem::KeyMismatch))
        )
    };
    let password = || Zeroizing::new(common::PASSWORD.to_owned());
    let checked = vault.verify_master_password(password()).await.map(drop);
    assert!(mismatch(&checked), "{checked:?}");
    assert!(
        matches!(vault.user_key(), Err(Error::Locked)),
        "a mismatch locks"
    );
    let unlocked = vault.unlock_with_password(password()).await;
    assert!(mismatch(&unlocked), "{unlocked:?}");
    assert!(matches!(vault.user_key(), Err(Error::Locked)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_device_or_a_denied_request_is_explained() {
    let fake = Fake::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"message": "AuthRequest doesn't exist"})),
        )
        .up_to_n_times(1)
        .mount(&fake.server)
        .await;
    let harness = harness();
    let vault = &harness.vault;
    let refused = vault.start_device_login(fake.url(), EMAIL.to_owned()).await;
    assert!(
        matches!(
            &refused,
            Err(Error::DeviceLogin(DeviceLoginProblem::UnknownDevice))
        ),
        "{refused:?}"
    );

    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request("x", None, None)))
        .mount(&fake.server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"message": "AuthRequest doesn't exist"})),
        )
        .mount(&fake.server)
        .await;
    vault
        .start_device_login(fake.url(), EMAIL.to_owned())
        .await
        .unwrap();
    assert!(matches!(
        vault.device_login(None, None).await,
        Err(Error::DeviceLogin(DeviceLoginProblem::Denied))
    ));
    // The request is gone with the denial: polling again needs a new one.
    assert!(matches!(
        vault.device_login(None, None).await,
        Err(Error::DeviceLogin(DeviceLoginProblem::Expired))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_request_is_listed_and_approved_with_the_user_key() {
    let fake = Fake::start().await;
    let requester = PrivateKey::generate().unwrap();
    let der = requester.public_key().to_spki_der().unwrap();
    let public_key = STANDARD.encode(&der);
    Mock::given(method("GET"))
        .and(path("/api/auth-requests/pending"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [auth_request(&public_key, None, None)],
            "object": "list"
        })))
        .mount(&fake.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}")))
        .and(body_string_contains("\"requestApproved\":true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &public_key,
            Some(true),
            None,
        )))
        .expect(1)
        .mount(&fake.server)
        .await;
    let harness = logged_in(&fake, vec![]).await;
    let vault = &harness.vault;

    vault.sync().await.unwrap();
    wait_until(|| !vault.auth_requests().is_empty()).await;
    let request = vault.auth_requests().remove(0);
    assert_eq!(request.device, "Android");
    assert_eq!(request.ip_address, "192.0.2.7");
    assert_eq!(request.fingerprint, fingerprint_phrase(EMAIL, &der));

    vault.answer_auth_request(&request.id, true).await.unwrap();
    assert_eq!(vault.auth_requests(), []);
    let put = &fake
        .requests_to(&format!("/api/auth-requests/{REQUEST_ID}"))
        .await[0];
    let body: Value = serde_json::from_slice(&put.body).unwrap();
    let sent: EncString = body["key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        sent.decrypt_with_private_key(&requester)
            .unwrap()
            .as_slice(),
        fake.user_key.to_bytes().as_slice()
    );

    vault.lock();
    assert!(
        vault.auth_requests().is_empty(),
        "nothing is listed while locked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_pin_is_stored_where_a_copy_of_the_files_could_be_guessed_offline() {
    let fake = Fake::start().await;
    fake.mount_sync(vec![]).await;
    let dir = std::env::temp_dir().join(format!("vk-mock-{}", uuid::Uuid::new_v4().simple()));
    let unwrapped = Arc::new(SealedFileStore::new(dir.clone(), |path, bytes| {
        std::fs::write(path, bytes)
    }));
    let harness = common::harness_in(dir, common::timings(), Some(unwrapped));
    let vault = &harness.vault;
    assert_eq!(
        vault.login(fake.request(), None, None).await.unwrap(),
        LoginStep::Done
    );

    assert!(matches!(
        vault.set_pin(pin("2468")).await,
        Err(Error::Api(vk_api::Error::Server { message, .. })) if message.contains("systemd-creds")
    ));
    assert!(!active_has_pin(vault));
    assert!(harness.secrets.get(&pin_key()).unwrap().is_none());
}

async fn start_requested_login(fake: &Fake, vault: &impl VaultService) -> Vec<u8> {
    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request("x", None, None)))
        .mount(&fake.server)
        .await;
    vault
        .start_device_login(fake.url(), EMAIL.to_owned())
        .await
        .unwrap();
    STANDARD.decode(posted_public_key(fake).await).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_poll_after_approval_keeps_the_device_login() {
    let fake = Fake::start().await;
    fake.mount_sync(vec![fake.login("c1", "GitHub", "pw")])
        .await;
    let harness = harness();
    let vault = &harness.vault;
    let der = start_requested_login(&fake, vault).await;
    let public_key = STANDARD.encode(&der);
    let sealed = PublicKey::from_spki_der(&der)
        .unwrap()
        .encrypt(&fake.user_key.to_bytes())
        .unwrap()
        .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &public_key,
            Some(true),
            Some(&sealed),
        )))
        .mount(&fake.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("authRequest="))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(json!({"message": "temporarily broken"})),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&fake.server)
        .await;

    assert!(
        matches!(
            vault.device_login(None, None).await,
            Err(Error::Api(vk_api::Error::Server { status: 500, .. }))
        ),
        "the first grant fails"
    );
    assert_eq!(
        vault.device_login(None, None).await.unwrap(),
        LoginStep::Done,
        "the approved request is still usable"
    );
    assert_eq!(names(vault), ["GitHub"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_answered_with_false_reads_as_denied() {
    let fake = Fake::start().await;
    let harness = harness();
    let vault = &harness.vault;
    let der = start_requested_login(&fake, vault).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &STANDARD.encode(&der),
            Some(false),
            None,
        )))
        .mount(&fake.server)
        .await;
    assert!(matches!(
        vault.device_login(None, None).await,
        Err(Error::DeviceLogin(DeviceLoginProblem::Denied))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_whose_key_changes_under_the_same_id_is_never_approved() {
    let fake = Fake::start().await;
    let shown = STANDARD.encode(
        PrivateKey::generate()
            .unwrap()
            .public_key()
            .to_spki_der()
            .unwrap(),
    );
    let swapped = STANDARD.encode(
        PrivateKey::generate()
            .unwrap()
            .public_key()
            .to_spki_der()
            .unwrap(),
    );
    let listing = |key: &str| {
        ResponseTemplate::new(200).set_body_json(json!({
            "data": [auth_request(key, None, None)],
            "object": "list"
        }))
    };
    Mock::given(method("GET"))
        .and(path("/api/auth-requests/pending"))
        .respond_with(listing(&shown))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&fake.server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/auth-requests/pending"))
        .respond_with(listing(&swapped))
        .mount(&fake.server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&fake.server)
        .await;
    let harness = logged_in(&fake, vec![]).await;
    let vault = &harness.vault;

    vault.sync().await.unwrap();
    wait_until(|| !vault.auth_requests().is_empty()).await;
    vault.sync().await.unwrap();
    wait_until(|| vault.auth_requests().is_empty()).await;
    assert!(matches!(
        vault.answer_auth_request(REQUEST_ID, true).await,
        Err(Error::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_grant_without_an_answer_ends_the_device_login() {
    let fake = Fake::start().await;
    let harness = harness();
    let vault = &harness.vault;
    let der = start_requested_login(&fake, vault).await;
    let sealed = PublicKey::from_spki_der(&der)
        .unwrap()
        .encrypt(&fake.user_key.to_bytes())
        .unwrap()
        .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(
            &STANDARD.encode(&der),
            Some(true),
            Some(&sealed),
        )))
        .mount(&fake.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(
            json!({"error": "invalid_grant", "error_description": "invalid_username_or_password"}),
        ))
        .with_priority(1)
        .mount(&fake.server)
        .await;

    let first = vault.device_login(None, None).await;
    assert!(
        matches!(&first, Err(Error::DeviceLogin(DeviceLoginProblem::Expired))),
        "{first:?}"
    );
    assert_eq!(fake.requests_to("/identity/connect/token").await.len(), 1);
    assert!(matches!(
        vault.device_login(None, None).await,
        Err(Error::DeviceLogin(_))
    ));
    assert_eq!(
        fake.requests_to("/identity/connect/token").await.len(),
        1,
        "no second grant"
    );
}
