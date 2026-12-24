//! Emergency access against the wiremock Vaultwarden stand-in: the grantor confirming a contact,
//! and the grantee viewing or taking over the grantor's account.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::common;
use crate::support;

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{Fake, harness};
use serde_json::{Value, json};
use support::{RSA_PRIVATE_DER, RSA_PUBLIC_B64};
use vk_api::models::{Cipher, Login};
use vk_crypto::{EncString, Kdf, MasterKey, PrivateKey, SymmetricKey};
use vk_gen::fingerprint_phrase;
use vk_vault::{
    Error, VaultService,
    model::{EmergencyAccessType, EmergencyReply, EmergencyRequest, EmergencyStatus, LoginStep},
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};
use zeroize::Zeroizing;

const GRANT_ID: &str = "7d1c0a52-3a8e-4a0f-9f44-0f5f1f0a9b11";
const OTHER_USER_ID: &str = "c1d9f3a6-2c3e-4a52-8e43-6b9f5c0d7e21";
const OTHER_EMAIL: &str = "grantor@example.com";
const NEW_PASSWORD: &str = "a brand new passphrase";

#[allow(clippy::unnecessary_wraps)]
fn enc(plain: &str, key: &SymmetricKey) -> Option<String> {
    Some(
        EncString::encrypt(plain.as_bytes(), key)
            .unwrap()
            .to_string(),
    )
}

fn public_key_b64() -> String {
    RSA_PUBLIC_B64.trim().to_owned()
}

/// A sync whose profile carries the fixture RSA key pair, which the grantor encrypts to.
async fn log_in_with_rsa_key(fake: &Fake) -> common::Harness {
    let private_key = EncString::encrypt(RSA_PRIVATE_DER, &fake.user_key)
        .unwrap()
        .to_string();
    let mut body = fake.sync_body(Vec::new());
    body["profile"]["privateKey"] = json!(private_key);
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&fake.server)
        .await;
    let harness = harness();
    let step = harness
        .vault
        .login(fake.request(), None, None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    harness
}

fn grant(status: u8, access: u8, side: &str) -> Value {
    json!({
        "id": GRANT_ID,
        "status": status,
        "type": access,
        "waitTimeDays": 7,
        side: OTHER_USER_ID,
        "email": OTHER_EMAIL,
        "name": "Other Person",
    })
}

async fn mount_json(fake: &Fake, verb: &str, route: &str, body: Value) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&fake.server)
        .await;
}

async fn received_body(fake: &Fake, route: &str) -> Option<Value> {
    fake.server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|request| request.url.path() == route)
        .map(|request| serde_json::from_slice(&request.body).unwrap())
}

fn rsa_public_for(key: &SymmetricKey) -> String {
    let public = PrivateKey::from_pkcs8_der(RSA_PRIVATE_DER)
        .unwrap()
        .public_key();
    public.encrypt(&key.to_bytes()).unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_overview_splits_trusted_contacts_from_accounts_that_trust_this_one() {
    let fake = Fake::start().await;
    let harness = log_in_with_rsa_key(&fake).await;
    mount_json(
        &fake,
        "GET",
        "/api/emergency-access/trusted",
        json!({"data": [grant(2, 0, "granteeId")], "object": "list"}),
    )
    .await;
    mount_json(
        &fake,
        "GET",
        "/api/emergency-access/granted",
        json!({"data": [grant(4, 1, "grantorId")], "object": "list"}),
    )
    .await;

    let Ok(EmergencyReply::Overview(overview)) =
        harness.vault.emergency(EmergencyRequest::Overview).await
    else {
        panic!("expected an overview");
    };
    assert_eq!(overview.trusted.len(), 1);
    assert_eq!(overview.trusted[0].status, EmergencyStatus::Confirmed);
    assert_eq!(overview.trusted[0].access, EmergencyAccessType::View);
    assert_eq!(&*overview.trusted[0].user_id, OTHER_USER_ID);
    assert_eq!(
        overview.granted[0].status,
        EmergencyStatus::RecoveryApproved
    );
    assert_eq!(overview.granted[0].access, EmergencyAccessType::Takeover);
    assert_eq!(overview.granted[0].wait_time_days, 7);
}

#[tokio::test(flavor = "multi_thread")]
async fn confirming_sends_the_user_key_only_for_the_fingerprint_the_user_compared() {
    let fake = Fake::start().await;
    let harness = log_in_with_rsa_key(&fake).await;
    mount_json(
        &fake,
        "GET",
        "/api/emergency-access/trusted",
        json!({"data": [grant(1, 0, "granteeId")]}),
    )
    .await;
    mount_json(
        &fake,
        "GET",
        &format!("/api/users/{OTHER_USER_ID}/public-key"),
        json!({"userId": OTHER_USER_ID, "publicKey": public_key_b64()}),
    )
    .await;
    let confirm = format!("/api/emergency-access/{GRANT_ID}/confirm");
    Mock::given(method("POST"))
        .and(path(confirm.as_str()))
        .respond_with(ResponseTemplate::new(200))
        .mount(&fake.server)
        .await;

    let Ok(EmergencyReply::Fingerprint(phrase)) = harness
        .vault
        .emergency(EmergencyRequest::Fingerprint {
            id: Arc::from(GRANT_ID),
        })
        .await
    else {
        panic!("expected a fingerprint");
    };
    let der = STANDARD.decode(public_key_b64()).unwrap();
    assert_eq!(phrase, fingerprint_phrase(OTHER_USER_ID, &der));

    let stale = harness
        .vault
        .emergency(EmergencyRequest::Confirm {
            id: Arc::from(GRANT_ID),
            fingerprint: "wrong-wrong-wrong-wrong-wrong".to_owned(),
        })
        .await;
    assert!(matches!(stale, Err(Error::Emergency(_))));
    assert!(
        received_body(&fake, &confirm).await.is_none(),
        "nothing is sent for a changed key"
    );

    harness
        .vault
        .emergency(EmergencyRequest::Confirm {
            id: Arc::from(GRANT_ID),
            fingerprint: phrase,
        })
        .await
        .unwrap_or_else(|error| panic!("confirm failed: {error}"));
    let sent = received_body(&fake, &confirm)
        .await
        .expect("the key was sent");
    let wrapped: EncString = sent["key"].as_str().unwrap().parse().unwrap();
    let private = PrivateKey::from_pkcs8_der(RSA_PRIVATE_DER).unwrap();
    let opened = wrapped.decrypt_with_private_key(&private).unwrap();
    assert_eq!(*opened, *fake.user_key.to_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn viewing_decrypts_the_grantors_items_with_the_key_sent_to_this_account() {
    let fake = Fake::start().await;
    let harness = log_in_with_rsa_key(&fake).await;
    let grantor_key = SymmetricKey::generate();
    let readable = Cipher {
        id: "c1".into(),
        r#type: 1,
        name: enc("Grantor bank", &grantor_key),
        login: Some(Login {
            username: enc("grantor", &grantor_key),
            password: enc("hunter2", &grantor_key),
            ..Login::default()
        }),
        edit: true,
        view_password: true,
        revision_date: "2026-11-08T17:00:59.321Z".into(),
        ..Cipher::default()
    };
    let foreign = Cipher {
        id: "c2".into(),
        name: enc("Not under the grantor key", &SymmetricKey::generate()),
        ..readable.clone()
    };
    mount_json(
        &fake,
        "GET",
        "/api/emergency-access/granted",
        json!({"data": [grant(4, 0, "grantorId")]}),
    )
    .await;
    mount_json(
        &fake,
        "POST",
        &format!("/api/emergency-access/{GRANT_ID}/view"),
        json!({
            "ciphers": [readable, foreign],
            "keyEncrypted": rsa_public_for(&grantor_key),
        }),
    )
    .await;

    let Ok(EmergencyReply::Vault(vault)) = harness
        .vault
        .emergency(EmergencyRequest::View {
            id: Arc::from(GRANT_ID),
        })
        .await
    else {
        panic!("expected a vault");
    };
    assert_eq!(vault.items.len(), 1);
    assert_eq!(vault.items[0].draft.name, "Grantor bank");
    assert_eq!(vault.unreadable, 1);
}

async fn mount_takeover(fake: &Fake, status: u8, access: u8, grantor_key: &SymmetricKey) {
    mount_json(
        fake,
        "GET",
        "/api/emergency-access/granted",
        json!({"data": [grant(status, access, "grantorId")]}),
    )
    .await;
    mount_json(
        fake,
        "POST",
        &format!("/api/emergency-access/{GRANT_ID}/takeover"),
        json!({
            "kdf": 0,
            "kdfIterations": 6000,
            "keyEncrypted": rsa_public_for(grantor_key),
        }),
    )
    .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/emergency-access/{GRANT_ID}/password")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&fake.server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_takeover_re_wraps_the_grantors_key_under_the_new_master_password() {
    let fake = Fake::start().await;
    let harness = log_in_with_rsa_key(&fake).await;
    let grantor_key = SymmetricKey::generate();
    mount_takeover(&fake, 4, 1, &grantor_key).await;

    harness
        .vault
        .emergency(EmergencyRequest::Takeover {
            id: Arc::from(GRANT_ID),
            new_password: Zeroizing::new(NEW_PASSWORD.to_owned()),
        })
        .await
        .unwrap_or_else(|error| panic!("takeover failed: {error}"));

    let sent = received_body(&fake, &format!("/api/emergency-access/{GRANT_ID}/password"))
        .await
        .expect("the new password was sent");
    let kdf = Kdf::from_wire(0, 6000, None, None).unwrap();
    let master = MasterKey::derive(NEW_PASSWORD.as_bytes(), OTHER_EMAIL, &kdf).unwrap();
    assert_eq!(
        sent["newMasterPasswordHash"].as_str().unwrap(),
        master.server_hash(NEW_PASSWORD.as_bytes())
    );
    let wrapped: EncString = sent["key"].as_str().unwrap().parse().unwrap();
    let opened = wrapped.decrypt(&master.stretch()).unwrap();
    assert_eq!(*opened, *grantor_key.to_bytes());
    assert!(!sent.to_string().contains(NEW_PASSWORD));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_takeover_is_refused_before_approval_and_for_view_only_contacts() {
    for (status, access) in [(3, 1), (4, 0)] {
        let fake = Fake::start().await;
        let harness = log_in_with_rsa_key(&fake).await;
        mount_takeover(&fake, status, access, &SymmetricKey::generate()).await;

        let refused = harness
            .vault
            .emergency(EmergencyRequest::Takeover {
                id: Arc::from(GRANT_ID),
                new_password: Zeroizing::new(NEW_PASSWORD.to_owned()),
            })
            .await;
        assert!(
            matches!(refused, Err(Error::Emergency(_))),
            "status {status} access {access}"
        );
        assert!(
            received_body(&fake, &format!("/api/emergency-access/{GRANT_ID}/password"))
                .await
                .is_none()
        );
    }
}
