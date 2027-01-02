//! Cloning an item against a fake server: what is posted, and what the vault holds afterwards.

#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use vk_api::models::{Attachment, Cipher};
use vk_vault::{
    Error, VaultService,
    model::{Filter, ItemData, ItemId, ItemUri},
};
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path},
};

use crate::common::{Fake, logged_in};

#[tokio::test(flavor = "multi_thread")]
async fn a_clone_is_created_beside_the_original() {
    let fake = Fake::start().await;
    let mut original = fake.login_with_uris(
        "c1",
        "GitHub",
        "hunter2",
        &[("https://github.com", Some(3))],
    );
    original.attachments = Some(vec![Attachment::default()]);
    let harness = logged_in(&fake, vec![original.clone()]).await;
    let vault = &harness.vault;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(|request: &Request| {
            let mut stored: Value = serde_json::from_slice(&request.body).unwrap();
            stored["id"] = json!("c2");
            stored["revisionDate"] = json!("2026-11-09T12:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(stored)
        })
        .expect(1)
        .mount(&fake.server)
        .await;

    let source = ItemId("c1".into());
    let mut draft = vault.draft(&source).unwrap();
    draft.name = "GitHub - Clone".into();
    let ItemData::Login { uris, .. } = &mut draft.data else {
        panic!("login expected");
    };
    uris[0].match_rule = Some(1);
    let copy = vault.save_clone(&source, draft).await.unwrap();

    assert_eq!(copy, ItemId("c2".into()));
    let posted = posted_cipher(&fake).await;
    assert!(posted["lastKnownRevisionDate"].is_null());
    assert!(posted.get("attachments").is_none());
    assert_ne!(posted["key"], json!(original.key));
    assert_eq!(vault.search("", &Filter::default()).unwrap().len(), 2);
    let draft = vault.draft(&copy).unwrap();
    assert_eq!(draft.name, "GitHub - Clone");
    let ItemData::Login { password, uris, .. } = draft.data else {
        panic!("login expected");
    };
    assert_eq!(password.as_str(), "hunter2");
    let host_only = ItemUri {
        uri: "https://github.com".into(),
        match_rule: Some(1),
    };
    assert_eq!(uris, [host_only]);
    assert_eq!(vault.draft(&source).unwrap().name, "GitHub");
}

async fn posted_cipher(fake: &Fake) -> Value {
    let requests = fake.server.received_requests().await.unwrap();
    let create = requests
        .iter()
        .find(|request| request.url.path() == "/api/ciphers")
        .unwrap();
    serde_json::from_slice(&create.body).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_with_a_hidden_password_or_gone_since_is_not_cloned() {
    let fake = Fake::start().await;
    let hidden = Cipher {
        view_password: false,
        ..fake.login("hidden", "Shared", "secret")
    };
    let harness = logged_in(&fake, vec![hidden]).await;
    let vault = &harness.vault;
    let id = ItemId("hidden".into());
    let draft = vault.draft(&id).unwrap();
    assert!(matches!(
        vault.save_clone(&id, draft.clone()).await,
        Err(Error::ReadOnly)
    ));
    assert!(matches!(
        vault.save_clone(&ItemId("gone".into()), draft).await,
        Err(Error::NotFound)
    ));
}
