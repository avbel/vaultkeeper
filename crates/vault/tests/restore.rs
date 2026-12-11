//! Restores against a wiremock server that stores what it is sent: the run, the duplicate check
//! of a second run and a stop when the server goes away, without a real Vaultwarden.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::PathBuf;

use common::{Fake, logged_in};
use serde_json::{Value, json};
use vk_api::models::Cipher;
use vk_vault::{VaultService, model::RestoreRequest};
use wiremock::{
    Mock, Request, ResponseTemplate,
    matchers::{method, path},
};

const REVISION: &str = "2026-12-11T10:00:00.000Z";

fn backup_file(items: &Value) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vk-restore-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bitwarden_export.json");
    let document = json!({
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Money"}],
        "items": items,
    });
    std::fs::write(&file, document.to_string()).unwrap();
    file
}

fn file_items() -> Value {
    json!([
        {"id": "item-1", "type": 1, "name": "Mail", "login": {"username": "u", "password": "pw2"}},
        {"id": "gone-1", "type": 1, "name": "Bank", "folderId": "f1",
         "login": {"username": "ada", "password": "s3cret", "uris": [{"uri": "https://bank.example", "match": null}]}},
        {"id": "gone-2", "type": 2, "name": "Note", "notes": "body", "secureNote": {"type": 0}}
    ])
}

/// What the server answers a create with: the request, stored under a new id.
fn stored(request: &Request) -> ResponseTemplate {
    let mut body: Value = serde_json::from_slice(&request.body).unwrap();
    body["id"] = json!(uuid::Uuid::new_v4().to_string());
    body["revisionDate"] = json!(REVISION);
    body["object"] = json!(if request.url.path() == "/api/folders" {
        "folder"
    } else {
        "cipher"
    });
    ResponseTemplate::new(200).set_body_json(body)
}

async fn mount_creates(fake: &Fake) {
    for route in ["/api/ciphers", "/api/folders"] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(stored)
            .mount(&fake.server)
            .await;
    }
}

/// The ciphers the server now holds: the one it started with and every one it was sent.
async fn server_ciphers(fake: &Fake, first: Cipher) -> Vec<Cipher> {
    let mut ciphers = vec![first];
    for request in fake.requests_to("/api/ciphers").await {
        let mut body: Value = serde_json::from_slice(&request.body).unwrap();
        body["id"] = json!(uuid::Uuid::new_v4().to_string());
        body["revisionDate"] = json!(REVISION);
        ciphers.push(serde_json::from_value(body).unwrap());
    }
    ciphers
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_creates_what_is_missing_and_a_rerun_creates_nothing() {
    let fake = Fake::start().await;
    let existing = fake.login("item-1", "Mail", "pw2");
    let harness = logged_in(&fake, vec![existing.clone()]).await;
    mount_creates(&fake).await;
    let file = backup_file(&file_items());
    let request = || RestoreRequest {
        file: file.clone(),
        password: None,
    };

    let first = harness.vault.restore_backup(request()).await.unwrap();
    assert_eq!(
        (first.restored, first.folders_created, first.already_present),
        (2, 1, 1),
        "{first:?}"
    );
    assert_eq!(first.stopped, None);
    assert_eq!(fake.requests_to("/api/ciphers").await.len(), 2);
    let mut names = common::names(&harness.vault);
    names.sort();
    assert_eq!(names, ["Bank", "Mail", "Note"]);

    // The server now has the restored items under new ids; the rerun syncs and finds them.
    let held = server_ciphers(&fake, existing).await;
    fake.come_back(held).await;
    mount_creates(&fake).await;
    let second = harness.vault.restore_backup(request()).await.unwrap();
    assert_eq!(
        (second.restored, second.already_present),
        (0, 3),
        "{second:?}"
    );
    assert_eq!(second.folders_created, 0);
    assert!(fake.requests_to("/api/ciphers").await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_goes_down_stops_the_run_instead_of_skipping_items() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![]).await;
    fake.mount_status("POST", "/api/folders", 503).await;
    fake.mount_status("POST", "/api/ciphers", 503).await;
    let outcome = harness
        .vault
        .restore_backup(RestoreRequest {
            file: backup_file(&file_items()),
            password: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome.restored, 0);
    assert_eq!(outcome.skipped_items, 0, "nothing is counted as unreadable");
    assert_eq!(
        outcome.stopped.as_deref(),
        Some("the server could not be reached")
    );
}
