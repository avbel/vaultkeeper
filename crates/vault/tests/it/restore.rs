//! Restores against a wiremock server that stores what it is sent: the run, the duplicate check
//! of a second run and a stop when the server goes away, without a real Vaultwarden.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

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

fn csv_file() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vk-import-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("passwords.csv");
    std::fs::write(
        &file,
        "name,url,username,password,note,folder,pin\n\
         Bank,https://bank.example,ada,s3cret,,Money,1234\n\
         Note,,,,body,,\n\
         Broken,https://x.example,ada,a,b,c,d,e\n",
    )
    .unwrap();
    file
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

/// A server that keeps the ciphers it is sent and lists them in every sync.
async fn keep_what_is_sent(fake: &Fake, first: &Cipher) {
    let held = Arc::new(Mutex::new(vec![serde_json::to_value(first).unwrap()]));
    fake.server.reset().await;
    let template = fake.sync_body(Vec::new());
    let listed = Arc::clone(&held);
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_: &Request| {
            let mut body = template.clone();
            body["ciphers"] = json!(*listed.lock().unwrap_or_else(PoisonError::into_inner));
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&fake.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |request: &Request| {
            let response = stored(request);
            let mut cipher: Value = serde_json::from_slice(&request.body).unwrap();
            cipher["id"] = json!(uuid::Uuid::new_v4().to_string());
            cipher["revisionDate"] = json!(REVISION);
            cipher["object"] = json!("cipher");
            held.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(cipher);
            response
        })
        .mount(&fake.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .respond_with(stored)
        .mount(&fake.server)
        .await;
    fake.mount_status("GET", "/alive", 200).await;
}

/// Paths the server saw, in order, without the background poll for login approvals, which
/// can land at any moment.
async fn routes(fake: &Fake) -> Vec<String> {
    fake.server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .map(|request| request.url.path().to_owned())
        .filter(|path| path != "/api/auth-requests/pending")
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_creates_what_is_missing_and_a_rerun_creates_nothing() {
    let fake = Fake::start().await;
    let existing = fake.login("item-1", "Mail", "pw2");
    let harness = logged_in(&fake, vec![existing.clone()]).await;
    keep_what_is_sent(&fake, &existing).await;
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
    assert_eq!(
        routes(&fake).await.last().map(String::as_str),
        Some("/api/sync"),
        "the restore ends with a sync"
    );
    let mut names = common::names(&harness.vault);
    names.sort();
    assert_eq!(
        names,
        ["Bank", "Mail", "Note"],
        "listed by the server's sync"
    );

    // The rerun syncs and finds every item under the ids the server gave it.
    let before = fake.requests_to("/api/ciphers").await.len();
    let second = harness.vault.restore_backup(request()).await.unwrap();
    assert_eq!(
        (second.restored, second.already_present),
        (0, 3),
        "{second:?}"
    );
    assert_eq!(second.folders_created, 0);
    assert_eq!(fake.requests_to("/api/ciphers").await.len(), before);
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
    assert_eq!(outcome.stopped, Some(vk_vault::RestoreStop::Offline));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csv_or_keepass_import_creates_the_entries_once() {
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import/keepass3.kdbx");
    let cases = [
        // file, password, restored, folders, left out items and attachments, names
        (csv_file(), None, 2, 1, (1, 0), vec!["Bank", "Mail", "Note"]),
        (
            fixture,
            Some("fixture pass"),
            3,
            2,
            (0, 1),
            vec!["Mail", "Mail", "Router", "Safe code"],
        ),
    ];
    for (file, password, restored, folders, skipped, expected) in cases {
        let fake = Fake::start().await;
        let existing = fake.login("item-1", "Mail", "pw2");
        let harness = logged_in(&fake, vec![existing.clone()]).await;
        keep_what_is_sent(&fake, &existing).await;
        let request = || RestoreRequest {
            file: file.clone(),
            password: password.map(|password: &str| password.to_owned().into()),
        };

        let first = harness.vault.restore_backup(request()).await.unwrap();
        assert_eq!(
            (first.restored, first.folders_created, first.stopped),
            (restored, folders, None),
            "{first:?}"
        );
        assert_eq!((first.skipped_items, first.skipped_attachments), skipped);
        let mut names = common::names(&harness.vault);
        names.sort();
        assert_eq!(names, expected);

        let second = harness.vault.restore_backup(request()).await.unwrap();
        assert_eq!(
            (second.restored, second.already_present),
            (0, restored),
            "{second:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keepass_database_asks_for_its_password() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![]).await;
    let file =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import/keepass4.kdbx");
    for password in [None, Some("wrong".to_owned().into())] {
        let refused = harness
            .vault
            .restore_backup(RestoreRequest {
                file: file.clone(),
                password,
            })
            .await;
        assert!(matches!(refused, Err(vk_vault::Error::InvalidPassword)));
    }
    assert!(fake.requests_to("/api/ciphers").await.is_empty());
}
