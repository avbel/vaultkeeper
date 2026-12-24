//! Batch writes from the manager's select mode against a wiremock server: one bulk request for
//! the items the action changes, the local mirror on success, a sync instead on failure.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::time::Duration;

use common::{Fake, logged_in, names, wait_until};
use serde_json::{Value, json};
use vk_api::{BULK_LIMIT, models::Cipher};
use vk_vault::{
    Error, Vault, VaultService,
    model::{BatchAction, Filter, ItemId},
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

fn trashed(cipher: Cipher) -> Cipher {
    Cipher {
        deleted_date: Some("2026-12-01T00:00:00.000Z".into()),
        ..cipher
    }
}

fn ids(raw: &[&str]) -> Vec<ItemId> {
    raw.iter().map(|id| ItemId((*id).into())).collect()
}

fn trash_names(vault: &Vault) -> Vec<String> {
    let filter = Filter {
        trash: true,
        ..Filter::default()
    };
    vault
        .search("", &filter)
        .unwrap()
        .iter()
        .map(|item| item.name.to_string())
        .collect()
}

/// The sync after the batch fails, so the local mirror is what the vault shows.
async fn refuse_syncs(fake: &Fake) {
    fake.server.reset().await;
    fake.mount_status("GET", "/api/sync", 500).await;
    fake.mount_status("GET", "/alive", 200).await;
}

/// The next sync shows `first`; every one after it shows `then`.
async fn syncs_in_turn(fake: &Fake, first: Vec<Cipher>, then: Vec<Cipher>) {
    fake.server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fake.sync_body(first)))
        .up_to_n_times(1)
        .mount(&fake.server)
        .await;
    fake.mount_sync(then).await;
    fake.mount_status("GET", "/alive", 200).await;
}

async fn mount_bulk(fake: &Fake, http_method: &str, route: &str, status: u16) {
    Mock::given(method(http_method))
        .and(path(route))
        .respond_with(ResponseTemplate::new(status).set_body_json(json!({ "data": [] })))
        .mount(&fake.server)
        .await;
}

async fn bodies(fake: &Fake, route: &str) -> Vec<Value> {
    fake.requests_to(route)
        .await
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn trash_sends_one_request_for_the_items_it_changes_and_mirrors_it() {
    let fake = Fake::start().await;
    let mut read_only = fake.login("ro", "Read-only", "pw");
    read_only.edit = false;
    let ciphers = vec![
        fake.login("a", "Alpha", "pw"),
        fake.login("b", "Beta", "pw"),
        read_only.clone(),
        trashed(fake.login("t", "Old", "pw")),
    ];
    let harness = logged_in(&fake, ciphers).await;
    let vault = &harness.vault;
    refuse_syncs(&fake).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/delete", 200).await;

    let changed = vault
        .batch(&ids(&["a", "b", "ro", "t", "unknown"]), &BatchAction::Trash)
        .await
        .unwrap();

    assert_eq!(changed, 2);
    assert_eq!(
        bodies(&fake, "/api/ciphers/delete").await,
        [json!({ "ids": ["a", "b"] })]
    );
    assert_eq!(trash_names(vault), ["Alpha", "Beta", "Old"]);
    assert_eq!(names(vault), ["Read-only"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn move_takes_items_out_of_their_folder() {
    let fake = Fake::start().await;
    let in_folder = Cipher {
        folder_id: Some("f1".into()),
        ..fake.login("a", "Alpha", "pw")
    };
    let harness = logged_in(&fake, vec![in_folder]).await;
    let vault = &harness.vault;
    refuse_syncs(&fake).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/move", 200).await;

    let changed = vault
        .batch(&ids(&["a"]), &BatchAction::Move(None))
        .await
        .unwrap();

    assert_eq!(changed, 1);
    assert_eq!(
        bodies(&fake, "/api/ciphers/move").await,
        [json!({ "ids": ["a"], "folderId": null })]
    );
    let moved = vault.search("", &Filter::default()).unwrap();
    assert_eq!(moved[0].folder_id, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_into_a_folder_the_vault_does_not_have_is_refused_before_any_request() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("a", "Alpha", "pw")]).await;

    let refused = harness
        .vault
        .batch(&ids(&["a"]), &BatchAction::Move(Some("gone".into())))
        .await;

    assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");
    assert!(fake.requests_to("/api/ciphers/move").await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_batch_syncs_then_sends_only_the_items_still_to_change() {
    let fake = Fake::start().await;
    let alpha = fake.login("a", "Alpha", "pw");
    let beta = fake.login("b", "Beta", "pw");
    let gamma = fake.login("c", "Gamma", "pw");
    let harness = logged_in(&fake, vec![alpha.clone(), beta.clone(), gamma.clone()]).await;
    let vault = &harness.vault;
    // The server trashed Alpha before it hit Beta, which another device had deleted.
    syncs_in_turn(
        &fake,
        vec![trashed(alpha.clone()), gamma.clone()],
        vec![trashed(alpha), trashed(gamma)],
    )
    .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/delete"))
        .respond_with(ResponseTemplate::new(400))
        .up_to_n_times(1)
        .mount(&fake.server)
        .await;
    mount_bulk(&fake, "PUT", "/api/ciphers/delete", 200).await;

    let changed = vault
        .batch(&ids(&["a", "b", "c"]), &BatchAction::Trash)
        .await
        .unwrap();

    assert_eq!(changed, 2, "Alpha in the first request, Gamma in the retry");
    assert_eq!(
        bodies(&fake, "/api/ciphers/delete").await,
        [json!({ "ids": ["a", "b", "c"] }), json!({ "ids": ["c"] })]
    );
    assert_eq!(trash_names(vault), ["Alpha", "Gamma"]);
    assert_eq!(names(vault), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_refused_twice_fails_and_syncs_what_the_server_did() {
    let fake = Fake::start().await;
    let alpha = fake.login("a", "Alpha", "pw");
    let beta = fake.login("b", "Beta", "pw");
    let harness = logged_in(&fake, vec![alpha.clone(), beta.clone()]).await;
    let vault = &harness.vault;
    fake.come_back(vec![trashed(alpha), beta]).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/delete", 400).await;

    let refused = vault.batch(&ids(&["a", "b"]), &BatchAction::Trash).await;

    assert!(refused.is_err());
    assert_eq!(fake.requests_to("/api/ciphers/delete").await.len(), 2);
    wait_until(|| trash_names(vault) == ["Alpha"]).await;
    assert_eq!(names(vault), ["Beta"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_selection_over_the_bulk_limit_goes_in_chunks() {
    let fake = Fake::start().await;
    let ciphers: Vec<Cipher> = (0..=BULK_LIMIT)
        .map(|index| fake.login(&format!("id{index:03}"), &format!("Item {index:03}"), "pw"))
        .collect();
    let all: Vec<ItemId> = ciphers
        .iter()
        .map(|cipher| ItemId(cipher.id.as_str().into()))
        .collect();
    let harness = logged_in(&fake, ciphers.clone()).await;
    fake.come_back(ciphers).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/archive", 200).await;

    let changed = harness
        .vault
        .batch(&all, &BatchAction::Archive)
        .await
        .unwrap();

    assert_eq!(changed, BULK_LIMIT + 1);
    let sizes: Vec<usize> = bodies(&fake, "/api/ciphers/archive")
        .await
        .iter()
        .map(|body| body["ids"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [BULK_LIMIT, 1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_permanently_drops_only_trashed_items_from_the_cache() {
    let fake = Fake::start().await;
    let live = fake.login("a", "Alpha", "pw");
    let ciphers = vec![
        live.clone(),
        trashed(fake.login("t1", "Old one", "pw")),
        trashed(fake.login("t2", "Old two", "pw")),
    ];
    let harness = logged_in(&fake, ciphers).await;
    let vault = &harness.vault;
    fake.come_back(vec![live]).await;
    mount_bulk(&fake, "DELETE", "/api/ciphers", 200).await;

    let changed = vault
        .batch(&ids(&["a", "t1", "t2"]), &BatchAction::DeletePermanently)
        .await
        .unwrap();

    assert_eq!(changed, 2);
    assert_eq!(
        bodies(&fake, "/api/ciphers").await,
        [json!({ "ids": ["t1", "t2"] })]
    );
    assert_eq!(trash_names(vault), Vec::<String>::new());
    assert_eq!(names(vault), ["Alpha"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_and_unarchive_mirror_the_archived_flag() {
    let fake = Fake::start().await;
    let alpha = fake.login("a", "Alpha", "pw");
    let harness = logged_in(&fake, vec![alpha]).await;
    let vault = &harness.vault;
    refuse_syncs(&fake).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/archive", 200).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/unarchive", 200).await;
    let archive = Filter {
        archive: true,
        ..Filter::default()
    };
    let archived = || !vault.search("", &archive).unwrap().is_empty();

    vault
        .batch(&ids(&["a"]), &BatchAction::Archive)
        .await
        .unwrap();
    assert!(archived());
    assert_eq!(
        vault
            .batch(&ids(&["a"]), &BatchAction::Archive)
            .await
            .unwrap(),
        0,
        "an archived item is not archived again"
    );
    vault
        .batch(&ids(&["a"]), &BatchAction::Unarchive)
        .await
        .unwrap();
    assert!(!archived());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chunk_cut_off_mid_batch_keeps_the_chunks_the_server_took() {
    let fake = Fake::start().await;
    let ciphers: Vec<Cipher> = (0..=BULK_LIMIT)
        .map(|index| fake.login(&format!("id{index:03}"), &format!("Item {index:03}"), "pw"))
        .collect();
    let all: Vec<ItemId> = ciphers
        .iter()
        .map(|cipher| ItemId(cipher.id.as_str().into()))
        .collect();
    let harness = logged_in(&fake, ciphers).await;
    // The server goes down after the first chunk: the sync that follows fails too.
    fake.server.reset().await;
    fake.mount_status("GET", "/api/sync", 503).await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/archive"))
        .respond_with(ResponseTemplate::new(200))
        .up_to_n_times(1)
        .mount(&fake.server)
        .await;
    mount_bulk(&fake, "PUT", "/api/ciphers/archive", 503).await;

    let cut = harness.vault.batch(&all, &BatchAction::Archive).await;

    assert!(cut.is_err(), "{cut:?}");
    let archive = Filter {
        archive: true,
        ..Filter::default()
    };
    assert_eq!(
        harness.vault.search("", &archive).unwrap().len(),
        BULK_LIMIT,
        "the first chunk is mirrored"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn background_syncs_wait_for_a_batch_and_one_sync_follows_it_at_once() {
    let fake = Fake::start().await;
    let alpha = fake.login("a", "Alpha", "pw");
    let harness = logged_in(&fake, vec![alpha.clone()]).await;
    let vault = &harness.vault;
    fake.come_back(vec![alpha]).await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/archive"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(600)))
        .mount(&fake.server)
        .await;

    let nudges = async {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            vault.request_sync();
        }
    };
    let alpha_id = ids(&["a"]);
    let (changed, ()) = tokio::join!(vault.batch(&alpha_id, &BatchAction::Archive), nudges);

    assert_eq!(changed.unwrap(), 1);
    let routes: Vec<String> = fake
        .server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .filter(|route| route == "/api/sync" || route == "/api/ciphers/archive")
        .collect();
    assert_eq!(
        routes,
        ["/api/ciphers/archive", "/api/sync"],
        "no sync while the bulk request runs, one right after it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_id_is_sent_and_counted_once() {
    let fake = Fake::start().await;
    let harness = logged_in(
        &fake,
        vec![
            fake.login("a", "Alpha", "pw"),
            fake.login("b", "Beta", "pw"),
        ],
    )
    .await;
    refuse_syncs(&fake).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/delete", 200).await;

    let changed = harness
        .vault
        .batch(&ids(&["a", "a", "b", "a"]), &BatchAction::Trash)
        .await
        .unwrap();

    assert_eq!(changed, 2);
    assert_eq!(
        bodies(&fake, "/api/ciphers/delete").await,
        [json!({ "ids": ["a", "b"] })]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_sync_after_a_batch_leaves_a_sync_request_behind() {
    let fake = Fake::start().await;
    let harness = logged_in(&fake, vec![fake.login("a", "Alpha", "pw")]).await;
    refuse_syncs(&fake).await;
    mount_bulk(&fake, "PUT", "/api/ciphers/archive", 200).await;

    harness
        .vault
        .batch(&ids(&["a"]), &BatchAction::Archive)
        .await
        .unwrap();
    assert_eq!(
        fake.requests_to("/api/sync").await.len(),
        1,
        "the batch's own sync"
    );

    let mut background = 0;
    for _ in 0..50 {
        background = fake.requests_to("/api/sync").await.len() - 1;
        if background > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(background > 0, "the background worker tries again");
}
