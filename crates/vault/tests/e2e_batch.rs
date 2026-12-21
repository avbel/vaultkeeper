//! Batch writes against the e2e Vaultwarden (scripts/e2e.sh): every action on a large selection,
//! timed, and a batch the server refuses part-way through.

#![cfg(feature = "vw-it")]
#![allow(clippy::unwrap_used, clippy::print_stderr)]

mod support;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use support::{Env, TestAccount, TestVault, enc, env, raw_session, register};
use tokio::task::JoinSet;
use vk_api::models::{Cipher, CipherRequest, Login};
use vk_vault::{
    VaultService,
    model::{BatchAction, Filter, ItemId},
};

const ITEMS: usize = 150;

async fn seed(env: &Env, account: &TestAccount, count: usize) -> Vec<ItemId> {
    let server = Arc::new(raw_session(env, account).await);
    let mut created = JoinSet::new();
    for index in 0..count {
        let server = Arc::clone(&server);
        let name = enc(&format!("Bulk {index:03}"), &account.user_key);
        created.spawn(async move {
            let request = CipherRequest {
                r#type: 1,
                name: Some(name),
                login: Some(Login::default()),
                ..CipherRequest::default()
            };
            let cipher = server
                .client
                .create_cipher(&server.token, &request, &[])
                .await
                .unwrap();
            ItemId(cipher.id.as_str().into())
        });
        if created.len() >= 16 {
            created.join_next().await;
        }
    }
    created.join_all().await;
    server
        .ciphers()
        .await
        .iter()
        .map(|cipher| ItemId(cipher.id.as_str().into()))
        .collect()
}

async fn timed(test: &TestVault, ids: &[ItemId], action: &BatchAction) -> (usize, Duration) {
    let started = Instant::now();
    let changed = test.vault.batch(ids, action).await.unwrap();
    let took = started.elapsed();
    eprintln!(
        "batch {action:?} of {}: {changed} changed in {took:?}",
        ids.len()
    );
    (changed, took)
}

fn count(ciphers: &[Cipher], keep: impl Fn(&Cipher) -> bool) -> usize {
    ciphers.iter().filter(|cipher| keep(cipher)).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_batch_action_handles_a_large_selection() {
    let env = env();
    let account = register(&env, support::KdfChoice::Pbkdf2).await;
    let server = raw_session(&env, &account).await;
    let ids = seed(&env, &account, ITEMS).await;
    assert_eq!(ids.len(), ITEMS);
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let folder = test.vault.create_folder("Bulk").await.unwrap();

    let (moved, _) = timed(&test, &ids, &BatchAction::Move(Some(folder.id.clone()))).await;
    assert_eq!(moved, ITEMS);
    let ciphers = server.ciphers().await;
    assert_eq!(
        count(&ciphers, |c| c.folder_id.as_deref() == Some(&*folder.id)),
        ITEMS
    );

    let (archived, _) = timed(&test, &ids, &BatchAction::Archive).await;
    assert_eq!(archived, ITEMS);
    assert_eq!(
        count(&server.ciphers().await, |c| c.archived_date.is_some()),
        ITEMS
    );
    timed(&test, &ids, &BatchAction::Unarchive).await;
    assert_eq!(
        count(&server.ciphers().await, |c| c.archived_date.is_some()),
        0
    );

    let (trashed, _) = timed(&test, &ids, &BatchAction::Trash).await;
    assert_eq!(trashed, ITEMS);
    assert_eq!(
        count(&server.ciphers().await, |c| c.deleted_date.is_some()),
        ITEMS
    );
    timed(&test, &ids, &BatchAction::Restore).await;
    assert_eq!(
        count(&server.ciphers().await, |c| c.deleted_date.is_some()),
        0
    );
    let in_folder = Filter {
        folder: Some(Some(folder.id.clone())),
        ..Filter::default()
    };
    assert_eq!(test.vault.search("", &in_folder).unwrap().len(), ITEMS);

    let started = Instant::now();
    for id in &ids {
        test.vault.archive(id).await.unwrap();
    }
    eprintln!(
        "baseline: {ITEMS} single archive calls in {:?}",
        started.elapsed()
    );
    timed(&test, &ids, &BatchAction::Unarchive).await;

    timed(&test, &ids, &BatchAction::Trash).await;
    let (deleted, _) = timed(&test, &ids, &BatchAction::DeletePermanently).await;
    assert_eq!(deleted, ITEMS);
    assert!(server.ciphers().await.is_empty());
    assert_eq!(test.vault.counts().unwrap().trash, 0);
}

/// Another device deletes items the vault still lists; the server refuses them part-way through
/// a bulk request. The batch still changes every item that exists and says how many those were.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_refused_part_way_still_changes_every_item_that_exists() {
    let env = env();
    let account = register(&env, support::KdfChoice::Pbkdf2).await;
    let server = raw_session(&env, &account).await;
    let ids = seed(&env, &account, 120).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let gone = [&ids[10], &ids[60], &ids[110]];
    for id in gone {
        server
            .client
            .delete_cipher(&server.token, &id.0)
            .await
            .unwrap();
    }

    assert_eq!(
        test.vault.counts().unwrap().all,
        ids.len(),
        "the vault must still list the deleted items, or the server never refuses the batch"
    );
    let started = Instant::now();
    let result = test.vault.batch(&ids, &BatchAction::Trash).await;
    eprintln!("refused part-way: {result:?} in {:?}", started.elapsed());

    assert_eq!(result.unwrap(), ids.len() - gone.len());
    let ciphers = server.ciphers().await;
    assert_eq!(ciphers.len(), ids.len() - gone.len());
    assert!(ciphers.iter().all(|cipher| cipher.deleted_date.is_some()));
    support::wait_until(|| {
        test.vault.counts().unwrap().trash == ids.len() - gone.len()
            && test.vault.counts().unwrap().all == 0
    })
    .await;
}
