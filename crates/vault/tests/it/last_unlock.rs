//! [`Vault::last_unlock`], which the daemon's log out on timeout goes by.

#![allow(clippy::unwrap_used)]

use std::{sync::Arc, time::SystemTime};

use vk_vault::{LastUnlock, VaultService};
use zeroize::Zeroizing;

use crate::common::{Fake, PASSWORD, USER_ID, harness, harness_in, logged_in, timings};

#[tokio::test(flavor = "multi_thread")]
async fn the_last_unlock_outlives_a_lock_and_an_abandoned_login_but_not_a_log_out() {
    assert_eq!(harness().vault.last_unlock(), None, "no account");
    let fake = Fake::start().await;
    let before = SystemTime::now();
    let harness = logged_in(&fake, Vec::new()).await;
    let vault = &harness.vault;
    let login = vault.last_unlock().unwrap();
    assert!(login.open);
    assert!(login.at >= before);

    vault.lock();
    let locked = LastUnlock {
        open: false,
        ..login
    };
    assert_eq!(vault.last_unlock(), Some(locked));
    vault.begin_add_account();
    assert_eq!(vault.last_unlock(), None, "no active account");
    vault.switch_account(USER_ID).unwrap();
    assert_eq!(vault.last_unlock(), Some(locked));

    vault
        .unlock_with_password(Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    let unlock = vault.last_unlock().unwrap();
    assert!(unlock.open);
    assert!(unlock.at > login.at);

    let restarted = harness_in(
        harness.dir.clone(),
        timings(),
        Some(Arc::clone(&harness.secrets)),
    );
    assert_eq!(
        restarted.vault.last_unlock(),
        None,
        "not unlocked by this process yet"
    );

    vault.logout().await.unwrap();
    assert_eq!(vault.last_unlock(), None);
}
