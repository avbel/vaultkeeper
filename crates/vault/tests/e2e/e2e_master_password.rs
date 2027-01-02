//! Changing the master password and asking for its hint, against the e2e Vaultwarden + Mailpit
//! (scripts/e2e.sh).

#![allow(clippy::unwrap_used)]

use crate::support;

use support::{
    Env, KdfChoice, TestAccount, TestVault, drafts, enable_authenticator, env, mail_count,
    mail_text, names, raw_session, register, register_v2, totp, unix_now, wait_until,
};
use vk_api::TwoFactorProvider;
use vk_vault::{
    Error, VaultService,
    model::{
        LoginRequest, LoginStep, MasterPasswordChange, PasswordChanged, PasswordHint, SessionState,
        TwoFactorAnswer,
    },
};
use zeroize::Zeroizing;

const NEW_PASSWORD: &str = "a new correct horse";
const HINT: &str = "what the horse is";

fn change(account: &TestAccount) -> MasterPasswordChange {
    MasterPasswordChange {
        current: Zeroizing::new(account.password.clone()),
        new: Zeroizing::new(NEW_PASSWORD.to_owned()),
        hint: HINT.to_owned(),
    }
}

fn login_with_new(env: &Env, account: &TestAccount) -> LoginRequest {
    LoginRequest {
        password: Zeroizing::new(NEW_PASSWORD.to_owned()),
        ..account.login_request(&env.vw)
    }
}

/// This device goes on, another one is locked out, and the new password opens everything.
async fn change_and_check(env: &Env, account: &TestAccount) {
    let (here, elsewhere) = (TestVault::new(), TestVault::new());
    here.login(&env.vw, account).await;
    elsewhere.login(&env.vw, account).await;
    let vault = &here.vault;
    vault.save(None, drafts::note("Before")).await.unwrap();
    wait_until(|| vault.background().websocket_connected).await;
    wait_until(|| elsewhere.vault.background().websocket_connected).await;
    let before = names(vault);

    let changed = vault.change_master_password(change(account)).await.unwrap();
    assert_eq!(changed, PasswordChanged::SignedIn);

    // The other device hears of it at once; this one got the same push and must not lock.
    wait_until(|| matches!(elsewhere.vault.state(), SessionState::Locked { .. })).await;
    vault.save(None, drafts::note("After")).await.unwrap();
    vault.sync().await.unwrap();
    assert!(matches!(vault.state(), SessionState::Unlocked { .. }));
    assert_eq!(names(vault).len(), before.len() + 1);
    assert_eq!(vault.user_key().unwrap(), account.user_key.to_bytes());

    let other = TestVault::new();
    let refused = other
        .vault
        .login(account.login_request(&env.vw), None, None)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    let step = other
        .vault
        .login(login_with_new(env, account), None, None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    let (mut there, mut expected) = (names(&other.vault), names(vault));
    there.sort();
    expected.sort();
    assert_eq!(there, expected);

    vault.lock();
    vault
        .unlock_with_password(Zeroizing::new(NEW_PASSWORD.to_owned()))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pbkdf2_account_takes_a_new_master_password() {
    let env = env();
    change_and_check(&env, &register(&env, KdfChoice::Pbkdf2).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_argon2id_account_takes_a_new_master_password() {
    let env = env();
    change_and_check(&env, &register(&env, KdfChoice::Argon2id).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v2_account_takes_a_new_master_password() {
    let env = env();
    change_and_check(&env, &register_v2(&env, "v2-argon2id-blob").await.account).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_current_password_changes_nothing() {
    let env = env();
    let account = register(&env, KdfChoice::Argon2id).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let wrong = MasterPasswordChange {
        current: Zeroizing::new("definitely wrong".to_owned()),
        ..change(&account)
    };
    let refused = test.vault.change_master_password(wrong).await.unwrap_err();
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    test.vault.sync().await.unwrap();
    TestVault::new().login(&env.vw, &account).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_two_step_login_the_new_password_and_a_code_bring_this_device_back() {
    let env = env();
    let account = register(&env, KdfChoice::Argon2id).await;
    let setup = raw_session(&env, &account).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    let secret = enable_authenticator(&env, &setup, &account).await;

    let changed = test
        .vault
        .change_master_password(change(&account))
        .await
        .unwrap();
    assert_eq!(changed, PasswordChanged::LoginNeeded);

    let answer = TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        // The activation used the current step; the next one is within the allowed drift.
        code: totp(&secret, unix_now() + 30),
        remember: false,
    };
    let step = test
        .vault
        .login(login_with_new(&env, &account), Some(answer), None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    test.vault.sync().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hint_saved_with_the_password_arrives_by_mail() {
    let env = env();
    let account = register(&env, KdfChoice::Argon2id).await;
    let test = TestVault::new();
    test.login(&env.vw, &account).await;
    test.vault
        .change_master_password(change(&account))
        .await
        .unwrap();

    let before = mail_count(&env, &account.email).await;
    let asked = TestVault::new()
        .vault
        .request_password_hint(env.vw.clone(), account.email.clone())
        .await
        .unwrap();
    assert_eq!(asked, PasswordHint::Emailed);
    let mail = mail_text(&env, &account.email, before).await;
    assert!(mail.contains(HINT), "{mail}");
}
