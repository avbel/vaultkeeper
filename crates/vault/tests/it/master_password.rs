//! Changing the master password against a server that ends every session with it, as Vaultwarden
//! does (`User::set_password` with a stamp reset, `Device::rotate_refresh_tokens_by_user`).

#![allow(clippy::unwrap_used)]

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use serde_json::{Value, json};
use vk_crypto::{EncString, Kdf, MasterKey, SymmetricKey};
use vk_vault::{
    Error, SecretStore, UnsupportedEncryption, VaultService,
    model::{LoginStep, MasterPasswordChange, PasswordChanged},
};
use wiremock::{
    Mock, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};
use zeroize::Zeroizing;

use crate::common::{ACCESS_1, ACCESS_2, EMAIL, Fake, Harness, PASSWORD, USER_ID, harness, names};

const NEW_PASSWORD: &str = "a new correct horse";
const ITERATIONS: u32 = 5000;

/// What the server does with the change.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Saved,
    /// Saved, but a proxy answers for the server.
    SavedThen502,
    NotSaved502,
    Refused,
}

struct Account {
    /// Server hash of the current master password.
    hash: String,
    key: String,
    access: Option<&'static str>,
    refresh: String,
    logins: usize,
    two_step: bool,
    answer: Answer,
    delay: Duration,
    /// `userDecryption.masterPasswordUnlock.kdf` of a sync, when the server sends one.
    unlock_iterations: Option<u32>,
    body: Option<Value>,
    refreshes: usize,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Account>>);

impl Server {
    fn get(&self) -> MutexGuard<'_, Account> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change(&self, request: &Request) -> ResponseTemplate {
        let mut account = self.get();
        if !authorized(&account, request) {
            return ResponseTemplate::new(401);
        }
        let body: Value = request.body_json().unwrap();
        account.body = Some(body.clone());
        if account.answer == Answer::Refused {
            return ResponseTemplate::new(400).set_body_json(json!({
                "message": "Password hints have been disabled by the administrator."
            }));
        }
        if body["masterPasswordHash"] != account.hash.as_str() {
            return ResponseTemplate::new(400)
                .set_body_json(json!({ "message": "Invalid password" }));
        }
        if account.answer != Answer::NotSaved502 {
            text(&body["newMasterPasswordHash"]).clone_into(&mut account.hash);
            text(&body["key"]).clone_into(&mut account.key);
            account.access = None;
            "ended".clone_into(&mut account.refresh);
        }
        let status = if account.answer == Answer::Saved {
            200
        } else {
            502
        };
        ResponseTemplate::new(status).set_delay(account.delay)
    }

    fn token(&self, request: &Request) -> ResponseTemplate {
        let mut account = self.get();
        let form: Vec<(String, String)> = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        let field = |name: &str| {
            form.iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        if field("grant_type") == Some("refresh_token") {
            account.refreshes += 1;
            return ResponseTemplate::new(400).set_body_json(json!({ "error": "invalid_grant" }));
        }
        if field("password") != Some(account.hash.as_str()) {
            return ResponseTemplate::new(400).set_body_json(json!({
                "message": "Username or password is incorrect. Try again"
            }));
        }
        if account.two_step && account.logins > 0 {
            return ResponseTemplate::new(400).set_body_json(json!({
                "error": "invalid_grant",
                "error_description": "Two factor required.",
                "TwoFactorProviders2": { "0": null },
            }));
        }
        account.logins += 1;
        let access = if account.logins == 1 {
            ACCESS_1
        } else {
            ACCESS_2
        };
        account.access = Some(access);
        account.refresh = format!("refresh-{}", account.logins);
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access,
            "expires_in": 3600,
            "token_type": "Bearer",
            "refresh_token": account.refresh,
            "Key": account.key,
        }))
    }

    fn sync(&self, request: &Request, mut body: Value) -> ResponseTemplate {
        let account = self.get();
        if !authorized(&account, request) {
            return ResponseTemplate::new(401);
        }
        body["profile"]["key"] = json!(account.key);
        if let Some(iterations) = account.unlock_iterations {
            body["userDecryption"] = json!({ "masterPasswordUnlock": {
                "kdf": { "kdfType": 0, "iterations": iterations },
                "salt": EMAIL,
                "masterKeyWrappedUserKey": account.key,
            }});
        }
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn folder(&self, request: &Request) -> ResponseTemplate {
        if !authorized(&self.get(), request) {
            return ResponseTemplate::new(401);
        }
        let body: Value = request.body_json().unwrap();
        ResponseTemplate::new(200).set_body_json(json!({
            "id": "f1", "name": body["name"], "revisionDate": "2026-11-08T17:00:59.321Z"
        }))
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn authorized(account: &Account, request: &Request) -> bool {
    let sent = request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    account
        .access
        .is_some_and(|access| sent == Some(&format!("Bearer {access}")))
}

struct Route<F>(Server, F);

impl<F: Fn(&Server, &Request) -> ResponseTemplate + Send + Sync> Respond for Route<F> {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        (self.1)(&self.0, request)
    }
}

fn master_key(password: &str) -> MasterKey {
    let kdf = Kdf::from_wire(0, ITERATIONS, None, None).unwrap();
    MasterKey::derive(password.as_bytes(), EMAIL, &kdf).unwrap()
}

fn hash(password: &str) -> String {
    master_key(password).server_hash(password.as_bytes())
}

/// Logged in with one item, against a server set up by `setup`.
async fn session(setup: impl FnOnce(&mut Account)) -> (Fake, Server, Harness) {
    let fake = Fake::start().await;
    fake.server.reset().await;
    let mut account = Account {
        hash: hash(PASSWORD),
        key: fake.protected_key.clone(),
        access: None,
        refresh: String::new(),
        logins: 0,
        two_step: false,
        answer: Answer::Saved,
        delay: Duration::ZERO,
        unlock_iterations: None,
        body: None,
        refreshes: 0,
    };
    setup(&mut account);
    let server = Server(Arc::new(Mutex::new(account)));
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "kdf": 0, "kdfIterations": ITERATIONS })),
        )
        .mount(&fake.server)
        .await;
    let synced = fake.sync_body(vec![fake.login("c1", "Mail", "pw")]);
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(Route(
            server.clone(),
            move |server: &Server, request: &Request| server.sync(request, synced.clone()),
        ))
        .mount(&fake.server)
        .await;
    for (route, respond) in [
        (
            "/api/accounts/password",
            Server::change as fn(&Server, &Request) -> _,
        ),
        ("/identity/connect/token", Server::token),
        ("/api/folders", Server::folder),
    ] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(Route(server.clone(), respond))
            .mount(&fake.server)
            .await;
    }
    let harness = harness();
    let step = harness
        .vault
        .login(fake.request(), None, None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    (fake, server, harness)
}

fn change(current: &str) -> MasterPasswordChange {
    MasterPasswordChange {
        current: Zeroizing::new(current.to_owned()),
        new: Zeroizing::new(NEW_PASSWORD.to_owned()),
        hint: " the usual ".to_owned(),
    }
}

fn stored_refresh_token(harness: &Harness) -> Option<String> {
    harness
        .memory
        .as_ref()
        .unwrap()
        .get(&format!("{USER_ID}.refresh_token"))
        .unwrap()
        .map(|token| String::from_utf8(token.to_vec()).unwrap())
}

/// Locks, then tells which of the two passwords opens the cached vault.
async fn assert_unlocks_only_with(harness: &Harness, right: &str, wrong: &str) {
    let vault = &harness.vault;
    vault.lock();
    let refused = vault
        .unlock_with_password(Zeroizing::new(wrong.to_owned()))
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    vault
        .unlock_with_password(Zeroizing::new(right.to_owned()))
        .await
        .unwrap();
    assert_eq!(names(vault), ["Mail"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_rewraps_the_same_user_key_and_keeps_this_session() {
    let (fake, server, harness) = session(|_| {}).await;
    let vault = &harness.vault;
    let changed = vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap();
    assert_eq!(changed, PasswordChanged::SignedIn);

    let body = server.get().body.clone().unwrap();
    let new_key = text(&body["unlockData"]["masterKeyWrappedUserKey"]).to_owned();
    assert_eq!(body["masterPasswordHash"], hash(PASSWORD));
    assert_eq!(body["masterPasswordHint"], "the usual");
    assert_eq!(
        body["authenticationData"],
        json!({
            "salt": EMAIL,
            "kdf": { "kdfType": 0, "iterations": ITERATIONS, "memory": null, "parallelism": null },
            "masterPasswordAuthenticationHash": hash(NEW_PASSWORD),
        })
    );
    assert_eq!(body["unlockData"]["salt"], EMAIL);
    assert_eq!(body["unlockData"]["kdf"], body["authenticationData"]["kdf"]);
    assert_eq!(
        body["newMasterPasswordHash"],
        hash(NEW_PASSWORD),
        "Vaultwarden 1.37 reads only the older fields"
    );
    assert_eq!(body["key"], new_key.as_str());
    let opened = master_key(NEW_PASSWORD)
        .decrypt_user_key(&new_key.parse::<EncString>().unwrap())
        .unwrap();
    assert_eq!(opened.to_bytes(), fake.user_key.to_bytes());

    assert_eq!(stored_refresh_token(&harness).as_deref(), Some("refresh-2"));
    vault.sync().await.unwrap();
    assert_eq!(server.get().refreshes, 0, "the ended session was not used");
    assert_unlocks_only_with(&harness, NEW_PASSWORD, PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_current_password_sends_nothing() {
    let (_fake, server, harness) = session(|_| {}).await;
    let refused = harness
        .vault
        .change_master_password(change("not the password"))
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    assert!(server.get().body.is_none());
    assert_unlocks_only_with(&harness, PASSWORD, NEW_PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_two_step_login_the_user_has_to_log_in_again() {
    let (_fake, _server, harness) = session(|account| account.two_step = true).await;
    let changed = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap();
    assert_eq!(changed, PasswordChanged::LoginNeeded);
    assert_unlocks_only_with(&harness, NEW_PASSWORD, PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_saved_without_an_answer_is_found_out_by_logging_in() {
    let (_fake, _server, harness) = session(|account| account.answer = Answer::SavedThen502).await;
    let changed = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap();
    assert_eq!(changed, PasswordChanged::SignedIn);
    assert_eq!(stored_refresh_token(&harness).as_deref(), Some("refresh-2"));
    assert_unlocks_only_with(&harness, NEW_PASSWORD, PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_the_server_neither_answers_nor_saves_is_reported_as_unconfirmed() {
    let (_fake, _server, harness) = session(|account| account.answer = Answer::NotSaved502).await;
    let error = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::PasswordChangeUnconfirmed),
        "{error:?}"
    );
    assert_eq!(stored_refresh_token(&harness).as_deref(), Some("refresh-1"));
    assert_unlocks_only_with(&harness, PASSWORD, NEW_PASSWORD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_shows_the_servers_reason_and_changes_nothing() {
    let (_fake, server, harness) = session(|account| account.answer = Answer::Refused).await;
    let error = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Api(vk_api::Error::Server { message, .. })
            if message.contains("hints have been disabled")),
        "{error:?}"
    );
    harness.vault.sync().await.unwrap();
    assert_eq!(server.get().logins, 1, "no second login was tried");
    assert_unlocks_only_with(&harness, PASSWORD, NEW_PASSWORD).await;
}

/// Wrapping this session's key again would leave the account with a key that opens none of its
/// data.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_when_the_server_holds_another_user_key() {
    let (_fake, server, harness) = session(|_| {}).await;
    let other = SymmetricKey::generate();
    server.get().key = EncString::wrap_key(&other, &master_key(PASSWORD).stretch())
        .unwrap()
        .to_string();
    let error = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)
        ),
        "{error:?}"
    );
    assert!(server.get().body.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_weaker_kdf_from_the_server_stops_the_change() {
    let (_fake, server, harness) =
        session(|account| account.unlock_iterations = Some(ITERATIONS)).await;
    server.get().unlock_iterations = Some(1);
    let error = harness
        .vault
        .change_master_password(change(PASSWORD))
        .await
        .unwrap_err();
    assert!(matches!(error, Error::KdfDowngrade), "{error:?}");
    assert!(server.get().body.is_none());
}

/// A request that meets the ended session waits for the new one. Refreshing with the old token
/// would be refused, and would delete the stored token the change just replaced.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_during_the_change_goes_on_with_the_new_session() {
    let (_fake, server, harness) =
        session(|account| account.delay = Duration::from_millis(400)).await;
    let vault = &harness.vault;
    let folder = async {
        // Until the server has ended the old session and only its answer is missing.
        while server.get().access.is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        vault.create_folder("Work").await
    };
    let (changed, folder) = tokio::join!(vault.change_master_password(change(PASSWORD)), folder);
    assert_eq!(changed.unwrap(), PasswordChanged::SignedIn);
    assert_eq!(&*folder.unwrap().name, "Work");
    assert_eq!(server.get().refreshes, 0);
    assert_eq!(stored_refresh_token(&harness).as_deref(), Some("refresh-2"));
}
