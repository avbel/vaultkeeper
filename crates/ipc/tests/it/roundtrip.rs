//! Every `VaultService` method through `RemoteVault` against the fake, and every `Call` variant
//! that `RemoteVault` serves from its cache, sent by hand.

use crate::common;

use std::{path::PathBuf, sync::Arc};

use common::{
    Daemon, EMAIL, FakeTouchId, FakeVault, OTHER_EMAIL, OTHER_SERVER, PASSWORD, RawClient,
    SEND_LINK, SERVER, UPGRADED_USER_KEY, USER_KEY, accounts, attachment, collections, draft,
    folders, locked, organizations, secret, send_draft, send_summary, unlocked, url,
};
use vk_ipc::{
    ServeOptions, TouchIdBackend, TouchIdFailure,
    dto::{AccountDto, FolderDto, SessionStateDto, WireError},
    protocol::{Call, DaemonMessage, Event, Reply, UiMessage},
};
use vk_vault::{
    Error, TotpCode, TwoFactorProvider, VaultService,
    model::{
        BatchAction, CopyField, Filter, ItemData, ItemId, ItemKind, LoginRequest, LoginStep,
        MasterPasswordChange, PasswordChanged, PasswordHint, SendKind, SessionState,
        TwoFactorAnswer,
    },
};
use zeroize::Zeroizing;

fn id(text: &str) -> ItemId {
    ItemId(text.into())
}

async fn unlocked_pair() -> (Daemon, vk_ipc::RemoteVault) {
    let daemon = Daemon::start(FakeVault::new(unlocked(), 20)).await;
    let (vault, _events) = daemon.connect().await;
    (daemon, vault)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_rounds_carry_every_argument_and_step() {
    let daemon = Daemon::start(FakeVault::new(SessionState::LoggedOut, 0)).await;
    let (vault, _events) = daemon.connect().await;
    let request = || LoginRequest {
        server: url(SERVER),
        email: EMAIL.to_owned(),
        password: secret(PASSWORD),
    };
    let step = vault
        .login(request(), None, None)
        .await
        .expect("first round");
    assert_eq!(
        step,
        LoginStep::TwoFactorRequired {
            providers: vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email],
            webauthn: None,
            duo: Vec::new(),
        }
    );
    let answer = TwoFactorAnswer {
        provider: TwoFactorProvider::Email,
        code: "123456".to_owned(),
        remember: true,
    };
    let step = vault
        .login(request(), Some(answer), None)
        .await
        .expect("2fa");
    assert_eq!(step, LoginStep::NewDeviceOtpRequired);
    let step = vault
        .login(request(), None, Some("987654".to_owned()))
        .await
        .expect("otp");
    assert_eq!(step, LoginStep::Done);
    assert_eq!(vault.state(), unlocked());
    assert_eq!(
        daemon.fake.log(),
        [
            format!("login {SERVER} {EMAIL} {PASSWORD} 2fa=none otp=none"),
            format!("login {SERVER} {EMAIL} {PASSWORD} 2fa=1:123456:true otp=none"),
            format!("login {SERVER} {EMAIL} {PASSWORD} 2fa=none otp=987654"),
        ]
    );
    vault.send_email_code().await.expect("email code");
    assert_eq!(
        daemon.fake.log().last().map(String::as_str),
        Some("send_email_code")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_login_polls_until_approved_and_reports_the_fingerprint() {
    let daemon = Daemon::start(FakeVault::new(SessionState::LoggedOut, 0)).await;
    let (vault, _events) = daemon.connect().await;
    let fingerprint = vault
        .start_device_login(url(SERVER), EMAIL.to_owned())
        .await
        .expect("start");
    assert_eq!(fingerprint, common::FINGERPRINT);
    assert_eq!(
        vault.device_login(None, None).await.expect("poll"),
        LoginStep::DeviceApprovalPending
    );
    assert_eq!(
        vault
            .device_login(None, Some("123456".to_owned()))
            .await
            .expect("approved"),
        LoginStep::Done
    );
    assert_eq!(vault.state(), unlocked(), "the snapshot follows the login");
    vault.cancel_device_login();
    assert_eq!(
        daemon.fake.log(),
        [
            format!("start_device_login {SERVER} {EMAIL}"),
            "device_login false none".to_owned(),
            "device_login false 123456".to_owned(),
            "cancel_device_login".to_owned(),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_requests_cross_the_socket() {
    use vk_vault::model::{EmergencyAccessType, EmergencyReply, EmergencyRequest, EmergencyStatus};

    let daemon = Daemon::start(FakeVault::new(unlocked(), 0)).await;
    let (vault, _events) = daemon.connect().await;

    let reply = vault
        .emergency(EmergencyRequest::Overview)
        .await
        .expect("overview");
    let EmergencyReply::Overview(overview) = reply else {
        panic!("expected an overview");
    };
    assert_eq!(overview.trusted, []);
    assert_eq!(overview.granted.len(), 1);
    assert_eq!(
        overview.granted[0].status,
        EmergencyStatus::RecoveryApproved
    );
    assert_eq!(overview.granted[0].access, EmergencyAccessType::Takeover);
    assert_eq!(overview.granted[0].wait_time_days, 7);

    let reply = vault
        .emergency(EmergencyRequest::Takeover {
            id: "grant-1".into(),
            new_password: secret("n3w pass"),
        })
        .await
        .expect("takeover");
    assert!(matches!(reply, EmergencyReply::Done));

    let refused = vault
        .emergency(EmergencyRequest::Remove { id: "x".into() })
        .await;
    assert!(matches!(refused, Err(Error::Emergency(_))));

    let log = daemon.fake.log();
    assert!(log.contains(&"emergency overview".to_owned()), "{log:?}");
    assert!(
        log.contains(&"emergency takeover grant-1 n3w pass".to_owned()),
        "{log:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_calls_and_login_requests_cross_the_socket() {
    let daemon = Daemon::start(FakeVault::new(locked(), 0)).await;
    let (vault, _events) = daemon.connect().await;
    assert!(vault.accounts()[0].pin_unlock);
    let wrong = vault.unlock_with_pin(secret("0000")).await;
    assert!(
        matches!(wrong, Err(Error::InvalidPin { attempts_left: 4 })),
        "{wrong:?}"
    );
    vault
        .unlock_with_pin(secret(common::PIN))
        .await
        .expect("unlock");
    assert_eq!(vault.state(), unlocked());
    vault.set_pin(secret("1357")).await.expect("set");
    vault.remove_pin().await.expect("remove");

    let requests = vault.auth_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].fingerprint, common::FINGERPRINT);
    assert_eq!(requests[0].device, "Android");
    vault
        .answer_auth_request(&requests[0].id, true)
        .await
        .expect("approve");
    assert_eq!(
        daemon.fake.log(),
        [
            "unlock_with_pin 0000",
            "unlock_with_pin 2468",
            "set_pin 1357",
            "remove_pin",
            "answer_auth_request request-1 true",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "one scripted session; splitting it loses the state it builds up"
)]
async fn unlock_lock_and_account_calls_update_the_cache_before_returning() {
    let touch_id = Arc::new(FakeTouchId::default());
    let options = ServeOptions::new()
        .expect("options")
        .with_touch_id(Arc::clone(&touch_id) as Arc<dyn TouchIdBackend>);
    let daemon = Daemon::start_with(FakeVault::new(locked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;
    assert_eq!(vault.state(), locked());
    assert!(matches!(vault.folders(), Err(Error::Locked)));

    let wrong = vault.unlock_with_password(secret("nope")).await;
    assert!(matches!(wrong, Err(Error::InvalidPassword)), "{wrong:?}");
    vault
        .unlock_with_password(secret(PASSWORD))
        .await
        .expect("unlock");
    assert_eq!(vault.state(), unlocked());
    assert_eq!(vault.folders().expect("folders"), folders());
    assert_eq!(vault.organizations().expect("orgs"), organizations());
    assert_eq!(vault.collections().expect("collections"), collections());

    vault.lock();
    assert_eq!(vault.state(), locked());
    assert!(matches!(vault.collections(), Err(Error::Locked)));

    // Key material never crosses the socket: these fail in the client and reach no daemon.
    let refused = vault.unlock_with_user_key(Zeroizing::new(USER_KEY.to_vec()));
    assert!(vk_ipc::ipc_error(&refused.expect_err("no key unlock")).is_some());
    assert!(vk_ipc::ipc_error(&vault.user_key().expect_err("no user key")).is_some());

    // Touch ID runs in the daemon: it reads the key from its own vault and seals it.
    assert!(matches!(
        vault.enroll_touch_id("user-1", None),
        Err(Error::Locked)
    ));
    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Err(TouchIdFailure::Unavailable),
        "nothing enrolled yet"
    );
    vault
        .unlock_with_password(secret(PASSWORD))
        .await
        .expect("unlock");
    assert_eq!(
        vault.enroll_touch_id("user-2", None).expect("call"),
        Err(TouchIdFailure::AccountChanged),
        "only the active account can be enrolled"
    );
    assert_eq!(vault.enroll_touch_id("user-1", None).expect("call"), Ok(()));
    assert_eq!(
        touch_id.sealed(),
        Some(("user-1".to_owned(), USER_KEY.to_vec()))
    );
    vault.lock();
    touch_id.refuse(Some(TouchIdFailure::Cancelled));
    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Err(TouchIdFailure::Cancelled)
    );
    assert_eq!(vault.state(), locked());
    touch_id.refuse(None);
    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Ok(())
    );
    assert_eq!(
        vault.state(),
        unlocked(),
        "cache refreshed before the answer"
    );
    assert_eq!(touch_id.unlocks(), ["user-1", "user-1", "user-1"]);

    assert_eq!(vault.accounts(), accounts());
    assert!(matches!(
        vault.switch_account("nobody"),
        Err(Error::NotFound)
    ));
    vault.switch_account("user-2").expect("switch");
    assert_eq!(
        vault.state(),
        SessionState::Locked {
            server: url(OTHER_SERVER),
            email: OTHER_EMAIL.to_owned(),
        }
    );
    assert!(matches!(
        vault.enroll_touch_id("user-1", None),
        Err(Error::Locked)
    ));

    // The fake does not bump its counter here; the cache must still follow.
    vault.begin_add_account();
    assert_eq!(vault.state(), SessionState::LoggedOut);

    daemon.fake.set_state(unlocked());
    vault.logout().await.expect("logout");
    assert_eq!(vault.state(), SessionState::LoggedOut);
    assert_eq!(
        daemon.fake.log(),
        [
            "unlock_with_password nope",
            format!("unlock_with_password {PASSWORD}").as_str(),
            "lock",
            format!("unlock_with_password {PASSWORD}").as_str(),
            "lock",
            "unlock_with_user_key 64 bytes",
            "switch_account nobody",
            "switch_account user-2",
            "begin_add_account",
            "logout",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_encryption_upgrade_reaches_the_daemon_and_its_refusal_comes_back() {
    let (daemon, vault) = unlocked_pair().await;
    let refused = vault
        .upgrade_encryption(secret("x"))
        .await
        .expect_err("wrong password");
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    vault
        .upgrade_encryption(secret(PASSWORD))
        .await
        .expect("upgrade");
    assert_eq!(
        daemon.fake.log().last().map(String::as_str),
        Some("upgrade_encryption")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_master_password_change_and_a_hint_request_reach_the_daemon() {
    let (daemon, vault) = unlocked_pair().await;
    let change = |current: &str, new: &str| MasterPasswordChange {
        current: secret(current),
        new: secret(new),
        hint: "the usual".to_owned(),
    };
    let refused = vault
        .change_master_password(change("x", "new one"))
        .await
        .expect_err("wrong password");
    assert!(matches!(refused, Error::InvalidPassword), "{refused:?}");
    for (new, expected) in [
        ("new one", PasswordChanged::SignedIn),
        ("new 2fa one", PasswordChanged::LoginNeeded),
    ] {
        let changed = vault
            .change_master_password(change(PASSWORD, new))
            .await
            .expect("change");
        assert_eq!(changed, expected);
        assert_eq!(
            daemon.fake.log().last().cloned(),
            Some(format!("change_master_password {new} the usual"))
        );
    }

    for (server, expected) in [
        ("https://vault.example/", PasswordHint::Emailed),
        (
            "https://nomail.example/",
            PasswordHint::Shown("the usual".to_owned()),
        ),
    ] {
        let server = url::Url::parse(server).expect("url");
        let hint = vault
            .request_password_hint(server, "a@b.c".to_owned())
            .await
            .expect("hint");
        assert_eq!(hint, expected);
    }
}

/// Touch ID or Windows Hello enrolled before the upgrade unlocks with the old key; the daemon
/// then seals the new one, without a second unlock prompt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn biometric_unlock_enrolled_before_the_upgrade_takes_the_new_key() {
    let touch_id = Arc::new(FakeTouchId::default());
    let options = ServeOptions::new()
        .expect("options")
        .with_touch_id(Arc::clone(&touch_id) as Arc<dyn TouchIdBackend>);
    let daemon = Daemon::start_with(FakeVault::new(locked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;
    vault
        .unlock_with_password(secret(PASSWORD))
        .await
        .expect("unlock");
    assert_eq!(vault.enroll_touch_id("user-1", None).expect("call"), Ok(()));
    vault
        .upgrade_encryption(secret(PASSWORD))
        .await
        .expect("upgrade");
    vault.lock();

    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Ok(())
    );
    assert_eq!(
        touch_id.sealed(),
        Some(("user-1".to_owned(), UPGRADED_USER_KEY.to_vec()))
    );
    assert_eq!(touch_id.unlocks().len(), 1, "re-enrolling showed no prompt");

    vault.lock();
    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Ok(())
    );
    assert_eq!(
        touch_id.parents().len(),
        4,
        "no re-enrolment once it holds the new key"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn master_password_check_and_sync() {
    let (daemon, vault) = unlocked_pair().await;
    assert!(
        vault
            .verify_master_password(secret(PASSWORD))
            .await
            .expect("verify")
    );
    assert!(
        !vault
            .verify_master_password(secret("x"))
            .await
            .expect("verify")
    );
    vault.sync().await.expect("sync");
    assert_eq!(
        vault.last_sync(),
        Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(common::LAST_SYNC_UNIX))
    );
    daemon.fake.set_offline(true);
    // The fake fails with a real reqwest transport error, which cannot cross the socket as is.
    let error = vault.sync().await.expect_err("offline");
    assert!(matches!(error, vk_vault::Error::Offline), "{error:?}");
    assert!(error.is_offline());
    assert!(vault.is_offline());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_probe_round_trips_in_any_state() {
    let daemon = Daemon::start(FakeVault::new(vk_vault::model::SessionState::LoggedOut, 0)).await;
    let (vault, _events) = daemon.connect().await;
    let server = common::url("https://vw.lan:8443/vw");
    let probe = vault.probe_server(&server).await.expect("probe");
    assert_eq!(probe.software.as_deref(), Some("Vaultwarden"));
    assert_eq!(probe.version.as_deref(), Some(common::PROBE_VERSION));
    assert!(
        daemon
            .fake
            .log()
            .contains(&"probe_server https://vw.lan:8443/vw".to_owned()),
        "{:?}",
        daemon.fake.log()
    );
    daemon.fake.set_offline(true);
    let error = vault.probe_server(&server).await.expect_err("unreachable");
    assert!(error.is_offline(), "{error:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_reveal_totp_and_draft_round_trip() {
    let (daemon, vault) = unlocked_pair().await;
    let all = vault.search("", &Filter::default()).expect("search");
    assert_eq!(all.len(), 20);
    assert_eq!(all[0], common::items(20)[0]);
    let one = vault
        .search("ITEM 013", &Filter::default())
        .expect("search");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].id, id("item-013"));
    assert_eq!(one[0].kind, vk_vault::model::ItemKind::Login);
    let favorites = Filter {
        favorites_only: true,
        ..Filter::default()
    };
    let ids: Vec<_> = vault
        .search("", &favorites)
        .expect("search")
        .iter()
        .map(|item| item.id.0.to_string())
        .collect();
    assert_eq!(ids, ["item-000", "item-010"]);

    let password = vault
        .reveal(&id("item-001"), CopyField::Password)
        .expect("reveal");
    assert_eq!(password.as_str(), "item-001/Password");
    let custom = vault
        .reveal(&id("item-001"), CopyField::Custom(2))
        .expect("reveal");
    assert_eq!(custom.as_str(), "item-001/Custom(2)");
    assert!(matches!(
        vault.reveal(&id("missing"), CopyField::Username),
        Err(Error::NotFound)
    ));

    // 1_700_000_005 = 56_666_666 * 30 + 25, so 5 s of the 30 s step are left.
    let code = vault.totp(&id("item-003"), 1_700_000_005).expect("totp");
    assert_eq!(
        code,
        TotpCode {
            code: secret("287082"),
            period: 30,
            remaining: 5,
        }
    );
    let error = vault.totp(&id("bad-totp"), 0).expect_err("bad secret");
    assert_eq!(
        error.to_string(),
        "invalid TOTP secret or URI: secret is not valid base32"
    );

    assert!(vault.draft(&id("item-001")).expect("draft") == draft());
    let history = vault.password_history(&id("item-001")).expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].password.as_str(), "old-hunter2");
    assert_eq!(&*history[0].last_used, "2026-11-01T10:00:00.000Z");
    assert_eq!(
        daemon.fake.log(),
        ["draft item-001", "password_history item-001"]
    );

    daemon.fake.set_state(locked());
    assert!(matches!(
        vault.search("", &Filter::default()),
        Err(Error::Locked)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_attachments_folders_and_ssh_keys_round_trip() {
    let (daemon, vault) = unlocked_pair().await;
    let saved = vault
        .save(Some(id("item-001")), draft())
        .await
        .expect("save");
    assert_eq!(saved, id("item-001"));
    let created = vault.save(None, draft()).await.expect("create");
    assert_eq!(created, id("item-new"));
    let copy = vault
        .save_clone(&id("item-001"), draft())
        .await
        .expect("clone");
    assert_eq!(copy, id("item-clone"));

    assert_eq!(
        vault.attachments(&id("item-001")).expect("list"),
        [attachment()]
    );
    vault
        .download_attachment(&id("item-001"), "a1", PathBuf::from("/tmp/out/ré port.pdf"))
        .await
        .expect("download");
    let uploaded = vault
        .upload_attachment(&id("item-001"), PathBuf::from("/tmp/in/scan.png"))
        .await
        .expect("upload");
    assert_eq!(uploaded.id.as_ref(), "a2");
    assert_eq!(uploaded.file_name.as_ref(), "scan.png");
    assert_eq!(uploaded.size_bytes, 42);
    vault
        .delete_attachment(&id("item-001"), "a1")
        .await
        .expect("delete attachment");

    vault
        .assign_collections(&id("item-002"), "org-1", vec!["c1".into(), "c2".into()])
        .await
        .expect("assign collections");
    vault.trash(&id("item-002")).await.expect("trash");
    vault.restore(&id("item-002")).await.expect("restore");
    vault.archive(&id("item-002")).await.expect("archive");
    vault.unarchive(&id("item-002")).await.expect("unarchive");
    let refused = vault.delete_permanently(&id("item-002")).await;
    assert!(matches!(refused, Err(Error::ReadOnly)), "{refused:?}");
    assert_eq!(vault.empty_trash().await.expect("empty trash"), 1);
    let both = [id("item-001"), id("item-002")];
    let moved = vault
        .batch(&both, &BatchAction::Move(Some("f1".into())))
        .await
        .expect("batch move");
    assert_eq!(moved, 2);
    vault
        .batch(&both, &BatchAction::DeletePermanently)
        .await
        .expect("batch delete");

    let folder = vault.create_folder("Taxes").await.expect("create folder");
    assert_eq!((folder.id.as_ref(), folder.name.as_ref()), ("f3", "Taxes"));
    vault.rename_folder("f3", "Tax 2026").await.expect("rename");
    vault.delete_folder("f3").await.expect("delete folder");

    let Err(refused) = vault.ssh_keys() else {
        panic!("SSH keys stay in the daemon");
    };
    assert!(
        vk_ipc::ipc_error(&refused).is_some(),
        "the client never asks the daemon for private keys"
    );

    assert_eq!(
        daemon.fake.log(),
        [
            "save item-001 Bank hunter2 fields=1",
            "save new Bank hunter2 fields=1",
            "save_clone item-001 Bank rules=[Some(3)]",
            "attachments item-001",
            "download item-001 a1 /tmp/out/ré port.pdf",
            "upload item-001 /tmp/in/scan.png",
            "delete_attachment item-001 a1",
            "assign_collections item-002 org-1 c1,c2",
            "trash item-002",
            "restore item-002",
            "archive item-002",
            "unarchive item-002",
            "delete_permanently item-002",
            "empty_trash",
            "batch Move(Some(\"f1\")) item-001,item-002",
            "batch DeletePermanently item-001,item-002",
            "create_folder Taxes",
            "rename_folder f3 Tax 2026",
            "delete_folder f3",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_and_their_links_round_trip() {
    let (daemon, vault) = unlocked_pair().await;
    assert_eq!(vault.sends().expect("sends"), [send_summary()]);
    assert_eq!(vault.send_draft("s1").expect("draft"), send_draft());
    assert_eq!(vault.send_link("s1").expect("link").as_str(), SEND_LINK);

    let mut draft = send_draft();
    draft.password = Some(secret("open sesame"));
    let saved = vault.save_send(None, draft).await.expect("create");
    assert_eq!(saved, send_summary());
    vault
        .save_send(Some("s1".into()), send_draft())
        .await
        .expect("update");
    let file = vault
        .create_file_send(send_draft(), PathBuf::from("/tmp/ré port.pdf"))
        .await
        .expect("create file Send");
    assert_eq!(file.kind, SendKind::File);
    vault
        .remove_send_password("s1")
        .await
        .expect("remove password");
    vault.delete_send("s1").await.expect("delete");

    assert_eq!(
        daemon.fake.log(),
        [
            "send_draft s1",
            "send_link s1",
            "save_send new Wi-Fi hunter2 open sesame",
            "save_send s1 Wi-Fi hunter2 -",
            "create_file_send Wi-Fi /tmp/ré port.pdf",
            "remove_send_password s1",
            "delete_send s1",
        ]
    );

    daemon.fake.set_state(locked());
    assert!(matches!(vault.sends(), Err(Error::Locked)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_watch_starts_at_the_daemon_revision_and_follows_it() {
    let fake = FakeVault::new(locked(), 0);
    fake.set_state(locked());
    fake.set_state(locked());
    let daemon = Daemon::start(Arc::clone(&fake)).await;
    let (vault, _events) = daemon.connect().await;
    let mut changes = vault.changes();
    assert_eq!(*changes.borrow(), 2);
    fake.set_state(unlocked());
    changes.changed().await.expect("changed");
    assert_eq!(*changes.borrow_and_update(), 3);
    assert_eq!(vault.state(), unlocked(), "cache refreshed before the bump");
}

/// The fake's first three items: item 0 is a favourite card in folder f1, items 1 and 2 are
/// logins without a folder; the fake always has one Send.
fn three_items() -> Arc<FakeVault> {
    FakeVault::new(unlocked(), 3)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_come_from_the_snapshot() {
    let daemon = Daemon::start(three_items()).await;
    let (vault, _events) = daemon.connect().await;
    let counts = vault.counts().expect("counts");
    assert_eq!(counts.all, 3);
    assert_eq!(counts.favorites, 1);
    assert_eq!(counts.kinds.get(&ItemKind::Card), Some(&1));
    assert_eq!(counts.kinds.get(&ItemKind::Login), Some(&2));
    assert_eq!(counts.no_folder, 2);
    assert_eq!(counts.folders.get("f1"), Some(&1));
    assert_eq!(counts.trash, 0);
    assert_eq!(counts.sends, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_are_already_new_when_a_change_is_announced() {
    let fake = three_items();
    let daemon = Daemon::start(Arc::clone(&fake)).await;
    let (vault, _events) = daemon.connect().await;
    let mut changes = vault.changes();
    changes.borrow_and_update();
    fake.trash_elsewhere(&id("item-001"));
    changes.changed().await.expect("changed");
    let counts = vault.counts().expect("counts");
    assert_eq!((counts.all, counts.trash, counts.no_folder), (2, 1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_are_new_when_a_write_reply_arrives() {
    let daemon = Daemon::start(three_items()).await;
    let (vault, _events) = daemon.connect().await;
    vault.trash(&id("item-000")).await.expect("trash");
    let counts = vault.counts().expect("counts");
    assert_eq!((counts.all, counts.trash, counts.favorites), (2, 1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_are_refused_once_locked() {
    let daemon = Daemon::start(three_items()).await;
    let (vault, _events) = daemon.connect().await;
    vault.lock();
    assert!(matches!(vault.counts(), Err(Error::Locked)));
}

/// `RemoteVault` answers these from its cache; check the daemon still serves each `Call`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_backed_calls_are_served_by_the_daemon() {
    let daemon = Daemon::start(FakeVault::new(unlocked(), 0)).await;
    let mut raw = RawClient::connect(&daemon.socket());
    let welcome = raw.hello();
    assert_eq!(welcome.snapshot.state, SessionStateDto::from(unlocked()));
    let calls = [
        Call::State,
        Call::Changes,
        Call::Accounts,
        Call::IsOffline,
        Call::Folders,
        Call::Organizations,
        Call::Collections,
    ];
    for (id, call) in (1..).zip(calls) {
        raw.send(&UiMessage::Request { id, call });
    }
    let mut replies = Vec::new();
    while replies.len() < 7 {
        match raw.recv().expect("reply") {
            DaemonMessage::Response { id, result } => replies.push((id, result)),
            DaemonMessage::Event(Event::Snapshot(_) | Event::Changed(_)) => {}
            _ => panic!("unexpected message"),
        }
    }
    replies.sort_by_key(|(id, _)| *id);
    let mut replies = replies.into_iter().map(|(_, result)| result);
    let mut next = || replies.next().expect("reply").expect("success");
    assert!(matches!(next(), Reply::State(state) if state == SessionStateDto::from(unlocked())));
    assert!(matches!(next(), Reply::Revision(0)));
    let expected_accounts: Vec<AccountDto> = accounts().into_iter().map(Into::into).collect();
    assert!(matches!(next(), Reply::Accounts(list) if list == expected_accounts));
    assert!(matches!(next(), Reply::Bool(false)));
    let expected_folders: Vec<FolderDto> = folders().into_iter().map(Into::into).collect();
    assert!(matches!(next(), Reply::Folders(list) if list == expected_folders));
    assert!(matches!(next(), Reply::Organizations(list) if list.len() == 1));
    assert!(matches!(next(), Reply::Collections(list) if list.len() == 1 && list[0].read_only));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_do_not_map_onto_the_model_get_an_error_reply() {
    let daemon = Daemon::start(FakeVault::new(SessionState::LoggedOut, 0)).await;
    let mut raw = RawClient::connect(&daemon.socket());
    raw.hello();
    raw.send(&UiMessage::Request {
        id: 5,
        call: Call::Login {
            request: vk_ipc::dto::LoginRequestDto {
                server: "vault.example.com".to_owned(),
                email: EMAIL.to_owned(),
                password: secret(PASSWORD),
            },
            two_factor: None,
            new_device_otp: None,
        },
    });
    loop {
        match raw.recv().expect("reply") {
            DaemonMessage::Response { id: 5, result } => {
                let Err(WireError::Api(api)) = result else {
                    panic!("expected an API error");
                };
                let error = Error::Api(api.into());
                assert!(matches!(error, Error::Api(vk_api::Error::Url(_))));
                break;
            }
            DaemonMessage::Event(_) => {}
            _ => panic!("unexpected message"),
        }
    }
    assert_eq!(
        daemon.fake.log(),
        Vec::<String>::new(),
        "the service was not called"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secure_note_save_crosses_the_socket() {
    let (daemon, vault) = unlocked_pair().await;
    let mut note = draft();
    note.data = ItemData::SecureNote;
    vault.save(None, note).await.expect("save note");
    assert_eq!(daemon.fake.log(), ["save new Bank  fields=1"]);
}

#[derive(Default)]
struct FakeClipboard {
    log: std::sync::Mutex<Vec<String>>,
}

impl FakeClipboard {
    fn log(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }
}

impl vk_ipc::ClipboardHost for FakeClipboard {
    fn copy(
        &self,
        text: &str,
        clear_after: Option<std::time::Duration>,
    ) -> std::result::Result<(), vk_i18n::Message> {
        if text == "refused" {
            return Err(vk_i18n::msg("copy-no-clipboard"));
        }
        self.log
            .lock()
            .expect("log")
            .push(format!("copy {text} {clear_after:?}"));
        Ok(())
    }

    fn clear_if_ours(&self) {
        self.log.lock().expect("log").push("clear".to_owned());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_and_clears_run_in_the_daemon_clipboard() {
    let clipboard = Arc::new(FakeClipboard::default());
    let options = ServeOptions::new()
        .expect("options")
        .with_clipboard(Arc::clone(&clipboard) as Arc<dyn vk_ipc::ClipboardHost>);
    let daemon = Daemon::start_with(FakeVault::new(locked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;
    vault
        .copy_to_clipboard("hunter2", Some(std::time::Duration::from_secs(30)))
        .expect("answered")
        .expect("copy");
    vault
        .copy_to_clipboard("kept", None)
        .expect("answered")
        .expect("copy");
    vault.clear_clipboard().expect("clear");
    assert_eq!(
        clipboard.log(),
        ["copy hunter2 Some(30s)", "copy kept None", "clear"]
    );
    assert_eq!(
        vault.copy_to_clipboard("refused", None).expect("answered"),
        Err(vk_i18n::msg("copy-no-clipboard")),
        "the daemon's error comes back and can still be translated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_a_clipboard_refuses_copies() {
    let (_daemon, vault) = unlocked_pair().await;
    assert!(vault.copy_to_clipboard("hunter2", None).is_err());
}

use vk_ipc::SiteIcon;

struct FakeIcons;

impl vk_ipc::SiteIconHost for FakeIcons {
    fn icon(&self, host: String) -> vk_ipc::IconFuture {
        Box::pin(async move {
            match host.as_str() {
                "github.com" => SiteIcon::Found(b"\x89PNG".to_vec()),
                "down.example" => SiteIcon::Unavailable,
                _ => SiteIcon::Missing,
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_icons_come_from_the_daemon() {
    let options = ServeOptions::new()
        .expect("options")
        .with_site_icons(Arc::new(FakeIcons));
    let daemon = Daemon::start_with(FakeVault::new(locked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;
    assert_eq!(
        vault.site_icon("github.com").await.expect("icon"),
        SiteIcon::Found(b"\x89PNG".to_vec())
    );
    assert_eq!(
        vault.site_icon("example.org").await.expect("icon"),
        SiteIcon::Missing
    );
    assert_eq!(
        vault.site_icon("down.example").await.expect("icon"),
        SiteIcon::Unavailable
    );
}

struct FakeSecurity;

impl vk_ipc::SecurityHost for FakeSecurity {
    fn report(&self) -> vk_ipc::SecurityFuture {
        Box::pin(async {
            vk_ipc::SecurityReportDto {
                chains: vec![vk_ipc::ChainDto {
                    id: "key-memory".to_owned(),
                    name: "Keys in memory".to_owned(),
                    state: vk_ipc::ChainState::Standard,
                    active: Some("keyctl".to_owned()),
                    stacked: vec!["MDWE".to_owned()],
                    fallback: Some("mlock".to_owned()),
                    note: None,
                    fix: Some("remove secretmem.enable=0".to_owned()),
                    active_id: Some("keyctl".to_owned()),
                    stacked_ids: vec!["mdwe".to_owned()],
                    required: vk_ipc::ChainRequired::Refuse,
                    skipped: vec![vk_ipc::SkippedDto {
                        link: "memfd-secret".to_owned(),
                        why: "not chosen".to_owned(),
                    }],
                }],
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_security_report_comes_from_the_daemon() {
    let options = ServeOptions::new()
        .expect("options")
        .with_security(Arc::new(FakeSecurity));
    let daemon = Daemon::start_with(FakeVault::new(locked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;
    let report = vault.security_status().await.expect("report");
    assert_eq!(report.chains.len(), 1);
    assert_eq!(report.chains[0].state, vk_ipc::ChainState::Standard);
    assert_eq!(report.chains[0].fallback.as_deref(), Some("mlock"));
    assert_eq!(report.chains[0].active_id.as_deref(), Some("keyctl"));
    assert_eq!(report.chains[0].skipped[0].why, "not chosen");
    assert_eq!(report.chains[0].required, vk_ipc::ChainRequired::Refuse);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_a_security_host_reports_no_chains() {
    let (_daemon, vault) = unlocked_pair().await;
    assert_eq!(
        vault.security_status().await.expect("report").chains,
        [] as [vk_ipc::ChainDto; 0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_site_icons_has_none() {
    let (_daemon, vault) = unlocked_pair().await;
    assert_eq!(
        vault.site_icon("github.com").await.expect("icon"),
        SiteIcon::Missing
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ui_window_handle_reaches_the_touch_id_backend() {
    let touch_id = Arc::new(FakeTouchId::default());
    let options = ServeOptions::new()
        .expect("options")
        .with_touch_id(Arc::clone(&touch_id) as Arc<dyn TouchIdBackend>);
    let daemon = Daemon::start_with(FakeVault::new(unlocked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;

    assert_eq!(
        vault.enroll_touch_id("user-1", Some(0x1234)).expect("call"),
        Ok(())
    );
    vault.lock();
    assert_eq!(
        vault.unlock_with_touch_id("user-1", None).expect("call"),
        Ok(())
    );
    assert_eq!(touch_id.parents(), vec![Some(0x1234), None]);
}

#[derive(Default)]
struct FakeGenerated {
    forgotten: std::sync::Mutex<Vec<u64>>,
}

impl vk_ipc::GeneratedHost for FakeGenerated {
    fn list(&self) -> Vec<vk_ipc::GeneratedDto> {
        vec![vk_ipc::GeneratedDto {
            id: 7,
            host: "example.com".to_owned(),
            created_unix: 1_762_603_200,
        }]
    }

    fn reveal(&self, id: u64) -> Result<Zeroizing<String>, WireError> {
        if id == 7 {
            Ok(secret("generated-pw"))
        } else {
            Err(WireError::NotFound)
        }
    }

    fn save(&self, id: u64) -> vk_ipc::SaveFuture {
        Box::pin(async move {
            if id == 7 {
                Ok(Arc::from("item-generated"))
            } else {
                Err(WireError::NotFound)
            }
        })
    }

    fn forget(&self, id: u64) {
        self.forgotten.lock().expect("log").push(id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_passwords_are_served_by_the_daemon_host() {
    let host = Arc::new(FakeGenerated::default());
    let options = ServeOptions::new()
        .expect("options")
        .with_generated(Arc::clone(&host) as Arc<dyn vk_ipc::GeneratedHost>);
    let daemon = Daemon::start_with(FakeVault::new(unlocked(), 0), options).await;
    let (vault, _events) = daemon.connect().await;

    assert_eq!(
        vault.generated_passwords().await.expect("list"),
        [vk_ipc::GeneratedDto {
            id: 7,
            host: "example.com".to_owned(),
            created_unix: 1_762_603_200,
        }]
    );
    assert_eq!(
        vault.reveal_generated(7).await.expect("reveal").as_str(),
        "generated-pw"
    );
    assert!(vault.reveal_generated(8).await.is_err());
    assert_eq!(
        vault.save_generated(7).await.expect("save").as_ref(),
        "item-generated"
    );
    assert!(vault.save_generated(8).await.is_err());
    vault.forget_generated(7).await.expect("forget");
    assert_eq!(*host.forgotten.lock().expect("log"), [7]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_a_generated_host_keeps_nothing() {
    let (_daemon, vault) = unlocked_pair().await;
    assert_eq!(
        vault.generated_passwords().await.expect("list"),
        [] as [vk_ipc::GeneratedDto; 0]
    );
    assert!(vault.reveal_generated(7).await.is_err());
    assert!(vault.save_generated(7).await.is_err());
    assert!(vault.forget_generated(7).await.is_err());
}
