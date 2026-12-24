//! The daemon core in-process (vault + IPC server + SSH agent over a temp data dir and an
//! in-memory secret store), driven by a `RemoteVault` the way the `--ui` process drives it.

// Windows: step 3l - this suite binds Unix sockets; the named-pipe version lands then.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{sync::oneshot, task::JoinHandle};
use url::Url;
use vaultkeeper::{
    daemon::{
        Daemon, DaemonConfig, Peers,
        routing::{self, Effect, HotkeySlot, TrayAction},
        target::FrontmostApp,
    },
    os::{
        ClipboardKeeper,
        layout::{self, SETTINGS_FILE},
        settings_file::SettingsFile,
    },
    settings::{Settings, SshApproval},
    ui_process::answer,
};
use vk_api::models::{Cipher, Field, Folder, Login, Profile, SshKey, SyncResponse};
use vk_crypto::{EncString, SymmetricKey};
use vk_ipc::cli_access::{self, CliSessionState, NewSend, Request, Response};
use vk_ipc::transport::Endpoint;
use vk_ipc::{
    ClipboardHost, EventStream, RemoteVault, SshDecision, SshRemember, TypingTarget, UiCommand,
    UiEvent, UiNotice,
};
use vk_ssh::{ApprovalKind, ApprovalRequest};
use vk_vault::{
    MemorySecretStore, VaultService,
    model::{
        CLI_ACCESS_FIELD, Filter, LoginRequest, SSH_SKIP_APPROVAL_FIELD,
        SSH_SKIP_APPROVAL_FORWARDING_FIELD, SessionState,
    },
};
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(5);

fn socket_path(endpoint: &vk_ipc::transport::Endpoint) -> PathBuf {
    endpoint
        .as_path()
        .expect("Unix endpoints are paths")
        .to_path_buf()
}

/// Under /tmp: macOS caps socket paths at 104 bytes and `$TMPDIR` is long.
struct DataDir(PathBuf);

impl DataDir {
    fn new() -> Self {
        let dir = PathBuf::from(format!(
            "/tmp/vk-app-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_settings(dir: &Path, settings: &Settings) {
    SettingsFile::write(&dir.join(SETTINGS_FILE), settings).unwrap();
}

fn agent_on() -> Settings {
    Settings {
        ssh_agent: true,
        ..Settings::default()
    }
}

async fn start(dir: &DataDir) -> Arc<Daemon> {
    start_with_clipboard(dir, Arc::new(FakeClipboard::default())).await
}

async fn start_with_clipboard(dir: &DataDir, clipboard: Arc<FakeClipboard>) -> Arc<Daemon> {
    let mut config = DaemonConfig::new(dir.path().to_owned(), Arc::new(MemorySecretStore::new()));
    config.peers = Peers::AnyOfThisUser;
    config.clipboard = clipboard;
    Daemon::start(config).await.unwrap()
}

/// The daemon's pasteboard, so no test touches the user's real one.
#[derive(Default)]
struct FakeClipboard {
    content: Mutex<Option<(String, Option<Duration>)>>,
}

impl FakeClipboard {
    fn content(&self) -> Option<(String, Option<Duration>)> {
        self.content.lock().unwrap().clone()
    }
}

impl ClipboardHost for FakeClipboard {
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> Result<(), vk_i18n::Message> {
        *self.content.lock().unwrap() = Some((text.to_owned(), clear_after));
        Ok(())
    }

    fn clear_if_ours(&self) {
        *self.content.lock().unwrap() = None;
    }
}

impl ClipboardKeeper for FakeClipboard {
    fn recheck(&self) {}
}

async fn connect(dir: &DataDir) -> (RemoteVault, EventStream) {
    RemoteVault::connect(layout::ui_endpoint(dir.path()))
        .await
        .unwrap()
}

async fn next(events: &mut EventStream) -> UiEvent {
    tokio::time::timeout(WAIT, events.next())
        .await
        .expect("an event in time")
        .expect("the daemon is still there")
}

/// No unlock prompt arrives within a second; other events may.
async fn assert_no_unlock_prompt(events: &mut EventStream) {
    let quiet_until = tokio::time::Instant::now() + Duration::from_secs(1);
    while let Ok(Some(event)) = tokio::time::timeout_at(quiet_until, events.next()).await {
        assert!(
            !matches!(
                event,
                UiEvent::Command {
                    command: UiCommand::UnlockInTray,
                    ..
                }
            ),
            "status and lock must not ask for an unlock"
        );
    }
}

async fn eventually(mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not reached in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ui_client_sees_the_daemon_vault_and_unreachable_servers_stay_offline() {
    let dir = DataDir::new();
    let daemon = start(&dir).await;
    let (vault, _events) = connect(&dir).await;
    assert!(daemon.ui_connected());
    assert_eq!(vault.state(), SessionState::LoggedOut);
    assert!(matches!(
        vault.search("", &Filter::default()),
        Err(vk_vault::Error::LoggedOut)
    ));

    // Nothing listens on the discard port: a transport failure inside the daemon's real vault.
    let dead = Url::parse("http://127.0.0.1:9/").unwrap();
    let probe = vault.probe_server(&dead).await.unwrap_err();
    assert!(
        probe.is_offline(),
        "the offline flag survives IPC: {probe:?}"
    );
    let login = vault
        .login(
            LoginRequest {
                server: dead,
                email: "a@example.com".to_owned(),
                password: Zeroizing::new("pw".to_owned()),
            },
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(login.is_offline(), "{login:?}");
    assert_eq!(vault.state(), SessionState::LoggedOut);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_wait_for_the_ui_and_arrive_in_order() {
    let dir = DataDir::new();
    let daemon = start(&dir).await;
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    daemon.apply(Effect::Show(UiCommand::ToggleQuickPanel { target: None }));
    assert!(!daemon.ui_connected());

    let (_vault, mut events) = connect(&dir).await;
    assert!(matches!(
        next(&mut events).await,
        UiEvent::Command {
            seq: 1,
            command: UiCommand::ShowManager
        }
    ));
    assert!(matches!(
        next(&mut events).await,
        UiEvent::Command {
            seq: 2,
            command: UiCommand::ToggleQuickPanel { target: None }
        }
    ));
    daemon.shutdown().await;
}

/// The app macOS reports in front, set by the test.
#[derive(Default)]
struct FakeFrontmost(Mutex<Option<TypingTarget>>);

impl FakeFrontmost {
    fn set(&self, pid: i32, name: &str) {
        *self.0.lock().unwrap() = Some(TypingTarget {
            pid,
            name: name.to_owned(),
        });
    }
}

impl FrontmostApp for FakeFrontmost {
    fn frontmost(&self) -> Option<TypingTarget> {
        self.0.lock().unwrap().clone()
    }
}

fn safari() -> TypingTarget {
    TypingTarget {
        pid: 812,
        name: "Safari".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hotkey_and_quick_search_send_the_app_that_was_in_front() {
    let dir = DataDir::new();
    let frontmost = Arc::new(FakeFrontmost::default());
    frontmost.set(812, "Safari");
    let mut config = DaemonConfig::new(dir.path().to_owned(), Arc::new(MemorySecretStore::new()));
    config.peers = Peers::AnyOfThisUser;
    config.clipboard = Arc::new(FakeClipboard::default());
    config.frontmost = Arc::clone(&frontmost) as Arc<dyn FrontmostApp>;
    let daemon = Daemon::start(config).await.unwrap();
    // As the hotkey and tray handlers do: read when the request arrives, before the UI starts.
    daemon.apply(routing::hotkey(HotkeySlot::QuickPanel, || {
        daemon.typing_target()
    }));
    let state = daemon.vault().state();
    for effect in routing::tray(TrayAction::QuickSearch, &state, &[], || {
        daemon.typing_target()
    }) {
        daemon.apply(effect);
    }
    // The UI that reads them later is in front by then; that no longer matters.
    frontmost.set(i32::try_from(std::process::id()).unwrap(), "vaultkeeper");
    let (_vault, mut events) = connect(&dir).await;
    let UiEvent::Command {
        command: toggle, ..
    } = next(&mut events).await
    else {
        panic!("expected the hotkey's command");
    };
    assert_eq!(
        toggle,
        UiCommand::ToggleQuickPanel {
            target: Some(safari())
        }
    );
    let UiEvent::Command { command: show, .. } = next(&mut events).await else {
        panic!("expected Quick search's command");
    };
    assert_eq!(
        show,
        UiCommand::ShowQuickPanel {
            target: Some(safari())
        }
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_and_its_ui_process_in_front_are_no_typing_target() {
    let dir = DataDir::new();
    let (script, log) = hanging_ui(&dir);
    let frontmost = Arc::new(FakeFrontmost::default());
    let mut config = DaemonConfig::new(dir.path().to_owned(), Arc::new(MemorySecretStore::new()));
    config.peers = Peers::AnyOfThisUser;
    config.clipboard = Arc::new(FakeClipboard::default());
    config.ui_exe = Some(script);
    config.ui_hang_after = Duration::from_mins(1);
    config.frontmost = Arc::clone(&frontmost) as Arc<dyn FrontmostApp>;
    let daemon = Daemon::start(config).await.unwrap();
    assert_eq!(daemon.typing_target(), None, "nothing in front");
    frontmost.set(i32::try_from(std::process::id()).unwrap(), "vaultkeeper");
    assert_eq!(daemon.typing_target(), None, "the daemon itself");
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    eventually(|| starts(&log) >= 1).await;
    let child: i32 = pids(&log)[0].parse().unwrap();
    frontmost.set(child, "vaultkeeper");
    assert_eq!(daemon.typing_target(), None, "the UI process it started");
    frontmost.set(812, "Safari");
    assert_eq!(daemon.typing_target(), Some(safari()));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shortcut_recording_pauses_the_hotkeys_until_it_stops_or_the_ui_goes() {
    let dir = DataDir::new();
    let daemon = start(&dir).await;
    let mut paused = daemon.subscribe_hotkey_pause();
    assert!(!daemon.hotkeys_paused());
    let (vault, events) = connect(&dir).await;
    vault.notify(UiNotice::ShortcutRecording(true)).unwrap();
    eventually(|| daemon.hotkeys_paused()).await;
    assert!(paused.has_changed().unwrap(), "the shell is told to unbind");
    paused.mark_unchanged();
    vault.notify(UiNotice::ShortcutRecording(false)).unwrap();
    eventually(|| !daemon.hotkeys_paused()).await;

    vault.notify(UiNotice::ShortcutRecording(true)).unwrap();
    eventually(|| daemon.hotkeys_paused()).await;
    drop((vault, events));
    eventually(|| !daemon.hotkeys_paused()).await;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_follows_the_saved_setting() {
    let dir = DataDir::new();
    write_settings(
        dir.path(),
        &Settings {
            ssh_agent: false,
            ..Settings::default()
        },
    );
    let daemon = start(&dir).await;
    let socket = socket_path(&layout::ssh_endpoint(dir.path()));
    assert!(!daemon.ssh_agent_running());
    assert!(!socket.exists());
    let (vault, _events) = connect(&dir).await;

    write_settings(dir.path(), &agent_on());
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| daemon.ssh_agent_running()).await;
    assert!(socket.exists(), "the agent listens at {}", socket.display());

    write_settings(
        dir.path(),
        &Settings {
            ssh_agent: false,
            ..Settings::default()
        },
    );
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| !daemon.ssh_agent_running()).await;
    eventually(|| !socket.exists()).await;
    daemon.shutdown().await;
}

/// "trusted-key" skips approval for local requests, "trusted-forwarding" for forwarded ones too,
/// "plain-key" never.
fn ssh_test_keys(enc: &impl Fn(&str) -> Option<String>) -> Vec<Cipher> {
    [
        ("trusted-key", true, false),
        ("trusted-forwarding", true, true),
        ("plain-key", false, false),
    ]
    .into_iter()
    .map(|(id, skip, forwarding)| Cipher {
        id: id.into(),
        r#type: 5,
        name: enc(id),
        view_password: true,
        ssh_key: Some(SshKey {
            private_key: enc("not a key"),
            public_key: enc("ssh-ed25519 AAAA test"),
            key_fingerprint: enc("SHA256:test"),
            ..SshKey::default()
        }),
        fields: Some(
            [
                (SSH_SKIP_APPROVAL_FIELD, skip),
                (SSH_SKIP_APPROVAL_FORWARDING_FIELD, forwarding),
            ]
            .into_iter()
            .filter(|(_, on)| *on)
            .map(|(name, _)| Field {
                r#type: 2,
                name: enc(name),
                value: enc("true"),
                ..Field::default()
            })
            .collect(),
        ),
        ..Cipher::default()
    })
    .collect()
}

fn encrypted(text: &str, key: &SymmetricKey) -> String {
    EncString::encrypt(text.as_bytes(), key)
        .unwrap()
        .to_string()
}

fn cli_test_vault(dir: &DataDir) -> SymmetricKey {
    const ID: &str = "3bef05d6-9070-48b4-b320-a5d425eec9fd";
    const SERVER: &str = "https://example.invalid";
    const EMAIL: &str = "cli@example.invalid";
    let account = dir.path().join("accounts").join(ID);
    std::fs::create_dir_all(&account).unwrap();
    std::fs::write(
        dir.path().join("accounts.json"),
        serde_json::json!({"accounts": [{"id": ID, "server": SERVER, "email": EMAIL}]}).to_string(),
    )
    .unwrap();
    std::fs::write(
        account.join("account.json"),
        serde_json::json!({
            "id": ID, "server": SERVER, "email": EMAIL,
            "kdf": {"kind": 0, "iterations": 600_000}, "key": "unused"
        })
        .to_string(),
    )
    .unwrap();
    let key = SymmetricKey::generate();
    // CLI and SSH markers count only on items with their own key.
    let item_key = SymmetricKey::generate();
    let wrapped = EncString::wrap_key(&item_key, &key).unwrap().to_string();
    let enc = |text: &str| Some(encrypted(text, &item_key));
    // "nested" sits in a subfolder: folders play no part in what the CLI may read.
    let ciphers = [
        ("shared", "true", None),
        ("private", "false", None),
        ("nested", "true", Some("folder-servers")),
    ]
    .into_iter()
    .map(|(id, allow, folder)| Cipher {
        id: id.into(),
        folder_id: folder.map(str::to_owned),
        r#type: 1,
        name: enc(id),
        notes: enc(""),
        view_password: true,
        login: Some(Login {
            username: enc("test-user"),
            password: enc("test-password"),
            // RFC 6238's SHA-1 seed, so `otp` is listed.
            totp: enc("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ..Login::default()
        }),
        fields: Some(
            [
                (2, CLI_ACCESS_FIELD, allow),
                (0, "Label", "visible"),
                (1, "Label", "hidden\nvalue"),
                (1, "API token", "api-value"),
            ]
            .into_iter()
            .map(|(kind, name, value)| Field {
                r#type: kind,
                name: enc(name),
                value: enc(value),
                ..Field::default()
            })
            .collect(),
        ),
        ..Cipher::default()
    })
    .chain(ssh_test_keys(&enc))
    .map(|cipher| Cipher {
        key: Some(wrapped.clone()),
        ..cipher
    })
    .collect();
    let cached = SyncResponse {
        profile: Profile {
            id: ID.into(),
            email: EMAIL.into(),
            name: None,
            key: None,
            private_key: None,
            organizations: Vec::new(),
            account_keys: None,
        },
        ciphers,
        folders: [("folder-work", "Work"), ("folder-servers", "Work/Servers")]
            .into_iter()
            .map(|(id, name)| Folder {
                id: id.into(),
                name: encrypted(name, &key),
                revision_date: "2026-12-11T00:00:00Z".into(),
            })
            .collect(),
        collections: Vec::new(),
        sends: Vec::new(),
        user_decryption: None,
    };
    std::fs::write(
        account.join("vault.json"),
        serde_json::to_vec(&cached).unwrap(),
    )
    .unwrap();
    key
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_follows_settings_and_requests_unlock_in_the_app() {
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    let daemon = start(&dir).await;
    let socket = socket_path(&layout::cli_endpoint(dir.path()));
    let (vault, mut events) = connect(&dir).await;
    assert!(matches!(vault.state(), SessionState::Locked { .. }));
    assert!(!socket.exists());

    write_settings(
        dir.path(),
        &Settings {
            cli_access: true,
            ..Settings::default()
        },
    );
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| socket.exists()).await;
    assert_cli_status(&socket, CliSessionState::Locked).await;
    assert!(matches!(
        cli_access::call(&socket, &Request::Lock).await.unwrap(),
        Response::Done
    ));
    assert_no_unlock_prompt(&mut events).await;
    for request in [
        Request::Sync,
        Request::ListKeys,
        Request::GetFields {
            key: "example-key".to_owned(),
        },
        Request::GetValue {
            key: "example-key".to_owned(),
            field: "password".to_owned(),
            allow_private: true,
        },
    ] {
        assert!(matches!(
            cli_access::call(&socket, &request).await.unwrap(),
            Response::Locked
        ));
    }
    assert!(matches!(
        next(&mut events).await,
        UiEvent::Command {
            command: UiCommand::UnlockInTray,
            ..
        }
    ));
    // Repeat prompts depend on wall-clock call time (each macOS call verifies code signatures);
    // the throttle itself is unit-tested in daemon::core::cli_access.

    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();
    let Response::Keys(keys) = cli_access::call(&socket, &Request::ListKeys).await.unwrap() else {
        panic!("expected available login keys");
    };
    assert_eq!(
        keys.iter()
            .map(|login| &*login.key)
            .collect::<std::collections::BTreeSet<_>>(),
        ["nested", "shared"].into()
    );
    assert_cli_status(&socket, CliSessionState::Unlocked).await;
    assert_cli_fields(&socket).await;
    assert_cli_run_resolves(&socket).await;
    assert_cli_sync_and_lock(&socket).await;
    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();
    daemon.vault().lock();
    let locked = vaultkeeper::cli_run::resolve(
        Endpoint::path(&socket),
        [("U".to_owned(), "vk://shared/username".to_owned())],
        false,
    )
    .await
    .expect_err("locked");
    assert!(format!("{locked:#}").contains("locked"), "{locked:#}");
    assert!(matches!(
        cli_access::call(
            &socket,
            &Request::GetValue {
                key: "shared".into(),
                field: "password".into(),
                allow_private: true
            }
        )
        .await
        .unwrap(),
        Response::Locked
    ));

    write_settings(dir.path(), &Settings::default());
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| !socket.exists()).await;
    assert!(cli_access::call(&socket, &Request::ListKeys).await.is_err());
    daemon.shutdown().await;
}

fn cli_send(text: &str, max_views: &str, immediately: bool) -> Request {
    Request::Send {
        send: NewSend {
            name: "Wi-Fi".to_owned(),
            text: Zeroizing::new(text.to_owned()),
            notes: Zeroizing::new("for Sam".to_owned()),
            lifetime: 3600,
            max_views: max_views.to_owned(),
            ..NewSend::default()
        },
        immediately,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_sends_open_the_filled_form_or_need_their_own_switch() {
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    let clipboard = Arc::new(FakeClipboard::default());
    let daemon = start_with_clipboard(&dir, Arc::clone(&clipboard)).await;
    let socket = socket_path(&layout::cli_endpoint(dir.path()));
    let (vault, mut events) = connect(&dir).await;
    write_settings(
        dir.path(),
        &Settings {
            cli_access: true,
            ..Settings::default()
        },
    );
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| socket.exists()).await;
    assert!(matches!(
        cli_access::call(&socket, &cli_send("secret", "2", false))
            .await
            .unwrap(),
        Response::SendOpened
    ));
    let prefill = loop {
        if let UiEvent::Command {
            command: UiCommand::ShowNewSend { prefill },
            ..
        } = next(&mut events).await
        {
            break prefill.expect("the options fill the form");
        }
    };
    assert_eq!(prefill.lifetime, 3600, "counted from when the form opens");
    let draft = &prefill.draft;
    assert_eq!(draft.name, "Wi-Fi");
    assert_eq!(draft.text.as_str(), "secret");
    assert_eq!(draft.notes.as_str(), "for Sam");
    assert_eq!(draft.max_access_count, Some(2));

    assert!(matches!(
        cli_access::call(&socket, &cli_send("secret", "", true))
            .await
            .unwrap(),
        Response::SendsDisabled
    ));
    write_settings(
        dir.path(),
        &Settings {
            cli_access: true,
            cli_sends: true,
            ..Settings::default()
        },
    );
    vault.notify(UiNotice::SettingsChanged).unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    let locked = loop {
        let response = cli_access::call(&socket, &cli_send("secret", "", true))
            .await
            .unwrap();
        if !matches!(response, Response::SendsDisabled) || tokio::time::Instant::now() > deadline {
            break response;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(matches!(locked, Response::Locked));

    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();
    let Response::SendFailed(reason) = cli_access::call(&socket, &cli_send("secret", "0", true))
        .await
        .unwrap()
    else {
        panic!("the form's rules apply");
    };
    assert!(reason.contains("Maximum views"), "{reason}");
    let Response::SendFailed(reason) = cli_access::call(&socket, &cli_send("", "", true))
        .await
        .unwrap()
    else {
        panic!("an empty Send is refused");
    };
    assert!(reason.contains("text"), "{reason}");
    // The cached account has no session on a reachable server, so nothing is created.
    let unreachable = cli_access::call(&socket, &cli_send("secret", "", true))
        .await
        .unwrap();
    assert!(
        matches!(unreachable, Response::Offline | Response::SendFailed(_)),
        "no link without a server"
    );
    assert_eq!(clipboard.content(), None);
    daemon.shutdown().await;
}

/// The next SSH prompt the UI gets, skipping the daemon's other events; `None` when none came.
async fn next_ssh_prompt(
    events: &mut EventStream,
    within: Duration,
) -> Option<vk_ipc::SshApproval> {
    tokio::time::timeout(within, async {
        loop {
            if let UiEvent::SshApproval(approval) = events.next().await? {
                return Some(approval);
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_sign_requests_for_one_key_share_one_remembered_approval() {
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    write_settings(
        dir.path(),
        &Settings {
            ssh_approval: SshApproval::AllowRemember,
            ..Settings::default()
        },
    );
    let daemon = start(&dir).await;
    let (_ui, mut events) = connect(&dir).await;
    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();

    // Parallel `git fetch`es: every request is in flight before the user answers the first.
    let verdicts: Vec<_> = (0..3)
        .map(|_| {
            let (reply, verdict) = oneshot::channel();
            let request = ApprovalRequest {
                kind: ApprovalKind::Sign {
                    cipher_id: Some("cipher".to_owned()),
                    process_name: Some("git".to_owned()),
                    is_forwarding: false,
                    namespace: None,
                },
                reply,
            };
            let daemon = Arc::clone(&daemon);
            tokio::spawn(async move { daemon.approve(request).await });
            verdict
        })
        .collect();
    let first = next_ssh_prompt(&mut events, WAIT).await.expect("a prompt");
    tokio::time::sleep(Duration::from_millis(200)).await;
    first
        .reply
        .send(SshDecision::approve(SshRemember::UntilLock))
        .unwrap();

    for verdict in verdicts {
        assert!(tokio::time::timeout(WAIT, verdict).await.unwrap().unwrap());
    }
    assert!(
        next_ssh_prompt(&mut events, Duration::from_millis(300))
            .await
            .is_none(),
        "the requests behind the first took its \"remember\" instead of prompting"
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_remembered_for_a_local_request_still_asks_when_forwarded() {
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    write_settings(
        dir.path(),
        &Settings {
            ssh_approval: SshApproval::AllowRemember,
            ..Settings::default()
        },
    );
    let daemon = start(&dir).await;
    let (_ui, mut events) = connect(&dir).await;
    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();

    let local = sign_request(&daemon, "cipher", false);
    let prompt = next_ssh_prompt(&mut events, WAIT).await.expect("a prompt");
    prompt
        .reply
        .send(SshDecision::approve(SshRemember::UntilLock))
        .unwrap();
    assert!(tokio::time::timeout(WAIT, local).await.unwrap().unwrap());

    let forwarded = sign_request(&daemon, "cipher", true);
    let prompt = next_ssh_prompt(&mut events, WAIT)
        .await
        .expect("a forwarded request is asked again");
    let purpose = prompt.prompt.purpose.map(|purpose| purpose.to_string());
    assert_eq!(purpose.as_deref(), Some("agent forwarding"));
    prompt
        .reply
        .send(SshDecision::approve(SshRemember::UntilLock))
        .unwrap();
    assert!(
        tokio::time::timeout(WAIT, forwarded)
            .await
            .unwrap()
            .unwrap()
    );

    let local_again = sign_request(&daemon, "cipher", false);
    assert!(
        tokio::time::timeout(WAIT, local_again)
            .await
            .unwrap()
            .unwrap()
    );
    let forwarded_again = sign_request(&daemon, "cipher", true);
    assert!(
        tokio::time::timeout(WAIT, forwarded_again)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(
        next_ssh_prompt(&mut events, Duration::from_millis(300))
            .await
            .is_none(),
        "remembering the forwarded request covers both"
    );
    daemon.shutdown().await;
}

fn sign_request(
    daemon: &Arc<Daemon>,
    cipher_id: &str,
    is_forwarding: bool,
) -> oneshot::Receiver<bool> {
    let (reply, verdict) = oneshot::channel();
    let request = ApprovalRequest {
        kind: ApprovalKind::Sign {
            cipher_id: Some(cipher_id.to_owned()),
            process_name: Some("ssh".to_owned()),
            is_forwarding,
            namespace: None,
        },
        reply,
    };
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move { daemon.approve(request).await });
    verdict
}

/// With "SSH requires Touch ID" on, a no-prompt answer also shows the biometric check was skipped:
/// the in-process daemon has no Touch ID to pass it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_marked_use_without_approval_signs_without_prompt_or_biometrics() {
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    write_settings(
        dir.path(),
        &Settings {
            ssh_touch_id: true,
            ..Settings::default()
        },
    );
    let daemon = start(&dir).await;
    let (_ui, mut events) = connect(&dir).await;

    let locked = sign_request(&daemon, "trusted-key", false);
    let prompt = next_ssh_prompt(&mut events, WAIT)
        .await
        .expect("a locked vault asks as usual");
    prompt.reply.send(SshDecision::DENY).unwrap();
    assert!(!tokio::time::timeout(WAIT, locked).await.unwrap().unwrap());

    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();
    for (cipher_id, forwarded) in [
        ("trusted-key", false),
        ("trusted-forwarding", false),
        ("trusted-forwarding", true),
    ] {
        let verdict = sign_request(&daemon, cipher_id, forwarded);
        assert!(
            tokio::time::timeout(WAIT, verdict).await.unwrap().unwrap(),
            "{cipher_id} forwarded={forwarded} is approved"
        );
    }
    assert!(
        next_ssh_prompt(&mut events, Duration::from_millis(300))
            .await
            .is_none(),
        "no prompt for keys used without approval"
    );

    for cipher_id in ["trusted-key", "plain-key"] {
        let forwarded = sign_request(&daemon, cipher_id, cipher_id == "trusted-key");
        let prompt = next_ssh_prompt(&mut events, WAIT)
            .await
            .expect("forwarding without its own option, or an unmarked item, asks");
        prompt.reply.send(SshDecision::DENY).unwrap();
        assert!(
            !tokio::time::timeout(WAIT, forwarded)
                .await
                .unwrap()
                .unwrap()
        );
    }
    daemon.shutdown().await;
}

const RUN_CHILD_SOCKET: &str = "VK_CLI_RUN_CHILD_SOCKET";

/// The CLI in its own process, as `vaultkeeper run` is: on Linux it turns non-dumpable after its
/// first exchange, so the daemon can no longer verify it for a second connection. In-process tests
/// never see that, since a process can always read its own `/proc/<pid>/exe`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_run_reads_several_fields_from_another_process() {
    if let Some(socket) = std::env::var_os(RUN_CHILD_SOCKET) {
        let resolved = vaultkeeper::cli_run::resolve(
            Endpoint::path(PathBuf::from(socket)),
            [
                ("USER_NAME", "vk://shared/username"),
                ("DB_PASS", "vk://shared/password"),
                ("NESTED_PASS", "vk://nested/password"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            resolved
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [
                ("USER_NAME", "test-user"),
                ("DB_PASS", "test-password"),
                ("NESTED_PASS", "test-password"),
            ]
        );
        return;
    }
    let dir = DataDir::new();
    let key = cli_test_vault(&dir);
    let daemon = start(&dir).await;
    let socket = socket_path(&layout::cli_endpoint(dir.path()));
    let (vault, _events) = connect(&dir).await;
    write_settings(
        dir.path(),
        &Settings {
            cli_access: true,
            ..Settings::default()
        },
    );
    vault.notify(UiNotice::SettingsChanged).unwrap();
    eventually(|| socket.exists()).await;
    daemon.vault().unlock_with_user_key(key.to_bytes()).unwrap();
    let child_socket = socket.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli_run_reads_several_fields_from_another_process",
                "--nocapture",
            ])
            .env(RUN_CHILD_SOCKET, child_socket)
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    daemon.shutdown().await;
}

async fn assert_cli_run_resolves(socket: &Path) {
    let vars = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect::<Vec<_>>()
    };
    let resolve = |pairs: Vec<(String, String)>, allow_private| {
        vaultkeeper::cli_run::resolve(Endpoint::path(socket), pairs, allow_private)
    };
    let resolved = resolve(
        vars(&[
            ("USER_NAME", "vk://shared/username"),
            ("DB_PASS", "vk://shared/password"),
            ("SAME_PASS", "vk://shared/password"),
            ("HIDDEN", "vk://shared/custom:3"),
            ("API", "vk://shared/custom:API token"),
            ("NESTED_PASS", "vk://nested/password"),
            ("PLAIN", "not a reference"),
        ]),
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        resolved
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect::<Vec<_>>(),
        [
            ("USER_NAME", "test-user"),
            ("DB_PASS", "test-password"),
            ("SAME_PASS", "test-password"),
            ("HIDDEN", "hidden\nvalue"),
            ("API", "api-value"),
            ("NESTED_PASS", "test-password"),
        ]
    );
    for (pairs, allow_private, expected) in [
        (
            vars(&[
                ("USER_NAME", "vk://shared/username"),
                ("DB_PASS", "vk://shared/password"),
            ]),
            false,
            "DB_PASS (vk://shared/password) was not resolved: This field is private. Add --allow-private",
        ),
        (
            vars(&[("TOKEN", "vk://private/password")]),
            true,
            "TOKEN (vk://private/password) was not resolved: This login is unavailable to the CLI",
        ),
        (
            vars(&[("TOKEN", "vk://shared/notes")]),
            true,
            "TOKEN (vk://shared/notes) was not resolved: This field is missing or empty",
        ),
    ] {
        let error = resolve(pairs, allow_private).await.expect_err(expected);
        assert!(format!("{error:#}").starts_with(expected), "{error:#}");
    }
}

/// Unlocked: the sync fails (the test account has no session) and says why; lock then locks,
/// and locking again is fine.
async fn assert_cli_sync_and_lock(socket: &Path) {
    let Response::SyncFailed(reason) = cli_access::call(socket, &Request::Sync).await.unwrap()
    else {
        panic!("expected the sync to fail");
    };
    assert_ne!(reason, "");
    assert!(matches!(
        cli_access::call(socket, &Request::Lock).await.unwrap(),
        Response::Done
    ));
    assert_cli_status(socket, CliSessionState::Locked).await;
    assert!(matches!(
        cli_access::call(socket, &Request::Lock).await.unwrap(),
        Response::Done
    ));
}

/// `status` answers in every state without asking for an unlock.
async fn assert_cli_status(socket: &Path, expected: CliSessionState) {
    let Response::Status(status) = cli_access::call(socket, &Request::Status).await.unwrap() else {
        panic!("expected the session status");
    };
    assert_eq!(status.state, expected);
}

async fn assert_cli_fields(socket: &Path) {
    let Response::Fields(fields) = cli_access::call(
        socket,
        &Request::GetFields {
            key: "shared".to_owned(),
        },
    )
    .await
    .unwrap() else {
        panic!("expected non-empty login fields");
    };
    assert_eq!(
        fields
            .iter()
            .map(|f| (f.field.as_str(), f.label.as_str(), f.private))
            .collect::<Vec<_>>(),
        [
            ("title", "Title", false),
            ("username", "Username", false),
            ("password", "Password", true),
            ("totp", "TOTP seed", true),
            ("otp", "TOTP code", true),
            ("custom:2", "Label", false),
            ("custom:3", "Label", true),
            ("custom:API token", "API token", true),
        ]
    );
    let get = |key: &str, field: &str, allow_private| Request::GetValue {
        key: key.to_owned(),
        field: field.to_owned(),
        allow_private,
    };
    for (field, allow_private, expected) in [
        ("username", false, "test-user"),
        ("password", true, "test-password"),
        ("custom:2", false, "visible"),
        ("custom:3", true, "hidden\nvalue"),
        ("custom:API token", true, "api-value"),
        ("custom:4", true, "api-value"),
    ] {
        let Response::Value(value) = cli_access::call(socket, &get("shared", field, allow_private))
            .await
            .unwrap()
        else {
            panic!("expected field value");
        };
        assert_eq!(value.as_str(), expected);
    }
    let Response::Value(code) = cli_access::call(socket, &get("shared", "otp", true))
        .await
        .unwrap()
    else {
        panic!("expected a TOTP code");
    };
    assert!(
        code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()),
        "{}",
        code.as_str()
    );
    for field in ["password", "totp", "otp", "custom:3", "custom:API token"] {
        assert!(matches!(
            cli_access::call(socket, &get("shared", field, false))
                .await
                .unwrap(),
            Response::PrivateField
        ));
    }
    // The marker is never named, and a label two fields share names neither.
    for field in ["custom:1", "custom:Label", "notes", "missing"] {
        assert!(matches!(
            cli_access::call(socket, &get("shared", field, true))
                .await
                .unwrap(),
            Response::NoSuchField
        ));
    }
    assert!(matches!(
        cli_access::call(socket, &get("private", "password", true))
            .await
            .unwrap(),
        Response::NotFound
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_logged_out_agent_serves_no_keys() {
    let dir = DataDir::new();
    write_settings(dir.path(), &agent_on());
    let daemon = start(&dir).await;
    let socket = socket_path(&layout::ssh_endpoint(dir.path()));
    eventually(|| socket.exists()).await;
    let listed = tokio::process::Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &socket)
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(!listed.status.success(), "no identities: {stdout}");
    assert!(!stdout.contains("SHA256:"), "{stdout}");
    assert!(
        stdout.contains("no identities"),
        "an empty list without a prompt, not a refusal: {stdout}"
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_tells_the_ui_and_removes_the_sockets() {
    let dir = DataDir::new();
    write_settings(dir.path(), &agent_on());
    let daemon = start(&dir).await;
    let (_vault, mut events) = connect(&dir).await;
    let ui_socket = socket_path(&layout::ui_endpoint(dir.path()));
    let agent_socket = socket_path(&layout::ssh_endpoint(dir.path()));
    assert!(ui_socket.exists() && agent_socket.exists());
    daemon.shutdown().await;
    let last = tokio::time::timeout(WAIT, events.next()).await.unwrap();
    assert!(
        matches!(last, Some(UiEvent::Shutdown) | None),
        "the UI is told to exit: {last:?}"
    );
    assert!(!ui_socket.exists());
    assert!(!agent_socket.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_device_id_survives_a_restart() {
    let dir = DataDir::new();
    let first = start(&dir).await;
    first.shutdown().await;
    let device = std::fs::read(dir.path().join("device.json")).unwrap();
    let second = start(&dir).await;
    second.shutdown().await;
    assert_eq!(
        std::fs::read(dir.path().join("device.json")).unwrap(),
        device
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_outlives_the_ui_process_that_made_it_and_quit_clears_it() {
    let dir = DataDir::new();
    let clipboard = Arc::new(FakeClipboard::default());
    let daemon = start_with_clipboard(&dir, Arc::clone(&clipboard)).await;
    let (first, events) = connect(&dir).await;
    let thirty = Some(Duration::from_secs(30));
    first.copy_to_clipboard("hunter2", thirty).unwrap().unwrap();
    assert_eq!(clipboard.content(), Some(("hunter2".to_owned(), thirty)));
    drop((first, events));
    eventually(|| !daemon.ui_connected()).await;
    assert_eq!(
        clipboard.content(),
        Some(("hunter2".to_owned(), thirty)),
        "the daemon keeps the copy and its timer when the UI goes"
    );
    let (second, _events) = connect(&dir).await;
    second.clear_clipboard().unwrap();
    assert_eq!(
        clipboard.content(),
        None,
        "a later UI clears an earlier one's copy"
    );
    second.copy_to_clipboard("kept", None).unwrap().unwrap();
    daemon.shutdown().await;
    assert_eq!(clipboard.content(), None, "quitting clears our copy");
}

/// A stand-in `--ui` executable that never connects, logging the pid of each start to
/// `<its path>.log`. Each test gets a symlink to one script written once: exec'ing a file that
/// was just written while another test thread forks fails with ETXTBSY.
fn hanging_ui(dir: &DataDir) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    static SCRIPT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let script = SCRIPT.get_or_init(|| {
        let script = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vk-hanging-ui.sh");
        if !script.exists() {
            std::fs::write(&script, "#!/bin/sh\necho $$ >> \"$0.log\"\nexec sleep 30\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        script
    });
    let link = dir.path().join("hanging-ui");
    std::os::unix::fs::symlink(script, &link).unwrap();
    let log = dir.path().join("hanging-ui.log");
    (link, log)
}

fn starts(log: &Path) -> usize {
    pids(log).len()
}

fn pids(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log).map_or_else(
        |_| Vec::new(),
        |text| text.lines().map(str::to_owned).collect(),
    )
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("/bin/kill")
        .args(["-0", pid])
        .status()
        .unwrap()
        .success()
}

async fn start_with_ui(dir: &DataDir, ui_exe: PathBuf, hang_after: Duration) -> Arc<Daemon> {
    let mut config = DaemonConfig::new(dir.path().to_owned(), Arc::new(MemorySecretStore::new()));
    config.peers = Peers::AnyOfThisUser;
    config.clipboard = Arc::new(FakeClipboard::default());
    config.ui_exe = Some(ui_exe);
    config.ui_hang_after = hang_after;
    Daemon::start(config).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ui_that_never_answers_is_killed_and_replaced() {
    let dir = DataDir::new();
    let (script, log) = hanging_ui(&dir);
    let daemon = start_with_ui(&dir, script, Duration::from_millis(300)).await;
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    eventually(|| starts(&log) >= 2).await;
    let first = pids(&log).remove(0);
    eventually(|| !alive(&first)).await;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ui_that_answers_from_its_main_loop_is_kept() {
    let dir = DataDir::new();
    let (script, log) = hanging_ui(&dir);
    // Long enough that a loaded machine cannot fail the setup below on its own.
    let hang_after = Duration::from_secs(2);
    let daemon = start_with_ui(&dir, script, hang_after).await;
    // The started process plays dead; the test plays the UI it would have become, so the
    // watchdog's victim would be that process.
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    eventually(|| starts(&log) >= 1).await;
    let (ui, mut events) = connect(&dir).await;
    let shown = next(&mut events).await;
    assert!(matches!(
        shown,
        UiEvent::Command {
            command: UiCommand::ShowManager,
            ..
        }
    ));
    ui.notify(answer(&shown).unwrap()).unwrap();
    // A file panel holds the main loop: the next command waits for the user, not the watchdog.
    ui.notify(UiNotice::Modal(true)).unwrap();
    daemon.apply(Effect::Show(UiCommand::ShowGenerator));
    assert!(matches!(
        next(&mut events).await,
        UiEvent::Command {
            command: UiCommand::ShowGenerator,
            ..
        }
    ));
    tokio::time::sleep(hang_after + Duration::from_millis(700)).await;
    assert_eq!(starts(&log), 1, "nothing replaced");
    assert!(alive(&pids(&log)[0]), "nothing killed");
    assert!(daemon.ui_connected());
    daemon.shutdown().await;
}

/// Plays a healthy `--ui` process: every event is answered as `ui_process` answers it from its
/// main loop, approvals are left to the user (never answered).
fn healthy_ui(ui: RemoteVault, mut events: EventStream) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut prompts = Vec::new();
        while let Some(event) = events.next().await {
            if let Some(answer) = answer(&event) {
                ui.notify(answer).unwrap();
            }
            if let UiEvent::SshApproval(approval) = event {
                prompts.push(approval);
            }
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_request_given_up_before_the_ui_connected_does_not_get_it_killed() {
    let dir = DataDir::new();
    let (script, log) = hanging_ui(&dir);
    let hang_after = Duration::from_secs(2);
    let daemon = start_with_ui(&dir, script, hang_after).await;
    // A sign request while no UI is connected queues a prompt and starts one; the ssh client gives
    // up (Ctrl-C, its timeout) before that UI connects.
    let (reply, agent) = oneshot::channel();
    let request = ApprovalRequest {
        kind: ApprovalKind::Sign {
            cipher_id: Some("cipher".to_owned()),
            process_name: Some("git".to_owned()),
            is_forwarding: false,
            namespace: Some("git".to_owned()),
        },
        reply,
    };
    let asking = tokio::spawn({
        let daemon = Arc::clone(&daemon);
        async move { daemon.approve(request).await }
    });
    eventually(|| starts(&log) >= 1).await;
    drop(agent);
    tokio::time::timeout(WAIT, asking).await.unwrap().unwrap();
    let pid = pids(&log).remove(0);
    let (ui, events) = connect(&dir).await;
    let answering = healthy_ui(ui, events);
    tokio::time::sleep(hang_after + Duration::from_millis(700)).await;
    assert!(alive(&pid), "the dead request alone got the UI killed");
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    tokio::time::sleep(hang_after + Duration::from_millis(700)).await;
    assert!(
        alive(&pid),
        "the command after the dead request got the UI killed"
    );
    assert_eq!(starts(&log), 1, "nothing replaced");
    assert!(daemon.ui_connected());
    daemon.shutdown().await;
    answering.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_lost_with_a_killed_ui_do_not_get_its_replacement_killed() {
    let dir = DataDir::new();
    let (script, log) = hanging_ui(&dir);
    let hang_after = Duration::from_secs(2);
    let daemon = start_with_ui(&dir, script, hang_after).await;
    let sent = tokio::time::Instant::now();
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    eventually(|| starts(&log) >= 1).await;
    // A hung UI: it takes both commands from the daemon but its main loop never gets to them.
    let (ui, mut events) = connect(&dir).await;
    next(&mut events).await;
    tokio::time::sleep_until(sent + hang_after / 2).await;
    daemon.apply(Effect::Show(UiCommand::ShowGenerator));
    next(&mut events).await;
    // Gone before the first command's watcher kills it, so the daemon can start a replacement.
    drop((ui, events));
    eventually(|| starts(&log) >= 2).await;
    let [first, second] = <[String; 2]>::try_from(pids(&log)).unwrap();
    eventually(|| !alive(&first)).await;
    // The second command's watcher fires after the replacement started; that command went with
    // the killed UI, so it must not count against the new one.
    tokio::time::sleep_until(sent + hang_after / 2 + hang_after + Duration::from_millis(700)).await;
    assert!(
        alive(&second),
        "the replacement was killed for its predecessor's command"
    );
    assert_eq!(starts(&log), 2, "no third start");
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_prompt_carries_the_app_that_was_in_front_when_the_request_came() {
    let dir = DataDir::new();
    let frontmost = Arc::new(FakeFrontmost::default());
    frontmost.set(377, "Terminal");
    let mut config = DaemonConfig::new(dir.path().to_owned(), Arc::new(MemorySecretStore::new()));
    config.peers = Peers::AnyOfThisUser;
    config.clipboard = Arc::new(FakeClipboard::default());
    config.frontmost = Arc::clone(&frontmost) as Arc<dyn FrontmostApp>;
    let daemon = Daemon::start(config).await.unwrap();
    let (_ui, mut events) = connect(&dir).await;
    let (reply, _agent) = oneshot::channel();
    let asking = tokio::spawn({
        let daemon = Arc::clone(&daemon);
        async move {
            daemon
                .approve(ApprovalRequest {
                    kind: ApprovalKind::Sign {
                        cipher_id: Some("cipher".to_owned()),
                        process_name: Some("ssh".to_owned()),
                        is_forwarding: false,
                        namespace: None,
                    },
                    reply,
                })
                .await;
        }
    });
    let UiEvent::SshApproval(approval) = next(&mut events).await else {
        panic!("expected the approval prompt");
    };
    assert_eq!(
        approval.prompt.return_to,
        Some(TypingTarget {
            pid: 377,
            name: "Terminal".to_owned(),
        })
    );
    drop(approval);
    tokio::time::timeout(WAIT, asking).await.unwrap().unwrap();
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tray_sync_reports_to_a_running_ui_and_starts_none() {
    let dir = DataDir::new();
    let daemon = start(&dir).await;
    // Logged out, so the sync fails at once with the vault's own refusal.
    daemon.apply(Effect::Sync);
    eventually(|| !daemon.tray_sync().running).await;
    assert_eq!(
        daemon
            .tray_sync()
            .failure(None, None)
            .map(ToString::to_string)
            .as_deref(),
        Some("Not logged in"),
        "the tray menu shows why"
    );
    assert!(!daemon.ui_connected(), "no UI was started to report it");

    let (_vault, mut events) = connect(&dir).await;
    daemon.apply(Effect::Show(UiCommand::ShowManager));
    assert!(
        matches!(
            next(&mut events).await,
            UiEvent::Command {
                seq: 1,
                command: UiCommand::ShowManager
            }
        ),
        "the result without a UI was not queued for a later one"
    );
    daemon.apply(Effect::Sync);
    match next(&mut events).await {
        UiEvent::Command {
            seq: 2,
            command: UiCommand::SyncFinished { error },
        } => assert_eq!(
            error.map(|text| text.to_string()).as_deref(),
            Some("Not logged in")
        ),
        other => panic!("expected the sync result, got {other:?}"),
    }
    daemon.shutdown().await;
}
