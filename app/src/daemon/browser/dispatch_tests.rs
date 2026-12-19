use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use tokio::sync::{mpsc, oneshot, watch};
use vk_ipc::{
    BrowserPrompt, BrowserReply,
    browser::{
        BrowserConnection,
        protocol::{AppView, ErrorCode, FillResult, State, Theme},
    },
};
use zeroize::Zeroizing;

use super::{
    choices::ChoiceStore,
    dispatch::{BrowserHost, Candidate, FillFlow, serve},
    fill::{FillRequest, Filled, Via},
    pairing::PairingStore,
    passkey::PasskeyVerification,
};

struct StubHost {
    enabled: AtomicBool,
    /// Every identity `enabled` was asked about, in order.
    asked: Mutex<Vec<vk_ipc::browser::protocol::KnownBrowser>>,
    autofill: AtomicBool,
    fill_single: AtomicBool,
    touch_id: AtomicBool,
    prompts: AtomicUsize,
    unlocks: AtomicUsize,
    presences: AtomicUsize,
    /// Passkeys are confirmed with the master password, as without a biometric.
    master_password: AtomicBool,
    /// What the vault says about a master password check; `password_checks` counts the asks.
    password_ok: AtomicBool,
    password_checks: AtomicUsize,
    replies: Mutex<Vec<BrowserReply>>,
    unlocked: Mutex<Vec<oneshot::Sender<()>>>,
    activity: AtomicUsize,
    /// How often the browser was recorded as using the vault.
    used: AtomicUsize,
    locked: AtomicBool,
    hold_unlock: AtomicBool,
    release_unlock: tokio::sync::Notify,
    epoch: AtomicUsize,
    records: Mutex<Vec<String>>,
    limits: Arc<Mutex<super::limits::Limits>>,
    choices: Arc<Mutex<ChoiceStore>>,
    _choices_dir: tempfile::TempDir,
    changes: watch::Receiver<u64>,
}

impl StubHost {
    fn new() -> (Arc<Self>, watch::Sender<u64>) {
        let (changes, changes_rx) = watch::channel(0);
        let choices_dir = tempfile::tempdir().expect("directory");
        let host = Arc::new(Self {
            enabled: AtomicBool::new(true),
            asked: Mutex::new(Vec::new()),
            autofill: AtomicBool::new(false),
            fill_single: AtomicBool::new(false),
            touch_id: AtomicBool::new(false),
            prompts: AtomicUsize::new(0),
            unlocks: AtomicUsize::new(0),
            presences: AtomicUsize::new(0),
            master_password: AtomicBool::new(false),
            password_ok: AtomicBool::new(false),
            password_checks: AtomicUsize::new(0),
            replies: Mutex::new(Vec::new()),
            unlocked: Mutex::new(Vec::new()),
            activity: AtomicUsize::new(0),
            used: AtomicUsize::new(0),
            locked: AtomicBool::new(false),
            hold_unlock: AtomicBool::new(false),
            release_unlock: tokio::sync::Notify::new(),
            epoch: AtomicUsize::new(0),
            records: Mutex::new(Vec::new()),
            limits: Arc::new(Mutex::new(super::limits::Limits::new(
                std::time::Instant::now(),
            ))),
            choices: Arc::new(Mutex::new(ChoiceStore::load(
                &choices_dir.path().join("browser-choices.json"),
            ))),
            _choices_dir: choices_dir,
            changes: changes_rx,
        });
        (host, changes)
    }

    fn reply(&self, reply: BrowserReply) {
        self.replies.lock().expect("replies").push(reply);
    }
}

impl BrowserHost for StubHost {
    fn prompt(&self, _prompt: BrowserPrompt) -> impl Future<Output = BrowserReply> + Send {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .replies
            .lock()
            .expect("replies")
            .pop()
            .unwrap_or(BrowserReply::Dismissed);
        std::future::ready(reply)
    }
    fn presence(&self, _reason: &str) -> impl Future<Output = bool> + Send {
        self.presences.fetch_add(1, Ordering::SeqCst);
        std::future::ready(true)
    }
    fn unlock(&self) -> impl Future<Output = ()> + Send {
        self.unlocks.fetch_add(1, Ordering::SeqCst);
        if let Some(done) = self.unlocked.lock().expect("waiters").pop() {
            let _ = done.send(());
        }
        self.locked.store(false, Ordering::SeqCst);
        let hold = self.hold_unlock.load(Ordering::SeqCst);
        async move {
            if hold {
                self.release_unlock.notified().await;
            }
        }
    }
    fn return_to(&self) -> impl Future<Output = Option<vk_ipc::TypingTarget>> + Send {
        std::future::ready(None)
    }
    fn status(&self) -> (State, Theme) {
        if self.locked.load(Ordering::SeqCst) {
            (State::Locked, Theme::Dark)
        } else {
            (State::Unlocked, Theme::Dark)
        }
    }
    fn limits(&self, _key: &[u8; 65]) -> Arc<Mutex<super::limits::Limits>> {
        Arc::clone(&self.limits)
    }
    fn choices(&self) -> Arc<Mutex<ChoiceStore>> {
        Arc::clone(&self.choices)
    }
    fn approvals_epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst) as u64
    }
    fn filled(&self, record: super::dispatch::FillRecord) {
        self.records
            .lock()
            .expect("records")
            .push(format!("{}@{}", record.item.0, record.host));
    }
    fn default_match(&self) -> vk_vault::uri_match::DefaultMatch {
        vk_vault::uri_match::DefaultMatch::Domain
    }
    fn browser_fill_single(&self) -> bool {
        self.fill_single.load(Ordering::SeqCst)
    }
    fn browser_autofill(&self) -> bool {
        self.autofill.load(Ordering::SeqCst)
    }
    fn browser_passkeys(&self) -> bool {
        true
    }
    fn passkey_verification(&self) -> PasskeyVerification {
        if self.master_password.load(Ordering::SeqCst) {
            PasskeyVerification::MasterPassword
        } else {
            PasskeyVerification::Biometric
        }
    }
    fn password_verified(&self, _since: tokio::time::Instant) -> bool {
        self.password_checks.fetch_add(1, Ordering::SeqCst);
        self.password_ok.load(Ordering::SeqCst)
    }
    fn browser_touch_id(&self) -> bool {
        self.touch_id.load(Ordering::SeqCst)
    }
    fn enabled(&self, browser: vk_ipc::browser::protocol::KnownBrowser) -> bool {
        self.asked.lock().expect("asked").push(browser);
        self.enabled.load(Ordering::SeqCst)
    }
    fn candidate(&self, _candidate: Candidate) {}
    fn generate(
        &self,
        origin: &str,
        limits: vk_ipc::browser::protocol::FieldLimits,
    ) -> Result<Zeroizing<String>, ErrorCode> {
        self.records
            .lock()
            .expect("records")
            .push(format!("generated@{origin}:{:?}", limits.max_length));
        Ok(Zeroizing::new("generated-password".into()))
    }
    fn open_app(&self, _view: AppView) {}
    fn note_activity(&self) {
        self.activity.fetch_add(1, Ordering::SeqCst);
    }
    fn used(&self, _key: &[u8; 65]) {
        self.used.fetch_add(1, Ordering::SeqCst);
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.clone()
    }
}

/// Fills wait for the test to hand back an answer, so tests control in-flight state and results.
struct GatedFills {
    gate: mpsc::Sender<oneshot::Sender<Result<Filled, ErrorCode>>>,
    seen: Mutex<Vec<Option<vk_vault::model::ItemId>>>,
    /// `fill_single` of each request, in order.
    singles: Mutex<Vec<bool>>,
    auto_requests: AtomicUsize,
}

impl GatedFills {
    fn new(gate: mpsc::Sender<oneshot::Sender<Result<Filled, ErrorCode>>>) -> Self {
        Self {
            gate,
            seen: Mutex::new(Vec::new()),
            singles: Mutex::new(Vec::new()),
            auto_requests: AtomicUsize::new(0),
        }
    }
}

impl FillFlow for GatedFills {
    async fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        request: FillRequest,
        _prompt: P,
        _presence: T,
        _authorized: A,
    ) -> Result<Filled, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        if request.auto {
            self.auto_requests.fetch_add(1, Ordering::SeqCst);
        }
        self.seen.lock().expect("seen").push(request.remembered);
        self.singles
            .lock()
            .expect("singles")
            .push(request.fill_single);
        let (done, answer) = oneshot::channel();
        self.gate.send(done).await.expect("gate open");
        answer.await.unwrap_or(Err(ErrorCode::Cancelled))
    }
}

type Channel = (
    BrowserConnection,
    mpsc::Sender<Zeroizing<Vec<u8>>>,
    mpsc::Receiver<Zeroizing<Vec<u8>>>,
);

fn connection() -> Channel {
    connection_from(
        vk_ipc::browser::protocol::Caller::Firefox {
            extension_id: "extension".into(),
        },
        Some(vk_ipc::browser::protocol::KnownBrowser::Firefox),
    )
}

/// A Chromium caller whose host could not verify its parent; signs as "extension" like the rest.
fn unverified_connection() -> Channel {
    connection_from(
        vk_ipc::browser::protocol::Caller::Chromium {
            origin: "extension".into(),
        },
        None,
    )
}

fn connection_from(
    caller: vk_ipc::browser::protocol::Caller,
    parent: Option<vk_ipc::browser::protocol::KnownBrowser>,
) -> Channel {
    let (incoming_tx, incoming) = mpsc::channel(4);
    let (outgoing, outgoing_rx) = mpsc::channel(4);
    let hello = vk_ipc::browser::protocol::HostHello {
        protocol: 1,
        caller,
        parent: vk_ipc::browser::protocol::ParentInfo {
            pid: 1,
            executable: "test".into(),
            browser: parent,
        },
    };
    (
        BrowserConnection {
            id: 1,
            hello,
            incoming,
            outgoing,
        },
        incoming_tx,
        outgoing_rx,
    )
}

async fn next(outgoing: &mut mpsc::Receiver<Zeroizing<Vec<u8>>>) -> serde_json::Value {
    next_response(outgoing).await
}

/// Skips pushed `Event` frames so tests observe request responses only.
async fn next_response(outgoing: &mut mpsc::Receiver<Zeroizing<Vec<u8>>>) -> serde_json::Value {
    loop {
        let body = tokio::time::timeout(Duration::from_secs(5), outgoing.recv())
            .await
            .expect("response")
            .expect("body");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("json");
        if value.get("event").is_none() {
            return value;
        }
    }
}

fn fill_request(id: u64, origin: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "type":"fill","id":id,"origin":origin,"path":"/","choose":false,
            "fields":{"username":true,"password":true}
        }))
        .expect("fill"),
    )
}

fn store() -> (
    Arc<tokio::sync::Mutex<PairingStore>>,
    SigningKey,
    tempfile::TempDir,
) {
    store_as(vk_ipc::browser::protocol::KnownBrowser::Firefox)
}

fn store_as(
    browser: vk_ipc::browser::protocol::KnownBrowser,
) -> (
    Arc<tokio::sync::Mutex<PairingStore>>,
    SigningKey,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("directory");
    let mut pairing = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
    let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
    let bytes = super::pairing::public_key(&encoded).expect("public key");
    pairing
        .approve(&bytes, browser, "extension", 1)
        .expect("approve");
    (Arc::new(tokio::sync::Mutex::new(pairing)), key, dir)
}

/// Completes hello/prove with the pre-paired key so dispatch requests reach the session loop.
async fn authenticate(
    incoming_tx: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    outgoing_rx: &mut mpsc::Receiver<Zeroizing<Vec<u8>>>,
    key: &SigningKey,
) {
    let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
    let hello = serde_json::json!({"type":"hello","id":1,"protocol":2,"extension_version":"test","public_key":encoded});
    incoming_tx
        .send(Zeroizing::new(serde_json::to_vec(&hello).expect("hello")))
        .await
        .expect("send hello");
    let reply = next(outgoing_rx).await;
    assert_eq!(reply["ok"], true, "hello: {reply}");
    let challenge = STANDARD
        .decode(reply["result"]["challenge"].as_str().expect("challenge"))
        .expect("base64");
    let mut message = b"vaultkeeper-browser-v1\0".to_vec();
    message.extend_from_slice(&challenge);
    message.extend_from_slice(b"extension");
    let signature: Signature = key.sign(&message);
    let proof = serde_json::json!({"type":"prove","id":2,"signature":STANDARD.encode(signature.to_bytes())});
    incoming_tx
        .send(Zeroizing::new(serde_json::to_vec(&proof).expect("prove")))
        .await
        .expect("send prove");
    let reply = next(outgoing_rx).await;
    assert_eq!(reply["ok"], true, "prove: {reply}");
}

#[tokio::test]
async fn answers_status_and_rejects_reauthentication() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    let status = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({"type":"status","id":5})).expect("status"),
    );
    incoming_tx.send(status).await.expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 5);
    assert_eq!(reply["result"]["state"], "unlocked");
    let hello = Zeroizing::new(serde_json::to_vec(&serde_json::json!({"type":"hello","id":6,"protocol":2,"extension_version":"1","public_key":"x"})).expect("hello"));
    incoming_tx.send(hello).await.expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["error"], "unpaired");
    drop(incoming_tx);
    task.await.expect("serve ends with the transport");
}

#[tokio::test]
async fn second_fill_while_in_flight_is_busy_and_disconnect_cancels_the_first() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    let done = tokio::time::timeout(Duration::from_secs(5), gate_rx.recv())
        .await
        .expect("fill started")
        .expect("gate");
    incoming_tx
        .send(fill_request(2, "https://example.com"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 2);
    assert_eq!(reply["error"], "busy");
    drop(incoming_tx);
    drop(outgoing_rx);
    drop(done);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn disabled_answers_denied_and_enabled_save_candidates_are_acked() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();

    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    host.enabled.store(false, Ordering::SeqCst);
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["error"], "denied");
    host.enabled.store(true, Ordering::SeqCst);
    let save = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "type":"save_candidate","id":3,"origin":"https://example.com","path":"/",
            "username":"user","password":"secret","kind":"login"
        }))
        .expect("save"),
    );
    incoming_tx.send(save).await.expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["result"], serde_json::json!({}));
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn fill_result_reaches_the_extension_and_counts_activity() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    host.reply(BrowserReply::Fill {
        item_id: "item".into(),
        confirmed_other_site: false,
    });
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    let done = tokio::time::timeout(Duration::from_secs(5), gate_rx.recv())
        .await
        .expect("fill started")
        .expect("gate");
    let result = Ok(Filled::bare(FillResult {
        username: Some(Zeroizing::new("user".into())),
        password: Some(Zeroizing::new("secret".into())),
    }));
    assert!(done.send(result).is_ok(), "answer");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["result"]["username"], "user");
    assert_eq!(host.activity.load(Ordering::SeqCst), 1);
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn unlock_reaches_the_host_before_the_state_reply() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (unlocked, waiter) = oneshot::channel();
    host.unlocked.lock().expect("waiters").push(unlocked);
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    let unlock = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({"type":"unlock","id":7})).expect("unlock"),
    );
    incoming_tx.send(unlock).await.expect("send");
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("unlock reached the host")
        .expect("signalled");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["result"]["state"], "unlocked");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn cancelled_fills_trigger_the_cooldown_after_three() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in 1..=3 {
        host.reply(BrowserReply::Dismissed);
        incoming_tx
            .send(fill_request(id, "https://example.com"))
            .await
            .expect("send");
        let done = tokio::time::timeout(Duration::from_secs(5), gate_rx.recv())
            .await
            .expect("fill started")
            .expect("gate");
        drop(done);
        let reply = next(&mut outgoing_rx).await;
        assert_eq!(reply["error"], "cancelled", "fill {id}");
    }
    incoming_tx
        .send(fill_request(4, "https://example.com"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["error"], "rate_limited");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// The shape a `GatedFills` answer takes.
#[allow(clippy::unnecessary_wraps)]
fn filled(remember: bool) -> Result<Filled, ErrorCode> {
    Ok(Filled {
        remember,
        ..Filled::bare(FillResult {
            username: Some(Zeroizing::new("user".into())),
            password: Some(Zeroizing::new("secret".into())),
        })
    })
}

#[tokio::test]
async fn approval_is_remembered_per_origin_and_a_lock_does_not_forget_it() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let fills = Arc::new(GatedFills::new(gate_tx));
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for (id, origin, answer) in [
        (1, "https://example.com", filled(true)),
        (2, "https://example.com", filled(false)),
        (3, "https://other.test", filled(false)),
    ] {
        incoming_tx
            .send(fill_request(id, origin))
            .await
            .expect("send");
        let done = gate_rx.recv().await.expect("fill started");
        assert!(done.send(answer).is_ok());
        assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    }
    host.epoch.fetch_add(1, Ordering::SeqCst);
    incoming_tx
        .send(fill_request(4, "https://example.com"))
        .await
        .expect("send");
    let done = gate_rx.recv().await.expect("fill started");
    assert!(done.send(filled(false)).is_ok());
    assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    let seen = fills.seen.lock().expect("seen").clone();
    let id = |item: &str| Some(vk_vault::model::ItemId(item.into()));
    assert_eq!(seen, vec![None, id("item"), None, id("item")]);
    assert_eq!(host.records.lock().expect("records").len(), 4);
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// An unverified browser could be any program of this user: every login it gets goes through
/// the picker, whatever was remembered or persisted and whatever the settings allow.
#[tokio::test]
async fn an_unverified_browser_never_gets_a_login_without_the_picker() {
    let (connection, incoming_tx, mut outgoing_rx) = unverified_connection();
    let (host, _changes) = StubHost::new();
    host.fill_single.store(true, Ordering::SeqCst);
    host.autofill.store(true, Ordering::SeqCst);
    let pairing = store_as(vk_ipc::browser::protocol::KnownBrowser::UnverifiedChromium);
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let fills = Arc::new(GatedFills::new(gate_tx));
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in [1, 2] {
        incoming_tx
            .send(fill_request(id, "https://example.com"))
            .await
            .expect("send");
        let done = gate_rx.recv().await.expect("fill started");
        assert!(done.send(filled(true)).is_ok());
        assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    }
    // After a lock only the persisted choice would be left; it is not used either.
    host.epoch.fetch_add(1, Ordering::SeqCst);
    incoming_tx
        .send(fill_request(3, "https://example.com"))
        .await
        .expect("send");
    let done = gate_rx.recv().await.expect("fill started");
    assert!(done.send(filled(false)).is_ok());
    assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    assert_eq!(fills.seen.lock().expect("seen").clone(), vec![None; 3]);
    assert_eq!(
        fills.singles.lock().expect("singles").clone(),
        vec![false; 3]
    );

    let auto = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "type":"fill","id":4,"origin":"https://example.com","path":"/","choose":false,
            "auto":true,"fields":{"username":true,"password":true}
        }))
        .expect("fill"),
    );
    incoming_tx.send(auto).await.expect("send");
    let reply = next_response(&mut outgoing_rx).await;
    assert_eq!(reply["error"], "no_auto", "{reply}");
    assert_eq!(fills.auto_requests.load(Ordering::SeqCst), 0);
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// Turning "Allow unverified browsers" off answers the open session's next request with denied.
#[tokio::test]
async fn an_unverified_session_is_denied_once_its_switch_goes_off() {
    let (connection, incoming_tx, mut outgoing_rx) = unverified_connection();
    let (host, _changes) = StubHost::new();
    let pairing = store_as(vk_ipc::browser::protocol::KnownBrowser::UnverifiedChromium);
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let fills = Arc::new(GatedFills::new(gate_tx));
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    host.enabled.store(false, Ordering::SeqCst);
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    assert_eq!(next(&mut outgoing_rx).await["error"], "denied");
    assert_eq!(fills.seen.lock().expect("seen").len(), 0, "no fill started");
    assert_eq!(
        host.asked.lock().expect("asked").last(),
        Some(&vk_ipc::browser::protocol::KnownBrowser::UnverifiedChromium),
        "the session asks about its own identity"
    );
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// The same requests from a verified browser do get the remembered login, and the single match
/// once the first fill went through the picker.
#[tokio::test]
async fn a_verified_browser_keeps_the_silent_paths() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    host.fill_single.store(true, Ordering::SeqCst);
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let fills = Arc::new(GatedFills::new(gate_tx));
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in [1, 2] {
        incoming_tx
            .send(fill_request(id, "https://example.com"))
            .await
            .expect("send");
        let done = gate_rx.recv().await.expect("fill started");
        assert!(done.send(filled(true)).is_ok());
        assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    }
    let id = Some(vk_vault::model::ItemId("item".into()));
    assert_eq!(fills.seen.lock().expect("seen").clone(), vec![None, id]);
    assert_eq!(
        fills.singles.lock().expect("singles").clone(),
        vec![false, true]
    );
    drop(incoming_tx);
    task.await.expect("serve ends");
}

struct Session {
    incoming: mpsc::Sender<Zeroizing<Vec<u8>>>,
    outgoing: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    gate: mpsc::Receiver<oneshot::Sender<Result<Filled, ErrorCode>>>,
    fills: Arc<GatedFills>,
    task: tokio::task::JoinHandle<()>,
}

impl Session {
    async fn open(
        host: &Arc<StubHost>,
        pairing: &Arc<tokio::sync::Mutex<PairingStore>>,
        key: &SigningKey,
    ) -> Self {
        let (connection, incoming, mut outgoing) = connection();
        let (gate_tx, gate) = mpsc::channel(1);
        let fills = Arc::new(GatedFills::new(gate_tx));
        let task = tokio::spawn(serve(
            connection,
            Arc::clone(pairing),
            Arc::clone(&fills),
            Arc::clone(host),
        ));
        authenticate(&incoming, &mut outgoing, key).await;
        Self {
            incoming,
            outgoing,
            gate,
            fills,
            task,
        }
    }

    async fn fill(&mut self, id: u64, origin: &str, answer: Result<Filled, ErrorCode>) {
        self.incoming
            .send(fill_request(id, origin))
            .await
            .expect("send");
        let done = self.gate.recv().await.expect("fill started");
        assert!(done.send(answer).is_ok());
        assert_eq!(next(&mut self.outgoing).await["ok"], true);
    }

    fn seen(&self) -> Vec<Option<vk_vault::model::ItemId>> {
        self.fills.seen.lock().expect("seen").clone()
    }

    fn singles(&self) -> Vec<bool> {
        self.fills.singles.lock().expect("singles").clone()
    }

    async fn close(self) {
        drop(self.incoming);
        self.task.await.expect("serve ends");
    }
}

fn item_id(item: &str) -> vk_vault::model::ItemId {
    vk_vault::model::ItemId(item.into())
}

fn second_browser(pairing: &Arc<tokio::sync::Mutex<PairingStore>>) -> SigningKey {
    let key = SigningKey::from_bytes((&[9_u8; 32]).into()).expect("key");
    let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
    let bytes = super::pairing::public_key(&encoded).expect("public key");
    pairing
        .try_lock()
        .expect("store is idle")
        .approve(
            &bytes,
            vk_ipc::browser::protocol::KnownBrowser::Firefox,
            "extension",
            2,
        )
        .expect("approve");
    key
}

/// Code that took over a pairing must not collect every site's only login without a window: the
/// lone match skips the picker only where the user picked in the picker before with this browser.
/// A pick of a login saved for another site counts though it is not remembered, and the approval
/// outlives a lock and a reconnect.
#[tokio::test]
async fn a_lone_match_skips_the_picker_only_on_a_site_picked_there_before() {
    let (host, _changes) = StubHost::new();
    host.fill_single.store(true, Ordering::SeqCst);
    let pairing = store();
    let other = second_browser(&pairing.0);
    let mut first = Session::open(&host, &pairing.0, &pairing.1).await;
    first.fill(1, "https://example.com", filled(false)).await;
    first.fill(2, "https://example.com", filled(false)).await;
    first.fill(3, "https://other.test", filled(false)).await;
    host.epoch.fetch_add(1, Ordering::SeqCst);
    first.fill(4, "https://example.com", filled(false)).await;
    assert_eq!(first.singles(), vec![false, true, false, true]);
    assert_eq!(first.seen(), vec![None; 4], "nothing was remembered");
    first.close().await;

    let mut again = Session::open(&host, &pairing.0, &pairing.1).await;
    again.fill(5, "https://example.com", filled(false)).await;
    again.fill(6, "https://new.test", filled(false)).await;
    assert_eq!(again.singles(), vec![true, false]);
    again.close().await;

    let mut another = Session::open(&host, &pairing.0, &other).await;
    another.fill(7, "https://example.com", filled(false)).await;
    assert_eq!(
        another.singles(),
        vec![false],
        "approvals belong to one browser"
    );
    another.close().await;

    host.choices
        .lock()
        .expect("choices")
        .clear()
        .expect("clear");
    let mut after_logout = Session::open(&host, &pairing.0, &pairing.1).await;
    after_logout
        .fill(8, "https://example.com", filled(false))
        .await;
    assert_eq!(
        after_logout.singles(),
        vec![false],
        "log out forgets approvals"
    );
    after_logout.close().await;
}

#[tokio::test]
async fn a_new_connection_of_the_same_browser_starts_with_the_picked_login() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let mut first = Session::open(&host, &pairing.0, &pairing.1).await;
    first.fill(1, "https://example.com", filled(true)).await;
    first.close().await;
    let mut second = Session::open(&host, &pairing.0, &pairing.1).await;
    second.fill(2, "https://example.com", filled(false)).await;
    second.fill(3, "https://other.test", filled(false)).await;
    assert_eq!(second.seen(), vec![Some(item_id("item")), None]);
    second.close().await;
}

#[tokio::test]
async fn another_paired_browser_does_not_get_the_picked_login() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let other = second_browser(&pairing.0);
    let mut first = Session::open(&host, &pairing.0, &pairing.1).await;
    first.fill(1, "https://example.com", filled(true)).await;
    first.close().await;
    let mut second = Session::open(&host, &pairing.0, &other).await;
    second.fill(2, "https://example.com", filled(false)).await;
    assert_eq!(second.seen(), vec![None]);
    second.close().await;
}

#[tokio::test]
async fn a_lock_keeps_the_picked_login_and_clearing_the_store_forgets_it() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let mut session = Session::open(&host, &pairing.0, &pairing.1).await;
    session.fill(1, "https://example.com", filled(true)).await;
    host.epoch.fetch_add(1, Ordering::SeqCst);
    session.fill(2, "https://example.com", filled(false)).await;
    host.choices
        .lock()
        .expect("choices")
        .clear()
        .expect("clear");
    session.fill(3, "https://example.com", filled(false)).await;
    assert_eq!(session.seen(), vec![None, Some(item_id("item")), None]);
    session.close().await;
}

#[tokio::test]
async fn a_fill_that_may_not_be_remembered_leaves_nothing_behind() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let mut first = Session::open(&host, &pairing.0, &pairing.1).await;
    first.fill(1, "https://example.com", filled(false)).await;
    first.close().await;
    let mut second = Session::open(&host, &pairing.0, &pairing.1).await;
    second.fill(2, "https://example.com", filled(false)).await;
    assert_eq!(second.seen(), vec![None]);
    second.close().await;
}

#[tokio::test]
async fn the_picked_login_is_offered_to_a_fill_after_the_vault_was_locked() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let mut session = Session::open(&host, &pairing.0, &pairing.1).await;
    session.fill(1, "https://example.com", filled(true)).await;
    host.locked.store(true, Ordering::SeqCst);
    session.fill(2, "https://example.com", filled(false)).await;
    assert_eq!(session.seen(), vec![None, Some(item_id("item"))]);
    session.close().await;
}

#[tokio::test]
async fn lock_during_a_fill_does_not_remember_its_approval() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let fills = Arc::new(GatedFills::new(gate_tx));
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    let done = gate_rx.recv().await.expect("fill started");
    host.epoch.fetch_add(1, Ordering::SeqCst);
    assert!(done.send(filled(true)).is_ok());
    assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    incoming_tx
        .send(fill_request(2, "https://example.com"))
        .await
        .expect("send");
    let done = gate_rx.recv().await.expect("fill started");
    assert!(done.send(filled(false)).is_ok());
    assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    assert_eq!(fills.seen.lock().expect("seen").clone(), vec![None, None]);
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn locked_vault_shows_the_lock_screen_before_the_fill_runs() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    host.locked.store(true, Ordering::SeqCst);
    let (unlocked, waiter) = oneshot::channel();
    host.unlocked.lock().expect("waiters").push(unlocked);
    let pairing = store();
    let (gate_tx, mut gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("lock screen requested")
        .expect("signalled");
    let done = gate_rx.recv().await.expect("fill ran after unlock");
    assert!(done.send(filled(false)).is_ok());
    assert_eq!(next(&mut outgoing_rx).await["ok"], true);
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn revoked_pairing_closes_the_connection() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        Arc::clone(&pairing.0),
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    pairing.0.lock().await.paired.clear();
    incoming_tx
        .send(fill_request(1, "https://example.com"))
        .await
        .expect("send");
    assert_eq!(next(&mut outgoing_rx).await["error"], "denied");
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("serve ended")
        .expect("no panic");
}

#[tokio::test]
async fn state_event_is_pushed_only_when_state_or_theme_changed() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    changes.send_modify(|value| *value += 1);
    host.locked.store(true, Ordering::SeqCst);
    changes.send_modify(|value| *value += 1);
    let event = tokio::time::timeout(Duration::from_secs(5), outgoing_rx.recv())
        .await
        .expect("event")
        .expect("body");
    let event: serde_json::Value = serde_json::from_slice(&event).expect("json");
    assert_eq!(event["event"], "state");
    assert_eq!(event["state"], "locked");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn cooldown_survives_a_reconnect_and_ignores_origin_spelling() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    for round in 0..2 {
        let (connection, incoming_tx, mut outgoing_rx) = connection();
        let (gate_tx, mut gate_rx) = mpsc::channel(1);
        let task = tokio::spawn(serve(
            connection,
            Arc::clone(&pairing.0),
            Arc::new(GatedFills::new(gate_tx)),
            Arc::clone(&host),
        ));
        authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
        if round == 0 {
            for id in 1..=3 {
                incoming_tx
                    .send(fill_request(id, "https://example.com"))
                    .await
                    .expect("send");
                drop(gate_rx.recv().await.expect("fill started"));
                assert_eq!(next(&mut outgoing_rx).await["error"], "cancelled");
            }
        } else {
            incoming_tx
                .send(fill_request(9, "HTTPS://Example.com:443"))
                .await
                .expect("send");
            assert_eq!(next(&mut outgoing_rx).await["error"], "rate_limited");
        }
        drop(incoming_tx);
        task.await.expect("serve ends");
    }
}

#[tokio::test]
async fn unknown_request_type_gets_an_error_reply() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(Zeroizing::new(br#"{"id":9,"type":"nope"}"#.to_vec()))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 9);
    assert_eq!(reply["error"], "unknown_type");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

struct PanickingFills;

impl FillFlow for PanickingFills {
    async fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: FillRequest,
        _prompt: P,
        _presence: T,
        _authorized: A,
    ) -> Result<Filled, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        panic!("fill flow bug");
    }
}

#[tokio::test]
async fn a_panicking_fill_is_answered_and_does_not_block_the_next_one() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(PanickingFills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in 1..=2 {
        incoming_tx
            .send(fill_request(id, &format!("https://site{id}.test")))
            .await
            .expect("send");
        let reply = next(&mut outgoing_rx).await;
        assert_eq!(reply["id"], id);
        assert_eq!(reply["error"], "internal");
    }
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn open_app_and_unlock_share_a_small_budget() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in 1..=7 {
        incoming_tx
            .send(Zeroizing::new(
                serde_json::to_vec(
                    &serde_json::json!({"type":"open_app","id":id,"view":"manager"}),
                )
                .expect("open"),
            ))
            .await
            .expect("send");
        let reply = next(&mut outgoing_rx).await;
        if id <= 6 {
            assert_eq!(reply["ok"], true, "open {id}");
        } else {
            assert_eq!(reply["error"], "rate_limited");
        }
    }
    drop(incoming_tx);
    task.await.expect("serve ends");
}

#[tokio::test]
async fn a_browser_toggled_off_is_not_served() {
    let (connection, _incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    host.enabled.store(false, Ordering::SeqCst);
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    tokio::time::timeout(
        Duration::from_secs(5),
        serve(
            connection,
            pairing.0,
            Arc::new(GatedFills::new(gate_tx)),
            host,
        ),
    )
    .await
    .expect("serve returns at once");
    assert!(outgoing_rx.recv().await.is_none());
}

#[tokio::test]
async fn a_pending_unlock_does_not_block_other_requests() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    host.hold_unlock.store(true, Ordering::SeqCst);
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    let request =
        |value: serde_json::Value| Zeroizing::new(serde_json::to_vec(&value).expect("json"));
    incoming_tx
        .send(request(serde_json::json!({"type":"unlock","id":7})))
        .await
        .expect("send");
    incoming_tx
        .send(request(serde_json::json!({"type":"status","id":8})))
        .await
        .expect("send");
    // The status answer must not wait for the user to finish unlocking.
    assert_eq!(next(&mut outgoing_rx).await["id"], 8);
    host.release_unlock.notify_one();
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["result"]["state"], "unlocked");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// Asks the prompt like the real fill does and cancels unless the user picked something.
struct PromptingFills;

impl FillFlow for PromptingFills {
    async fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: FillRequest,
        prompt: P,
        _presence: T,
        _authorized: A,
    ) -> Result<Filled, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        let asked = prompt(BrowserPrompt::Pair {
            browser: "Firefox".into(),
            fingerprint: "x".into(),
        })
        .await;
        match asked {
            BrowserReply::Fill { .. } => Ok(filled_login(false)),
            _ => Err(ErrorCode::Cancelled),
        }
    }
}

fn filled_login(remember: bool) -> Filled {
    Filled {
        remember,
        ..Filled::bare(FillResult {
            username: Some(Zeroizing::new("user".into())),
            password: Some(Zeroizing::new("secret".into())),
        })
    }
}

#[tokio::test]
async fn a_picker_the_user_walked_away_from_does_not_count_toward_the_cooldown() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(PromptingFills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in 1..=4 {
        host.reply(BrowserReply::Abandoned);
        incoming_tx
            .send(fill_request(id, "https://example.com"))
            .await
            .expect("send");
        let reply = next(&mut outgoing_rx).await;
        assert_eq!(
            reply["error"], "cancelled",
            "fill {id} is cancelled, not rate limited"
        );
    }
    // Three real dismissals still trigger it.
    for id in 5..=7 {
        host.reply(BrowserReply::Dismissed);
        incoming_tx
            .send(fill_request(id, "https://example.com"))
            .await
            .expect("send");
        assert_eq!(next(&mut outgoing_rx).await["error"], "cancelled");
    }
    incoming_tx
        .send(fill_request(8, "https://example.com"))
        .await
        .expect("send");
    assert_eq!(next(&mut outgoing_rx).await["error"], "rate_limited");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

mod auto;

fn generate_request(id: u64, origin: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "type":"generate_password","id":id,"origin":origin,"path":"/signup",
            "limits":{"min_length":null,"max_length":32}
        }))
        .expect("generate"),
    )
}

#[tokio::test]
async fn generate_unlocks_first_refuses_plain_http_and_is_rate_limited() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    host.locked.store(true, Ordering::SeqCst);
    let pairing = store();
    let (gate_tx, _gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(GatedFills::new(gate_tx)),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(generate_request(3, "http://example.com"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["error"], "insecure_page", "{reply}");
    assert_eq!(host.unlocks.load(Ordering::SeqCst), 0);

    incoming_tx
        .send(generate_request(4, "https://example.com"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 4);
    assert_eq!(reply["result"]["password"], "generated-password", "{reply}");
    assert_eq!(host.unlocks.load(Ordering::SeqCst), 1);
    assert_eq!(
        host.records.lock().expect("records").as_slice(),
        ["generated@https://example.com:Some(32)"]
    );

    let mut limited = false;
    for id in 5..20 {
        incoming_tx
            .send(generate_request(id, "https://example.com"))
            .await
            .expect("send");
        if next(&mut outgoing_rx).await["error"] == "rate_limited" {
            limited = true;
            break;
        }
    }
    assert!(limited, "generate has a budget");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

type PasskeyGate = mpsc::Sender<oneshot::Sender<Result<serde_json::Value, ErrorCode>>>;

/// Passkey ceremonies wait for the test's answer; `write_first` passes the last check before the
/// vault write first, as a ceremony about to store a passkey does.
struct GatedPasskeys {
    gate: PasskeyGate,
    write_first: bool,
}

impl FillFlow for GatedPasskeys {
    fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: FillRequest,
        _prompt: P,
        _presence: T,
        _authorized: A,
    ) -> impl Future<Output = Result<Filled, ErrorCode>> + Send
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        std::future::ready(Err(ErrorCode::Internal))
    }

    async fn passkey<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: super::passkey::PasskeyRequest,
        _prompt: P,
        _presence: T,
        authorized: A,
    ) -> Result<serde_json::Value, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        if self.write_first && !authorized().await {
            return Err(ErrorCode::Fallback);
        }
        let (done, answer) = oneshot::channel();
        self.gate.send(done).await.expect("gate open");
        answer.await.unwrap_or(Err(ErrorCode::Cancelled))
    }
}

fn passkey_frame(kind: &str, id: u64, origin: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({
            "type": kind, "id": id, "origin": origin, "options": {}
        }))
        .expect("passkey request"),
    )
}

/// Settings shows when each browser last used the vault: a fill, a save, a passkey and a
/// generated password count; a status check, a dismissed picker and a refused passkey do not.
#[tokio::test]
async fn only_using_the_vault_counts_as_the_browsers_last_use() {
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let used = || host.used.load(Ordering::SeqCst);
    let mut session = Session::open(&host, &pairing.0, &pairing.1).await;
    session.incoming.send(status_frame(1)).await.expect("send");
    assert_eq!(next(&mut session.outgoing).await["ok"], true);
    session
        .incoming
        .send(fill_request(2, "https://example.com"))
        .await
        .expect("send");
    let done = session.gate.recv().await.expect("fill started");
    assert!(done.send(Err(ErrorCode::Cancelled)).is_ok());
    assert_eq!(next(&mut session.outgoing).await["error"], "cancelled");
    assert_eq!(used(), 0);

    session.fill(3, "https://other.test", filled(false)).await;
    assert_eq!(used(), 1, "a fill");
    let save = serde_json::json!({
        "type":"save_candidate","id":4,"origin":"https://example.com","path":"/",
        "username":"user","password":"secret","kind":"login"
    });
    session
        .incoming
        .send(Zeroizing::new(serde_json::to_vec(&save).expect("save")))
        .await
        .expect("send");
    assert_eq!(next(&mut session.outgoing).await["ok"], true);
    assert_eq!(used(), 2, "a save");
    session
        .incoming
        .send(generate_request(5, "https://example.com"))
        .await
        .expect("send");
    assert_eq!(next(&mut session.outgoing).await["ok"], true);
    assert_eq!(used(), 3, "a generated password");
    session.close().await;

    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (gate, mut gate_rx) = mpsc::channel(1);
    let task = tokio::spawn(serve(
        connection,
        Arc::clone(&pairing.0),
        Arc::new(GatedPasskeys {
            gate,
            write_first: false,
        }),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for (id, origin, answer) in [
        (6, "https://pk1.test", Err(ErrorCode::Fallback)),
        (
            7,
            "https://pk2.test",
            Ok(serde_json::json!({"id": "credential"})),
        ),
    ] {
        incoming_tx
            .send(passkey_frame("passkey_get", id, origin))
            .await
            .expect("send");
        let done = gate_rx.recv().await.expect("passkey started");
        done.send(answer).expect("answer");
        assert_eq!(next(&mut outgoing_rx).await["id"], id);
    }
    assert_eq!(used(), 4, "only the passkey that was used");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

fn status_frame(id: u64) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({"type":"status","id":id})).expect("status"),
    )
}

/// The connection's outgoing queue holds four frames, so the fifth answer blocks the loop.
const BLOCKING_STATUS_REQUESTS: u64 = 5;
/// Each round meets the race with one chance in three, so this many all but always do.
const CANCEL_RACE_ROUNDS: u64 = 24;

/// A passkey's answer is already queued when its cancel arrives: the page gets one answer.
#[tokio::test]
async fn a_passkey_cancelled_after_it_finished_is_answered_once() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate, mut gate_rx) = mpsc::channel(1);
    let fills = GatedPasskeys {
        gate,
        write_first: false,
    };
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for round in 0..CANCEL_RACE_ROUNDS {
        *host.limits.lock().expect("limits") =
            super::limits::Limits::new(std::time::Instant::now());
        let (passkey, cancel) = (100 + round, 200 + round);
        let origin = format!("https://pk{round}.test");
        incoming_tx
            .send(passkey_frame("passkey_create", passkey, &origin))
            .await
            .expect("send");
        let done = tokio::time::timeout(Duration::from_secs(5), gate_rx.recv())
            .await
            .expect("passkey started")
            .expect("gate");
        for status in 0..BLOCKING_STATUS_REQUESTS {
            incoming_tx
                .send(status_frame(1000 + round * 10 + status))
                .await
                .expect("send");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        done.send(Ok(serde_json::json!({"id": "credential"})))
            .expect("answer");
        incoming_tx
            .send(passkey_frame("passkey_cancel", cancel, &origin))
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut answers = 0;
        loop {
            let reply = next(&mut outgoing_rx).await;
            if reply["id"] == passkey {
                answers += 1;
            }
            if reply["id"] == cancel {
                break;
            }
        }
        while let Ok(Some(body)) =
            tokio::time::timeout(Duration::from_millis(50), outgoing_rx.recv()).await
        {
            let reply: serde_json::Value = serde_json::from_slice(&body).expect("json");
            if reply["id"] == passkey {
                answers += 1;
            }
        }
        assert_eq!(answers, 1, "round {round}");
    }
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// Past the last check the vault write runs to its end, so the page learns the real outcome
/// instead of "cancelled" about a passkey that was stored.
#[tokio::test]
async fn a_cancel_during_the_passkey_write_gets_the_real_outcome() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let (gate, mut gate_rx) = mpsc::channel(1);
    let fills = GatedPasskeys {
        gate,
        write_first: true,
    };
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(fills),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    incoming_tx
        .send(passkey_frame("passkey_create", 7, "https://pk.test"))
        .await
        .expect("send");
    let done = tokio::time::timeout(Duration::from_secs(5), gate_rx.recv())
        .await
        .expect("writing")
        .expect("gate");
    incoming_tx
        .send(passkey_frame("passkey_cancel", 8, "https://pk.test"))
        .await
        .expect("send");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 8, "{reply}");
    assert_eq!(reply["ok"], true, "{reply}");
    done.send(Ok(serde_json::json!({"id": "stored"})))
        .expect("answer");
    let reply = next(&mut outgoing_rx).await;
    assert_eq!(reply["id"], 7, "{reply}");
    assert_eq!(reply["result"]["credential"]["id"], "stored", "{reply}");
    drop(incoming_tx);
    task.await.expect("serve ends");
}

struct PromptingCards;

impl FillFlow for PromptingCards {
    fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: FillRequest,
        _prompt: P,
        _presence: T,
        _authorized: A,
    ) -> impl Future<Output = Result<Filled, ErrorCode>> + Send
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        std::future::ready(Err(ErrorCode::NoLogin))
    }

    async fn run_card<P, PFut, T, TFut, A, AFut>(
        &self,
        request: super::fill::CardFillRequest,
        prompt: P,
        _presence: T,
        _authorized: A,
    ) -> Result<super::fill::FilledCard, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        let reply = prompt(BrowserPrompt::FillCard {
            browser: request.browser,
            host: "shop.test".into(),
            insecure: false,
            cards: vec![],
            touch_id: false,
            return_to: None,
        })
        .await;
        let BrowserReply::FillCard { item_id } = reply else {
            return Err(ErrorCode::Cancelled);
        };
        Ok(super::fill::FilledCard {
            result: vk_ipc::browser::protocol::CardFillResult {
                cardholder_name: Some("Ada Lovelace".into()),
                number: Some(Zeroizing::new("4111111111114242".into())),
                exp_month: Some("12".into()),
                exp_year: Some("2031".into()),
                code: Some(Zeroizing::new("123".into())),
            },
            item: vk_vault::model::ItemId(item_id),
            host: "shop.test".into(),
        })
    }
}

#[tokio::test]
async fn card_fill_always_prompts_and_never_remembers_a_choice() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let key_b64 = STANDARD.encode(pairing.1.verifying_key().to_sec1_point(false).as_bytes());
    host.reply(BrowserReply::FillCard {
        item_id: "card-1".into(),
    });
    host.reply(BrowserReply::FillCard {
        item_id: "card-1".into(),
    });
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::new(PromptingCards),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    for id in [10u64, 11] {
        let frame = serde_json::to_vec(&serde_json::json!({
            "id": id,
            "type": "fill_card",
            "origin": "https://shop.test",
            "path": "/checkout",
            "fields": {
                "cardholder_name": true,
                "number": true,
                "exp_month": true,
                "exp_year": true,
                "code": true
            }
        }))
        .expect("json");
        incoming_tx.send(Zeroizing::new(frame)).await.expect("send");
        let reply = next(&mut outgoing_rx).await;
        assert_eq!(reply["id"], id, "{reply}");
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["result"]["number"], "4111111111114242");
    }
    assert_eq!(host.prompts.load(Ordering::SeqCst), 2);
    assert_eq!(host.used.load(Ordering::SeqCst), 2, "a card fill is a use");
    assert_eq!(
        host.choices
            .lock()
            .expect("choices")
            .get(&key_b64, "https://shop.test"),
        None
    );
    drop(incoming_tx);
    task.await.expect("serve ends");
}

/// Answers a passkey with whatever its `presence` check says, and notes how it was to be verified.
struct PresenceProbe {
    methods: Mutex<Vec<PasskeyVerification>>,
}

impl FillFlow for PresenceProbe {
    fn run<P, PFut, T, TFut, A, AFut>(
        &self,
        _request: FillRequest,
        _prompt: P,
        _presence: T,
        _authorized: A,
    ) -> impl Future<Output = Result<Filled, ErrorCode>> + Send
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        std::future::ready(Err(ErrorCode::Internal))
    }

    async fn passkey<P, PFut, T, TFut, A, AFut>(
        &self,
        request: super::passkey::PasskeyRequest,
        _prompt: P,
        presence: T,
        _authorized: A,
    ) -> Result<serde_json::Value, ErrorCode>
    where
        P: FnOnce(BrowserPrompt) -> PFut + Send,
        PFut: Future<Output = BrowserReply> + Send,
        T: FnOnce() -> TFut + Send,
        TFut: Future<Output = bool> + Send,
        A: FnOnce() -> AFut + Send,
        AFut: Future<Output = bool> + Send,
    {
        self.methods
            .lock()
            .expect("methods")
            .push(request.verification);
        if presence().await {
            Ok(serde_json::json!({"id": "credential"}))
        } else {
            Err(ErrorCode::Fallback)
        }
    }
}

/// Where no biometric exists the vault's own record of a master password check stands in for
/// Touch ID; a passkey never signs on a UI's claim alone.
#[tokio::test]
async fn a_passkey_is_verified_by_the_method_the_host_names() {
    let (connection, incoming_tx, mut outgoing_rx) = connection();
    let (host, _changes) = StubHost::new();
    let pairing = store();
    let probe = Arc::new(PresenceProbe {
        methods: Mutex::new(Vec::new()),
    });
    let task = tokio::spawn(serve(
        connection,
        pairing.0,
        Arc::clone(&probe),
        Arc::clone(&host),
    ));
    authenticate(&incoming_tx, &mut outgoing_rx, &pairing.1).await;
    let mut ask = async |id: u64| {
        incoming_tx
            .send(passkey_frame(
                "passkey_get",
                id,
                &format!("https://pk{id}.test"),
            ))
            .await
            .expect("send");
        next(&mut outgoing_rx).await
    };

    let reply = ask(1).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(host.presences.load(Ordering::SeqCst), 1, "Touch ID asked");
    assert_eq!(host.password_checks.load(Ordering::SeqCst), 0);

    host.master_password.store(true, Ordering::SeqCst);
    let reply = ask(2).await;
    assert_eq!(reply["error"], "fallback", "no check seen, nothing signs");
    assert_eq!(host.password_checks.load(Ordering::SeqCst), 1);

    host.password_ok.store(true, Ordering::SeqCst);
    let reply = ask(3).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(host.password_checks.load(Ordering::SeqCst), 2);
    assert_eq!(
        host.presences.load(Ordering::SeqCst),
        1,
        "the biometric is not asked once the password is the check"
    );
    assert_eq!(
        *probe.methods.lock().expect("methods"),
        [
            PasskeyVerification::Biometric,
            PasskeyVerification::MasterPassword,
            PasskeyVerification::MasterPassword,
        ]
    );
    drop(incoming_tx);
    task.await.expect("serve ends");
}
