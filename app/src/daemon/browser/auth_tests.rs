use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use tokio::sync::{Mutex, mpsc};
use vk_ipc::{
    BrowserReply,
    browser::{
        BrowserConnection,
        protocol::{Caller, HostHello, KnownBrowser, ParentInfo, State, Theme},
    },
};
use zeroize::Zeroizing;

use super::{
    auth::{authenticate, connection_browser},
    pairing::PairingStore,
};

fn hello(caller: Caller, parent: Option<KnownBrowser>) -> HostHello {
    HostHello {
        protocol: 1,
        caller,
        parent: ParentInfo {
            pid: 1,
            executable: "test".into(),
            browser: parent,
        },
    }
}

#[test]
fn a_verified_parent_names_the_browser_only_for_its_kind_of_caller() {
    let chromium = || Caller::Chromium {
        origin: "chrome-extension://x/".into(),
    };
    let firefox = || Caller::Firefox {
        extension_id: "x@y".into(),
    };
    assert_eq!(
        connection_browser(&hello(chromium(), Some(KnownBrowser::Edge))),
        Some(KnownBrowser::Edge)
    );
    assert_eq!(
        connection_browser(&hello(chromium(), Some(KnownBrowser::Chrome))),
        Some(KnownBrowser::Chrome)
    );
    assert_eq!(
        connection_browser(&hello(firefox(), Some(KnownBrowser::Firefox))),
        Some(KnownBrowser::Firefox)
    );
    assert_eq!(
        connection_browser(&hello(firefox(), Some(KnownBrowser::Edge))),
        None
    );
    assert_eq!(
        connection_browser(&hello(chromium(), Some(KnownBrowser::Firefox))),
        None
    );
}

#[test]
fn a_chromium_caller_without_a_verified_parent_is_the_unverified_browser() {
    let chromium = || Caller::Chromium {
        origin: "chrome-extension://x/".into(),
    };
    assert_eq!(
        connection_browser(&hello(chromium(), None)),
        Some(KnownBrowser::UnverifiedChromium)
    );
    // The host never sends the unverified identity; if it did, it would count for nothing more.
    assert_eq!(
        connection_browser(&hello(chromium(), Some(KnownBrowser::UnverifiedChromium))),
        Some(KnownBrowser::UnverifiedChromium)
    );
    assert_eq!(
        connection_browser(&hello(chromium(), Some(KnownBrowser::Helium))),
        Some(KnownBrowser::Helium)
    );
}

#[test]
fn a_firefox_caller_without_a_verified_parent_is_the_unverified_firefox() {
    let firefox = || Caller::Firefox {
        extension_id: "x@y".into(),
    };
    assert_eq!(
        connection_browser(&hello(firefox(), None)),
        Some(KnownBrowser::UnverifiedFirefox)
    );
    for fork in [
        KnownBrowser::LibreWolf,
        KnownBrowser::Waterfox,
        KnownBrowser::Zen,
        KnownBrowser::Floorp,
        KnownBrowser::IceCat,
    ] {
        assert_eq!(
            connection_browser(&hello(firefox(), Some(fork))),
            Some(fork)
        );
    }
    let chromium = Caller::Chromium {
        origin: "chrome-extension://x/".into(),
    };
    assert_eq!(
        connection_browser(&hello(chromium, Some(KnownBrowser::Zen))),
        None
    );
}

/// Runs hello and prove for `key` from a Chromium caller whose parent is `parent`, answering a
/// pair prompt with approval; returns the replies and the browser names the prompts showed.
async fn chromium_handshake(
    store: &Arc<Mutex<PairingStore>>,
    key: &SigningKey,
    parent: Option<KnownBrowser>,
) -> (bool, Vec<serde_json::Value>, Vec<String>) {
    let origin = "chrome-extension://extension/";
    let (tx, incoming) = mpsc::channel(4);
    let (outgoing, mut rx) = mpsc::channel(4);
    let connection = BrowserConnection {
        id: 1,
        hello: hello(
            Caller::Chromium {
                origin: origin.into(),
            },
            parent,
        ),
        incoming,
        outgoing,
    };
    let prompts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&prompts);
    let task = tokio::spawn(authenticate(
        connection,
        Arc::clone(store),
        move |prompt| async move {
            if let vk_ipc::BrowserPrompt::Pair { browser, .. } = prompt {
                seen.lock().expect("prompts").push(browser);
            }
            BrowserReply::PairApproved
        },
        || (State::Unlocked, Theme::Dark),
    ));
    let mut replies = Vec::new();
    let hello = serde_json::json!({"type":"hello","id":1,"protocol":2,"extension_version":"1","public_key":STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes())});
    tx.send(Zeroizing::new(serde_json::to_vec(&hello).expect("hello")))
        .await
        .expect("send");
    let reply: serde_json::Value =
        serde_json::from_slice(&rx.recv().await.expect("challenge")).expect("json");
    replies.push(reply.clone());
    if let Some(challenge) = reply["result"]["challenge"].as_str() {
        let mut message = b"vaultkeeper-browser-v1\0".to_vec();
        message.extend_from_slice(&STANDARD.decode(challenge).expect("base64"));
        message.extend_from_slice(origin.as_bytes());
        let signature: Signature = key.sign(&message);
        let proof = serde_json::json!({"type":"prove","id":2,"signature":STANDARD.encode(signature.to_bytes())});
        tx.send(Zeroizing::new(serde_json::to_vec(&proof).expect("proof")))
            .await
            .expect("send");
        replies.push(serde_json::from_slice(&rx.recv().await.expect("proof reply")).expect("json"));
    }
    let authenticated = task.await.expect("task").is_some();
    let prompts = prompts.lock().expect("prompts").clone();
    (authenticated, replies, prompts)
}

#[tokio::test]
async fn a_key_paired_in_chrome_gets_no_session_and_no_prompt_from_an_unverified_parent() {
    let dir = tempfile::tempdir().expect("directory");
    let store = Arc::new(Mutex::new(
        PairingStore::load(&dir.path().join("browsers.json")).expect("store"),
    ));
    let key = SigningKey::from_bytes((&[11_u8; 32]).into()).expect("key");

    let (paired, _, prompts) = chromium_handshake(&store, &key, Some(KnownBrowser::Chrome)).await;
    assert!(paired);
    assert_eq!(prompts, ["Google Chrome"]);

    let (paired, replies, prompts) = chromium_handshake(&store, &key, None).await;
    assert!(!paired);
    assert_eq!(replies.len(), 1, "refused at hello, before any challenge");
    assert_eq!(replies[0]["error"], "denied");
    assert_eq!(
        prompts,
        Vec::<String>::new(),
        "no pair prompt for a refused key"
    );
    let stored = store.lock().await.paired.clone();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].browser, KnownBrowser::Chrome);

    let (paired, _, prompts) = chromium_handshake(&store, &key, Some(KnownBrowser::Vivaldi)).await;
    assert!(paired, "another verified browser may use it");
    assert_eq!(prompts, Vec::<String>::new());
}

#[tokio::test]
async fn an_unverified_browser_pairs_under_its_own_name_and_identity() {
    let dir = tempfile::tempdir().expect("directory");
    let store = Arc::new(Mutex::new(
        PairingStore::load(&dir.path().join("browsers.json")).expect("store"),
    ));
    let key = SigningKey::from_bytes((&[12_u8; 32]).into()).expect("key");
    let (paired, _, prompts) = chromium_handshake(&store, &key, None).await;
    assert!(paired);
    assert_eq!(prompts, ["an unverified browser"]);
    assert_eq!(
        store.lock().await.paired[0].browser,
        KnownBrowser::UnverifiedChromium
    );
    let (paired, _, prompts) = chromium_handshake(&store, &key, None).await;
    assert!(paired);
    assert_eq!(prompts, Vec::<String>::new(), "known from then on");
}

#[tokio::test]
async fn disconnect_withdraws_pairing_prompt() {
    let dir = tempfile::tempdir().expect("directory");
    let store = Arc::new(Mutex::new(
        PairingStore::load(&dir.path().join("browsers.json")).expect("store"),
    ));
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
    let (tx, incoming) = mpsc::channel(4);
    let (outgoing, mut rx) = mpsc::channel(4);
    let connection = BrowserConnection {
        id: 1,
        hello: HostHello {
            protocol: 1,
            caller: Caller::Firefox {
                extension_id: "extension".into(),
            },
            parent: ParentInfo {
                pid: 1,
                executable: "test".into(),
                browser: Some(KnownBrowser::Firefox),
            },
        },
        incoming,
        outgoing,
    };
    let (prompted, ready) = tokio::sync::oneshot::channel();
    let (approve, answer) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(authenticate(
        connection,
        Arc::clone(&store),
        move |_| async move {
            let _ = prompted.send(());
            answer.await.unwrap_or(BrowserReply::Dismissed)
        },
        || (State::Locked, Theme::Dark),
    ));
    let hello = serde_json::json!({"type":"hello","id":1,"protocol":2,"extension_version":"1","public_key":STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes())});
    tx.send(Zeroizing::new(serde_json::to_vec(&hello).expect("hello")))
        .await
        .expect("send");
    let reply: serde_json::Value =
        serde_json::from_slice(&rx.recv().await.expect("challenge")).expect("json");
    let challenge = STANDARD
        .decode(reply["result"]["challenge"].as_str().expect("challenge"))
        .expect("base64");
    let mut message = b"vaultkeeper-browser-v1\0".to_vec();
    message.extend_from_slice(&challenge);
    message.extend_from_slice(b"extension");
    let signature: Signature = key.sign(&message);
    let proof = serde_json::json!({"type":"prove","id":2,"signature":STANDARD.encode(signature.to_bytes())});
    tx.send(Zeroizing::new(serde_json::to_vec(&proof).expect("proof")))
        .await
        .expect("send");
    ready.await.expect("prompt started");
    drop(rx);
    assert!(task.await.expect("task").is_none());
    assert!(approve.send(BrowserReply::PairApproved).is_err());
    assert!(store.lock().await.paired.is_empty());
}

#[tokio::test]
async fn invalid_signature_never_prompts_or_persists() {
    let dir = tempfile::tempdir().expect("directory");
    let store = Arc::new(Mutex::new(
        PairingStore::load(&dir.path().join("browsers.json")).expect("store"),
    ));
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
    let (tx, incoming) = mpsc::channel(4);
    let (outgoing, mut rx) = mpsc::channel(4);
    let connection = BrowserConnection {
        id: 1,
        hello: HostHello {
            protocol: 1,
            caller: Caller::Firefox {
                extension_id: "extension".into(),
            },
            parent: ParentInfo {
                pid: 1,
                executable: "test".into(),
                browser: Some(KnownBrowser::Firefox),
            },
        },
        incoming,
        outgoing,
    };
    let task = tokio::spawn(authenticate(
        connection,
        Arc::clone(&store),
        |_| async { panic!("invalid signature prompted") },
        || (State::Locked, Theme::Dark),
    ));
    let hello = serde_json::json!({"type":"hello","id":1,"protocol":2,"extension_version":"1","public_key":STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes())});
    tx.send(Zeroizing::new(serde_json::to_vec(&hello).expect("hello")))
        .await
        .expect("send");
    rx.recv().await.expect("challenge");
    let proof = serde_json::json!({"type":"prove","id":2,"signature":"invalid"});
    tx.send(Zeroizing::new(serde_json::to_vec(&proof).expect("proof")))
        .await
        .expect("send");
    let reply: serde_json::Value =
        serde_json::from_slice(&rx.recv().await.expect("response")).expect("json");
    assert_eq!(reply["error"], "denied");
    assert!(task.await.expect("task").is_none());
    assert!(store.lock().await.paired.is_empty());
    assert!(!dir.path().join("browsers.json").exists());
}

#[tokio::test]
async fn authenticates_new_then_known_key() {
    let dir = tempfile::tempdir().expect("directory");
    let store = Arc::new(Mutex::new(
        PairingStore::load(&dir.path().join("browsers.json")).expect("store"),
    ));
    let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
    let public_key = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
    let prompted = Arc::new(AtomicUsize::new(0));
    for known in [false, true] {
        let (tx, incoming) = mpsc::channel(4);
        let (outgoing, mut rx) = mpsc::channel(4);
        let connection = BrowserConnection {
            id: 1,
            hello: HostHello {
                protocol: 1,
                caller: Caller::Firefox {
                    extension_id: "extension".into(),
                },
                parent: ParentInfo {
                    pid: 1,
                    executable: "test".into(),
                    browser: Some(KnownBrowser::Firefox),
                },
            },
            incoming,
            outgoing,
        };
        let count = Arc::clone(&prompted);
        let task = tokio::spawn(authenticate(
            connection,
            Arc::clone(&store),
            move |_| async move {
                count.fetch_add(1, Ordering::SeqCst);
                BrowserReply::PairApproved
            },
            || (State::Unlocked, Theme::Dark),
        ));
        let hello = serde_json::json!({"type":"hello","id":1,"protocol":2,"extension_version":"1","public_key":public_key});
        tx.send(Zeroizing::new(serde_json::to_vec(&hello).expect("hello")))
            .await
            .expect("send");
        let reply: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.expect("challenge")).expect("json");
        assert_eq!(reply["result"]["known"], known);
        let challenge = STANDARD
            .decode(reply["result"]["challenge"].as_str().expect("challenge"))
            .expect("base64");
        let mut message = b"vaultkeeper-browser-v1\0".to_vec();
        message.extend_from_slice(&challenge);
        message.extend_from_slice(b"extension");
        let signature: Signature = key.sign(&message);
        let proof = serde_json::json!({"type":"prove","id":2,"signature":STANDARD.encode(signature.to_bytes())});
        tx.send(Zeroizing::new(serde_json::to_vec(&proof).expect("proof")))
            .await
            .expect("send");
        let reply: serde_json::Value =
            serde_json::from_slice(&rx.recv().await.expect("proof reply")).expect("json");
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["state"], "unlocked");
        assert!(task.await.expect("task").is_some());
    }
    assert_eq!(prompted.load(Ordering::SeqCst), 1);
    assert_eq!(
        PairingStore::load(&dir.path().join("browsers.json"))
            .expect("reload")
            .paired
            .len(),
        1
    );
}
