//! An HTTP forwarder in front of the shared Vaultwarden that changes what a client sees: it turns
//! on a client feature flag in `/api/config` (Vaultwarden filters flags to its own list), fails
//! a key rotation before or after Vaultwarden applied it, and fails syncs. WebSocket
//! notifications don't pass through it.

use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use serde_json::Value;
use url::Url;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::any};

const ROTATE_USER_KEYS: &str = "/api/accounts/key-management/rotate-user-keys";

/// How the next `rotate-user-keys` request fails.
#[derive(Clone, Copy)]
pub enum RotationFault {
    /// Answered with this status without reaching Vaultwarden.
    NotSent(u16),
    /// Applied by Vaultwarden, then answered 500, as a lost response would look.
    AppliedButFailed,
    /// As `AppliedButFailed`, and every sync after it fails too (see
    /// [`ServerProxy::refuse_syncs`]), as when the connection drops for a while.
    AppliedThenSyncsFail,
    /// Applied and answered as Vaultwarden did, then every sync fails.
    SucceededThenSyncsFail,
}

pub struct ServerProxy {
    server: MockServer,
    shared: Arc<Shared>,
}

struct Shared {
    target: Url,
    flag: &'static str,
    flag_on: AtomicBool,
    config_reads: AtomicUsize,
    rotation_fault: Mutex<Option<RotationFault>>,
    refuse_syncs: AtomicBool,
}

struct Forward(Arc<Shared>);

impl ServerProxy {
    pub async fn start(target: &Url, flag: &'static str) -> Self {
        let server = MockServer::start().await;
        let shared = Arc::new(Shared {
            target: target.clone(),
            flag,
            flag_on: AtomicBool::new(false),
            config_reads: AtomicUsize::new(0),
            rotation_fault: Mutex::new(None),
            refuse_syncs: AtomicBool::new(false),
        });
        Mock::given(any())
            .respond_with(Forward(Arc::clone(&shared)))
            .mount(&server)
            .await;
        Self { server, shared }
    }

    pub fn url(&self) -> Url {
        Url::parse(&self.server.uri()).unwrap()
    }

    pub fn set_flag(&self, on: bool) {
        self.shared.flag_on.store(on, Ordering::SeqCst);
    }

    /// How many times a client has read `/api/config` through the proxy.
    pub fn config_reads(&self) -> usize {
        self.shared.config_reads.load(Ordering::SeqCst)
    }

    pub fn fail_next_rotation(&self, fault: RotationFault) {
        *self
            .shared
            .rotation_fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(fault);
    }

    /// While on, `/api/sync` answers 500.
    pub fn refuse_syncs(&self, refuse: bool) {
        self.shared.refuse_syncs.store(refuse, Ordering::SeqCst);
    }
}

impl Respond for Forward {
    /// wiremock answers synchronously, so the forwarded request runs on its own thread and
    /// runtime.
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let shared = &self.0;
        let path = request.url.path();
        if path == "/api/sync" && shared.refuse_syncs.load(Ordering::SeqCst) {
            return ResponseTemplate::new(500);
        }
        let fault = if path == ROTATE_USER_KEYS {
            shared
                .rotation_fault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            None
        };
        if let Some(RotationFault::NotSent(status)) = fault {
            return ResponseTemplate::new(status);
        }
        let (status, content_type, bytes) = forward(&shared.target, request);
        if let Some(fault) = fault {
            assert!(status < 300, "the rotation was refused: {status}");
            if !matches!(fault, RotationFault::AppliedButFailed) {
                shared.refuse_syncs.store(true, Ordering::SeqCst);
            }
            if !matches!(fault, RotationFault::SucceededThenSyncsFail) {
                return ResponseTemplate::new(500);
            }
        }
        if path != "/api/config" {
            return ResponseTemplate::new(status).set_body_raw(bytes, &content_type);
        }
        shared.config_reads.fetch_add(1, Ordering::SeqCst);
        let mut config: Value = serde_json::from_slice(&bytes).unwrap();
        if shared.flag_on.load(Ordering::SeqCst) {
            config["featureStates"][shared.flag] = Value::Bool(true);
        }
        ResponseTemplate::new(status).set_body_json(config)
    }
}

fn forward(target: &Url, request: &Request) -> (u16, String, Vec<u8>) {
    let mut url = target.join(request.url.path()).unwrap();
    url.set_query(request.url.query());
    let mut headers = request.headers.clone();
    headers.remove(reqwest::header::HOST);
    let method = request.method.clone();
    let body = request.body.clone();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let response = reqwest::Client::new()
                    .request(method, url)
                    .headers(headers)
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("application/octet-stream")
                    .to_owned();
                (
                    status,
                    content_type,
                    response.bytes().await.unwrap().to_vec(),
                )
            })
    })
    .join()
    .unwrap()
}
