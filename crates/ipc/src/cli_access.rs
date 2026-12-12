//! The terminal commands talk to the tray through a separate TLS endpoint. It reads opted-in
//! logins, reports the session state, locks, syncs and creates Sends; nothing else in the vault
//! can change through it.

use std::{future::Future, io, path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::AsyncWriteExt,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vk_vault::model::{CliFieldRef, CliLoginField, CliLoginKey, CliValue};
use zeroize::Zeroizing;

#[cfg(not(target_os = "linux"))]
use crate::PeerVerifier;
#[cfg(unix)]
use crate::peer;
use crate::{
    IpcError, PeerCredentials, SameExecutable, frame,
    peer::Verdict,
    server,
    transport::{self, Endpoint, Listener as TransportListener, Stream},
};

const SERVER_NAME: &str = "vaultkeeper-cli.local";
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 16;
const MAX_CERTIFICATE: usize = 4096;
/// The longest text `vaultkeeper send` takes, in bytes; the request around it fits
/// [`MAX_REQUEST`].
pub const MAX_SEND_TEXT: usize = 32 * 1024;
/// The most fields one `GetValues` request may name; at the longest key and field IDs the request
/// still fits [`MAX_REQUEST`].
pub const MAX_VALUES: usize = 100;
/// Room for a text Send of [`MAX_SEND_TEXT`] and its options.
const MAX_REQUEST: usize = 64 * 1024;
/// Creating a Send or syncing waits on the server; the CLI waits [`DEADLINE`] longer, so it never
/// gives up on work the daemon still finishes.
const SERVER_DEADLINE: Duration = Duration::from_mins(1);
/// Sent in place of the certificate to a peer that is the freshly installed binary talking to a
/// daemon that still runs the replaced one. It is not DER, so an older CLI fails on it exactly as
/// on any other bad certificate and reports the endpoint unavailable.
const OUTDATED_DAEMON: &[u8] = b"vaultkeeper:daemon-outdated";

#[derive(Serialize, Deserialize)]
pub enum Request {
    ListKeys,
    GetFields {
        key: String,
    },
    GetValue {
        key: String,
        field: String,
        allow_private: bool,
    },
    /// Several fields on one connection, for `vaultkeeper run`. On Linux the CLI turns
    /// non-dumpable after its first exchange, and the daemon can no longer verify it by its
    /// `/proc/<pid>/exe` for a second one.
    GetValues {
        fields: Vec<CliFieldRef>,
        allow_private: bool,
    },
    /// Open the New Send form filled with `send`, or with `immediately` create the Send, copy its
    /// link and answer with it.
    Send {
        send: NewSend,
        immediately: bool,
    },
    /// The session state; never asks for an unlock.
    Status,
    /// Lock the active account, as the tray's Lock does.
    Lock,
    /// Sync the active account with the server and answer how it ended.
    Sync,
}

impl Request {
    /// How long the daemon may take to answer.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        match self {
            Self::Send {
                immediately: true, ..
            }
            | Self::Sync => SERVER_DEADLINE,
            _ => DEADLINE,
        }
    }
}

/// A text Send from `vaultkeeper send`; the daemon checks it as the New Send form does.
#[derive(Default, Serialize, Deserialize)]
pub struct NewSend {
    pub name: String,
    pub text: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub hidden: bool,
    /// Seconds from when the daemon reads it until the server deletes the Send.
    pub lifetime: i64,
    pub password: Zeroizing<String>,
    /// As typed in the form's field; empty means no limit.
    pub max_views: String,
    pub hide_email: bool,
}

#[derive(Serialize, Deserialize)]
pub enum Response {
    Keys(Vec<CliLoginKey>),
    Fields(Vec<CliLoginField>),
    Value(Zeroizing<String>),
    /// One answer for each field of `GetValues`, in its order.
    Values(Vec<CliValue>),
    Locked,
    LoggedOut,
    Unavailable,
    NotFound,
    NoSuchField,
    PrivateField,
    /// The New Send form is open (or opens after the unlock).
    SendOpened,
    /// The new Send's share link; it carries the Send's key.
    SendLink(Zeroizing<String>),
    /// The Send was created but its link could not be read (the vault locked meanwhile), with
    /// the reason.
    SendLinkUnavailable(String),
    /// The daemon's deadline passed first; work it started (a Send being created) goes on.
    TimedOut,
    /// "Let the CLI create Sends" is off.
    SendsDisabled,
    Offline,
    /// The Send was refused (by the form's rules or the server), with the reason to print.
    SendFailed(String),
    /// "Enable CLI access" is off.
    Disabled,
    Status(CliStatus),
    /// The lock or sync finished.
    Done,
    /// The sync failed for a reason other than the server being unreachable.
    SyncFailed(String),
    /// The app answered but could not do it (a vault error), with the reason to print.
    Failed(String),
}

/// What `vaultkeeper status` reports about the running app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliStatus {
    pub state: CliSessionState,
    pub offline: bool,
    /// Unix seconds of the last full sync since the app started.
    pub last_sync: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliSessionState {
    Unlocked,
    Locked,
    LoggedOut,
}

/// What the daemon answers a request with; reads are ready at once.
pub type Pending = Pin<Box<dyn Future<Output = Response> + Send>>;

#[must_use = "dropping the handle stops the CLI socket"]
pub struct Listener {
    endpoint: Endpoint,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(path) = self.endpoint.as_path()
            && let Err(error) = server::remove_socket_file(path)
        {
            tracing::warn!(%error, "cannot remove the CLI socket");
        }
    }
}

/// Must run inside the daemon's Tokio runtime. `changes` invalidates pending vault responses.
pub fn serve(
    endpoint: impl Into<Endpoint>,
    changes: watch::Receiver<u64>,
    install_path: Option<PathBuf>,
    handle: impl Fn(Request) -> Pending + Send + Sync + 'static,
) -> Result<Listener, IpcError> {
    serve_with(endpoint, changes, install_path, Request::deadline, handle)
}

/// [`serve`] with how long a request may take to handle; tests shorten it.
fn serve_with(
    endpoint: impl Into<Endpoint>,
    changes: watch::Receiver<u64>,
    install_path: Option<PathBuf>,
    deadline: fn(&Request) -> Duration,
    handle: impl Fn(Request) -> Pending + Send + Sync + 'static,
) -> Result<Listener, IpcError> {
    let endpoint = endpoint.into();
    let admission = Admission {
        verifier: SameExecutable::current()?,
        install_path,
    };
    let identity = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .map_err(io::Error::other)?;
    let certificate = identity.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key.into())
    .map_err(io::Error::other)?;
    tls.send_tls13_tickets = 0;
    let terms = Arc::new(Terms {
        admission,
        acceptor: TlsAcceptor::from(Arc::new(tls)),
        certificate,
        deadline,
    });
    server::prepare_endpoint(&endpoint)?;
    let socket = server::bind_endpoint(&endpoint)?;
    let task = tokio::spawn(accept(socket, terms, changes, Arc::new(handle)));
    Ok(Listener { endpoint, task })
}

/// What every connection to one listener shares.
struct Terms {
    admission: Admission,
    acceptor: TlsAcceptor,
    certificate: CertificateDer<'static>,
    /// How long a request may take to handle, counted from the accept.
    deadline: fn(&Request) -> Duration,
}

async fn accept(
    socket: TransportListener,
    terms: Arc<Terms>,
    changes: watch::Receiver<u64>,
    handle: Arc<impl Fn(Request) -> Pending + Send + Sync + 'static>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(_) = connections.join_next() => {}
            accepted = socket.accept() => match accepted {
                Ok((stream, peer)) if connections.len() < MAX_CONNECTIONS => {
                    let terms = Arc::clone(&terms);
                    let changes = changes.clone();
                    let handle = Arc::clone(&handle);
                    connections.spawn(async move {
                        let _ = respond(stream, peer, &terms, changes, &*handle).await;
                    });
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(%error, "CLI socket accept failed");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

struct Admission {
    verifier: SameExecutable,
    install_path: Option<PathBuf>,
}

fn untrusted() -> IpcError {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted CLI socket peer").into()
}

// Not compiled on Linux, where the weekly mutants job runs, so every mutant would survive there.
#[cfg_attr(test, mutants::skip)]
#[cfg(not(target_os = "linux"))]
fn verify(peer: &PeerCredentials, verifier: &SameExecutable) -> Result<(), IpcError> {
    #[cfg(unix)]
    if peer.uid != peer::own_uid() {
        return Err(untrusted());
    }
    if !verifier.verify(peer) {
        return Err(untrusted());
    }
    Ok(())
}

async fn write_frame_bytes(stream: &mut Stream, body: &[u8]) -> Result<(), IpcError> {
    let size = u32::try_from(body.len()).map_err(io::Error::other)?;
    stream.write_u32_le(size).await?;
    stream.write_all(body).await?;
    Ok(())
}

/// Same-user peers only; the outdated-daemon outcome sends a fixed non-secret frame and closes.
async fn admit(
    stream: &mut Stream,
    peer: &PeerCredentials,
    admission: &Admission,
) -> Result<(), IpcError> {
    #[cfg(unix)]
    if peer.uid != peer::own_uid() {
        return Err(untrusted());
    }
    match admission
        .verifier
        .verdict(peer, admission.install_path.as_deref())
    {
        Verdict::Accepted => Ok(()),
        Verdict::DaemonOutdated => {
            write_frame_bytes(stream, OUTDATED_DAEMON).await?;
            stream.flush().await?;
            Err(untrusted())
        }
        Verdict::Rejected => Err(untrusted()),
    }
}

async fn respond(
    mut stream: Stream,
    peer: PeerCredentials,
    terms: &Terms,
    mut changes: watch::Receiver<u64>,
    handle: &impl Fn(Request) -> Pending,
) -> Result<(), IpcError> {
    let accepted = Instant::now();
    let receive = async {
        admit(&mut stream, &peer, &terms.admission).await?;
        // Only the public certificate crosses the kernel-authenticated socket before TLS.
        write_frame_bytes(&mut stream, &terms.certificate).await?;
        let mut tls = terms.acceptor.accept(stream).await?;
        let body = Zeroizing::new(
            frame::read_frame_with_limit(&mut tls, MAX_REQUEST)
                .await?
                .ok_or(IpcError::Disconnected)?,
        );
        let request: Request = frame::decode(&body)?;
        Ok::<_, IpcError>((tls, request))
    };
    let (mut tls, request) = timeout(DEADLINE, receive)
        .await
        .map_err(|_| IpcError::Timeout(DEADLINE))??;
    // Counted from the accept, not from here: verifying the peer's executable can take seconds,
    // and the CLI's own wait started when it connected.
    let deadline = (terms.deadline)(&request).saturating_sub(accepted.elapsed());
    changes.borrow_and_update();
    // Answered, not dropped: the CLI then knows the daemon is there and still at work.
    let response = timeout(deadline, handle(request))
        .await
        .unwrap_or(Response::TimedOut);
    let is_vault_data = matches!(
        response,
        Response::Keys(_) | Response::Fields(_) | Response::Value(_)
    );
    let encoded = frame::encode(&response)?;
    drop(response);
    let write = async {
        tls.write_all(&encoded).await?;
        tls.flush().await
    };
    tokio::select! {
        biased;
        _ = changes.changed(), if is_vault_data => {}
        result = timeout(DEADLINE, write) => result.map_err(|_| IpcError::Timeout(DEADLINE))??,
    }
    Ok(())
}

/// The daemon is non-dumpable on Linux, so its executable cannot be read there: the socket and
/// the peer's cgroup are checked instead (`daemon_check`).
#[cfg(target_os = "linux")]
async fn connect_verified(endpoint: &Endpoint) -> Result<Stream, IpcError> {
    if let Some(path) = endpoint.as_path() {
        crate::daemon_check::check_socket(path)?;
    }
    let stream = transport::connect(endpoint).await?;
    let binding = crate::daemon_check::check_peer(stream.as_unix())?;
    tracing::debug!(?binding, "CLI daemon check passed");
    Ok(stream)
}

// Not compiled on Linux, where the weekly mutants job runs, so every mutant would survive there.
#[cfg_attr(test, mutants::skip)]
#[cfg(not(target_os = "linux"))]
async fn connect_verified(endpoint: &Endpoint) -> Result<Stream, IpcError> {
    let stream = transport::connect(endpoint).await?;
    verify(&stream.peer_credentials()?, &SameExecutable::current()?)?;
    Ok(stream)
}

pub async fn call(endpoint: impl Into<Endpoint>, request: &Request) -> Result<Response, IpcError> {
    let endpoint = endpoint.into();
    let deadline = request.deadline() + DEADLINE;
    timeout(deadline, exchange(&endpoint, request))
        .await
        .map_err(|_| IpcError::Timeout(deadline))?
}

async fn exchange(endpoint: &Endpoint, request: &Request) -> Result<Response, IpcError> {
    let mut stream = connect_verified(endpoint).await?;
    let certificate = frame::read_frame_with_limit(&mut stream, MAX_CERTIFICATE)
        .await?
        .ok_or(IpcError::Disconnected)?;
    if certificate.as_slice() == OUTDATED_DAEMON {
        return Err(IpcError::DaemonOutdated);
    }
    // The daemon sends its certificate only after it verified us by our exe.
    #[cfg(target_os = "linux")]
    vk_linux::probes::drop_dumpable();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(certificate.as_slice()))
        .map_err(io::Error::other)?;
    let tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = ServerName::try_from(SERVER_NAME).map_err(io::Error::other)?;
    let mut tls = TlsConnector::from(Arc::new(tls))
        .connect(name, stream)
        .await?;
    tls.write_all(&frame::encode(request)?).await?;
    tls.flush().await?;
    let body = frame::read_frame(&mut tls)
        .await?
        .ok_or(IpcError::Disconnected)?;
    frame::decode(&body)
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use std::fs;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    use tokio::net::UnixStream;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        /// One directory per test: the tests run in parallel and each drop removes its own.
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            Self(PathBuf::from(format!(
                "/tmp/vk-cli-{}-{index}",
                std::process::id()
            )))
        }
    }

    impl Drop for TestDir {
        // Test scaffolding: a leaked directory under /tmp fails nothing.
        #[cfg_attr(test, mutants::skip)]
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_largest_get_values_request_fits_the_request_limit() {
        let longest = "k".repeat(256);
        let request = Request::GetValues {
            fields: vec![
                CliFieldRef {
                    key: longest.clone(),
                    field: longest,
                };
                MAX_VALUES
            ],
            allow_private: true,
        };
        let encoded = frame::encode(&request).expect("encode");
        assert!(encoded.len() <= MAX_REQUEST, "{} bytes", encoded.len());
    }

    #[tokio::test]
    async fn requires_tls_and_cancels_a_response_on_vault_change() {
        let dir = TestDir::new();
        let path = dir.0.join("cli.sock");
        let (publish, changes) = watch::channel(0);
        let calls = Arc::new(AtomicUsize::new(0));
        let handled = Arc::clone(&calls);
        let listener = serve(path.clone(), changes, None, move |request| {
            handled.fetch_add(1, Ordering::Relaxed);
            let response = match request {
                Request::ListKeys => Response::Keys(vec![CliLoginKey {
                    key: Arc::from("key"),
                    title: Arc::from("Test login"),
                }]),
                Request::GetFields { .. } => Response::Fields(Vec::new()),
                Request::GetValue { key, .. } => {
                    if key == "revoked" {
                        publish.send_replace(1);
                    }
                    Response::Value(Zeroizing::new("test-password".to_owned()))
                }
                Request::GetValues { .. } => Response::Values(Vec::new()),
                Request::Send { .. } => Response::SendOpened,
                Request::Status | Request::Lock | Request::Sync => Response::Done,
            };
            Box::pin(std::future::ready(response))
        })
        .expect("listen");

        let mut plaintext = UnixStream::connect(&path).await.expect("connect");
        assert!(
            frame::read_frame_with_limit(&mut plaintext, MAX_CERTIFICATE)
                .await
                .expect("certificate")
                .is_some()
        );
        plaintext
            .write_all(&frame::encode(&Request::ListKeys).expect("encode"))
            .await
            .expect("write");
        plaintext.shutdown().await.expect("close");
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let Response::Keys(keys) = call(&path, &Request::ListKeys).await.expect("TLS list") else {
            panic!("expected keys");
        };
        assert_eq!(&*keys[0].key, "key");
        assert_eq!(&*keys[0].title, "Test login");
        let request = |key: &str| Request::GetValue {
            key: key.to_owned(),
            field: "password".to_owned(),
            allow_private: true,
        };
        let Response::Value(value) = call(&path, &request("key")).await.expect("TLS value") else {
            panic!("expected credentials");
        };
        assert_eq!(value.as_str(), "test-password");
        assert!(call(&path, &request("revoked")).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        drop(listener);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_created_send_answers_with_its_link_even_though_the_vault_changed() {
        let dir = TestDir::new();
        let path = dir.0.join("cli.sock");
        let (publish, changes) = watch::channel(0);
        let publish = Arc::new(publish);
        let listener = serve(path.clone(), changes, None, move |request| {
            let publish = Arc::clone(&publish);
            Box::pin(async move {
                let Request::Send { send, immediately } = request else {
                    return Response::Unavailable;
                };
                if !immediately {
                    return Response::SendOpened;
                }
                // Saving the Send changes the vault, as the real daemon's does.
                publish.send_replace(1);
                tokio::task::yield_now().await;
                Response::SendLink(Zeroizing::new(format!(
                    "https://vault.example/#/send/{}",
                    send.text.len()
                )))
            })
        })
        .expect("listen");
        let large = "x".repeat(40_000);
        let request = |immediately| Request::Send {
            send: NewSend {
                name: "Wi-Fi".to_owned(),
                text: Zeroizing::new(large.clone()),
                lifetime: 3600,
                ..NewSend::default()
            },
            immediately,
        };
        let Response::SendLink(link) = call(&path, &request(true)).await.expect("send") else {
            panic!("expected the link");
        };
        assert_eq!(link.as_str(), "https://vault.example/#/send/40000");
        assert!(matches!(
            call(&path, &request(false)).await.expect("open form"),
            Response::SendOpened
        ));
        drop(listener);
    }

    #[tokio::test]
    async fn a_request_past_its_deadline_is_answered_so_the_cli_knows_the_daemon_is_at_work() {
        let dir = TestDir::new();
        let path = dir.0.join("cli.sock");
        let (_publish, changes) = watch::channel(0);
        // A short handling deadline leaves the CLI's whole wait as slack, however long the
        // peer check takes.
        let listener = serve_with(
            path.clone(),
            changes,
            None,
            |_| Duration::from_millis(100),
            |_| Box::pin(std::future::pending::<Response>()),
        )
        .expect("listen");
        assert!(matches!(
            call(&path, &Request::ListKeys).await.expect("an answer"),
            Response::TimedOut
        ));
        drop(listener);
    }

    #[tokio::test]
    async fn the_handling_budget_starts_at_the_accept_not_after_the_peer_check() {
        let dir = TestDir::new();
        let path = dir.0.join("cli.sock");
        let (_publish, changes) = watch::channel(0);
        // Taking 250 ms of the 300 ms budget stands in for a slow check of the peer, so a handler
        // needing 150 ms is out of time; counted from after the check it would have answered.
        let listener = serve_with(
            path.clone(),
            changes,
            None,
            |_| {
                std::thread::sleep(Duration::from_millis(250));
                Duration::from_millis(300)
            },
            |_| {
                Box::pin(async {
                    sleep(Duration::from_millis(150)).await;
                    Response::Unavailable
                })
            },
        )
        .expect("listen");
        assert!(matches!(
            call(&path, &Request::ListKeys).await.expect("an answer"),
            Response::TimedOut
        ));
        drop(listener);
    }

    #[test]
    fn only_creating_a_send_or_syncing_may_take_longer_than_a_read() {
        let send = |immediately| Request::Send {
            send: NewSend::default(),
            immediately,
        };
        assert_eq!(send(true).deadline(), SERVER_DEADLINE);
        assert_eq!(send(false).deadline(), DEADLINE);
        assert_eq!(Request::Sync.deadline(), SERVER_DEADLINE);
        assert_eq!(Request::Lock.deadline(), DEADLINE);
        assert_eq!(Request::Status.deadline(), DEADLINE);
        assert_eq!(Request::ListKeys.deadline(), DEADLINE);
        assert!(SERVER_DEADLINE > DEADLINE);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_outdated_daemon_refusal_carries_no_secret_and_other_peers_get_nothing() {
        let own_exe = std::env::current_exe().expect("exe");
        let admission = |install: &Path| Admission {
            verifier: SameExecutable::new(Path::new("/bin/sh")).expect("sh"),
            install_path: Some(install.to_path_buf()),
        };

        let (ours, mut theirs) = UnixStream::pair().expect("pair");
        let peer = transport::unix::credentials(&ours).expect("credentials");
        let mut stream = Stream::from(ours);
        let outcome = admit(&mut stream, &peer, &admission(&own_exe)).await;
        assert!(outcome.is_err());
        drop(stream);
        let frame = frame::read_frame_with_limit(&mut theirs, MAX_CERTIFICATE)
            .await
            .expect("frame")
            .expect("one frame");
        assert_eq!(frame.as_slice(), OUTDATED_DAEMON);
        assert!(
            frame::read_frame_with_limit(&mut theirs, MAX_CERTIFICATE)
                .await
                .expect("eof")
                .is_none(),
            "nothing follows the refusal"
        );

        let (ours, mut theirs) = UnixStream::pair().expect("pair");
        let peer = transport::unix::credentials(&ours).expect("credentials");
        let mut stream = Stream::from(ours);
        let other_install = Path::new("/bin/sh");
        assert!(
            admit(&mut stream, &peer, &admission(other_install))
                .await
                .is_err()
        );
        drop(stream);
        assert!(
            frame::read_frame_with_limit(&mut theirs, MAX_CERTIFICATE)
                .await
                .expect("eof")
                .is_none(),
            "a peer that is not the installed binary gets no frame"
        );
    }

    #[tokio::test]
    async fn a_client_turns_the_outdated_frame_into_its_own_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        fs::create_dir_all(&dir.0).expect("dir");
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).expect("mode");
        let path = dir.0.join("outdated.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let size = u32::try_from(OUTDATED_DAEMON.len()).expect("small");
            stream.write_u32_le(size).await.expect("size");
            stream.write_all(OUTDATED_DAEMON).await.expect("body");
            stream.flush().await.expect("flush");
        });
        let outcome = call(&path, &Request::ListKeys).await;
        server.await.expect("server");
        assert!(matches!(outcome, Err(IpcError::DaemonOutdated)));
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn only_a_same_user_peer_running_our_executable_is_verified() {
        let (ours, _theirs) = UnixStream::pair().expect("pair");
        let peer = transport::unix::credentials(&ours).expect("credentials");
        let current = SameExecutable::current().expect("verifier");
        assert!(verify(&peer, &current).is_ok());

        let stranger = PeerCredentials {
            uid: peer.uid.wrapping_add(1),
            ..peer.clone()
        };
        assert!(verify(&stranger, &current).is_err());

        let other = SameExecutable::new(std::path::Path::new("/bin/sh")).expect("sh");
        assert!(verify(&peer, &other).is_err());
    }
}
