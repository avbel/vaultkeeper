use std::{
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    task::{JoinHandle, JoinSet},
};
use zeroize::Zeroizing;

use super::{
    BROWSER_MAX_FRAME,
    protocol::{Caller, HostHello, KnownBrowser, PROTOCOL_VERSION, ParentInfo, Refusal},
};
#[cfg(unix)]
use crate::peer;
use crate::{
    IpcError, PeerCredentials, PeerVerifier,
    frame::read_frame_with_limit,
    server,
    transport::{Endpoint, Listener as TransportListener, Stream},
};

pub struct BrowserConnection {
    pub id: u64,
    pub hello: HostHello,
    pub incoming: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    pub outgoing: mpsc::Sender<Zeroizing<Vec<u8>>>,
}

/// Who connects to a browser socket, which decides whose word counts for the browser's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserSource {
    /// Our native messaging host, which names the browser it verified.
    NativeHost,
    /// The Safari app extension: `verifier` pins its code, so the socket itself names Safari and
    /// whatever the extension says about its parent is ignored.
    SafariExtension,
}

impl BrowserSource {
    /// The hello as the daemon may believe it; `None` for a caller that has no place here.
    fn vouch(self, hello: HostHello, peer: &PeerCredentials) -> Option<HostHello> {
        let safari = matches!(hello.caller, Caller::Safari);
        match self {
            Self::NativeHost => (!safari).then_some(hello),
            Self::SafariExtension => safari.then(|| HostHello {
                parent: ParentInfo {
                    pid: peer.pid,
                    executable: peer.executable.display().to_string(),
                    browser: Some(KnownBrowser::Safari),
                },
                ..hello
            }),
        }
    }
}

/// Sessions and unfinished handshakes of one listener together.
const MAX_TASKS: usize = 20;

pub struct BrowserServeOptions {
    pub source: BrowserSource,
    pub verifier: Arc<dyn PeerVerifier>,
    pub require_verified_parent: bool,
    /// Read for every handshake, so the setting applies without restarting the listener: while
    /// set, a caller whose parent could not be verified is admitted anyway.
    pub allow_unverified: Arc<AtomicBool>,
    /// One permit per session. Listeners given the same semaphore share its limit, and a caller
    /// past it is refused as `busy`.
    pub slots: Arc<Semaphore>,
}

#[must_use = "dropping the handle stops the browser server"]
pub struct BrowserServerHandle {
    endpoint: Endpoint,
    #[cfg(unix)]
    socket_file: Option<(u64, u64)>,
    task: JoinHandle<()>,
}

/// Device and inode, which a file put in the socket's place does not share.
#[cfg(unix)]
fn socket_file(endpoint: &Endpoint) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::symlink_metadata(endpoint.as_path()?).ok()?;
    Some((file.dev(), file.ino()))
}

impl Drop for BrowserServerHandle {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(path) = self.endpoint.as_path()
            && let Err(error) = server::remove_socket_file(path)
        {
            tracing::warn!(%error, path = %path.display(), "cannot remove browser socket");
        }
    }
}

impl BrowserServerHandle {
    /// Whether the socket's path still leads to this listener. Another program of the same user
    /// can put its own socket there; this listener then hears nothing.
    #[must_use]
    pub fn owns_socket(&self) -> bool {
        #[cfg(unix)]
        {
            self.socket_file.is_some() && socket_file(&self.endpoint) == self.socket_file
        }
        // A pipe name stays with the process that created it.
        #[cfg(not(unix))]
        {
            true
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.endpoint
            .as_path()
            .expect("a Unix browser server always binds a socket path")
    }

    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

/// Binds a private browser socket and starts its accept loop.
///
/// Cancel-safe: all setup happens before the returned future first yields.
pub async fn serve_browser(
    endpoint: impl Into<Endpoint>,
    options: BrowserServeOptions,
    connections: mpsc::Sender<BrowserConnection>,
) -> Result<BrowserServerHandle, IpcError> {
    let endpoint = endpoint.into();
    server::prepare_endpoint(&endpoint)?;
    let listener = server::bind_endpoint(&endpoint)?;
    #[cfg(unix)]
    let socket_file = socket_file(&endpoint);
    let task = tokio::spawn(accept_loop(listener, options, connections));
    Ok(BrowserServerHandle {
        endpoint,
        #[cfg(unix)]
        socket_file,
        task,
    })
}

// Cancel-safe: dropping the loop aborts its owned connection tasks.
async fn accept_loop(
    listener: TransportListener,
    options: BrowserServeOptions,
    connections: mpsc::Sender<BrowserConnection>,
) {
    let options = Arc::new(options);
    let ids = Arc::new(AtomicU64::new(1));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = connections.closed() => break,
            Some(result) = tasks.join_next() => {
                if let Err(error) = result && error.is_panic() {
                    tracing::error!(%error, "browser connection task panicked");
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    // Bound pending handshakes as well as established sessions.
                    if tasks.len() >= MAX_TASKS { continue; }
                    tasks.spawn(handle(stream, peer, Arc::clone(&options), Arc::clone(&ids), connections.clone()));
                }
                Err(error) => {
                    tracing::warn!(%error, "browser accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

fn admitted_parent(hello: &HostHello, options: &BrowserServeOptions) -> bool {
    let verified = hello.parent.browser.is_some_and(KnownBrowser::is_verified);
    verified || options.allow_unverified.load(Ordering::SeqCst)
}

fn trusted(peer: &PeerCredentials, options: &BrowserServeOptions) -> bool {
    #[cfg(unix)]
    if peer.uid != peer::own_uid() {
        return false;
    }
    options.verifier.verify(peer)
}

// Not cancel-safe mid-frame; cancellation always drops the socket.
async fn handle(
    mut stream: Stream,
    peer: PeerCredentials,
    options: Arc<BrowserServeOptions>,
    ids: Arc<AtomicU64>,
    connections: mpsc::Sender<BrowserConnection>,
) {
    if !trusted(&peer, &options) {
        return;
    }
    let Ok(Ok(Some(body))) = tokio::time::timeout(
        Duration::from_secs(5),
        read_frame_with_limit(&mut stream, BROWSER_MAX_FRAME),
    )
    .await
    else {
        return;
    };
    let Ok(hello) = serde_json::from_slice::<HostHello>(&body) else {
        return;
    };
    let Some(hello) = options.source.vouch(hello, &peer) else {
        tracing::warn!(source = ?options.source, pid = peer.pid, "browser caller on the wrong socket");
        return;
    };
    let refusal = if hello.protocol != PROTOCOL_VERSION {
        Some(Refusal::Version)
    } else if options.require_verified_parent && !admitted_parent(&hello, &options) {
        Some(Refusal::UnverifiedParent)
    } else {
        None
    };
    if let Some(reason) = refusal {
        let _ = write_json(
            &mut stream,
            &serde_json::json!({"ok": false, "reason": reason}),
        )
        .await;
        return;
    }
    let Ok(_permit) = Arc::clone(&options.slots).try_acquire_owned() else {
        let _ = write_json(
            &mut stream,
            &serde_json::json!({"ok": false, "reason": "busy"}),
        )
        .await;
        return;
    };
    if write_json(&mut stream, &serde_json::json!({"ok": true}))
        .await
        .is_err()
    {
        return;
    }
    let (incoming_tx, incoming) = mpsc::channel(16);
    let (outgoing, mut outgoing_rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(16);
    let connection = BrowserConnection {
        id: ids.fetch_add(1, Ordering::Relaxed),
        hello,
        incoming,
        outgoing,
    };
    if connections.send(connection).await.is_err() {
        return;
    }
    let (mut read, mut write) = stream.into_split();
    let reader = async {
        while let Ok(Some(body)) = read_frame_with_limit(&mut read, BROWSER_MAX_FRAME).await {
            if incoming_tx.send(body).await.is_err() {
                break;
            }
        }
    };
    let writer = async {
        while let Some(body) = outgoing_rx.recv().await {
            if write_body(&mut write, &body).await.is_err() {
                break;
            }
        }
    };
    tokio::select! { () = reader => {}, () = writer => {} }
}

// Not cancel-safe: a partially written frame requires closing the socket.
async fn write_body<W: AsyncWrite + Unpin>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > BROWSER_MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "browser frame too large",
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "browser frame too large"))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(body).await
}

// Not cancel-safe: a partially written frame requires closing the socket.
async fn write_json<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &serde_json::Value,
) -> io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(value)?);
    write_body(writer, &body).await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::browser::protocol::Caller;

    fn real_peer() -> PeerCredentials {
        let (ours, _theirs) = tokio::net::UnixStream::pair().expect("pair");
        crate::transport::unix::credentials(&ours).expect("credentials")
    }

    fn options(verdict: bool) -> BrowserServeOptions {
        BrowserServeOptions {
            source: BrowserSource::NativeHost,
            verifier: Arc::new(move |_: &PeerCredentials| verdict),
            require_verified_parent: false,
            allow_unverified: Arc::new(AtomicBool::new(false)),
            slots: Arc::new(Semaphore::new(1)),
        }
    }

    fn hello(caller: Caller, browser: Option<crate::browser::protocol::KnownBrowser>) -> HostHello {
        HostHello {
            protocol: PROTOCOL_VERSION,
            caller,
            parent: crate::browser::protocol::ParentInfo {
                pid: 1,
                executable: "browser".to_owned(),
                browser,
            },
        }
    }

    #[test]
    fn an_unverified_parent_is_admitted_only_while_allowed() {
        use crate::browser::protocol::KnownBrowser;
        let chromium = || Caller::Chromium {
            origin: "chrome-extension://x/".to_owned(),
        };
        let firefox = || Caller::Firefox {
            extension_id: "x@y".to_owned(),
        };
        let options = options(true);
        assert!(admitted_parent(
            &hello(chromium(), Some(KnownBrowser::Brave)),
            &options
        ));
        assert!(admitted_parent(
            &hello(firefox(), Some(KnownBrowser::Firefox)),
            &options
        ));
        assert!(!admitted_parent(&hello(chromium(), None), &options));
        assert!(!admitted_parent(&hello(firefox(), None), &options));
        // The host never claims the unverified identity; if it did, it would count as none.
        assert!(!admitted_parent(
            &hello(chromium(), Some(KnownBrowser::UnverifiedChromium)),
            &options
        ));

        options.allow_unverified.store(true, Ordering::SeqCst);
        assert!(admitted_parent(&hello(chromium(), None), &options));
        assert!(admitted_parent(
            &hello(chromium(), Some(KnownBrowser::UnverifiedChromium)),
            &options
        ));
        assert!(admitted_parent(&hello(firefox(), None), &options));
    }

    #[tokio::test]
    async fn each_socket_takes_only_its_own_callers_and_the_safari_one_names_safari_itself() {
        let peer = real_peer();
        let firefox = || Caller::Firefox {
            extension_id: "x@y".to_owned(),
        };
        let claims_safari = hello(Caller::Safari, Some(KnownBrowser::Safari));
        assert!(
            BrowserSource::NativeHost
                .vouch(claims_safari, &peer)
                .is_none()
        );
        assert!(
            BrowserSource::SafariExtension
                .vouch(hello(firefox(), Some(KnownBrowser::Firefox)), &peer)
                .is_none()
        );
        let vouched = BrowserSource::SafariExtension
            .vouch(hello(Caller::Safari, Some(KnownBrowser::Chrome)), &peer)
            .expect("the extension");
        assert_eq!(vouched.parent.browser, Some(KnownBrowser::Safari));
        assert_eq!(vouched.parent.pid, peer.pid);
        let kept = BrowserSource::NativeHost
            .vouch(hello(firefox(), None), &peer)
            .expect("a host");
        assert_eq!(kept.parent.browser, None);
    }

    #[tokio::test]
    async fn only_a_same_user_peer_the_verifier_accepts_is_trusted() {
        let own = real_peer();
        assert_eq!(own.uid, peer::own_uid());
        assert!(trusted(&own, &options(true)));
        assert!(!trusted(&own, &options(false)));
        let stranger = PeerCredentials {
            uid: own.uid.wrapping_add(1),
            ..own
        };
        assert!(!trusted(&stranger, &options(true)));
    }

    #[tokio::test]
    async fn a_frame_may_be_exactly_the_limit_but_not_one_byte_more() {
        let mut written = Vec::new();
        write_body(&mut written, &vec![7; BROWSER_MAX_FRAME])
            .await
            .expect("a frame at the limit");
        assert_eq!(written.len(), 4 + BROWSER_MAX_FRAME);
        assert_eq!(
            written[..4],
            u32::try_from(BROWSER_MAX_FRAME)
                .expect("fits")
                .to_le_bytes()
        );

        let mut refused = Vec::new();
        let error = write_body(&mut refused, &vec![7; BROWSER_MAX_FRAME + 1])
            .await
            .expect_err("over the limit");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(refused, Vec::<u8>::new());
    }
}
