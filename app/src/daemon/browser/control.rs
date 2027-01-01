//! Listener lifecycle and cancellation ownership for browser sessions.

use std::{
    future::Future,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use anyhow::{Context, bail};
use tokio::{
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
};
use vk_ipc::{
    SameExecutable,
    browser::{
        BrowserConnection, BrowserServeOptions, BrowserServerHandle, BrowserSource, serve_browser,
    },
    transport::Endpoint,
};

use super::pairing::PairingStore;
use crate::os::safari::SafariExtension;

const MAX_SESSIONS: usize = 4;

pub struct BrowserControl {
    _server: BrowserServerHandle,
    _safari: Option<BrowserServerHandle>,
    connections: mpsc::Receiver<BrowserConnection>,
    store: Arc<Mutex<PairingStore>>,
}

impl BrowserControl {
    /// Bind only after the runtime and store checks succeed. Dropping this value closes the
    /// listener and transport tasks; the owner must also cancel its session tasks.
    /// `allow_unverified` is the live "Allow unverified browsers" setting (BROWSERS.md D11).
    pub async fn start(
        socket: Endpoint,
        store_path: PathBuf,
        allow_unverified: Arc<AtomicBool>,
        safari: Option<SafariExtension>,
    ) -> anyhow::Result<Self> {
        if let Some(reason) = crate::browser_status::start_blocker() {
            bail!("browser integration refused: {reason}");
        }
        let store = PairingStore::load(&store_path).context("load browser pairings")?;
        let verifier = SameExecutable::current().context("identify browser host executable")?;
        let (sender, connections) = mpsc::channel(4);
        let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
        let server = serve_browser(
            socket,
            BrowserServeOptions {
                source: BrowserSource::NativeHost,
                verifier: Arc::new(verifier),
                require_verified_parent: !dev_browser_enabled(),
                allow_unverified,
                slots: Arc::clone(&slots),
            },
            sender.clone(),
        )
        .await
        .context("start browser listener")?;
        let safari = match safari {
            Some(extension) => serve_safari(extension, slots, sender)
                .await
                .inspect_err(|error| tracing::warn!(?error, "Safari extension not served"))
                .ok(),
            None => None,
        };
        Ok(Self {
            _server: server,
            _safari: safari,
            connections,
            store: Arc::new(Mutex::new(store)),
        })
    }

    #[must_use]
    pub fn store(&self) -> Arc<Mutex<PairingStore>> {
        Arc::clone(&self.store)
    }

    /// Own all session tasks so cancelling this future closes the listener and aborts every session.
    pub async fn run<F, Fut>(mut self, handler: F)
    where
        F: Fn(BrowserConnection, Arc<Mutex<PairingStore>>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                connection = self.connections.recv() => {
                    let Some(connection) = connection else {
                        break;
                    };
                    // The listener frees its slot when the socket closes, which can be before
                    // this loop has reaped the session; a reconnect must not count it.
                    while let Some(result) = sessions.try_join_next() {
                        report_session_end(result);
                    }
                    if sessions.len() < MAX_SESSIONS {
                        sessions.spawn(handler(connection, Arc::clone(&self.store)));
                    } else {
                        tracing::warn!("browser session capacity reached");
                    }
                }
                Some(result) = sessions.join_next() => report_session_end(result),
            }
        }
    }
}

/// The extension's code is pinned when the listener starts, like the daemon's own: an app updated
/// on disk serves its new extension only after the daemon restarts.
async fn serve_safari(
    extension: SafariExtension,
    slots: Arc<Semaphore>,
    connections: mpsc::Sender<BrowserConnection>,
) -> anyhow::Result<BrowserServerHandle> {
    let verifier =
        SameExecutable::new(&extension.executable).context("identify the Safari extension")?;
    let server = serve_browser(
        extension.socket,
        BrowserServeOptions {
            source: BrowserSource::SafariExtension,
            verifier: Arc::new(verifier),
            require_verified_parent: true,
            allow_unverified: Arc::new(AtomicBool::new(false)),
            slots,
        },
        connections,
    )
    .await
    .context("start the Safari listener")?;
    tracing::info!("Safari extension listener started");
    Ok(server)
}

fn report_session_end(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result
        && error.is_panic()
    {
        tracing::error!(%error, "browser session panicked");
    }
}

#[cfg(all(test, feature = "vw-it"))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_control_aborts_accepted_sessions() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dir = tempfile::tempdir().expect("temporary directory");
        let socket = dir.path().join("browser.sock");
        let control = BrowserControl::start(
            Endpoint::path(socket.clone()),
            dir.path().join("browsers.json"),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .await
        .expect("start");
        let dropped = Arc::new(AtomicBool::new(false));
        let (started_tx, mut started_rx) = mpsc::channel(1);
        let signal = Arc::clone(&dropped);
        let task = tokio::spawn(control.run(move |_connection, _store| {
            let guard = OnDrop(Arc::clone(&signal));
            let started = started_tx.clone();
            async move {
                let _guard = guard;
                started.send(()).await.expect("started");
                std::future::pending::<()>().await;
            }
        }));
        let mut peer = tokio::net::UnixStream::connect(&socket)
            .await
            .expect("connect");
        let hello = br#"{"protocol":1,"caller":{"kind":"firefox","extension_id":"test"},"parent":{"pid":1,"executable":"test","browser":"firefox"}}"#;
        peer.write_all(
            &u32::try_from(hello.len())
                .expect("short hello")
                .to_le_bytes(),
        )
        .await
        .expect("header");
        peer.write_all(hello).await.expect("hello");
        let length = peer.read_u32_le().await.expect("welcome header");
        let mut welcome = vec![0; length as usize];
        peer.read_exact(&mut welcome).await.expect("welcome");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&welcome).expect("json")["ok"],
            true
        );
        started_rx.recv().await.expect("session started");
        task.abort();
        let _ = task.await;
        // JoinSet aborts children when dropped; await their cancellation on the runtime.
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session stopped");
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn listener_starts_and_stops_and_corrupt_store_fails_closed() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let socket = dir.path().join("browser.sock");
        let store = dir.path().join("browsers.json");
        let allow_unverified = Arc::new(AtomicBool::new(false));
        let control = BrowserControl::start(
            Endpoint::path(socket.clone()),
            store.clone(),
            Arc::clone(&allow_unverified),
            None,
        )
        .await
        .expect("start");
        assert!(socket.exists());
        drop(control);
        assert!(!socket.exists());
        std::fs::write(&store, b"not json").expect("corrupt store");
        assert!(
            BrowserControl::start(
                Endpoint::path(socket.clone()),
                store,
                allow_unverified,
                None
            )
            .await
            .is_err()
        );
        assert!(!socket.exists());
    }
}

pub(super) fn dev_browser_enabled() -> bool {
    cfg!(debug_assertions)
        && std::env::var_os("VAULTKEEPER_DEV_BROWSER").as_deref() == Some(std::ffi::OsStr::new("1"))
}
