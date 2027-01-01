//! The listener for the Safari extension, and the watch over its socket file: any program of this
//! user can replace that file, and the extension would then talk to that program.

use std::sync::{Arc, atomic::AtomicBool};

use anyhow::Context;
use tokio::sync::{Semaphore, mpsc};
use vk_ipc::{
    SameExecutable,
    browser::{
        BrowserConnection, BrowserServeOptions, BrowserServerHandle, BrowserSource, serve_browser,
    },
};

use crate::os::safari::SafariExtension;

/// Called when the socket was taken by another program; shows it to the user.
pub type OnTaken = Arc<dyn Fn() + Send + Sync>;

pub struct SafariListener {
    extension: SafariExtension,
    slots: Arc<Semaphore>,
    connections: mpsc::Sender<BrowserConnection>,
    on_taken: OnTaken,
    server: Option<BrowserServerHandle>,
    restored: bool,
}

impl SafariListener {
    /// A failure is reported, not returned: the other browsers work without Safari.
    pub async fn start(
        extension: SafariExtension,
        slots: Arc<Semaphore>,
        connections: mpsc::Sender<BrowserConnection>,
        on_taken: OnTaken,
    ) -> Self {
        let mut listener = Self {
            extension,
            slots,
            connections,
            on_taken,
            server: None,
            restored: false,
        };
        listener.serve_or_report().await;
        listener
    }

    /// Takes a replaced socket back once. A program that replaces it again would win any such
    /// race, and the extension refuses to talk to it anyway.
    pub async fn check_socket(&mut self) {
        let taken = self
            .server
            .as_ref()
            .is_some_and(|server| !server.owns_socket());
        if !taken || self.restored {
            return;
        }
        tracing::warn!("another program replaced the Safari extension's socket");
        (self.on_taken)();
        self.restored = true;
        // Dropped first: it removes the file at the path, which must not be the new one.
        drop(self.server.take());
        self.serve_or_report().await;
    }

    async fn serve_or_report(&mut self) {
        match self.serve().await {
            Ok(server) => {
                tracing::info!("Safari extension listener started");
                self.server = Some(server);
            }
            Err(error) => {
                tracing::warn!(?error, "Safari extension not served");
                (self.on_taken)();
            }
        }
    }

    /// The extension's code is pinned when the listener starts, like the daemon's own: an app
    /// updated on disk serves its new extension only after the daemon restarts.
    async fn serve(&self) -> anyhow::Result<BrowserServerHandle> {
        let verifier = SameExecutable::new(&self.extension.executable)
            .context("identify the Safari extension")?;
        serve_browser(
            self.extension.socket.clone(),
            BrowserServeOptions {
                source: BrowserSource::SafariExtension,
                verifier: Arc::new(verifier),
                require_verified_parent: true,
                allow_unverified: Arc::new(AtomicBool::new(false)),
                slots: Arc::clone(&self.slots),
            },
            self.connections.clone(),
        )
        .await
        .context("start the Safari listener")
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::{
        os::unix::net::UnixListener,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use vk_ipc::transport::Endpoint;

    use super::*;

    #[tokio::test]
    async fn a_replaced_socket_is_reported_and_taken_back_once() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let socket = dir.path().join("ipc/browser.sock");
        let reports = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reports);
        let (sender, _connections) = mpsc::channel(1);
        let mut listener = SafariListener::start(
            SafariExtension {
                executable: std::env::current_exe().expect("test binary"),
                socket: Endpoint::path(socket.clone()),
            },
            Arc::new(Semaphore::new(1)),
            sender,
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .await;
        let owns = |listener: &SafariListener| {
            listener
                .server
                .as_ref()
                .is_some_and(BrowserServerHandle::owns_socket)
        };
        listener.check_socket().await;
        assert!(owns(&listener));
        assert_eq!(reports.load(Ordering::SeqCst), 0);

        let replace = || {
            std::fs::remove_file(&socket).expect("remove");
            UnixListener::bind(&socket).expect("replacement")
        };
        let _first = replace();
        assert!(!owns(&listener));
        listener.check_socket().await;
        assert!(owns(&listener));
        assert_eq!(reports.load(Ordering::SeqCst), 1);

        let _second = replace();
        listener.check_socket().await;
        assert!(!owns(&listener));
        assert_eq!(reports.load(Ordering::SeqCst), 1);
    }
}
