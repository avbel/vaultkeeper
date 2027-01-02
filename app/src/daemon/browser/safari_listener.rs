//! The listener for the Safari extension, and the watch over its socket file: any program of this
//! user can replace that file, and the extension would then talk to that program.

use std::sync::{Arc, atomic::AtomicBool};

use anyhow::Context;
use tokio::sync::{Semaphore, mpsc, watch};
use vk_ipc::{
    SameExecutable,
    browser::{
        BrowserConnection, BrowserServeOptions, BrowserServerHandle, BrowserSource, serve_browser,
    },
};

use crate::os::safari::SafariExtension;

pub enum SafariProblem {
    /// Another program put its own socket in our place.
    Taken,
    NotStarted(String),
}

pub struct SafariOptions {
    /// The live "Use with Safari" switch; without it nothing of Safari's is set up.
    pub enabled: watch::Receiver<bool>,
    /// Asked only once Safari is switched on, because it creates the shared folder.
    pub locate: fn() -> Option<SafariExtension>,
    /// Shows the problem to the user.
    pub on_problem: Arc<dyn Fn(SafariProblem) + Send + Sync>,
}

pub struct SafariListener {
    options: SafariOptions,
    slots: Arc<Semaphore>,
    connections: mpsc::Sender<BrowserConnection>,
    server: Option<BrowserServerHandle>,
    restored: bool,
}

impl SafariListener {
    #[must_use]
    pub const fn new(
        options: SafariOptions,
        slots: Arc<Semaphore>,
        connections: mpsc::Sender<BrowserConnection>,
    ) -> Self {
        Self {
            options,
            slots,
            connections,
            server: None,
            restored: false,
        }
    }

    /// Cancel-safe: only waits.
    pub async fn switched(&mut self) {
        if self.options.enabled.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Starts or stops the listener. A failure is shown, not returned: the other browsers work
    /// without Safari.
    pub async fn follow_switch(&mut self) {
        let enabled = *self.options.enabled.borrow_and_update();
        if !enabled {
            self.server = None;
            return;
        }
        if self.server.is_none() {
            self.restored = false;
            self.serve_or_report().await;
        }
    }

    /// Takes a replaced socket back once. A program that replaces it again would win any such
    /// race, and the extension refuses to talk to it anyway. A listener that did not start is
    /// tried again quietly.
    pub async fn check_socket(&mut self) {
        let Some(server) = &self.server else {
            if *self.options.enabled.borrow() {
                self.server = self.serve().await.ok();
            }
            return;
        };
        if server.owns_socket() || self.restored {
            return;
        }
        tracing::warn!("another program replaced the Safari extension's socket");
        (self.options.on_problem)(SafariProblem::Taken);
        self.restored = true;
        // Dropped first: it removes the file at the path, which must not be the new one.
        self.server = None;
        self.serve_or_report().await;
    }

    async fn serve_or_report(&mut self) {
        match self.serve().await {
            Ok(server) => self.server = Some(server),
            Err(error) => {
                tracing::warn!(?error, "Safari extension not served");
                (self.options.on_problem)(SafariProblem::NotStarted(format!("{error:#}")));
            }
        }
    }

    /// The extension's code is pinned when the listener starts, like the daemon's own: an app
    /// updated on disk serves its new extension only after the daemon restarts.
    async fn serve(&self) -> anyhow::Result<BrowserServerHandle> {
        let extension = (self.options.locate)().context("find the Safari extension")?;
        let verifier =
            SameExecutable::new(&extension.executable).context("identify the Safari extension")?;
        let server = serve_browser(
            extension.socket,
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
        .context("start the Safari listener")?;
        tracing::info!("Safari extension listener started");
        Ok(server)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::{
        os::unix::net::UnixListener,
        path::PathBuf,
        sync::{
            OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use vk_ipc::transport::Endpoint;

    use super::*;

    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();

    fn socket() -> PathBuf {
        DIR.get_or_init(|| tempfile::tempdir().expect("temporary directory"))
            .path()
            .join("ipc/browser.sock")
    }

    fn locate() -> Option<SafariExtension> {
        Some(SafariExtension {
            executable: std::env::current_exe().ok()?,
            socket: Endpoint::path(socket()),
        })
    }

    fn owns(listener: &SafariListener) -> bool {
        listener
            .server
            .as_ref()
            .is_some_and(BrowserServerHandle::owns_socket)
    }

    #[tokio::test]
    async fn the_listener_follows_the_switch_and_takes_a_replaced_socket_back_once() {
        let switch = watch::Sender::new(false);
        let taken = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&taken);
        let (sender, _connections) = mpsc::channel(1);
        let options = SafariOptions {
            enabled: switch.subscribe(),
            locate,
            on_problem: Arc::new(move |problem| match problem {
                SafariProblem::Taken => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                SafariProblem::NotStarted(error) => panic!("not started: {error}"),
            }),
        };
        let mut listener = SafariListener::new(options, Arc::new(Semaphore::new(1)), sender);
        listener.follow_switch().await;
        listener.check_socket().await;
        assert!(!socket().exists(), "off: nothing is set up");

        switch.send_replace(true);
        listener.switched().await;
        listener.follow_switch().await;
        listener.check_socket().await;
        assert!(owns(&listener));
        assert_eq!(taken.load(Ordering::SeqCst), 0);

        let replace = || {
            std::fs::remove_file(socket()).expect("remove");
            UnixListener::bind(socket()).expect("replacement")
        };
        let _first = replace();
        assert!(!owns(&listener));
        listener.check_socket().await;
        assert!(owns(&listener));
        assert_eq!(taken.load(Ordering::SeqCst), 1);

        let _second = replace();
        listener.check_socket().await;
        assert!(!owns(&listener));
        assert_eq!(taken.load(Ordering::SeqCst), 1);

        switch.send_replace(false);
        listener.switched().await;
        listener.follow_switch().await;
        assert!(!socket().exists());
    }
}
