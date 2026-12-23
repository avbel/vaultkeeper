//! Copying, split across the two processes. The UI process ([`DaemonClipboard`]) hands each copy
//! to the daemon, which owns the concealed pasteboard, the "still ours" digest and the auto-clear
//! timer ([`Keeper`]). A UI that exits or is killed therefore leaves no secret behind, and the
//! daemon clears on lock, logout, account switch and quit, whichever UI process made the copy.

use std::{path::Path, sync::Arc, time::Duration};

use vk_ipc::{ClipboardHost, RemoteVault};
use vk_platform::clipboard::{ClipboardBackend, SecretClipboard, SystemClipboard as Pasteboard};

#[cfg(target_os = "linux")]
use crate::hooks::CopyStart;
use crate::hooks::{Clipboard, HookError, HookResult};

/// A copy that restores a stored grant answers well within this; past it the desktop is showing
/// its permission dialog, and the UI thread must not sit behind that.
#[cfg(target_os = "linux")]
const DIALOG_PATIENCE: Duration = Duration::from_secs(2);

/// The daemon's active clipboard link is not known in the UI process. Only GNOME lacks the
/// data-control protocol, so there a copy that waits is waiting on the portal's dialog.
#[cfg(target_os = "linux")]
fn on_gnome() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|desktop| {
        desktop
            .split(':')
            .any(|name| name.eq_ignore_ascii_case("gnome"))
    })
}

/// The UI process's clipboard hook: every call is one round-trip to the daemon.
pub struct DaemonClipboard {
    daemon: Arc<RemoteVault>,
}

impl DaemonClipboard {
    #[must_use]
    pub const fn new(daemon: Arc<RemoteVault>) -> Self {
        Self { daemon }
    }
}

fn copy_with(daemon: &RemoteVault, text: &str, clear_after: Option<Duration>) -> HookResult<()> {
    daemon
        .copy_to_clipboard(text, clear_after)
        .map_err(|error| HookError::Failed(crate::viewmodel::error_text(&error)))?
        .map_err(HookError::Failed)
}

impl Clipboard for DaemonClipboard {
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> HookResult<()> {
        copy_with(&self.daemon, text, clear_after)
    }

    #[cfg(target_os = "linux")]
    fn begin_copy(&self, text: &str, clear_after: Option<Duration>) -> CopyStart {
        let (done, outcome) = std::sync::mpsc::sync_channel(1);
        let daemon = Arc::clone(&self.daemon);
        let text = zeroize::Zeroizing::new(text.to_owned());
        let worker = std::thread::Builder::new()
            .name("vk-copy".into())
            .spawn(move || {
                drop(done.send(copy_with(&daemon, &text, clear_after)));
            });
        if let Err(error) = worker {
            return CopyStart::Done(Err(HookError::Failed(error.to_string().into())));
        }
        match outcome.recv_timeout(DIALOG_PATIENCE) {
            Ok(copied) => CopyStart::Done(copied),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => CopyStart::Waiting {
                outcome,
                permission_dialog: on_gnome(),
            },
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                CopyStart::Done(Err(HookError::Failed(vk_i18n::msg("copy-abandoned"))))
            }
        }
    }

    fn clear_if_ours(&self) {
        if let Err(error) = self.daemon.clear_clipboard() {
            tracing::warn!(%error, "could not clear the clipboard");
        }
    }
}

/// The daemon's clipboard: served to the UI over IPC and cleared by the daemon itself.
pub trait ClipboardKeeper: ClipboardHost {
    /// The system woke from sleep: a clear that fell due meanwhile runs now.
    fn recheck(&self);
}

pub struct Keeper<B: ClipboardBackend = Pasteboard> {
    inner: SecretClipboard<B>,
}

impl Keeper {
    /// The system pasteboard, or a keeper that refuses every copy when there is none.
    #[must_use]
    pub fn system(data_dir: &Path) -> Arc<dyn ClipboardKeeper> {
        match Self::open_system(data_dir) {
            Ok(inner) => Arc::new(Self { inner }),
            Err(error) => {
                tracing::error!(%error, "no clipboard; copy buttons will report it");
                Arc::new(NoClipboard)
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Keeper {
    /// Linux probes the clipboard links; the portal link keeps its grant under `data_dir`.
    fn open_system(data_dir: &Path) -> vk_platform::Result<SecretClipboard> {
        let portal = crate::os::linux::clipboard_portal::spawn(data_dir);
        let backend = Pasteboard::with_portal(portal)?;
        tracing::info!(
            link = backend.chain_report().active.as_deref().unwrap_or("none"),
            status = backend.chain_report().status.label(),
            "clipboard chain"
        );
        crate::daemon::security::set_clipboard_report(backend.chain_report().clone());
        SecretClipboard::with_backend(backend)
    }
}

#[cfg(not(target_os = "linux"))]
impl Keeper {
    fn open_system(_data_dir: &Path) -> vk_platform::Result<SecretClipboard> {
        SecretClipboard::new()
    }
}

impl<B: ClipboardBackend> Keeper<B> {
    #[must_use]
    pub const fn with(inner: SecretClipboard<B>) -> Self {
        Self { inner }
    }
}

impl<B: ClipboardBackend> ClipboardHost for Keeper<B> {
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> Result<(), vk_i18n::Message> {
        self.inner
            .copy(text, clear_after)
            .map_err(|error| super::reasons::platform_message(&error))
    }

    fn clear_if_ours(&self) {
        if let Err(error) = self.inner.clear_if_ours() {
            tracing::warn!(%error, "could not clear the clipboard");
        }
    }
}

impl<B: ClipboardBackend> ClipboardKeeper for Keeper<B> {
    fn recheck(&self) {
        self.inner.recheck();
    }
}

pub struct NoClipboard;

impl ClipboardHost for NoClipboard {
    fn copy(&self, _text: &str, _clear_after: Option<Duration>) -> Result<(), vk_i18n::Message> {
        Err(vk_i18n::msg("copy-no-clipboard"))
    }

    fn clear_if_ours(&self) {}
}

impl ClipboardKeeper for NoClipboard {
    fn recheck(&self) {}
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use zeroize::Zeroizing;

    use super::*;

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Option<String>>>);

    impl Fake {
        fn content(&self) -> Option<String> {
            self.0.lock().expect("lock").clone()
        }
    }

    impl ClipboardBackend for Fake {
        fn set_secret(&mut self, text: &str) -> vk_platform::Result<()> {
            *self.0.lock().expect("lock") = Some(text.to_owned());
            Ok(())
        }

        fn text(&mut self) -> vk_platform::Result<Option<Zeroizing<String>>> {
            Ok(self.content().map(Zeroizing::new))
        }

        fn clear(&mut self) -> vk_platform::Result<()> {
            *self.0.lock().expect("lock") = None;
            Ok(())
        }
    }

    #[test]
    fn the_keeper_copies_and_clears_its_own_value() {
        let fake = Fake::default();
        let keeper = Keeper::with(SecretClipboard::with_backend(fake.clone()).expect("clipboard"));
        ClipboardHost::copy(&keeper, "hunter2", None).expect("copy");
        assert_eq!(fake.content().as_deref(), Some("hunter2"));
        ClipboardHost::clear_if_ours(&keeper);
        assert_eq!(fake.content(), None);
    }

    #[test]
    fn without_a_pasteboard_copies_fail_with_a_message() {
        let error = ClipboardHost::copy(&NoClipboard, "hunter2", None).expect_err("refused");
        assert_eq!(error.english(), "the clipboard is not available");
    }
}
