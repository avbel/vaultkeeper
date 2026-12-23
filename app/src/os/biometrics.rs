//! Touch ID per account: `accounts/<user_id>/touchid.bin`, so the log out wipe of that directory
//! removes the enrolment too.
//!
//! [`TouchId`] is the daemon's Secure Enclave access (it holds the vault, so the user key never
//! leaves it); [`DaemonTouchId`] is what the `--ui` process uses: enrol and unlock are requests
//! to the daemon, and only the enrolment file check runs locally.

use std::{path::PathBuf, sync::Arc};

use vk_ipc::{RemoteVault, TouchIdBackend, TouchIdFailure};
use vk_platform::{Error as PlatformError, biometric};
use zeroize::Zeroizing;

use super::{layout::touch_id_file, ui_window};
use crate::hooks::{Biometrics, HookError, HookResult};

/// The message key of the system biometric's name.
pub const LABEL: &str = if cfg!(windows) {
    "feature-windows-hello"
} else if cfg!(target_os = "linux") {
    "feature-security-key"
} else {
    "feature-touch-id"
};

pub const INVALIDATED: &str = if cfg!(windows) {
    "Windows Hello was reset since enrolment · unlock with your master password and enrol again"
} else {
    "fingerprints changed since enrolment · unlock with your master password and enrol again"
};

/// The daemon's Touch ID. Besides the [`TouchIdBackend`] calls the UI can ask for, it checks
/// presence for SSH approvals itself.
pub trait DaemonBiometrics: TouchIdBackend {
    /// Plain presence check; blocks until the user answers.
    fn authenticate(&self, reason: &str) -> Result<(), TouchIdFailure>;
    /// A Touch ID sensor is there and has fingerprints.
    fn is_available(&self) -> bool;
}

pub struct TouchId {
    data_dir: PathBuf,
}

impl TouchId {
    #[must_use]
    pub const fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    fn file(&self, account_id: &str) -> Result<PathBuf, TouchIdFailure> {
        touch_id_file(&self.data_dir, account_id)
            .ok_or_else(|| TouchIdFailure::Failed(bad_account(account_id)))
    }
}

fn bad_account(account_id: &str) -> vk_i18n::Message {
    vk_i18n::msg("os-biometrics-bad-account").with("id", format!("{account_id:?}"))
}

fn failure(error: PlatformError) -> TouchIdFailure {
    match error {
        PlatformError::Unsupported => TouchIdFailure::Unavailable,
        PlatformError::BiometricFailed => TouchIdFailure::Cancelled,
        PlatformError::BiometricInvalidated => TouchIdFailure::Invalidated,
        PlatformError::BiometricNotSetUp => TouchIdFailure::NotSetUp,
        other => TouchIdFailure::Failed(other.to_string().into()),
    }
}

impl TouchIdBackend for TouchId {
    fn enroll(
        &self,
        account_id: &str,
        user_key: &[u8],
        parent_window: Option<u64>,
    ) -> Result<(), TouchIdFailure> {
        let path = self.file(account_id)?;
        if !path.parent().is_some_and(std::path::Path::is_dir) {
            return Err(TouchIdFailure::Failed(vk_i18n::msg(
                "os-biometrics-no-data",
            )));
        }
        let parent = ui_window::trusted_parent_window(parent_window);
        biometric::enroll(&path, user_key, parent).map_err(failure)
    }

    /// An invalidated enrolment can never work again, so its file goes right away; the lock
    /// screen then offers only the master password until the user enrols again.
    fn unlock(
        &self,
        account_id: &str,
        parent_window: Option<u64>,
    ) -> Result<Zeroizing<Vec<u8>>, TouchIdFailure> {
        let path = self.file(account_id)?;
        let parent = ui_window::trusted_parent_window(parent_window);
        biometric::unlock(&path, &vk_i18n::t("os-biometrics-unlock-reason"), parent).map_err(
            |error| {
                if matches!(error, PlatformError::BiometricInvalidated)
                    && let Err(remove) = biometric::unenroll(&path)
                {
                    tracing::warn!(%remove, "cannot remove an invalidated Touch ID enrolment");
                }
                failure(error)
            },
        )
    }

    fn unenroll(&self, account_id: &str) {
        let removed = self
            .file(account_id)
            .and_then(|path| biometric::unenroll(&path).map_err(failure));
        if let Err(error) = removed {
            tracing::warn!(?error, "cannot remove a stale Touch ID enrolment");
        }
    }
}

impl DaemonBiometrics for TouchId {
    fn authenticate(&self, reason: &str) -> Result<(), TouchIdFailure> {
        biometric::authenticate(reason, ui_window::prompt_window()).map_err(failure)
    }

    fn is_available(&self) -> bool {
        biometric::is_available()
    }
}

/// `touchid.bin` per account, as the UI sees it: whether it exists, and removing it (no secret
/// involved, so this stays local).
pub struct EnrolmentFiles {
    data_dir: PathBuf,
}

impl EnrolmentFiles {
    #[must_use]
    pub const fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    fn file(&self, account_id: &str) -> HookResult<PathBuf> {
        touch_id_file(&self.data_dir, account_id)
            .ok_or_else(|| HookError::Failed(bad_account(account_id)))
    }

    #[must_use]
    pub fn is_enrolled(&self, account_id: &str) -> bool {
        self.file(account_id)
            .is_ok_and(|path| biometric::is_enrolled(&path))
    }

    pub fn unenroll(&self, account_id: &str) -> HookResult<()> {
        biometric::unenroll(&self.file(account_id)?).map_err(|error| {
            HookError::Failed(
                vk_i18n::msg("os-biometrics-not-removed")
                    .with("biometric", vk_i18n::msg(LABEL))
                    .with("error", error.to_string()),
            )
        })
    }
}

/// The `--ui` process's Touch ID: the daemon does the Secure Enclave work.
pub struct DaemonTouchId {
    files: EnrolmentFiles,
    daemon: Arc<RemoteVault>,
}

impl DaemonTouchId {
    #[must_use]
    pub const fn new(data_dir: PathBuf, daemon: Arc<RemoteVault>) -> Self {
        Self {
            files: EnrolmentFiles::new(data_dir),
            daemon,
        }
    }
}

fn hook_error(failure: TouchIdFailure) -> HookError {
    match failure {
        TouchIdFailure::Unavailable => HookError::Unavailable(LABEL),
        TouchIdFailure::Cancelled => HookError::Cancelled,
        TouchIdFailure::Invalidated => HookError::Failed(vk_i18n::msg(if cfg!(windows) {
            "os-biometrics-invalidated-windows"
        } else {
            "os-biometrics-invalidated-other"
        })),
        TouchIdFailure::NotSetUp => HookError::Failed(vk_i18n::msg(if cfg!(windows) {
            "os-biometrics-not-set-up-windows"
        } else {
            "os-biometrics-not-set-up-other"
        })),
        TouchIdFailure::AccountChanged => {
            HookError::Failed(vk_i18n::msg("os-biometrics-account-changed"))
        }
        TouchIdFailure::Failed(message) => HookError::Failed(message),
    }
}

fn settle(outcome: vk_vault::Result<Result<(), TouchIdFailure>>) -> HookResult<()> {
    match outcome {
        Ok(result) => result.map_err(hook_error),
        Err(error) => Err(HookError::Failed(crate::viewmodel::error_text(&error))),
    }
}

/// The Hello dialog only comes to the front if the process that opens it was granted the
/// foreground; the daemon opens it, the UI holds the foreground.
#[cfg(windows)]
fn allow_daemon_foreground() {
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    let Some(pid) = crate::ui_process::channel::daemon_pid() else {
        return;
    };
    // SAFETY: `AllowSetForegroundWindow` takes a pid by value and has no memory effects.
    if unsafe { AllowSetForegroundWindow(pid) } == 0 {
        tracing::debug!("AllowSetForegroundWindow for the daemon failed");
    }
}

#[cfg(not(windows))]
const fn allow_daemon_foreground() {}

impl Biometrics for DaemonTouchId {
    fn is_available(&self) -> bool {
        biometric::is_available()
    }

    fn is_enrolled(&self, account_id: &str) -> bool {
        self.files.is_enrolled(account_id)
    }

    fn enroll(&self, account_id: &str, parent_window: Option<u64>) -> HookResult<()> {
        allow_daemon_foreground();
        settle(self.daemon.enroll_touch_id(account_id, parent_window))
    }

    fn unlock(&self, account_id: &str, parent_window: Option<u64>) -> HookResult<()> {
        allow_daemon_foreground();
        settle(self.daemon.unlock_with_touch_id(account_id, parent_window))
    }

    fn unenroll(&self, account_id: &str) -> HookResult<()> {
        self.files.unenroll(account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOT_SET_UP: &str = if cfg!(windows) {
        "Windows Hello isn't set up. Open Settings > Accounts > Sign-in options, set up a PIN (Windows Hello), then try again."
    } else {
        "Touch ID isn't set up. Add a fingerprint in System Settings, then try again."
    };

    const USER: &str = "3bef05d6-9070-48b4-b320-a5d425eec9fd";

    #[test]
    fn enrolment_state_follows_the_account_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let files = EnrolmentFiles::new(dir.path().to_owned());
        assert!(!files.is_enrolled(USER));
        let file = touch_id_file(dir.path(), USER).expect("path");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
        std::fs::write(&file, b"sealed").expect("write");
        assert!(files.is_enrolled(USER));
        files.unenroll(USER).expect("unenroll");
        assert!(!files.is_enrolled(USER));
        files.unenroll(USER).expect("unenrolling twice is fine");
        assert!(!files.is_enrolled("../escape"));
        assert!(files.unenroll("../escape").is_err());
    }

    #[test]
    fn enrolling_without_an_account_directory_fails_before_touching_the_enclave() {
        let dir = tempfile::tempdir().expect("tempdir");
        let touch_id = TouchId::new(dir.path().to_owned());
        assert!(matches!(
            touch_id.enroll(USER, &[1; 64], None),
            Err(TouchIdFailure::Failed(_))
        ));
    }

    #[test]
    fn bad_account_ids_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let touch_id = TouchId::new(dir.path().to_owned());
        assert!(touch_id.enroll("../escape", &[1; 64], None).is_err());
        assert!(touch_id.unlock("a/b", None).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_corrupt_enrolment_is_invalidated_and_removed_without_a_prompt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let touch_id = TouchId::new(dir.path().to_owned());
        let file = touch_id_file(dir.path(), USER).expect("path");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("mkdir");
        std::fs::write(&file, b"BWLT\x01 garbage").expect("write");
        assert_eq!(
            touch_id.unlock(USER, None),
            Err(TouchIdFailure::Invalidated)
        );
        assert!(!file.exists(), "the dead enrolment is gone");
    }

    #[test]
    fn platform_errors_map_to_touch_id_failures() {
        assert_eq!(
            failure(PlatformError::Unsupported),
            TouchIdFailure::Unavailable
        );
        assert_eq!(
            failure(PlatformError::BiometricFailed),
            TouchIdFailure::Cancelled
        );
        assert_eq!(
            failure(PlatformError::BiometricInvalidated),
            TouchIdFailure::Invalidated
        );
        assert_eq!(
            failure(PlatformError::BiometricNotSetUp),
            TouchIdFailure::NotSetUp
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_not_set_up_text_tells_the_user_what_to_do() {
        assert_eq!(
            NOT_SET_UP,
            "Windows Hello isn't set up. Open Settings > Accounts > Sign-in options, set up a PIN (Windows Hello), then try again."
        );
    }

    #[test]
    fn daemon_failures_map_to_what_the_lock_screen_shows() {
        assert!(matches!(
            hook_error(TouchIdFailure::Unavailable),
            HookError::Unavailable(_)
        ));
        assert!(matches!(
            hook_error(TouchIdFailure::Cancelled),
            HookError::Cancelled
        ));
        assert!(
            matches!(hook_error(TouchIdFailure::Invalidated), HookError::Failed(text) if text.to_string() == INVALIDATED)
        );
        assert!(
            matches!(hook_error(TouchIdFailure::NotSetUp), HookError::Failed(text) if text.to_string() == NOT_SET_UP)
        );
        assert!(
            matches!(
                settle(Err(vk_vault::Error::Locked)),
                Err(HookError::Failed(_))
            ),
            "vault errors reach the user as text"
        );
        assert!(settle(Ok(Ok(()))).is_ok());
    }
}
