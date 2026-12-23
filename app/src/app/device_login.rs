//! "Log in with device": the login form sends a request to the server, shows its fingerprint
//! phrase and asks every few seconds whether a device already logged in approved it. Two-step
//! login and new-device verification still apply after the approval and reuse the form's steps.

use crate::ui::LoginWindow;
use std::{sync::Arc, time::Duration};

use slint::{SharedString, TimerMode};
use vk_vault::{
    VaultService,
    model::{LoginStep, TwoFactorAnswer},
};

use super::{App, handler};
use crate::server_url;

/// The login form's step that waits for the approval.
pub(super) const DEVICE_STEP: i32 = 3;
const POLL_EVERY: Duration = Duration::from_secs(3);

impl<S: VaultService> App<S> {
    pub(super) fn start_device_login(&self) {
        let Some(window) = self.login_window() else {
            return;
        };
        let server = match server_url::normalize(&window.get_server()) {
            Ok(server) => server.url,
            Err(error) => {
                self.show_text(
                    &window,
                    LoginWindow::get_server_error,
                    LoginWindow::set_server_error,
                    error.message(),
                );
                return;
            }
        };
        let email = window.get_email().trim().to_owned();
        if email.is_empty() {
            self.show_text(
                &window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-enter-email"),
            );
            return;
        }
        self.remember_last_login(&server, &email);
        window.set_busy(true);
        window.set_error_text(SharedString::new());
        window.set_server_error(SharedString::new());
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.start_device_login(server, email).await },
            handler!(self, |app, result| app.device_login_started(result)),
        );
    }

    fn device_login_started(&self, result: vk_vault::Result<String>) {
        let Some(window) = self.login_window() else {
            return;
        };
        window.set_busy(false);
        match result {
            Ok(fingerprint) => {
                window.set_fingerprint(fingerprint.into());
                window.set_step(DEVICE_STEP);
                if let Some(login) = self.login.borrow_mut().as_mut() {
                    login.pending = None;
                    login.device = true;
                }
                self.resume_device_poll();
            }
            Err(error) => self.show_login_error(&window, &error),
        }
    }

    pub(super) fn resume_device_poll(&self) {
        let poll = handler!(self, |app| app.poll_device_login());
        if let Some(login) = self.login.borrow().as_ref()
            && login.device
            && !login.device_poll.running()
        {
            login
                .device_poll
                .start(TimerMode::Repeated, POLL_EVERY, poll);
        }
    }

    /// The approval came (or the request ended); the steps after it need no more polling.
    pub(super) fn stop_device_poll(&self) {
        if let Some(login) = self.login.borrow().as_ref() {
            login.device_poll.stop();
        }
    }

    /// Back, a failed request or a closed form: the server's request is left to expire.
    pub(super) fn cancel_device_login(&self) {
        let was_running = self.login.borrow_mut().as_mut().is_some_and(|login| {
            login.device_poll.stop();
            std::mem::replace(&mut login.device, false)
        });
        if was_running {
            self.vault.cancel_device_login();
        }
    }

    fn poll_device_login(&self) {
        {
            let mut guard = self.login.borrow_mut();
            let Some(login) = guard.as_mut() else {
                return;
            };
            if !login.device || login.device_in_flight || login.window.get_step() != DEVICE_STEP {
                return;
            }
            login.device_in_flight = true;
        }
        self.spawn_device_login(None, None);
    }

    pub(super) fn spawn_device_login(
        &self,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) {
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.device_login(two_factor, new_device_otp).await },
            handler!(self, |app, result| app.device_login_answered(result)),
        );
    }

    /// An answer that comes back after Back or Cancel belongs to no form any more.
    fn device_login_answered(&self, result: vk_vault::Result<LoginStep>) {
        let current = self.login.borrow_mut().as_mut().is_some_and(|login| {
            login.device_in_flight = false;
            login.device
        });
        if current {
            self.login_result(result);
        }
    }
}
