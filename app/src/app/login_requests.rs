//! Login requests from other devices ("Log in with device" there) for the active account: one
//! prompt at a time, while unlocked. The daemon raises it when a new request arrives; closing it
//! leaves the request unanswered until it expires on the server.

use std::{collections::HashSet, sync::Arc};

use slint::{CloseRequestResponse, ComponentHandle, SharedString};
use vk_vault::{
    VaultService,
    model::{AuthRequestView, SessionState},
};

use super::{App, handler, hide, retire, show};
use crate::ui::LoginRequestPrompt;

#[derive(Default)]
pub(super) struct LoginRequests {
    window: Option<LoginRequestPrompt>,
    /// The request the prompt shows.
    shown: Option<Arc<str>>,
    /// Closed without an answer: not shown again while the server still lists them.
    dismissed: HashSet<Arc<str>>,
}

impl LoginRequests {
    pub(super) fn window(&self) -> Option<LoginRequestPrompt> {
        self.window.as_ref().map(ComponentHandle::clone_strong)
    }
}

impl<S: VaultService> App<S> {
    /// The daemon saw a new request.
    pub(super) fn show_login_requests(&self) {
        self.refresh_login_requests(true);
    }

    /// Follows the vault: an answered, expired or locked-away request leaves the prompt, which
    /// moves on to the next one or closes. Without `raise` no prompt opens.
    pub(super) fn refresh_login_requests(&self, raise: bool) {
        if !raise && self.login_requests.borrow().window.is_none() {
            return;
        }
        let requests = if matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            self.vault.auth_requests()
        } else {
            Vec::new()
        };
        let waiting: Vec<AuthRequestView> = {
            let mut state = self.login_requests.borrow_mut();
            state
                .dismissed
                .retain(|id| requests.iter().any(|request| request.id == *id));
            requests
                .into_iter()
                .filter(|request| !state.dismissed.contains(&request.id))
                .collect()
        };
        let Some(first) = waiting.first() else {
            self.close_login_request();
            return;
        };
        let existing = self
            .login_requests
            .borrow()
            .window
            .as_ref()
            .map(ComponentHandle::clone_strong);
        let window = match existing {
            Some(window) => window,
            None => match self.new_login_request_window() {
                Some(window) => window,
                None => return,
            },
        };
        let email = match self.vault.state() {
            SessionState::Unlocked { email, .. } => email,
            _ => String::new(),
        };
        window.set_email(email.as_str().into());
        window.set_device(first.device.as_str().into());
        window.set_ip_address(first.ip_address.as_str().into());
        window.set_created(first.created.as_str().into());
        let summary =
            format_request_summary(&first.device, &email, &first.ip_address, &first.created);
        window.set_summary(summary.into());
        window.set_fingerprint(first.fingerprint.as_str().into());
        window.set_waiting(i32::try_from(waiting.len() - 1).unwrap_or(i32::MAX));
        let changed = {
            let mut state = self.login_requests.borrow_mut();
            let changed = state.shown.as_ref() != Some(&first.id);
            state.shown = Some(Arc::clone(&first.id));
            changed
        };
        if changed {
            window.set_error_text(SharedString::new());
        }
        if raise || changed {
            show(&window, "login request");
        }
    }

    fn new_login_request_window(&self) -> Option<LoginRequestPrompt> {
        let window = match LoginRequestPrompt::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the login request prompt");
                return None;
            }
        };
        self.apply_theme(&window);
        window.on_approve(handler!(self, |app| app.answer_login_request(true)));
        window.on_deny(handler!(self, |app| app.answer_login_request(false)));
        window.on_dismiss(handler!(self, |app| app.dismiss_login_request()));
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                app.dismiss_login_request();
                CloseRequestResponse::HideWindow
            }
        ));
        self.login_requests.borrow_mut().window = Some(window.clone_strong());
        Some(window)
    }

    fn answer_login_request(&self, approve: bool) {
        let Some(id) = self.login_requests.borrow().shown.clone() else {
            return;
        };
        if let Some(window) = self.login_requests.borrow().window.as_ref() {
            window.set_busy(true);
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.answer_auth_request(&id, approve).await },
            handler!(self, |app, result| app
                .login_request_answered(&result, approve)),
        );
    }

    fn login_request_answered(&self, result: &vk_vault::Result<()>, approve: bool) {
        let window = self
            .login_requests
            .borrow()
            .window
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = &window {
            window.set_busy(false);
        }
        match result {
            Ok(()) => {
                self.toast(
                    vk_i18n::msg(if approve {
                        "login-request-confirmed"
                    } else {
                        "login-request-denied"
                    }),
                    false,
                );
                self.refresh_login_requests(false);
            }
            Err(error) => {
                if let Some(window) = &window {
                    self.show_text(
                        window,
                        LoginRequestPrompt::get_error_text,
                        LoginRequestPrompt::set_error_text,
                        crate::viewmodel::error_text(error),
                    );
                }
            }
        }
    }

    fn dismiss_login_request(&self) {
        {
            let mut state = self.login_requests.borrow_mut();
            if let Some(id) = state.shown.take() {
                state.dismissed.insert(id);
            }
        }
        self.refresh_login_requests(false);
    }

    fn close_login_request(&self) {
        let window = {
            let mut state = self.login_requests.borrow_mut();
            state.shown = None;
            state.window.take()
        };
        if let Some(window) = window {
            hide(&window);
            retire(window);
            self.window_closed();
        }
    }
}

fn format_request_summary(device: &str, email: &str, ip: &str, created: &str) -> String {
    match (ip.is_empty(), created.is_empty()) {
        (true, true) => vk_i18n::t2("login-request-body", "device", device, "email", email),
        (false, true) => vk_i18n::t3(
            "login-request-body-ip",
            "device",
            device,
            "email",
            email,
            "ip",
            ip,
        ),
        (true, false) => vk_i18n::t3(
            "login-request-body-created",
            "device",
            device,
            "email",
            email,
            "created",
            created,
        ),
        (false, false) => vk_i18n::t_args(
            "login-request-body-ip-created",
            &[
                ("device", vk_i18n::FluentValue::from(device)),
                ("email", vk_i18n::FluentValue::from(email)),
                ("ip", vk_i18n::FluentValue::from(ip)),
                ("created", vk_i18n::FluentValue::from(created)),
            ],
        ),
    }
}
