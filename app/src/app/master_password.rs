//! Settings → Security → Master password, and the password hint links of the login and lock
//! windows.

use std::sync::Arc;

use slint::{ComponentHandle, Global, SharedString};
use vk_i18n::Message;
use vk_vault::{
    VaultService,
    model::{MasterPasswordChange, PasswordChanged, PasswordHint, SessionState},
};
use zeroize::Zeroizing;

use super::{App, handler};
use crate::{
    emergency_view::validate_new_password,
    server_url,
    ui::{LockWindow, LoginWindow, MasterPasswordState, SettingsWindow},
    viewmodel,
};

/// The official server refuses a longer hint.
const MAX_HINT_CHARS: usize = 50;

impl<S: VaultService> App<S> {
    pub(super) fn bind_master_password(&self, window: &SettingsWindow) {
        window
            .global::<MasterPasswordState>()
            .on_submit(handler!(self, |app| app.change_master_password()));
    }

    fn change_master_password(&self) {
        let Some(window) = self.settings_window() else {
            return;
        };
        let state = window.global::<MasterPasswordState>();
        let change = MasterPasswordChange {
            current: Zeroizing::new(state.get_current().to_string()),
            new: Zeroizing::new(state.get_new_password().to_string()),
            hint: state.get_hint().trim().to_owned(),
        };
        if let Err(message) = validate(&change, &Zeroizing::new(state.get_repeat().to_string())) {
            self.show_password_change_error(&window, message);
            return;
        }
        state.set_error(SharedString::new());
        state.set_busy(true);
        let new = change.new.clone();
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.change_master_password(change).await },
            handler!(self, |app, result| app
                .master_password_changed(&result, new)),
        );
    }

    /// The Settings window stays open over a locked vault, and its fields can reveal what was
    /// typed. An error stays: it may say that either password can be the right one now.
    pub(super) fn close_password_change(&self) {
        if let Some(window) = self.settings_window() {
            let state = window.global::<MasterPasswordState>();
            state.set_editing(false);
            state.invoke_forget_typed();
        }
    }

    fn show_password_change_error(&self, window: &SettingsWindow, message: Message) {
        self.show_text(
            window,
            |window| MasterPasswordState::get(window).get_error(),
            |window, text| MasterPasswordState::get(window).set_error(text),
            message,
        );
    }

    fn master_password_changed(
        &self,
        result: &vk_vault::Result<PasswordChanged>,
        new: Zeroizing<String>,
    ) {
        let window = self.settings_window();
        if let Some(window) = &window {
            let state = window.global::<MasterPasswordState>();
            state.set_busy(false);
            if result.is_ok() {
                state.set_editing(false);
                state.invoke_clear();
            }
        }
        let unlocked = matches!(self.vault.state(), SessionState::Unlocked { .. });
        // Toasts need the Manager or the Quick Panel, which a lock meanwhile has closed.
        match (result, self.lock_window()) {
            (Ok(PasswordChanged::LoginNeeded), _) if unlocked => {
                self.log_in_with_new_password(new);
            }
            (Ok(_), Some(lock)) => self.show_text(
                &lock,
                LockWindow::get_info_text,
                LockWindow::set_info_text,
                vk_i18n::msg("password-change-done"),
            ),
            (Ok(_), None) => self.toast(vk_i18n::msg("password-change-done"), false),
            (Err(error), lock) => {
                let message = viewmodel::error_text(error);
                if let Some(window) = &window {
                    self.show_password_change_error(window, message.clone());
                }
                if let Some(lock) = lock {
                    self.show_text(
                        &lock,
                        LockWindow::get_error_text,
                        LockWindow::set_error_text,
                        message,
                    );
                } else if window.is_none() {
                    self.toast(message, true);
                }
            }
        }
    }

    pub(super) fn request_login_hint(&self) {
        let Some(window) = self.login_window() else {
            return;
        };
        window.set_info_text(SharedString::new());
        window.set_error_text(SharedString::new());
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
                vk_i18n::msg("auth-hint-enter-email"),
            );
            return;
        }
        window.set_hint_busy(true);
        let vault = Arc::clone(&self.vault);
        let asked = email.clone();
        self.exec.spawn(
            async move { vault.request_password_hint(server, asked).await },
            handler!(self, |app, result| {
                let Some(window) = app.login_window() else {
                    return;
                };
                window.set_hint_busy(false);
                match result {
                    Ok(hint) => app.show_text(
                        &window,
                        LoginWindow::get_info_text,
                        LoginWindow::set_info_text,
                        hint_text(hint, &email),
                    ),
                    Err(error) => app.show_login_error(&window, &error),
                }
            }),
        );
    }

    pub(super) fn request_lock_hint(&self) {
        let SessionState::Locked { server, email } = self.vault.state() else {
            return;
        };
        let Some(window) = self.lock_window() else {
            return;
        };
        window.set_info_text(SharedString::new());
        window.set_error_text(SharedString::new());
        window.set_hint_busy(true);
        let vault = Arc::clone(&self.vault);
        let (asked_server, asked) = (server.clone(), email.clone());
        self.exec.spawn(
            async move { vault.request_password_hint(asked_server, asked).await },
            handler!(self, |app, result| {
                let Some(window) = app.lock_window() else {
                    return;
                };
                window.set_hint_busy(false);
                if app.vault.state()
                    != (SessionState::Locked {
                        server,
                        email: email.clone(),
                    })
                {
                    return;
                }
                match result {
                    Ok(hint) => app.show_text(
                        &window,
                        LockWindow::get_info_text,
                        LockWindow::set_info_text,
                        hint_text(hint, &email),
                    ),
                    Err(error) => app.show_text(
                        &window,
                        LockWindow::get_error_text,
                        LockWindow::set_error_text,
                        viewmodel::error_text(&error),
                    ),
                }
            }),
        );
    }
}

fn hint_text(hint: PasswordHint, email: &str) -> Message {
    match hint {
        PasswordHint::Emailed => vk_i18n::msg("auth-hint-sent").with("email", email),
        PasswordHint::Shown(hint) => vk_i18n::msg("auth-hint-shown")
            .with("email", email)
            .with("hint", hint.as_str()),
    }
}

fn validate(change: &MasterPasswordChange, repeat: &str) -> Result<(), Message> {
    if change.current.is_empty() {
        return Err(vk_i18n::msg("error-invalid-password"));
    }
    validate_new_password(&change.new, repeat)?;
    if *change.new == *change.current {
        return Err(vk_i18n::msg("password-change-same"));
    }
    if change.hint.to_lowercase() == change.new.trim().to_lowercase() {
        return Err(vk_i18n::msg("password-change-hint-is-password"));
    }
    if change.hint.encode_utf16().count() > MAX_HINT_CHARS {
        return Err(vk_i18n::msg("password-change-hint-too-long"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(current: &str, new: &str, repeat: &str, hint: &str) -> Option<String> {
        let change = MasterPasswordChange {
            current: Zeroizing::new(current.to_owned()),
            new: Zeroizing::new(new.to_owned()),
            hint: hint.to_owned(),
        };
        validate(&change, repeat)
            .err()
            .map(|message| message.english())
    }

    #[test]
    fn a_change_needs_both_passwords_and_a_hint_that_is_not_the_password() {
        let new = "a much longer one";
        assert_eq!(refusal("old", new, new, ""), None);
        assert_eq!(refusal("old", new, new, "the long one"), None);
        for (current, typed, repeat, hint, text) in [
            ("", new, new, "", "Wrong master password"),
            ("old", "", "", "", "Enter the new master password"),
            ("old", new, "other", "", "The passwords do not match"),
            (
                "old",
                "short",
                "short",
                "",
                "The master password must have at least 12 characters",
            ),
            (
                new,
                new,
                new,
                "",
                "The new master password is the same as the current one",
            ),
            (
                "old",
                new,
                new,
                "A much LONGER one",
                "The hint must not be the password itself",
            ),
        ] {
            assert_eq!(
                refusal(current, typed, repeat, hint).as_deref(),
                Some(text),
                "{current:?} {typed:?} {repeat:?} {hint:?}"
            );
        }
        assert_eq!(refusal("old", new, new, &"x".repeat(50)), None);
        assert_eq!(
            refusal("old", new, new, &"x".repeat(51)).as_deref(),
            Some("The hint can have at most 50 characters")
        );
    }
}
