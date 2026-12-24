//! Quick Panel auto-type (⌘⇧↩ and the row button): types `<username> Tab <password>` of the
//! selected login into the app that was in front when the panel opened. Never via the clipboard.

use crate::ui::QuickPanel;
use std::time::{Duration, Instant};

use slint::ComponentHandle;
use vk_i18n::Message;
use vk_vault::{
    VaultService,
    model::{CopyField, ItemSummary, SessionState},
};
use zeroize::Zeroizing;

use super::{App, handler};
use crate::{
    autotype::{Stroke, can_auto_type, login_strokes},
    hooks::{HookError, HookResult, TypingTarget},
    viewmodel,
};

/// How long a held modifier may delay typing. Not measured: a held shortcut is let go within a
/// beat, and a key that stays down this long is stuck or held on purpose.
const KEYS_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);
const KEYS_POLL: Duration = Duration::from_millis(20);

impl<S: VaultService> App<S> {
    /// Returns whether the key was handled.
    pub(super) fn auto_type_row(&self, row: Option<i32>) -> bool {
        if !matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            return false;
        }
        let Some(item) = self.quick_item(row).filter(can_auto_type) else {
            return false;
        };
        if !self.reprompt_cleared(&item) {
            self.panel_toast(super::reprompt::confirm_in_manager());
            return true;
        }
        let Some(target) = self
            .quick
            .borrow()
            .as_ref()
            .and_then(|quick| quick.typing_target.clone())
        else {
            self.panel_toast(vk_i18n::msg("autotype-no-target"));
            return true;
        };
        if !self.hooks.autotype.is_trusted(true) {
            let notice = self
                .hooks
                .autotype
                .not_trusted_text()
                .unwrap_or_else(|| vk_i18n::msg("autotype-accessibility-needed"));
            self.show_notice(notice);
            return true;
        }
        let Some((username, password)) = self.login_secrets(&item) else {
            return true;
        };
        // A shared login's username or password can carry control characters (a line break becomes
        // an Enter press on every OS). The user points these keystrokes at a window they chose
        // (such as a terminal), so refuse rather than type them, and name the offending field.
        let control_field = if username.chars().any(char::is_control) {
            Some("autotype-field-username")
        } else if password.chars().any(char::is_control) {
            Some("autotype-field-password")
        } else {
            None
        };
        if let Some(field) = control_field {
            drop((username, password));
            self.panel_toast(
                vk_i18n::msg("autotype-control-characters").with("field", vk_i18n::msg(field)),
            );
            return true;
        }
        let strokes = login_strokes(&username, &password);
        drop((username, password));
        self.type_when_keys_released(target, strokes, Instant::now());
        true
    }

    /// The desktop applies held modifiers to injected keys (Ctrl+Shift turns Tab into Ctrl+Tab),
    /// and Wayland cannot report them once the panel is gone, so the panel stays until its own
    /// window sees them released.
    fn type_when_keys_released(
        &self,
        target: TypingTarget,
        strokes: Vec<Stroke>,
        started: Instant,
    ) {
        if cfg!(target_os = "linux") {
            let held = self
                .quick
                .borrow()
                .as_ref()
                .map(|quick| quick.modifiers_held.get());
            match keys_wait(held, started.elapsed()) {
                KeysWait::Abandon => return,
                KeysWait::GiveUp => {
                    self.panel_toast(vk_i18n::msg("autotype-keys-held"));
                    return;
                }
                KeysWait::Wait => {
                    let me = std::rc::Weak::clone(&self.me);
                    slint::Timer::single_shot(KEYS_POLL, move || {
                        if let Some(app) = me.upgrade() {
                            app.type_when_keys_released(target, strokes, started);
                        }
                    });
                    return;
                }
                KeysWait::Type => {}
            }
        }
        let refusal = self.quick.borrow().as_ref().and_then(|quick| {
            self.hooks
                .autotype
                .before_focus_leaves(quick.window.window(), &strokes)
        });
        if let Some(refusal) = refusal {
            self.panel_toast(refusal);
            return;
        }
        self.close_quick_panel();
        self.autotyping.set(true);
        self.hooks.autotype.start(
            target,
            strokes,
            Box::new(handler!(self, |app, result| app.auto_typed(&result))),
        );
    }

    fn login_secrets(&self, item: &ItemSummary) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
        // An empty field is reported as missing; for auto-type that is just nothing to type.
        let reveal = |field| match self.vault.reveal(&item.id, field) {
            Ok(value) => Some(value),
            Err(vk_vault::Error::NoSuchField) => Some(Zeroizing::new(String::new())),
            Err(error) => {
                self.panel_toast(viewmodel::error_text(&error));
                None
            }
        };
        let password = reveal(CopyField::Password)?;
        if password.is_empty() {
            self.panel_toast(vk_i18n::msg("autotype-no-password"));
            return None;
        }
        let username = reveal(CopyField::Username)?;
        Some((username, password))
    }

    fn auto_typed(&self, result: &HookResult<()>) {
        self.autotyping.set(false);
        if let Err(error) = result {
            tracing::warn!(%error, "auto-type did not finish");
            let text = match error {
                HookError::Cancelled => vk_i18n::msg("autotype-locked-while-typing"),
                other => other.message(),
            };
            self.pending_notice.replace(Some(text));
            self.show_pending_notices();
        }
        self.window_closed();
    }

    /// Toasts `text` now and keeps it for the next window: the panel that shows it may close
    /// at once, e.g. when the system's permission dialog takes the focus. Seeing the toast out
    /// (it hides after a few seconds) drops it.
    fn show_notice(&self, message: Message) {
        self.pending_notice.replace(Some(message.clone()));
        self.panel_toast(message);
    }

    /// An error about the panel's auto-type, on the panel: `toast` prefers an open Manager,
    /// which may sit behind other apps, so the user pressing ⌘⇧↩ in the panel would see nothing.
    fn panel_toast(&self, message: Message) {
        let Some(window) = self
            .quick
            .borrow()
            .as_ref()
            .map(|quick| quick.window.clone_strong())
        else {
            self.toast(message, true);
            return;
        };
        tracing::warn!(text = message.english(), "error toast");
        self.show_text(
            &window,
            QuickPanel::get_toast_text,
            QuickPanel::set_toast_text,
            message,
        );
        window.set_toast_error(true);
        window.set_toast_shown(true);
    }

    /// The Quick Panel's toast closed on screen, so a notice it showed has been read.
    pub(super) fn notice_seen(&self) {
        self.pending_notice.replace(None);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum KeysWait {
    Type,
    Wait,
    GiveUp,
    /// The panel is gone (focus moved elsewhere), so there is nothing to type for any more.
    Abandon,
}

fn keys_wait(modifiers_held: Option<bool>, waited: Duration) -> KeysWait {
    match modifiers_held {
        None => KeysWait::Abandon,
        Some(false) => KeysWait::Type,
        Some(true) if waited >= KEYS_RELEASE_TIMEOUT => KeysWait::GiveUp,
        Some(true) => KeysWait::Wait,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_waits_for_the_modifiers_but_only_so_long() {
        let soon = Duration::from_millis(100);
        assert_eq!(keys_wait(Some(false), soon), KeysWait::Type);
        assert_eq!(keys_wait(Some(true), soon), KeysWait::Wait);
        assert_eq!(
            keys_wait(Some(true), KEYS_RELEASE_TIMEOUT),
            KeysWait::GiveUp
        );
    }

    #[test]
    fn a_panel_that_closed_meanwhile_types_nothing() {
        assert_eq!(keys_wait(None, Duration::ZERO), KeysWait::Abandon);
    }
}
