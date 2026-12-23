//! Messages on screen that must follow a language change: errors and notices set once, which no
//! refresh would write again.

use slint::{ComponentHandle, SharedString};
use vk_i18n::Message;
use vk_vault::VaultService;

use super::App;

type Replace = dyn Fn(&SharedString, SharedString) -> bool;

pub(super) struct LiveText {
    message: Message,
    shown: SharedString,
    /// Shows the new text unless the window is gone or shows something else by now; `false` then.
    replace: Box<Replace>,
    is_shown: Box<dyn Fn(&SharedString) -> bool>,
}

impl<S: VaultService> App<S> {
    /// Sets a window's text property and keeps it in the current language for as long as the
    /// property holds it.
    pub(super) fn show_text<C: ComponentHandle + 'static>(
        &self,
        window: &C,
        get: impl Fn(&C) -> SharedString + Copy + 'static,
        set: impl Fn(&C, SharedString) + 'static,
        message: impl Into<Message>,
    ) {
        let message = message.into();
        let shown = SharedString::from(message.to_string());
        // Blank first: what this property held is then no longer on screen, even the same text.
        set(window, SharedString::new());
        let mut texts = self.live_texts.borrow_mut();
        texts.retain(|text| (text.is_shown)(&text.shown));
        set(window, shown.clone());
        if matches!(message, Message::Verbatim(_)) {
            return;
        }
        let (weak, seen) = (window.as_weak(), window.as_weak());
        texts.push(LiveText {
            message,
            shown,
            replace: Box::new(move |old, new| {
                weak.upgrade().is_some_and(|window| {
                    let current = get(&window) == *old;
                    if current {
                        set(&window, new);
                    }
                    current
                })
            }),
            is_shown: Box::new(move |text| {
                seen.upgrade().is_some_and(|window| get(&window) == *text)
            }),
        });
    }

    pub(super) fn refresh_live_texts(&self) {
        self.live_texts.borrow_mut().retain_mut(|text| {
            let new = SharedString::from(text.message.to_string());
            let kept = (text.replace)(&text.shown, new.clone());
            text.shown = new;
            kept
        });
    }

    /// Shows everything open in the language just chosen. Text the user typed, the focus and
    /// what is selected stay as they are.
    pub(super) fn relocalize(&self) {
        self.apply_theme_everywhere();
        let settings = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = settings {
            self.fill_settings(&window);
        }
        self.relocalize_manager();
        self.refresh_quick();
        self.refresh_lock_window();
        self.relocalize_login();
        self.label_ssh_prompt();
        self.label_browser_prompt();
        self.refresh_login_requests(false);
        self.refresh_unsaved();
        self.update_tray(&self.vault.state());
        self.refresh_live_texts();
    }

    fn relocalize_manager(&self) {
        self.refresh_sidebar();
        self.refresh_list();
        self.refresh_selection_bar();
        self.reload_detail();
        self.refresh_accounts_menu();
        self.relabel_edit();
        self.label_send_form();
        self.reload_send_detail();
        self.refresh_emergency_texts();
        self.restore_clip_status();
        self.refresh_status();
    }
}
