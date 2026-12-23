//! Commands the daemon sends to the UI process, and the "last window closed" signal that drives
//! the UI process's linger timer.

use vk_i18n::Message;
use vk_vault::{VaultService, model::SessionState};

use super::{App, BrowserPromptRequest, SshApprovalRequest, Target};
use slint::{ComponentHandle as _, winit_030::WinitWindowAccessor as _};

use crate::hooks::TypingTarget;

/// What the daemon can ask the UI process to show.
#[derive(Debug)]
pub enum UiCommand {
    ShowManager,
    /// `target` is where auto-type goes: the app that was in front when the user asked, as the
    /// daemon saw it.
    ShowQuickPanel {
        target: Option<TypingTarget>,
    },
    /// The global hotkey: open the Quick Panel, or close it when open.
    ToggleQuickPanel {
        target: Option<TypingTarget>,
    },
    ShowSshApproval(SshApprovalRequest),
    ShowBrowserPrompt(BrowserPromptRequest),
    ShowUnlock,
    ShowLogin,
    ShowSettings,
    ShowGenerator,
    /// The Manager's New Send form, filled when `vaultkeeper send` gave options.
    ShowNewSend(Option<crate::send_view::NewSendPrefill>),
    /// Another device waits for this one to approve its login.
    ShowLoginRequests,
    /// The lock screen, Touch ID offered once; the unlock opens nothing else ("Ask to unlock on
    /// start", SSH requests before the first unlock).
    UnlockInTray,
    /// Opens the Manager on the first item matching `query` (unlocked only).
    ShowItem {
        query: String,
    },
    /// The vault changed in the daemon (sync, lock timeout, sleep).
    VaultChanged,
    /// The daemon rewrote the settings (theme from the tray menu).
    ReloadSettings,
    /// The server became unreachable (`true`) or reachable again.
    OfflineChanged(bool),
    /// The tray's "Sync now" ended, with the error text when it failed.
    SyncFinished(Option<Message>),
    /// A daemon-side message; shown now when a window is open, otherwise with the next one.
    Toast {
        text: Message,
        error: bool,
    },
    /// The daemon could not start the SSH agent, with the reason to show.
    SshAgentFailed(Message),
    /// The SSH keys approved without asking again; Settings lists them.
    SshRemembered(Vec<vk_ipc::SshRememberedKey>),
    /// The shortcuts the OS refused to register; Settings shows a notice next to each.
    HotkeyIssues(vk_ipc::PerSlot<bool>),
    /// Who owns the shortcuts and the desktop's name for each; Settings shows it under them.
    HotkeyBindings {
        mode: vk_ipc::HotkeyMode,
        triggers: vk_ipc::PerSlot<String>,
    },
    /// Linux: the focus token for the window the next command opens.
    ActivationToken(vk_ipc::ActivationToken),
}

/// Runs `command` with the held activation token available to the windows it opens; whatever it
/// leaves unused is dropped.
fn with_activation_token(opens_window: bool, run: impl FnOnce()) {
    #[cfg(target_os = "linux")]
    {
        crate::os::linux::activation::release(opens_window);
        run();
        crate::os::linux::activation::discard();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = opens_window;
        run();
    }
}

fn hold_activation_token(token: vk_ipc::ActivationToken) {
    #[cfg(target_os = "linux")]
    crate::os::linux::activation::hold(token.into_inner());
    #[cfg(not(target_os = "linux"))]
    drop(token);
}

impl<S: VaultService> App<S> {
    pub fn handle(&self, command: UiCommand) {
        if let UiCommand::ActivationToken(token) = command {
            hold_activation_token(token);
            return;
        }
        let opens_window = command.opens_a_focusable_window();
        with_activation_token(opens_window, || self.run_command(command));
    }

    fn run_command(&self, command: UiCommand) {
        // Any other window request drops the target, so a panel opened later from inside
        // vaultkeeper (⌘K) never types into an app that was in front long ago. An open panel keeps
        // its own copy.
        // The hotkey on an open panel closes it and hands the front back; activating first
        // would only flash vaultkeeper forward.
        let closes_panel =
            matches!(command, UiCommand::ToggleQuickPanel { .. }) && self.quick.borrow().is_some();
        if command.shows_a_window() && !closes_panel {
            let own_focused = cfg!(target_os = "linux") && self.own_window_focused();
            self.typing_target.replace(usable_target(
                command.typing_target().and_then(not_vaultkeeper),
                own_focused,
            ));
            if command.is_prompt() {
                self.hooks.dock.activate_for_prompt();
            } else {
                self.hooks.dock.activate();
            }
        }
        match command {
            UiCommand::ShowManager => self.open_vault(),
            UiCommand::ShowQuickPanel { .. } => {
                if self.quick.borrow().is_none() {
                    self.toggle_quick_panel();
                }
            }
            UiCommand::ToggleQuickPanel { .. } => self.toggle_quick_panel(),
            UiCommand::ShowSshApproval(request) => self.request_ssh_approval(request),
            UiCommand::ShowBrowserPrompt(request) => self.request_browser_prompt(request),
            UiCommand::ShowUnlock => match self.vault.state() {
                SessionState::Locked { .. } => {
                    self.set_target(Target::Manager);
                    self.request_unlock(super::unlock::UnlockView::LockWindow);
                }
                SessionState::LoggedOut => self.show_login_for_state(),
                SessionState::Unlocked { .. } => self.open_manager(),
            },
            UiCommand::ShowLogin => self.show_login_for_state(),
            UiCommand::ShowSettings => self.open_settings(),
            UiCommand::ShowGenerator => self.open_generator_window(),
            UiCommand::ShowNewSend(prefill) => self.show_new_send(prefill),
            UiCommand::ShowLoginRequests => self.show_login_requests(),
            UiCommand::UnlockInTray => {
                if matches!(self.vault.state(), SessionState::Locked { .. }) {
                    self.ask_unlock_on_start();
                }
            }
            UiCommand::ShowItem { query } => self.show_item(&query),
            UiCommand::VaultChanged => self.on_vault_changed(),
            UiCommand::ReloadSettings => self.reload_settings(),
            UiCommand::OfflineChanged(offline) => self.offline_changed(offline),
            UiCommand::SyncFinished(error) => self.sync_finished(error),
            UiCommand::Toast { text, error } => self.daemon_toast(text, error),
            UiCommand::SshAgentFailed(message) => self.ssh_agent_failed(message),
            UiCommand::SshRemembered(keys) => self.ssh_remembered_changed(keys),
            UiCommand::HotkeyIssues(refused) => self.hotkey_issues_changed(refused),
            UiCommand::HotkeyBindings { mode, triggers } => {
                self.hotkey_bindings_changed(super::settings_hotkeys::Bindings { mode, triggers });
            }
            UiCommand::ActivationToken(_) => {}
        }
    }

    /// Only an open Manager shows it; the tray menu carries the result otherwise.
    pub(super) fn sync_finished(&self, error: Option<Message>) {
        if self.manager.borrow().is_none() {
            return;
        }
        match error {
            None => self.toast(vk_i18n::msg("toast-synced"), false),
            Some(error) => self.toast(vk_i18n::msg("sync-failed").with("error", error), true),
        }
        self.refresh_status();
    }

    fn daemon_toast(&self, text: Message, error: bool) {
        if self.manager.borrow().is_some() || self.quick.borrow().is_some() {
            self.toast(text, error);
        } else {
            self.pending_notice.replace(Some(text));
        }
    }

    fn ssh_agent_failed(&self, message: Message) {
        self.update_settings(|settings| settings.ssh_agent = false);
        self.ssh_notice.replace(Some(message.clone()));
        self.reload_settings();
        self.daemon_toast(message, true);
    }

    fn offline_changed(&self, offline: bool) {
        if offline {
            self.toast(vk_i18n::msg("toast-offline"), false);
        }
        self.refresh_status();
    }

    fn show_item(&self, query: &str) {
        let first = self
            .vault
            .search(query, &vk_vault::model::Filter::default())
            .ok()
            .and_then(|items| items.first().map(|item| item.id.clone()));
        match first {
            Some(id) => self.reveal_in_manager(&id),
            None => self.open_vault(),
        }
    }

    /// Called once each time the number of open windows drops to zero.
    pub fn set_on_last_window_closed(&self, callback: impl Fn() + 'static) {
        *self.on_last_window_closed.borrow_mut() = Some(Box::new(callback));
    }

    /// Whether one of vaultkeeper's windows has the keyboard focus. Wayland cannot tell which app
    /// was in front, so this is the only way to know the panel was asked for from inside
    /// vaultkeeper, where auto-type would type into one of its own fields.
    fn own_window_focused(&self) -> bool {
        fn focused(window: &slint::Window) -> bool {
            window
                .with_winit_window(slint::winit_030::winit::window::Window::has_focus)
                .unwrap_or(false)
        }
        let manager = self.manager.borrow();
        let login = self.login.borrow();
        let lock = self.lock_window.borrow();
        let settings = self.settings_window.borrow();
        let generator = self.generator_window.borrow();
        manager
            .as_ref()
            .is_some_and(|open| focused(open.window.window()))
            || login
                .as_ref()
                .is_some_and(|open| focused(open.window.window()))
            || lock.as_ref().is_some_and(|open| focused(open.window()))
            || settings.as_ref().is_some_and(|open| focused(open.window()))
            || generator
                .as_ref()
                .is_some_and(|open| focused(open.window()))
    }

    #[must_use]
    pub fn open_window_count(&self) -> usize {
        [
            self.manager.borrow().is_some(),
            self.quick.borrow().is_some(),
            self.lock_window.borrow().is_some(),
            self.login.borrow().is_some(),
            self.settings_window.borrow().is_some(),
            self.generator_window.borrow().is_some(),
            self.ssh_prompt.borrow().is_some(),
            self.browser_pair_prompt.borrow().is_some(),
            self.browser_save_prompt.borrow().is_some(),
            self.browser_picker.borrow().is_some(),
            // Counted like a window, so the process does not linger out under the system prompt.
            self.right_away_pending(),
            self.autotyping.get(),
        ]
        .into_iter()
        .filter(|open| *open)
        .count()
    }

    /// Every `close_*` calls this after dropping its window. The count is checked on the next
    /// event-loop turn, because flows such as unlock close one window just before opening the next.
    pub(super) fn window_closed(&self) {
        let weak = std::rc::Weak::clone(&self.me);
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            if app.open_window_count() != 0 {
                return;
            }
            app.hooks.dock.hide();
            if let Some(callback) = app.on_last_window_closed.borrow().as_ref() {
                callback();
            }
        });
    }
}

/// Typing into vaultkeeper itself would type the password into its own search field.
fn not_vaultkeeper(target: TypingTarget) -> Option<TypingTarget> {
    let own = i32::try_from(std::process::id()).ok();
    (target.pid > 0 && Some(target.pid) != own).then_some(target)
}

/// `target`, unless one of our own windows had the focus when the panel was asked for.
fn usable_target(target: Option<TypingTarget>, own_window_focused: bool) -> Option<TypingTarget> {
    target.filter(|_| !own_window_focused)
}

impl UiCommand {
    fn typing_target(&self) -> Option<TypingTarget> {
        match self {
            Self::ShowQuickPanel { target } | Self::ToggleQuickPanel { target } => target.clone(),
            _ => None,
        }
    }

    /// The commands the user asked for by a shortcut or the tray: only these may take an
    /// activation token, never a prompt another process raised (SSH approval, browser prompts).
    const fn opens_a_focusable_window(&self) -> bool {
        matches!(
            self,
            Self::ShowManager
                | Self::ShowQuickPanel { .. }
                | Self::ToggleQuickPanel { .. }
                | Self::ShowUnlock
                | Self::ShowLogin
                | Self::ShowSettings
                | Self::ShowGenerator
                | Self::ShowNewSend(_)
        )
    }

    /// Prompts shown over another app (`show_prompt`): the app comes forward for them without its
    /// other windows, a Settings window on another display included.
    const fn is_prompt(&self) -> bool {
        matches!(
            self,
            Self::ShowQuickPanel { .. }
                | Self::ToggleQuickPanel { .. }
                | Self::ShowSshApproval(_)
                | Self::ShowBrowserPrompt(BrowserPromptRequest {
                    prompt: vk_ipc::BrowserPrompt::Fill { .. }
                        | vk_ipc::BrowserPrompt::FillCard { .. }
                        | vk_ipc::BrowserPrompt::Pair { .. },
                    ..
                })
        )
    }

    /// Commands that put a window in front of the user, so the app must come forward first.
    const fn shows_a_window(&self) -> bool {
        !matches!(
            self,
            Self::VaultChanged
                | Self::ReloadSettings
                | Self::OfflineChanged(_)
                | Self::SyncFinished(_)
                | Self::Toast { .. }
                | Self::SshAgentFailed(_)
                | Self::SshRemembered(_)
                | Self::HotkeyIssues(_)
                | Self::HotkeyBindings { .. }
                | Self::ActivationToken(_)
                | Self::ShowBrowserPrompt(BrowserPromptRequest {
                    prompt: vk_ipc::BrowserPrompt::Save { .. }
                        | vk_ipc::BrowserPrompt::AddAddress { .. }
                        | vk_ipc::BrowserPrompt::Passkey { .. },
                    ..
                })
        )
    }
}

#[cfg(test)]
mod target_tests {
    use super::*;

    fn target() -> TypingTarget {
        TypingTarget {
            pid: 1,
            name: "the previous window".to_owned(),
        }
    }

    #[test]
    fn a_focused_vaultkeeper_window_leaves_no_typing_target() {
        assert_eq!(usable_target(Some(target()), true), None);
    }

    #[test]
    fn without_own_focus_the_requested_target_is_kept() {
        assert_eq!(usable_target(Some(target()), false), Some(target()));
        assert_eq!(usable_target(None, false), None);
    }
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use tokio::sync::oneshot;
    use vk_ipc::BrowserPrompt;

    #[test]
    fn save_prompts_do_not_request_activation() {
        let (reply, _receiver) = oneshot::channel();
        let command = UiCommand::ShowBrowserPrompt(BrowserPromptRequest {
            prompt: BrowserPrompt::Save {
                browser: "Firefox".into(),
                host: "example.com".into(),
                username: "user".into(),
                update_of: None,
                choices: vec![],
                return_to: None,
                generated: false,
                allow_new: false,
            },
            reply,
        });
        assert!(!command.shows_a_window());
    }
}
