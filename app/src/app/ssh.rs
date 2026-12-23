//! SSH sign approvals: one prompt at a time, auto-deny after 30 s. A request that arrives while
//! the vault is locked shows the lock screen first and its prompt after the unlock.
//!
//! "Don't ask again for this key" (a few minutes, or until lock) is kept by the daemon, keyed by
//! cipher id: displayed fingerprints can be empty or shared between items, so the UI must not
//! decide on them.
//!
//! "SSH requires Touch ID" is enforced by the daemon after it gets the approval, so a decision
//! here is final the moment it is made. Every queued request gets its own id, and each prompt's
//! buttons and timer answer only that id: an event from an old prompt can never decide a newer
//! request.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use slint::{ComponentHandle, ModelRc, SharedString, Timer, VecModel};
use tokio::sync::oneshot;
use vk_ipc::{SshDecision, SshRemember};
use vk_vault::{
    VaultService,
    model::{ItemId, SessionState},
};
use zeroize::Zeroizing;

use super::{App, handler, hide, retire, show_prompt};
use crate::{
    hooks::TypingTarget,
    settings::{LockTimeout, SshApproval},
    ui::SshPrompt,
    viewmodel,
};

pub const SSH_TIMEOUT: Duration = Duration::from_secs(30);

/// What the integration step builds from a `vk_ssh::ApprovalRequest` plus the vault's key data.
#[derive(Debug)]
pub struct SshApprovalRequest {
    pub process: vk_i18n::Message,
    pub pid: Option<u32>,
    pub key_name: vk_i18n::Message,
    pub fingerprint: String,
    /// The vault item behind the key, to look up and record its master password confirmation.
    pub cipher_id: String,
    /// The item asks for the master password: approving needs a verified one.
    pub reprompt: bool,
    /// e.g. "git commit signing" or "agent forwarding".
    pub purpose: Option<vk_i18n::Message>,
    /// The app in front when the request arrived; it gets the front back after the answer.
    pub return_to: Option<TypingTarget>,
    /// Dropping it counts as deny.
    pub reply: oneshot::Sender<SshDecision>,
}

/// What the prompt's "Don't ask again for this key" list offers; the first entry is the default.
struct RememberChoice {
    label: &'static str,
    short: &'static str,
    remember: SshRemember,
}

const REMEMBER_CHOICES: [RememberChoice; 6] = [
    RememberChoice {
        label: "ssh-remember-ask",
        short: "",
        remember: SshRemember::No,
    },
    RememberChoice {
        label: "ssh-remember-5m",
        short: "ssh-remember-5m-short",
        remember: SshRemember::Minutes(5),
    },
    RememberChoice {
        label: "ssh-remember-15m",
        short: "ssh-remember-15m-short",
        remember: SshRemember::Minutes(15),
    },
    RememberChoice {
        label: "ssh-remember-30m",
        short: "ssh-remember-30m-short",
        remember: SshRemember::Minutes(30),
    },
    RememberChoice {
        label: "ssh-remember-1h",
        short: "ssh-remember-1h-short",
        remember: SshRemember::Minutes(60),
    },
    RememberChoice {
        label: "ssh-remember-until-lock",
        short: "ssh-remember-until-lock-short",
        remember: SshRemember::UntilLock,
    },
];

/// A vault that never locks by itself has no "until lock" that ends: the daemon would cap it at an
/// hour anyway, so the list does not promise it.
fn remember_choices(vault_never_locks: bool) -> Vec<&'static RememberChoice> {
    REMEMBER_CHOICES
        .iter()
        .filter(|choice| !(vault_never_locks && choice.remember == SshRemember::UntilLock))
        .collect()
}

struct Queued {
    id: u64,
    request: SshApprovalRequest,
}

#[derive(Default)]
pub(super) struct SshQueue {
    next_id: u64,
    pending: VecDeque<Queued>,
    current: Option<Queued>,
    timeout: Option<Timer>,
    /// The choices the open prompt lists, so its index means the same when the answer comes back.
    choices: Vec<SshRemember>,
}

/// The timer may be the one whose callback is running, so it is dropped later.
fn stop_timer(timer: Option<Timer>) {
    if let Some(timer) = timer {
        timer.stop();
        retire(timer);
    }
}

fn reply(request: SshApprovalRequest, decision: SshDecision) {
    if request.reply.send(decision).is_err() {
        tracing::debug!(
            key = request.key_name.english(),
            "SSH requester went away before the answer"
        );
    }
}

impl SshQueue {
    fn enqueue(&mut self, request: SshApprovalRequest) {
        self.next_id += 1;
        self.pending.push_back(Queued {
            id: self.next_id,
            request,
        });
    }
}

fn label_prompt(
    window: &SshPrompt,
    request: &SshApprovalRequest,
    settings: &crate::settings::Settings,
) {
    let process = match request.pid {
        None => request.process.clone(),
        Some(pid) => vk_i18n::msg("ssh-process-pid")
            .with("process", request.process.clone())
            .with("pid", i64::from(pid)),
    };
    window.set_process(process.to_string().into());
    window.set_key_name(request.key_name.to_string().into());
    let purpose = request.purpose.as_ref();
    window.set_purpose(purpose.map(ToString::to_string).unwrap_or_default().into());
    let choices = remember_choices(settings.lock_timeout == LockTimeout::Never);
    window.set_remember_options(ModelRc::new(VecModel::from(
        choices
            .iter()
            .map(|choice| SharedString::from(vk_i18n::t(choice.label)))
            .collect::<Vec<_>>(),
    )));
    window.set_remember_short(ModelRc::new(VecModel::from(
        choices
            .iter()
            .map(|choice| {
                SharedString::from(if choice.short.is_empty() {
                    String::new()
                } else {
                    vk_i18n::t(choice.short)
                })
            })
            .collect::<Vec<_>>(),
    )));
}

impl<S: VaultService> App<S> {
    pub(super) fn label_ssh_prompt(&self) {
        let queue = self.ssh.borrow();
        if let (Some(window), Some(current)) = (self.ssh_prompt.borrow().as_ref(), &queue.current) {
            label_prompt(window, &current.request, &self.settings.borrow());
        }
    }

    /// Entry point for the agent's approval channel.
    pub fn request_ssh_approval(&self, request: SshApprovalRequest) {
        match self.vault.state() {
            SessionState::LoggedOut => {
                reply(request, SshDecision::DENY);
                return;
            }
            SessionState::Locked { .. } => {
                self.ssh.borrow_mut().enqueue(request);
                // This unlock is for the prompt only: a Manager the lock closed earlier stays
                // closed. A Touch ID prompt already up keeps the window it was started for.
                if !self.right_away_pending() {
                    self.set_target(super::Target::None);
                }
                self.request_unlock(super::unlock::UnlockView::LockWindow);
                return;
            }
            SessionState::Unlocked { .. } => {}
        }
        self.ssh.borrow_mut().enqueue(request);
        self.show_next_ssh_prompt();
    }

    /// Runs after every unlock too, for requests that waited on the lock screen.
    pub(super) fn show_next_ssh_prompt(&self) {
        if self.ssh.borrow().current.is_some()
            || !matches!(self.vault.state(), SessionState::Unlocked { .. })
        {
            return;
        }
        let Some(Queued { id, request }) = self.ssh.borrow_mut().pending.pop_front() else {
            return;
        };
        let window = match SshPrompt::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the SSH prompt; denying");
                reply(request, SshDecision::DENY);
                return;
            }
        };
        self.apply_theme(&window);
        window.set_fingerprint(request.fingerprint.as_str().into());
        window.set_biometric_required(self.settings.borrow().ssh_touch_id);
        let settings = self.settings.borrow().clone();
        window.set_allow_remember(settings.ssh_approval == SshApproval::AllowRemember);
        label_prompt(&window, &request, &settings);
        let choices = remember_choices(settings.lock_timeout == LockTimeout::Never);
        let seconds = i32::try_from(SSH_TIMEOUT.as_secs()).unwrap_or(30);
        window.set_timeout(seconds);
        window.set_seconds_left(seconds);
        window.set_reprompt(self.ssh_password_required(&request));
        window.on_approve(handler!(self, |app, index| {
            app.approve_ssh(id, app.remember_choice(index));
        }));
        window.on_submit_password(handler!(self, |app, password, index| {
            app.verify_ssh_password(
                id,
                Zeroizing::new(password.to_string()),
                app.remember_choice(index),
            );
        }));
        window.on_deny(handler!(self, |app| app.finish_ssh(
            id,
            false,
            SshRemember::No
        )));
        // A compositor can close the prompt itself (Sway's `kill`); the client must not wait for
        // the timeout behind a window that is gone.
        window.window().on_close_requested(handler!(
            self,
            slint::CloseRequestResponse::HideWindow,
            |app| {
                app.finish_ssh(id, false, SshRemember::No);
                slint::CloseRequestResponse::HideWindow
            }
        ));
        let timeout = Timer::default();
        timeout.start(
            slint::TimerMode::SingleShot,
            SSH_TIMEOUT,
            handler!(self, |app| {
                tracing::info!("SSH approval timed out");
                app.finish_ssh(id, false, SshRemember::No);
            }),
        );
        {
            let mut queue = self.ssh.borrow_mut();
            queue.current = Some(Queued { id, request });
            queue.timeout = Some(timeout);
            queue.choices = choices.iter().map(|choice| choice.remember).collect();
        }
        show_prompt(&window, "SSH prompt");
        *self.ssh_prompt.borrow_mut() = Some(window);
    }

    /// The choice behind a prompt's list index; anything out of range asks again next time.
    fn remember_choice(&self, index: i32) -> SshRemember {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.ssh.borrow().choices.get(index).copied())
            .unwrap_or_default()
    }

    fn ssh_password_required(&self, request: &SshApprovalRequest) -> bool {
        request.reprompt
            && !self
                .reprompt_verified
                .borrow()
                .contains(&ItemId(Arc::from(request.cipher_id.as_str())))
    }

    /// The Approve button and Return come here: a protected key is approved only through
    /// `verify_ssh_password`, whatever the window sends.
    fn approve_ssh(&self, id: u64, remember: SshRemember) {
        let protected = self.ssh.borrow().current.as_ref().is_some_and(|current| {
            current.id == id && self.ssh_password_required(&current.request)
        });
        if protected {
            return;
        }
        self.finish_ssh(id, true, remember);
    }

    fn verify_ssh_password(&self, id: u64, password: Zeroizing<String>, remember: SshRemember) {
        if password.is_empty() {
            return;
        }
        let Some(window) = self
            .ssh_prompt
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong)
        else {
            return;
        };
        if window.get_busy()
            || self
                .ssh
                .borrow()
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
        {
            return;
        }
        window.set_password(SharedString::new());
        window.set_password_error(SharedString::new());
        window.set_busy(true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.verify_master_password(password).await },
            handler!(self, |app, result| app
                .ssh_password_checked(id, remember, result)),
        );
    }

    /// A result for a prompt that is already gone (answered, timed out, locked) is dropped.
    fn ssh_password_checked(&self, id: u64, remember: SshRemember, result: vk_vault::Result<bool>) {
        let cipher_id = {
            let queue = self.ssh.borrow();
            match queue.current.as_ref() {
                Some(current) if current.id == id => current.request.cipher_id.clone(),
                _ => return,
            }
        };
        let window = self
            .ssh_prompt
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = &window {
            window.set_busy(false);
        }
        match result {
            Ok(true) => {
                self.reprompt_verified
                    .borrow_mut()
                    .insert(ItemId(Arc::from(cipher_id.as_str())));
                self.finish_ssh(id, true, remember);
            }
            Ok(false) => {
                if let Some(window) = &window {
                    self.show_text(
                        window,
                        SshPrompt::get_password_error,
                        SshPrompt::set_password_error,
                        vk_i18n::msg("browser-wrong-password"),
                    );
                }
            }
            Err(error) => {
                if let Some(window) = &window {
                    self.show_text(
                        window,
                        SshPrompt::get_password_error,
                        SshPrompt::set_password_error,
                        viewmodel::error_text(&error),
                    );
                }
            }
        }
    }

    /// Answers request `id` if it is still the one on screen; anything else is a late event from
    /// a prompt that is already gone and is dropped.
    fn finish_ssh(&self, id: u64, approved: bool, remember: SshRemember) {
        let remember =
            if approved && self.settings.borrow().ssh_approval == SshApproval::AllowRemember {
                remember
            } else {
                SshRemember::No
            };
        let request = {
            let mut queue = self.ssh.borrow_mut();
            if queue
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
            {
                tracing::debug!(id, "SSH decision for a prompt that is gone; ignored");
                return;
            }
            stop_timer(queue.timeout.take());
            queue.current.take().map(|current| current.request)
        };
        let return_to = request
            .as_ref()
            .and_then(|request| request.return_to.clone());
        if let Some(request) = request {
            reply(request, SshDecision { approved, remember });
        }
        self.hooks.dock.hold_window_order();
        if let Some(window) = self.ssh_prompt.borrow_mut().take() {
            hide(&window);
            retire(window);
            self.window_closed();
        }
        self.show_next_ssh_prompt();
        if self.ssh_prompt.borrow().is_some() {
            // The next prompt puts the windows back once it has the keys.
            return;
        }
        if let Some(app) = return_to {
            self.hooks.autotype.give_focus_back(&app);
            self.hooks.dock.restore_window_order();
        } else {
            self.hooks.dock.forget_window_order();
        }
    }

    /// Lock, logout and account switch: deny everything pending.
    pub(super) fn deny_all_ssh(&self) {
        let requests: Vec<SshApprovalRequest> = {
            let mut queue = self.ssh.borrow_mut();
            stop_timer(queue.timeout.take());
            queue
                .current
                .take()
                .into_iter()
                .chain(queue.pending.drain(..))
                .map(|queued| queued.request)
                .collect()
        };
        for request in requests {
            reply(request, SshDecision::DENY);
        }
        if let Some(window) = self.ssh_prompt.borrow_mut().take() {
            hide(&window);
            retire(window);
            self.window_closed();
        }
    }

    /// The lock screen was closed without unlocking: requests waiting behind it are denied.
    pub(super) fn deny_ssh_waiting_for_unlock(&self) {
        if matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            return;
        }
        let waiting: Vec<SshApprovalRequest> = self
            .ssh
            .borrow_mut()
            .pending
            .drain(..)
            .map(|queued| queued.request)
            .collect();
        for request in waiting {
            reply(request, SshDecision::DENY);
        }
    }

    #[must_use]
    pub fn pending_ssh_requests(&self) -> usize {
        let queue = self.ssh.borrow();
        queue.pending.len() + usize::from(queue.current.is_some())
    }
}
