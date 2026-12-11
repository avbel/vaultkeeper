use std::{
    future::ready,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use vk_ipc::{
    SendPrefill, UiCommand,
    cli_access::{self, Listener, NewSend, Pending, Request, Response},
};
use vk_vault::{
    Error, VaultService,
    model::{SendDraft, SessionState},
};
use zeroize::Zeroizing;

use super::{Daemon, guard};
use crate::{
    os::layout::cli_endpoint,
    send_view::{self, SendForm},
    viewmodel,
};

const UNLOCK_PROMPT_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct CliAccessState {
    listener: Mutex<Option<Listener>>,
    last_prompt: Mutex<Option<Instant>>,
}

impl CliAccessState {
    pub(super) fn stop(&self) {
        guard(&self.listener).take();
    }
}

impl Daemon {
    pub(super) fn reconcile_cli_access(self: &Arc<Self>) {
        let mut listener = guard(&self.cli_access.listener);
        if !self.settings().cli_access || self.quitting.load(Ordering::SeqCst) {
            listener.take();
            return;
        }
        if listener.is_some() {
            return;
        }
        let daemon = Arc::downgrade(self);
        let _runtime = self.runtime.enter();
        match cli_access::serve(
            cli_endpoint(&self.data_dir),
            self.vault.changes(),
            cfg!(target_os = "linux")
                .then(vk_platform::install_kind::current_install_path)
                .flatten(),
            move |request| match daemon.upgrade() {
                Some(daemon) => daemon.answer_cli(request),
                None => Box::pin(ready(Response::Unavailable)),
            },
        ) {
            Ok(started) => *listener = Some(started),
            Err(error) => tracing::error!(%error, "cannot start the CLI listener"),
        }
    }

    fn answer_cli(self: &Arc<Self>, request: Request) -> Pending {
        let settings = self.settings();
        if !settings.cli_access || self.quitting.load(Ordering::SeqCst) {
            return Box::pin(ready(Response::Unavailable));
        }
        let result = match request {
            Request::ListKeys => self.vault.cli_login_keys().map(Response::Keys),
            Request::GetFields { key } => self.vault.cli_login_fields(&key).map(Response::Fields),
            Request::GetValue {
                key,
                field,
                allow_private,
            } => self
                .vault
                .cli_login_value(&key, &field, allow_private)
                .map(|value| value.map_or(Response::PrivateField, Response::Value)),
            Request::GetValues { fields, .. } if fields.len() > cli_access::MAX_VALUES => {
                Ok(Response::Unavailable)
            }
            Request::GetValues {
                fields,
                allow_private,
            } => self
                .vault
                .cli_login_values(&fields, allow_private)
                .map(Response::Values),
            Request::Send {
                send,
                immediately: false,
            } => {
                self.send_command(UiCommand::ShowNewSend {
                    prefill: Some(SendPrefill {
                        lifetime: send.lifetime,
                        draft: Box::new(prefill(send).into()),
                    }),
                });
                Ok(Response::SendOpened)
            }
            Request::Send { .. } if !settings.cli_sends => Ok(Response::SendsDisabled),
            Request::Send { send, .. } => return self.create_cli_send(send),
        };
        Box::pin(ready(self.cli_response(result)))
    }

    /// Checks the Send as the New Send form does, then creates it on the runtime, so a CLI that
    /// gives up early still leaves a finished Send behind, never half of one.
    fn create_cli_send(self: &Arc<Self>, send: NewSend) -> Pending {
        let draft = match send_view::build_draft(form(send, unix_now()), None) {
            Ok(draft) => draft,
            Err(message) => return Box::pin(ready(Response::SendFailed(message.to_owned()))),
        };
        let unavailable = match self.vault.state() {
            SessionState::Unlocked { .. } => None,
            SessionState::Locked { .. } => Some(Error::Locked),
            SessionState::LoggedOut => Some(Error::LoggedOut),
        };
        if let Some(error) = unavailable {
            return Box::pin(ready(self.cli_response(Err(error))));
        }
        if self.vault.is_offline() {
            return Box::pin(ready(Response::Offline));
        }
        let daemon = Arc::clone(self);
        let created = self.runtime.spawn(async move {
            let saved = match daemon.vault.save_send(None, draft).await {
                Ok(saved) => saved,
                Err(error) => return Response::SendFailed(viewmodel::error_text(&error)),
            };
            match daemon.vault.send_link(&saved.id) {
                Ok(link) => {
                    let clear_after = daemon.settings().clipboard_clear.duration();
                    if let Err(error) = daemon.clipboard.copy(&link, clear_after) {
                        tracing::warn!(%error, "the new Send's link was not copied");
                    }
                    Response::SendLink(link)
                }
                // The Send exists; saying it failed would invite a duplicate.
                Err(error) => Response::SendLinkUnavailable(viewmodel::error_text(&error)),
            }
        });
        Box::pin(async move { created.await.unwrap_or(Response::Unavailable) })
    }

    fn cli_response(self: &Arc<Self>, result: vk_vault::Result<Response>) -> Response {
        match result {
            Ok(response) => response,
            Err(Error::Locked) => {
                self.prompt_for_cli_unlock();
                Response::Locked
            }
            Err(Error::LoggedOut) => Response::LoggedOut,
            Err(Error::NotFound) => Response::NotFound,
            Err(Error::NoSuchField) => Response::NoSuchField,
            Err(_) => Response::Unavailable,
        }
    }

    fn prompt_for_cli_unlock(self: &Arc<Self>) {
        let mut last_prompt = guard(&self.cli_access.last_prompt);
        let now = Instant::now();
        if !prompt_due(*last_prompt, now) {
            return;
        }
        if self.settings().cli_access && !self.quitting.load(Ordering::SeqCst) {
            *last_prompt = Some(now);
            // The CLI wants only the unlock, so no window opens after it.
            self.send_command(UiCommand::UnlockInTray);
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The New Send form's fields for `send`, as the CLI gave them.
fn form(send: NewSend, now: i64) -> SendForm {
    SendForm {
        name: send.name,
        is_file: false,
        text: send.text,
        hidden: send.hidden,
        deletion_date: now.saturating_add(send.lifetime),
        password: send.password,
        max_views: send.max_views,
        hide_email: send.hide_email,
        notes: send.notes,
    }
}

/// What the New Send form opens with; the user checks and saves it there. The form sets the
/// deletion date from the lifetime when it opens.
fn prefill(send: NewSend) -> SendDraft {
    SendDraft {
        max_access_count: send_view::parse_max_views(&send.max_views).ok().flatten(),
        password: Some(send.password).filter(|password: &Zeroizing<String>| !password.is_empty()),
        name: send.name,
        text: send.text,
        hidden: send.hidden,
        notes: send.notes,
        deletion_date: 0,
        expiration_date: None,
        hide_email: send.hide_email,
        disabled: false,
        has_password: false,
    }
}

/// A burst of locked CLI calls (a script reading several fields) raises one unlock prompt.
fn prompt_due(last_prompt: Option<Instant>, now: Instant) -> bool {
    last_prompt.is_none_or(|time| now.duration_since(time) >= UNLOCK_PROMPT_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_calls_prompt_once_per_interval() {
        let start = Instant::now();
        assert!(prompt_due(None, start));
        assert!(!prompt_due(Some(start), start));
        let just_before = UNLOCK_PROMPT_INTERVAL.saturating_sub(Duration::from_millis(1));
        assert!(!prompt_due(Some(start), start + just_before));
        assert!(prompt_due(Some(start), start + UNLOCK_PROMPT_INTERVAL));
    }
}
