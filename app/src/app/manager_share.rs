//! Manager detail "Share": the shown login, card, SSH key, bank account, driver's license or
//! passport goes out as a one-view Send that is deleted after a day, and its link stays on the
//! clipboard.

use std::sync::Arc;

use vk_vault::{VaultService, model::SendSummary};

use super::{App, handler};
use crate::{share, viewmodel};

impl<S: VaultService> App<S> {
    pub(super) fn share_selected(&self) {
        if self.share_in_flight.get() {
            return;
        }
        let shown = self.manager.borrow().as_ref().and_then(|manager| {
            let detail = manager.detail.as_ref()?;
            let text = share::share_text(&detail.summary, &detail.draft)?;
            Some((Arc::clone(&detail.summary.name), text))
        });
        let Some((name, text)) = shown else {
            return;
        };
        if !self.require_online() {
            return;
        }
        let send = share::share_draft(&name, text, self.share_now());
        self.set_share_in_flight(true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.save_send(None, send).await },
            handler!(self, |app, result| app.share_created(result)),
        );
    }

    fn share_created(&self, result: vk_vault::Result<SendSummary>) {
        self.set_share_in_flight(false);
        let link = result.and_then(|send| self.vault.send_link(&send.id));
        self.on_vault_changed();
        let link = match link {
            Ok(link) => link,
            Err(error) => {
                self.toast(viewmodel::error_text(&error), true);
                return;
            }
        };
        // The link is what the recipient needs, so it is not cleared like a password.
        if self.copy_text_clearing(vk_i18n::msg("share-copy-label-link"), &link, None) {
            let shown = share::short_link(&link);
            self.toast(
                vk_i18n::msg("share-copied-toast").with("shown", shown),
                false,
            );
        }
    }

    fn set_share_in_flight(&self, busy: bool) {
        self.share_in_flight.set(busy);
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_share_busy(busy);
        }
    }

    fn share_now(&self) -> i64 {
        i64::try_from(self.hooks.clock.unix_now()).unwrap_or(i64::MAX)
    }
}
