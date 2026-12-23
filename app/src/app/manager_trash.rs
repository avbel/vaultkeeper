//! Manager list pane: the Trash bar's "Empty trash", which deletes every trashed item the
//! account may edit in one go.

use std::sync::Arc;

use vk_vault::VaultService;

use super::{App, handler};
use crate::{ui::ManagerWindow, viewmodel};

impl<S: VaultService> App<S> {
    pub(super) fn bind_manager_trash(&self, window: &ManagerWindow) {
        window.on_empty_trash(handler!(self, |app| app.empty_trash()));
    }

    fn empty_trash(&self) {
        if !self.require_online() {
            return;
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.empty_trash().await },
            handler!(self, |app, result| {
                match result {
                    Ok(deleted) => app.toast(emptied_text(deleted), false),
                    Err(error) => app.toast(viewmodel::error_text(&error), true),
                }
                app.on_vault_changed();
            }),
        );
    }
}

fn emptied_text(deleted: usize) -> vk_i18n::Message {
    if deleted == 0 {
        vk_i18n::msg("trash-empty-none")
    } else {
        vk_i18n::msg("trash-empty-done").with("count", i64::try_from(deleted).unwrap_or(i64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::emptied_text;

    #[test]
    fn the_toast_names_how_many_items_went() {
        assert_eq!(emptied_text(1).to_string(), "Deleted 1 item permanently");
        assert_eq!(emptied_text(3).to_string(), "Deleted 3 items permanently");
        assert!(emptied_text(0).to_string().contains("read-only"));
    }
}
