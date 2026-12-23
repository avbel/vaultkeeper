//! Manager list pane: select mode and the batch actions on the checked items.

use std::sync::Arc;
use vk_i18n::Message;

use slint::SharedString;
use vk_vault::{
    VaultService,
    model::{BatchAction, Filter, ItemId},
};

use super::{App, handler};
use crate::{
    keymap::Command,
    rows::Selection,
    ui::{BatchCode, ListPane, ManagerWindow},
    viewmodel,
};

impl<S: VaultService> App<S> {
    pub(super) fn bind_manager_batch(&self, window: &ManagerWindow) {
        window.on_start_selecting(handler!(self, |app| app.start_selecting(None)));
        window.on_stop_selecting(handler!(self, |app| app.stop_selecting()));
        window.on_row_check_clicked(handler!(self, |app, row| app.check_row(row)));
        window.on_select_all(handler!(self, |app| app.check_all(true)));
        window.on_deselect_all(handler!(self, |app| app.check_all(false)));
        window.on_batch_move(handler!(self, |app, index| app.batch_move(index)));
        window.on_batch_run(handler!(self, |app, code| app.run_batch(action_of(code))));
    }

    /// Select mode is for items; an open form keeps its own list, and a running batch its own
    /// selection.
    fn start_selecting(&self, first: Option<usize>) {
        let allowed = !self.editing()
            && !self.batch_busy()
            && !self.in_send_mode()
            && !self.in_emergency_mode();
        if !allowed {
            return;
        }
        self.clear_detail();
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.rows.set_selecting(true, first);
            manager.window.set_confirm_empty_trash(false);
        }
        self.refresh_selection_bar();
    }

    /// In select mode ↑↓ move a cursor over the rows and Return checks the row under it; item
    /// commands have nothing to act on.
    pub(super) fn selecting_command(&self, command: Command) -> bool {
        match command {
            Command::Escape => {
                self.stop_selecting();
                true
            }
            Command::SelectAll => self.select_all_command(),
            Command::Up => self.move_check_cursor(-1),
            Command::Down => self.move_check_cursor(1),
            Command::CopyPassword => {
                let row = self
                    .manager
                    .borrow()
                    .as_ref()
                    .map_or(-1, |manager| manager.window.get_selected());
                if row >= 0 {
                    self.check_row(row);
                }
                true
            }
            Command::Settings
            | Command::FilterKind(_)
            | Command::Lock
            | Command::ToggleSidebar
            | Command::FocusSearch
            | Command::QuickPanel
            | Command::CloseWindow
            | Command::Quit => self.shared_command(command),
            Command::CopyUsername
            | Command::CopyTotp
            | Command::AutoType
            | Command::OpenInManager
            | Command::Edit
            | Command::ToggleFavorite
            | Command::New
            | Command::Generator => false,
        }
    }

    fn move_check_cursor(&self, delta: i32) -> bool {
        if let Some(manager) = self.manager.borrow().as_ref() {
            let count = to_i32(manager.rows.len());
            if count > 0 {
                let row = (manager.window.get_selected() + delta).clamp(0, count - 1);
                manager.window.set_keyboard_nav(true);
                manager.window.set_selected(row);
                manager.window.invoke_scroll_to(row);
            }
        }
        true
    }

    pub(super) fn stop_selecting(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.rows.set_selecting(false, None);
            manager.window.set_batch_confirm(-1);
            manager.window.set_batch_naming(false);
            manager
                .window
                .set_batch_naming_error(SharedString::default());
        }
        self.refresh_selection_bar();
    }

    pub(super) fn selecting(&self) -> bool {
        self.manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.rows.is_selecting())
    }

    /// A click in select mode checks the row; ⌘-click outside it starts select mode there.
    fn check_row(&self, row: i32) {
        let Ok(row) = usize::try_from(row) else {
            return;
        };
        if !self.selecting() {
            self.start_selecting(Some(row));
            return;
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.rows.toggle(row);
        }
        self.refresh_selection_bar();
    }

    /// ⌘A in select mode checks every listed item; outside it the search field keeps the key.
    pub(super) fn select_all_command(&self) -> bool {
        if !self.selecting() {
            return false;
        }
        self.check_all(true);
        true
    }

    fn check_all(&self, on: bool) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            if on {
                manager.rows.check_all();
            } else {
                manager.rows.uncheck_all();
            }
        }
        self.refresh_selection_bar();
    }

    fn batch_move(&self, index: i32) {
        let folder = self.manager.borrow().as_ref().and_then(|manager| {
            usize::try_from(index)
                .ok()
                .and_then(|index| manager.folder_choices.get(index).cloned())
        });
        if let Some(folder) = folder {
            self.run_batch(BatchAction::Move(folder));
        }
    }

    /// Sends the checked items in one batch. The list stays as it is until the batch is over,
    /// then refreshes once and leaves select mode.
    fn run_batch(&self, action: BatchAction) {
        let Some(ids) = self.checked_for_batch() else {
            return;
        };
        let folder = match &action {
            BatchAction::Move(Some(id)) => self.folder_name(id),
            _ => None,
        };
        let status = status_text(&action, ids.len(), folder.as_deref());
        self.set_batch_busy(true, status);
        let vault = Arc::clone(&self.vault);
        let wanted = ids.len();
        self.exec.spawn(
            async move {
                let result = vault.batch(&ids, &action).await;
                (action, result)
            },
            handler!(self, |app, outcome| {
                let (action, result) = outcome;
                match result {
                    Ok(changed) => app.toast(done_text(&action, changed, wanted), false),
                    Err(error) => app.toast(viewmodel::error_text(&error), true),
                }
                app.set_batch_busy(false, "".into());
                app.stop_selecting();
                app.on_vault_changed();
            }),
        );
    }

    /// The checked items, when a batch may start on them now.
    pub(super) fn checked_for_batch(&self) -> Option<Vec<ItemId>> {
        let ids = {
            let guard = self.manager.borrow();
            let manager = guard.as_ref()?;
            if manager.batch_busy {
                return None;
            }
            manager.rows.checked_ids()
        };
        (!ids.is_empty() && self.require_online()).then_some(ids)
    }

    pub(super) fn set_batch_busy(&self, busy: bool, status: Message) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.batch_busy = busy;
            self.show_text(
                &manager.window,
                ManagerWindow::get_batch_status,
                ManagerWindow::set_batch_status,
                status,
            );
            manager.window.set_batch_busy(busy);
        }
    }

    pub(super) fn batch_busy(&self) -> bool {
        self.manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.batch_busy)
    }

    fn folder_name(&self, id: &str) -> Option<String> {
        self.manager.borrow().as_ref().and_then(|manager| {
            manager
                .folders
                .iter()
                .find(|known| &*known.id == id)
                .map(|known| known.name.to_string())
        })
    }

    /// Pushes the select-mode state and the list's numbers to the bar above it.
    pub(super) fn refresh_selection_bar(&self) {
        let editing = self.editing();
        let guard = self.manager.borrow();
        let Some(manager) = guard.as_ref() else {
            return;
        };
        let Selection {
            checked,
            hidden,
            all_checked,
            any_selectable,
        } = manager.rows.selection();
        let window = &manager.window;
        window.set_selecting(manager.rows.is_selecting());
        window.set_checked_count(to_i32(checked));
        window.set_hidden_count(to_i32(hidden));
        window.set_all_checked(all_checked);
        window.set_can_select(any_selectable && !editing);
        window.set_item_count(to_i32(manager.rows.total()));
        window.set_list_pane(list_pane(&manager.filter));
        // The new-folder field acts on the checked items; with none left it has no purpose.
        if checked == 0 {
            window.set_batch_naming(false);
        }
        // Filtered to a folder, a new one most likely belongs inside it.
        let prefix = match &manager.filter.folder {
            Some(Some(id)) => manager
                .folders
                .iter()
                .find(|folder| folder.id == *id)
                .map(|folder| format!("{}/", folder.name))
                .unwrap_or_default(),
            _ => String::new(),
        };
        window.set_batch_naming_prefix(prefix.into());
    }
}

fn to_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

const fn list_pane(filter: &Filter) -> ListPane {
    if filter.trash {
        ListPane::Trash
    } else if filter.archive {
        ListPane::Archive
    } else {
        ListPane::Items
    }
}

const fn action_of(code: BatchCode) -> BatchAction {
    match code {
        BatchCode::Trash => BatchAction::Trash,
        BatchCode::Restore => BatchAction::Restore,
        BatchCode::Archive => BatchAction::Archive,
        BatchCode::Unarchive => BatchAction::Unarchive,
        BatchCode::Delete => BatchAction::DeletePermanently,
    }
}

/// The line under the spinner while a batch runs; `folder` names a move's destination.
pub(super) fn status_text(action: &BatchAction, count: usize, folder: Option<&str>) -> Message {
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    match (action, folder) {
        (BatchAction::Move(Some(_)), Some(folder)) => vk_i18n::msg("batch-moving-to")
            .with("count", count)
            .with("folder", folder),
        (BatchAction::Move(_), _) => {
            vk_i18n::msg("batch-removing-from-folders").with("count", count)
        }
        (BatchAction::Trash, _) => vk_i18n::msg("batch-trashing").with("count", count),
        (BatchAction::Restore, _) => vk_i18n::msg("batch-restoring").with("count", count),
        (BatchAction::Archive, _) => vk_i18n::msg("batch-archiving").with("count", count),
        (BatchAction::Unarchive, _) => vk_i18n::msg("batch-unarchiving").with("count", count),
        (BatchAction::DeletePermanently, _) => vk_i18n::msg("batch-deleting").with("count", count),
    }
}

fn done_text(action: &BatchAction, changed: usize, wanted: usize) -> Message {
    let count = i64::try_from(changed).unwrap_or(i64::MAX);
    if changed == wanted {
        let key = match action {
            BatchAction::Move(_) => "batch-done-moved",
            BatchAction::Trash => "batch-done-trashed",
            BatchAction::Restore => "batch-done-restored",
            BatchAction::Archive => "batch-done-archived",
            BatchAction::Unarchive => "batch-done-unarchived",
            BatchAction::DeletePermanently => "batch-done-deleted",
        };
        vk_i18n::msg(key).with("count", count)
    } else {
        let left = i64::try_from(wanted - changed.min(wanted)).unwrap_or(i64::MAX);
        let key = match action {
            BatchAction::Move(_) => "batch-done-partial-moved",
            BatchAction::Trash => "batch-done-partial-trashed",
            BatchAction::Restore => "batch-done-partial-restored",
            BatchAction::Archive => "batch-done-partial-archived",
            BatchAction::Unarchive => "batch-done-partial-unarchived",
            BatchAction::DeletePermanently => "batch-done-partial-deleted",
        };
        vk_i18n::msg(key).with("count", count).with("left", left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_progress_line_names_the_action_and_the_destination() {
        let travel = BatchAction::Move(Some("f-travel".into()));
        assert_eq!(
            status_text(&travel, 2, Some("Travel")).to_string(),
            "Moving 2 items to Travel…"
        );
        assert_eq!(
            status_text(&BatchAction::Move(None), 1, None).to_string(),
            "Taking 1 item out of their folders…"
        );
        assert_eq!(
            status_text(&BatchAction::DeletePermanently, 3, None).to_string(),
            "Deleting 3 items permanently…"
        );
    }

    #[test]
    fn the_toast_says_how_many_changed_and_why_some_did_not() {
        assert_eq!(
            done_text(&BatchAction::Archive, 3, 3).to_string(),
            "Archived 3 items"
        );
        assert_eq!(
            done_text(&BatchAction::Trash, 1, 1).to_string(),
            "Moved to the trash: 1 item"
        );
        assert_eq!(
            done_text(&BatchAction::Move(None), 4, 5).to_string(),
            "Moved 4 items; 1 changed elsewhere or already done"
        );
    }
}
