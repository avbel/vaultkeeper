//! Moving into a folder named on the spot, from the list bar's batch Move or the detail pane's
//! folder picker. A name that matches an existing folder, even only by case, reuses it: near
//! duplicates are almost always typos, and the sidebar still creates any folder deliberately.

use std::sync::Arc;
use vk_i18n::Message;

use slint::SharedString;
use vk_vault::{
    VaultService,
    model::{BatchAction, FolderView, ItemDraft},
};

use super::{App, handler};
use crate::{
    ui::{FolderNameCheck, ManagerWindow},
    viewmodel,
};

/// How a move into a named folder ended.
enum Outcome<T> {
    /// The folder could not be created, so nothing moved.
    NotCreated(vk_vault::Error),
    Moved {
        folder: FolderView,
        created: bool,
        result: vk_vault::Result<T>,
    },
}

impl<S: VaultService> App<S> {
    pub(super) fn bind_manager_new_folder(&self, window: &ManagerWindow) {
        window.on_check_folder_name(handler!(self, FolderNameCheck::default(), |app, text| app
            .check_folder_name(&text)));
        window.on_batch_move_new(handler!(self, |app, text| app.batch_move_new(&text)));
        window.on_move_to_new_folder(handler!(self, |app, text| app.move_to_new_folder(&text)));
    }

    fn check_folder_name(&self, text: &str) -> FolderNameCheck {
        let Some(name) = folder_name(text) else {
            return FolderNameCheck::default();
        };
        match self.existing_folder(&name) {
            Some(folder) => FolderNameCheck {
                state: 2,
                existing: folder.name.as_ref().into(),
            },
            None => FolderNameCheck {
                state: 1,
                existing: SharedString::default(),
            },
        }
    }

    /// Looked up when the move starts, not when the field opened: a sync may have brought the
    /// folder in between.
    fn existing_folder(&self, name: &str) -> Option<FolderView> {
        let guard = self.manager.borrow();
        existing(&guard.as_ref()?.folders, name).cloned()
    }

    fn batch_move_new(&self, text: &str) {
        let Some(name) = folder_name(text) else {
            return;
        };
        let Some(ids) = self.checked_for_batch() else {
            return;
        };
        let existing = self.existing_folder(&name);
        let wanted = ids.len();
        let status = match &existing {
            Some(folder) => super::manager_batch::status_text(
                &BatchAction::Move(Some(Arc::clone(&folder.id))),
                wanted,
                Some(&folder.name),
            ),
            None => vk_i18n::msg("folder-creating-and-moving")
                .with("name", name.as_str())
                .with("count", i64::try_from(wanted).unwrap_or(i64::MAX)),
        };
        self.set_batch_busy(true, status);
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager
                .window
                .set_batch_naming_error(SharedString::default());
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move {
                let (folder, created) = match folder_for(&*vault, &name, existing).await {
                    Ok(found) => found,
                    Err(error) => return Outcome::NotCreated(error),
                };
                let action = BatchAction::Move(Some(Arc::clone(&folder.id)));
                let result = vault.batch(&ids, &action).await;
                Outcome::Moved {
                    folder,
                    created,
                    result,
                }
            },
            handler!(self, |app, outcome| {
                app.set_batch_busy(false, "".into());
                match outcome {
                    Outcome::Moved {
                        folder,
                        created,
                        result,
                    } => {
                        match result {
                            Ok(changed) => {
                                app.toast(
                                    moved_text(changed, wanted, &folder.name, created),
                                    false,
                                );
                            }
                            Err(error) => {
                                app.toast(move_failed_text(&folder.name, created, &error), true);
                            }
                        }
                        app.stop_selecting();
                        app.on_vault_changed();
                    }
                    // The field stays open with the name, so trying again is one Enter.
                    Outcome::NotCreated(error) => {
                        let text = not_created_text(&error);
                        if let Some(manager) = app.manager.borrow().as_ref() {
                            app.show_text(
                                &manager.window,
                                ManagerWindow::get_batch_naming_error,
                                ManagerWindow::set_batch_naming_error,
                                text,
                            );
                        }
                    }
                }
            }),
        );
    }

    fn move_to_new_folder(&self, text: &str) {
        let Some(name) = folder_name(text) else {
            return;
        };
        let busy = self
            .manager
            .borrow()
            .as_ref()
            .is_none_or(|manager| manager.window.get_detail_folder_busy());
        if busy || !self.require_online() {
            return;
        }
        let Some((id, draft)) = self.selected_draft() else {
            return;
        };
        let existing = self.existing_folder(&name);
        if existing.as_ref().map(|folder| &folder.id) == draft.folder_id.as_ref() {
            self.close_detail_naming();
            return;
        }
        self.set_detail_folder_busy(true, None);
        let vault = Arc::clone(&self.vault);
        let item = id.clone();
        self.exec.spawn(
            async move {
                let (folder, created) = match folder_for(&*vault, &name, existing).await {
                    Ok(found) => found,
                    Err(error) => return Outcome::NotCreated(error),
                };
                let moved = ItemDraft {
                    folder_id: Some(Arc::clone(&folder.id)),
                    ..draft
                };
                let result = vault.save(Some(id), moved).await;
                Outcome::Moved {
                    folder,
                    created,
                    result,
                }
            },
            handler!(self, |app, outcome| {
                // Another item may be shown by now; its field is not this move's to touch.
                let still_shown = app
                    .manager
                    .borrow()
                    .as_ref()
                    .is_some_and(|manager| manager.selected.as_ref() == Some(&item));
                match outcome {
                    Outcome::Moved {
                        folder,
                        created,
                        result,
                    } => {
                        app.set_detail_folder_busy(false, None);
                        if still_shown {
                            app.close_detail_naming();
                        }
                        match result {
                            Ok(_) if created => {
                                app.toast(
                                    vk_i18n::msg("folder-moved-to-new")
                                        .with("folder", folder.name.as_ref()),
                                    false,
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                app.toast(move_failed_text(&folder.name, created, &error), true);
                            }
                        }
                        app.on_vault_changed();
                    }
                    Outcome::NotCreated(error) if still_shown => {
                        app.set_detail_folder_busy(false, Some(not_created_text(&error)));
                    }
                    Outcome::NotCreated(error) => {
                        app.set_detail_folder_busy(false, None);
                        app.toast(not_created_text(&error), true);
                    }
                }
            }),
        );
    }

    fn set_detail_folder_busy(&self, busy: bool, error: Option<Message>) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_detail_folder_busy(busy);
            self.show_text(
                &manager.window,
                ManagerWindow::get_detail_folder_error,
                ManagerWindow::set_detail_folder_error,
                error.unwrap_or_else(|| "".into()),
            );
        }
    }

    /// The detail pane's field belongs to the item it was opened for.
    pub(super) fn close_detail_naming(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_detail_naming_folder(false);
            manager
                .window
                .set_detail_folder_error(SharedString::default());
        }
    }
}

/// The folder to move into and whether it was just created.
async fn folder_for(
    vault: &impl VaultService,
    name: &str,
    existing: Option<FolderView>,
) -> vk_vault::Result<(FolderView, bool)> {
    match existing {
        Some(folder) => Ok((folder, false)),
        None => vault.create_folder(name).await.map(|folder| (folder, true)),
    }
}

/// `raw` as a folder path: each `/`-separated part trimmed, none of them empty. `None` for a
/// blank name, a leading or trailing `/`, or `//`.
pub(super) fn folder_name(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split('/').map(str::trim).collect();
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(parts.join("/"))
}

/// The folder `name` means: one with exactly that path, else one differing only by case.
pub(super) fn existing<'a>(folders: &'a [FolderView], name: &str) -> Option<&'a FolderView> {
    let path = |folder: &FolderView| folder_name(&folder.name);
    folders
        .iter()
        .find(|folder| path(folder).as_deref() == Some(name))
        .or_else(|| {
            let wanted = name.to_lowercase();
            folders
                .iter()
                .find(|folder| path(folder).is_some_and(|known| known.to_lowercase() == wanted))
        })
}

fn moved_text(changed: usize, wanted: usize, folder: &str, created: bool) -> Message {
    let count = i64::try_from(changed).unwrap_or(i64::MAX);
    if changed == wanted {
        let key = if created {
            "folder-moved-new"
        } else {
            "folder-moved"
        };
        vk_i18n::msg(key)
            .with("count", count)
            .with("folder", folder)
    } else {
        let left = i64::try_from(wanted - changed.min(wanted)).unwrap_or(i64::MAX);
        let key = if created {
            "folder-moved-new-partial"
        } else {
            "folder-moved-partial"
        };
        vk_i18n::msg(key)
            .with("count", count)
            .with("folder", folder)
            .with("left", left)
    }
}

fn move_failed_text(folder: &str, created: bool, error: &vk_vault::Error) -> Message {
    let error = viewmodel::error_text(error);
    if created {
        vk_i18n::msg("folder-created-move-failed")
            .with("folder", folder)
            .with("error", error)
    } else {
        error
    }
}

fn not_created_text(error: &vk_vault::Error) -> Message {
    vk_i18n::msg("folder-create-failed").with("error", viewmodel::error_text(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(id: &str, name: &str) -> FolderView {
        FolderView {
            id: Arc::from(id),
            name: Arc::from(name),
        }
    }

    #[test]
    fn a_folder_path_is_trimmed_per_part_and_refuses_empty_parts() {
        assert_eq!(
            folder_name("  Work / Infra "),
            Some("Work/Infra".to_owned())
        );
        assert_eq!(folder_name("Travel"), Some("Travel".to_owned()));
        for bad in ["", "   ", "/Travel", "Travel/", "Work//Infra", " / "] {
            assert_eq!(folder_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_existing_folder_matches_exactly_first_then_by_case() {
        let folders = [
            folder("f1", "Travel"),
            folder("f2", "travel"),
            folder("f3", "Work/Infra"),
        ];
        assert_eq!(existing(&folders, "travel").map(|f| &*f.id), Some("f2"));
        assert_eq!(existing(&folders, "TRAVEL").map(|f| &*f.id), Some("f1"));
        assert_eq!(existing(&folders, "work/infra").map(|f| &*f.id), Some("f3"));
        assert!(existing(&folders, "Work").is_none());
    }

    #[test]
    fn the_toast_says_whether_the_folder_is_new() {
        assert_eq!(
            moved_text(3, 3, "Travel", true).to_string(),
            "Moved 3 items to new folder Travel"
        );
        assert_eq!(
            moved_text(1, 1, "Travel", false).to_string(),
            "Moved 1 item to Travel"
        );
        assert_eq!(
            moved_text(2, 3, "Travel", false).to_string(),
            "Moved 2 items to Travel; 1 changed elsewhere or already done"
        );
    }
}
