//! Quick Panel: search-first pop-up, 8 rows, copy and dismiss.

use std::{cell::Cell, rc::Rc, time::Duration};

use slint::{CloseRequestResponse, ComponentHandle, ModelRc, SharedString};
use vk_vault::{
    VaultService,
    model::{CopyField, Filter},
};

use super::{App, handler, hide, retire, show_prompt};
use crate::{
    hooks::TypingTarget,
    keymap::{self, Command, Mods},
    rows::RowsModel,
    ui::QuickPanel,
    viewmodel,
};

pub const QUICK_ROWS: usize = 8;

pub(super) struct Quick {
    pub(super) window: QuickPanel,
    pub(super) rows: Rc<RowsModel>,
    /// The query the rows were last filled for: a vault change re-runs it and keeps the
    /// selected item, a new query starts again at the top.
    query: SharedString,
    /// Where auto-type goes: the app in front when the hotkey or tray asked for the panel.
    pub(super) typing_target: Option<TypingTarget>,
    /// A modifier key is down in this window (Linux only; elsewhere never set). Auto-type waits
    /// for the release because the desktop applies held modifiers to the keys it injects.
    pub(super) modifiers_held: Rc<Cell<bool>>,
}

impl<S: VaultService> App<S> {
    /// Opens the panel; while locked it shows an inline master password field instead of results.
    pub(super) fn open_quick_panel(&self) {
        let locked = !matches!(
            self.vault.state(),
            vk_vault::model::SessionState::Unlocked { .. }
        );
        // Clone the handle: showing a window can run its change handlers, which call back in.
        let existing = self
            .quick
            .borrow()
            .as_ref()
            .map(|quick| quick.window.clone_strong());
        let typing_target = self.typing_target.take();
        if let Some(window) = existing {
            if let Some(quick) = self.quick.borrow_mut().as_mut()
                && typing_target.is_some()
            {
                quick.typing_target = typing_target;
            }
            // Switching between the password and search fields moves focus; don't read that as
            // the panel losing focus. `focus-search` re-arms the tracking.
            window.invoke_pause_focus_tracking();
            window.set_locked(locked);
            self.refresh_pin_mode();
            if !locked {
                // Set after an inline unlock; it must not outlive it.
                window.set_password(SharedString::new());
                window.set_unlock_error(SharedString::new());
                self.refresh_quick();
            }
            show_prompt(&window, "quick panel");
            crate::os::ui_window::float_above_all(window.window());
            window.invoke_focus_search();
            return;
        }
        let modifiers_held = Rc::new(Cell::new(false));
        let window = match QuickPanel::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the Quick Panel");
                return;
            }
        };
        self.apply_theme(&window);
        let rows = RowsModel::new(Some(QUICK_ROWS), Rc::clone(&self.site_icons.cache));
        window.set_rows(ModelRc::from(Rc::clone(&rows)));
        self.bind_quick(&window);
        window.set_locked(locked);
        window.set_biometric_available(self.touch_id_enrolled());
        if let Some(origin) = self
            .hooks
            .placement
            .quick_panel_origin(window.get_panel_width(), window.get_panel_height())
        {
            window.window().set_position(origin);
        }
        *self.quick.borrow_mut() = Some(Quick {
            window: window.clone_strong(),
            rows,
            query: SharedString::new(),
            typing_target,
            modifiers_held: Rc::clone(&modifiers_held),
        });
        self.refresh_pin_mode();
        if !locked {
            self.refresh_quick();
        }
        show_prompt(&window, "quick panel");
        crate::os::ui_window::float_above_all(window.window());
        #[cfg(target_os = "linux")]
        watch_modifiers(&window, modifiers_held);
        window.invoke_focus_search();
        if !locked && self.vault.is_offline() {
            self.toast(&vk_i18n::t("toast-offline"), false);
        }
    }

    /// Closes the panel without typing (Esc, the hotkey again, a copy, focus lost): the app it
    /// was opened from gets the front back, unless another vaultkeeper window stays open.
    pub(super) fn dismiss_quick_panel(&self) {
        let target = self
            .quick
            .borrow()
            .as_ref()
            .and_then(|quick| quick.typing_target.clone());
        self.close_quick_panel();
        if let Some(target) = target
            && self.open_window_count() == 0
        {
            self.hooks.autotype.give_focus_back(&target);
        }
    }

    pub(super) fn close_quick_panel(&self) {
        self.forget_declined_touch_id();
        self.typing_target.replace(None);
        let Some(quick) = self.quick.borrow_mut().take() else {
            return;
        };
        hide(&quick.window);
        retire(quick);
        self.window_closed();
        self.update_ticker();
    }

    fn bind_quick(&self, window: &QuickPanel) {
        // A compositor can close the panel itself (Sway's `kill`, Mod+Shift+q). Slint then hides
        // the window; without resetting our state the next open would reuse that dead window.
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                app.dismiss_quick_panel();
                CloseRequestResponse::HideWindow
            }
        ));
        window.on_search_edited(handler!(self, |app, _text| app.refresh_quick()));
        window.on_row_clicked(handler!(self, |app, row| {
            if let Some(quick) = app.quick.borrow().as_ref() {
                quick.window.set_selected(row);
            }
        }));
        window.on_row_double_clicked(handler!(self, |app, row| {
            if let Some(quick) = app.quick.borrow().as_ref() {
                quick.window.set_selected(row);
            }
            app.quick_command(Command::OpenInManager);
        }));
        window.on_copy_row(handler!(self, false, |app, row, code| app.copy_quick_row(row, code)));
        window.on_auto_type_row(handler!(self, |app, row| {
            app.auto_type_row(Some(row));
        }));
        window.on_key_command(handler!(self, false, |app, text, cmd, shift, alt| {
            keymap::command(&text, Mods { cmd, shift, alt })
                .is_some_and(|command| app.quick_command(command))
        }));
        // The change handler fires while the window is being drawn (a focus change is applied
        // when the tree is next instantiated), and hiding then re-enters the software
        // renderer's surface borrow and panics. Dismiss from a later event-loop turn instead.
        let sender = window.as_weak();
        window.on_focus_lost(handler!(self, |app| {
            let weak = std::rc::Weak::clone(&app.me);
            let sender = sender.clone();
            slint::Timer::single_shot(Duration::ZERO, move || {
                let Some(app) = weak.upgrade() else {
                    return;
                };
                // The panel may have been replaced or closed by now; only close the one that
                // actually lost focus.
                let same_panel = {
                    let current = app
                        .quick
                        .borrow()
                        .as_ref()
                        .map(|quick| quick.window.as_weak());
                    matches!(
                        (sender.upgrade(), current.and_then(|weak| weak.upgrade())),
                        (Some(sender), Some(current)) if std::ptr::eq(sender.window(), current.window())
                    )
                };
                if focus_loss_dismisses(app.touch_id_in_flight.get(), same_panel) {
                    app.dismiss_quick_panel();
                }
            });
        }));
        window.on_toast_dismissed(handler!(self, |app| {
            if let Some(quick) = app.quick.borrow().as_ref() {
                quick.window.set_toast_shown(false);
            }
            app.notice_seen();
        }));
        window.on_unlock(handler!(self, |app, password| app
            .unlock(zeroize::Zeroizing::new(password.to_string()))));
        window.on_unlock_pin(handler!(self, |app, pin| app
            .unlock_pin(zeroize::Zeroizing::new(pin.to_string()))));
        window.on_unlock_biometric(handler!(self, |app| {
            app.unlock_touch_id();
        }));
    }

    /// Re-runs the panel's search; an empty query lists the most recently used items.
    pub(super) fn refresh_quick(&self) {
        let Some(query) = self
            .quick
            .borrow()
            .as_ref()
            .filter(|quick| !quick.window.get_locked())
            .map(|quick| quick.window.get_query())
        else {
            return;
        };
        let result = self.vault.search(&query, &Filter::default());
        match result {
            Ok(items) => {
                if let Some(quick) = self.quick.borrow_mut().as_mut() {
                    let kept = (quick.query == query)
                        .then(|| usize::try_from(quick.window.get_selected()).ok())
                        .flatten()
                        .and_then(|row| quick.rows.item(row))
                        .map(|item| item.id);
                    quick.rows.set_items(items);
                    self.schedule_site_icons();
                    let row = kept
                        .and_then(|id| quick.rows.position(&id))
                        .and_then(|row| i32::try_from(row).ok())
                        .unwrap_or(0);
                    quick.window.set_selected(row);
                    quick.query = query;
                }
            }
            Err(error) => self.toast(&viewmodel::error_text(&error), true),
        }
        self.refresh_totp();
    }

    pub(super) fn quick_item(&self, row: Option<i32>) -> Option<vk_vault::model::ItemSummary> {
        self.quick.borrow().as_ref().and_then(|quick| {
            let row = row.unwrap_or_else(|| quick.window.get_selected());
            usize::try_from(row)
                .ok()
                .and_then(|row| quick.rows.item(row))
        })
    }

    fn copy_quick_row(&self, row: i32, code: i32) -> bool {
        match (self.quick_item(Some(row)), viewmodel::copy_field(code)) {
            (Some(item), Some(field)) => self.copy_item_field(&item, field),
            _ => false,
        }
    }

    /// Keyboard copies dismiss the panel, like Spotlight; mouse copies keep it open.
    fn copy_and_dismiss(&self, field: CopyField) -> bool {
        if let Some(item) = self.quick_item(None)
            && self.copy_item_field(&item, field)
        {
            self.dismiss_quick_panel();
        }
        true
    }

    fn move_quick_selection(&self, delta: i32) -> bool {
        if let Some(quick) = self.quick.borrow().as_ref() {
            quick.window.set_keyboard_nav(true);
            let count = i32::try_from(quick.rows.len()).unwrap_or(0);
            if count > 0 {
                quick
                    .window
                    .set_selected((quick.window.get_selected() + delta).clamp(0, count - 1));
            }
        }
        true
    }

    fn quick_escape(&self) -> bool {
        let has_query = self
            .quick
            .borrow()
            .as_ref()
            .is_some_and(|quick| !quick.window.get_query().is_empty());
        if has_query {
            if let Some(quick) = self.quick.borrow().as_ref() {
                quick.window.set_query(SharedString::new());
            }
            self.refresh_quick();
        } else {
            self.dismiss_quick_panel();
        }
        true
    }

    fn quick_command(&self, command: Command) -> bool {
        let locked = self
            .quick
            .borrow()
            .as_ref()
            .is_some_and(|quick| quick.window.get_locked());
        if locked {
            return match command {
                Command::Escape | Command::CloseWindow | Command::QuickPanel => {
                    self.dismiss_quick_panel();
                    true
                }
                Command::Quit => {
                    self.quit();
                    true
                }
                _ => false,
            };
        }
        match command {
            Command::Up => self.move_quick_selection(-1),
            Command::Down => self.move_quick_selection(1),
            Command::CopyPassword => self.copy_and_dismiss(CopyField::Password),
            Command::CopyUsername => self.copy_and_dismiss(CopyField::Username),
            Command::CopyTotp => self.copy_and_dismiss(CopyField::Totp),
            Command::AutoType => self.auto_type_row(None),
            Command::OpenInManager | Command::Edit => {
                let item = self.quick_item(None);
                self.close_quick_panel();
                if let Some(item) = item {
                    self.reveal_in_manager(&item.id);
                    if command == Command::Edit {
                        self.start_edit();
                    }
                } else {
                    self.open_manager();
                }
                true
            }
            Command::New | Command::Generator | Command::Settings => {
                self.close_quick_panel();
                self.open_manager();
                match command {
                    Command::New => self.new_item(0),
                    Command::Generator => self.open_detail_generator(),
                    _ => self.open_settings(),
                }
                true
            }
            Command::Escape => self.quick_escape(),
            Command::Lock => {
                self.lock();
                true
            }
            Command::QuickPanel | Command::CloseWindow => {
                self.dismiss_quick_panel();
                true
            }
            Command::Quit => {
                self.quit();
                true
            }
            Command::FocusSearch => true,
            Command::ToggleFavorite
            | Command::FilterKind(_)
            | Command::ToggleSidebar
            | Command::SelectAll => false,
        }
    }
}

/// The Hello dialog takes the activation while it is up; closing the panel under it would drop
/// the window it is parented to.
fn focus_loss_dismisses(touch_id_in_flight: bool, same_panel: bool) -> bool {
    same_panel && !(cfg!(windows) && touch_id_in_flight)
}

/// Wayland creates the winit window when the Slint window is shown, so this runs after `show`.
#[cfg(target_os = "linux")]
fn watch_modifiers(window: &QuickPanel, held: Rc<Cell<bool>>) {
    use slint::winit_030::{EventResult, WinitWindowAccessor as _, winit::event::WindowEvent};

    window.window().on_winit_window_event(move |_, event| {
        if let WindowEvent::ModifiersChanged(modifiers) = event {
            held.set(!modifiers.state().is_empty());
        }
        EventResult::Propagate
    });
}

#[cfg(test)]
mod tests {
    use super::focus_loss_dismisses;

    #[test]
    fn a_replaced_or_closed_panel_is_not_dismissed_by_a_late_focus_loss() {
        assert!(!focus_loss_dismisses(false, false));
    }

    #[test]
    fn the_focused_panel_is_dismissed() {
        assert!(focus_loss_dismisses(false, true));
    }

    #[test]
    fn hello_dialog_keeps_the_panel_on_windows_only() {
        assert_eq!(focus_loss_dismisses(true, true), !cfg!(windows));
    }
}
