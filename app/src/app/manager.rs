//! Manager window: list, sidebar, detail; this file holds lifecycle, list and keyboard handling.

use std::{rc::Rc, sync::Arc};

use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, VecModel};
use vk_vault::{
    VaultService,
    model::{Filter, FolderView, ItemCounts, ItemId, ItemKind, ItemSummary},
};

use super::{
    App, handler, hide, manager_detail::Detail, manager_edit::Edit,
    manager_emergency::EmergencyPane, manager_send::SendPane, retire, show,
};
use crate::{
    keymap::{self, Command, Mods},
    reports::{ReportKind, ReportView},
    rows::RowsModel,
    settings::WindowGeometry,
    sidebar::{SidebarData, SidebarKey},
    ui::{ManagerWindow, SidebarEntry},
    viewmodel::{self, SHORTCUT_KINDS},
};

pub(super) struct Manager {
    pub(super) window: ManagerWindow,
    pub(super) rows: Rc<RowsModel>,
    pub(super) sidebar: SidebarData,
    pub(super) sidebar_model: Rc<VecModel<SidebarEntry>>,
    pub(super) sidebar_key: SidebarKey,
    pub(super) counts: ItemCounts,
    pub(super) filter: Filter,
    pub(super) folders: Vec<FolderView>,
    /// Folder for each entry of the folder pickers: `None` = "No folder".
    pub(super) folder_choices: Vec<Option<Arc<str>>>,
    pub(super) selected: Option<ItemId>,
    pub(super) detail: Option<Detail>,
    pub(super) edit: Option<Edit>,
    /// The row clicked while the form had unsaved changes, waiting for Save / Discard / Cancel.
    pub(super) switch_to: Option<ItemId>,
    pub(super) send: SendPane,
    pub(super) emergency: EmergencyPane,
    /// The last password report; it lives as long as this window, so a lock or an account
    /// switch drops it.
    pub(super) report: Option<ReportView>,
    pub(super) report_loading: bool,
    /// The vault changed while a report ran, so its result is already out of date.
    pub(super) report_stale: bool,
    /// A batch is in flight: refreshes wait for it, so the list changes once when it ends.
    pub(super) batch_busy: bool,
}

impl Manager {
    pub(super) fn strings(&self) -> Vec<String> {
        let mut strings = self.rows.visible_strings();
        strings.extend(
            self.sidebar
                .entries
                .iter()
                .map(|entry| entry.label.to_string()),
        );
        strings.extend(self.folders.iter().map(|folder| folder.name.to_string()));
        if let Some(detail) = &self.detail {
            strings.extend(detail.strings());
        }
        if let Some(edit) = &self.edit {
            strings.extend(edit.fields.iter().map(|field| field.value.to_string()));
        }
        strings.extend(self.send.strings(&self.window));
        strings.extend(self.emergency.strings(&self.window));
        strings.push(self.window.get_query().to_string());
        strings
    }

    pub(super) const fn report_kind(&self) -> Option<ReportKind> {
        match self.sidebar_key {
            SidebarKey::Report(kind) => Some(kind),
            _ => None,
        }
    }

    pub(super) const fn in_report(&self) -> bool {
        self.report_kind().is_some()
    }

    /// The detail pane's breach line: only while the Breached entry lists the item.
    pub(super) fn breach_notice(&self, id: &ItemId) -> String {
        if self.sidebar_key != SidebarKey::Report(ReportKind::Breached) {
            return String::new();
        }
        self.report
            .as_ref()
            .and_then(|report| report.breach_notice(&id.0))
            .unwrap_or_default()
    }

    /// A Reports entry lists the search result cut down to the report's ids; before the first
    /// report arrives it lists nothing.
    fn narrow_to_report(&self, items: Arc<[ItemSummary]>) -> Arc<[ItemSummary]> {
        let SidebarKey::Report(kind) = self.sidebar_key else {
            return items;
        };
        self.report
            .as_ref()
            .map_or_else(|| Arc::from([]), |report| report.narrow(kind, &items))
    }

    fn empty_text(&self, query: &str, filter: &Filter) -> String {
        match self.sidebar_key {
            SidebarKey::Report(_) if !query.is_empty() => vk_i18n::t("browser-picker-no-matches"),
            SidebarKey::Report(_) if self.report_loading => vk_i18n::t("manager-empty-checking"),
            SidebarKey::Report(ReportKind::Exposed)
                if self
                    .report
                    .as_ref()
                    .is_some_and(|report| !report.checked(ReportKind::Exposed)) =>
            {
                vk_i18n::t("manager-empty-exposed-unchecked")
            }
            SidebarKey::Report(ReportKind::Breached)
                if self
                    .report
                    .as_ref()
                    .is_some_and(|report| !report.checked(ReportKind::Breached)) =>
            {
                vk_i18n::t("manager-empty-breached-unavailable")
            }
            SidebarKey::Report(_) => vk_i18n::t("manager-empty-nothing-found"),
            _ => empty_text(query, filter),
        }
    }

    fn selected_row(&self) -> Option<usize> {
        usize::try_from(self.window.get_selected()).ok()
    }
}

fn to_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

impl<S: VaultService> App<S> {
    pub(super) fn open_manager(&self) {
        let existing = self
            .manager
            .borrow()
            .as_ref()
            .map(|manager| manager.window.clone_strong());
        if let Some(window) = existing {
            show(&window, "manager");
            window.invoke_focus_search();
            return;
        }
        let window = match ManagerWindow::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create the Manager window");
                return;
            }
        };
        self.apply_theme(&window);
        let rows = RowsModel::new(None, Rc::clone(&self.site_icons.cache));
        window.set_rows(ModelRc::from(Rc::clone(&rows)));
        let sidebar_model = Rc::new(VecModel::default());
        window.set_sidebar_entries(ModelRc::from(Rc::clone(&sidebar_model)));
        self.bind_manager(&window);
        self.bind_manager_detail(&window);
        self.bind_manager_history(&window);
        self.bind_manager_assign(&window);
        self.bind_manager_edit(&window);
        self.bind_manager_send(&window);
        self.bind_manager_emergency(&window);
        self.bind_manager_trash(&window);
        self.bind_manager_batch(&window);
        self.bind_manager_new_folder(&window);
        self.bind_sidebar(&window);
        self.bind_reprompt(&window);
        self.bind_generator(&window.global::<crate::ui::GeneratorState>());
        *self.manager.borrow_mut() = Some(Manager {
            window: window.clone_strong(),
            rows,
            sidebar: SidebarData::default(),
            sidebar_model,
            sidebar_key: SidebarKey::All,
            counts: ItemCounts::default(),
            filter: Filter::default(),
            folders: Vec::new(),
            folder_choices: Vec::new(),
            selected: None,
            detail: None,
            edit: None,
            switch_to: None,
            send: SendPane::default(),
            emergency: EmergencyPane::default(),
            report: None,
            report_loading: false,
            report_stale: false,
            batch_busy: false,
        });
        self.forget_report_runs();
        self.restore_geometry(&window);
        self.refresh_manager();
        self.refresh_accounts_menu();
        self.restore_clip_status();
        show(&window, "manager");
        self.hooks.dock.set_visible(true);
        if self.vault.is_offline() {
            self.toast(&vk_i18n::t("toast-offline"), false);
        }
    }

    pub(super) fn close_manager(&self) {
        let Some(manager) = self.manager.borrow_mut().take() else {
            return;
        };
        self.save_geometry(&manager.window);
        hide(&manager.window);
        retire(manager);
        self.window_closed();
        self.hooks.dock.set_visible(false);
        self.update_ticker();
    }

    fn bind_manager(&self, window: &ManagerWindow) {
        window.window().on_close_requested(handler!(
            self,
            CloseRequestResponse::HideWindow,
            |app| {
                app.close_manager();
                CloseRequestResponse::HideWindow
            }
        ));
        window.on_search_edited(handler!(self, |app, _text| app.refresh_list()));
        window.on_row_clicked(handler!(self, |app, row| {
            if app.in_send_mode() {
                app.select_send_row(row);
            } else {
                app.select_row(row);
            }
        }));
        window.on_row_double_clicked(handler!(self, |app, row| {
            if app.in_send_mode() {
                app.select_send_row(row);
                if !app.editing_send() {
                    app.start_send_edit();
                }
                return;
            }
            app.select_row(row);
            if !app.editing() {
                app.start_edit();
            }
        }));
        window.on_copy_row(handler!(self, false, |app, row, code| {
            if app.in_send_mode() {
                app.copy_send_row(row, code)
            } else {
                app.copy_manager_row(row, code)
            }
        }));
        window.on_visible_range_changed(handler!(self, |app| {
            app.refresh_totp();
            app.schedule_site_icons();
        }));
        window.on_key_command(handler!(self, false, |app, text, cmd, shift, alt| {
            keymap::command(&text, Mods { cmd, shift, alt })
                .is_some_and(|command| app.manager_command(command))
        }));
        window.on_open_settings(handler!(self, |app| app.open_settings()));
        window.on_lock(handler!(self, |app| app.lock()));
        window.on_switch_account(handler!(self, |app, index| app.switch_account_at(index)));
        window.on_add_account(handler!(self, |app| app.add_account()));
        window.on_logout_confirmed(handler!(self, |app| app.logout()));
        window.on_toast_dismissed(handler!(self, |app| {
            if let Some(manager) = app.manager.borrow().as_ref() {
                manager.window.set_toast_shown(false);
            }
        }));
        window.on_status_tick(handler!(self, |app| app.refresh_status()));
        window.on_close_generator(handler!(self, |app| app.close_detail_generator()));
        window.on_clear_filters(handler!(self, |app| app.clear_filters()));
        window.set_inset_title_bar(cfg!(target_os = "macos"));
    }

    fn restore_geometry(&self, window: &ManagerWindow) {
        let Some(geometry) = self
            .settings
            .borrow()
            .manager_geometry
            .map(WindowGeometry::clamped)
        else {
            return;
        };
        window.window().set_position(slint::LogicalPosition::new(
            lossless_f32(geometry.x),
            lossless_f32(geometry.y),
        ));
        window.window().set_size(slint::LogicalSize::new(
            lossless_f32(geometry.width),
            lossless_f32(geometry.height),
        ));
        window.set_sidebar_collapsed(geometry.sidebar_collapsed);
    }

    fn save_geometry(&self, window: &ManagerWindow) {
        let scale = window.window().scale_factor();
        let position = window.window().position().to_logical(scale);
        let size = window.window().size().to_logical(scale);
        let geometry = WindowGeometry {
            x: pixels(position.x),
            y: pixels(position.y),
            width: u32::try_from(pixels(size.width)).unwrap_or(0),
            height: u32::try_from(pixels(size.height)).unwrap_or(0),
            sidebar_collapsed: window.get_sidebar_collapsed(),
        };
        self.update_settings(|settings| settings.manager_geometry = Some(geometry));
    }

    fn clear_filters(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_query(SharedString::new());
        }
        self.select_sidebar_key(&SidebarKey::All);
    }

    /// Re-reads list, sidebar, detail and footer after a vault change.
    pub(super) fn refresh_manager(&self) {
        let busy = self
            .manager
            .borrow()
            .as_ref()
            .map(|manager| manager.batch_busy);
        if busy != Some(false) {
            return;
        }
        self.refresh_sidebar();
        self.refresh_list();
        self.reload_detail();
        self.refresh_status();
        let offline = self.vault.is_offline();
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_online(!offline);
        }
    }

    pub(super) fn refresh_list(&self) {
        if self.in_emergency_mode() {
            self.render_emergency_rows();
            return;
        }
        if self.in_send_mode() {
            self.refresh_send_list();
            return;
        }
        let Some((query, filter)) = self
            .manager
            .borrow()
            .as_ref()
            .map(|manager| (manager.window.get_query(), manager.filter.clone()))
        else {
            return;
        };
        let result = self.vault.search(&query, &filter);
        let guard = self.manager.borrow();
        let Some(manager) = guard.as_ref() else {
            return;
        };
        match result {
            Ok(items) => {
                let items = manager.narrow_to_report(items);
                manager.rows.set_items(items);
                self.schedule_site_icons();
                let row = manager
                    .selected
                    .as_ref()
                    .and_then(|id| manager.rows.position(id));
                manager.window.set_selected(row.map_or(-1, to_i32));
                let notice = manager
                    .selected
                    .as_ref()
                    .map(|id| manager.breach_notice(id))
                    .unwrap_or_default();
                manager.window.set_detail_notice(notice.into());
                manager
                    .window
                    .set_empty_text(manager.empty_text(&query, &filter).into());
                let empty_kind = if !query.is_empty() {
                    1
                } else if filter == Filter::default() && !manager.in_report() {
                    0
                } else {
                    2
                };
                manager.window.set_empty_kind(empty_kind);
                let trash_count = if filter.trash {
                    manager.counts.trash
                } else {
                    0
                };
                if trash_count == 0 {
                    manager.window.set_confirm_empty_trash(false);
                }
                manager.window.set_trash_count(to_i32(trash_count));
                manager.window.set_loading(
                    (self.syncing.get() || (manager.in_report() && manager.report_loading))
                        && manager.rows.is_empty(),
                );
            }
            Err(error) => {
                drop(guard);
                self.toast(&viewmodel::error_text(&error), true);
                return;
            }
        }
        drop(guard);
        self.refresh_selection_bar();
        self.refresh_totp();
    }

    pub(super) fn select_row(&self, row: i32) {
        let item = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return;
            };
            let Some(item) = usize::try_from(row)
                .ok()
                .and_then(|row| manager.rows.item(row))
            else {
                return;
            };
            if let Some(edit) = &manager.edit {
                if manager.window.get_saving() || edit.id.as_ref() == Some(&item.id) {
                    return;
                }
                drop(guard);
                self.ask_before_leaving_edit(item.id);
                return;
            }
            manager.window.set_selected(row);
            manager.window.invoke_scroll_to(row);
            item
        };
        self.show_detail(&item.id);
    }

    fn move_selection(&self, delta: i32) -> bool {
        let next = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return false;
            };
            let count = to_i32(manager.rows.len());
            if count == 0 {
                return true;
            }
            manager.window.set_keyboard_nav(true);
            (manager.window.get_selected() + delta).clamp(0, count - 1)
        };
        self.select_row(next);
        true
    }

    fn copy_manager_row(&self, row: i32, code: i32) -> bool {
        let item = self.manager.borrow().as_ref().and_then(|manager| {
            usize::try_from(row)
                .ok()
                .and_then(|row| manager.rows.item(row))
        });
        match (item, viewmodel::copy_field(code)) {
            (Some(item), Some(field)) => self.copy_item_field(&item, field),
            _ => false,
        }
    }

    fn copy_selected(&self, field: vk_vault::model::CopyField) -> bool {
        let item = self.manager.borrow().as_ref().and_then(|manager| {
            manager
                .selected_row()
                .and_then(|row| manager.rows.item(row))
        });
        if let Some(item) = item {
            self.copy_item_field(&item, field);
        }
        true
    }

    pub(super) fn editing(&self) -> bool {
        self.manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.edit.is_some())
    }

    fn manager_command(&self, command: Command) -> bool {
        use vk_vault::model::CopyField;
        if self.in_send_mode() {
            return self.send_command(command);
        }
        if self.in_emergency_mode() {
            return self.emergency_command(command);
        }
        if self.selecting() {
            return self.selecting_command(command);
        }
        if self.editing() {
            return match command {
                Command::Escape => {
                    self.cancel_edit();
                    true
                }
                Command::Lock => {
                    self.lock();
                    true
                }
                Command::CloseWindow => {
                    self.close_manager();
                    true
                }
                _ => false,
            };
        }
        match command {
            Command::Up => self.move_selection(-1),
            Command::Down => self.move_selection(1),
            Command::CopyPassword => self.copy_selected(CopyField::Password),
            Command::CopyUsername => self.copy_selected(CopyField::Username),
            Command::CopyTotp => self.copy_selected(CopyField::Totp),
            // Nothing to type into from the Manager; ⌘⇧↩ keeps opening the item's URI there.
            Command::AutoType => {
                self.open_selected_uri();
                true
            }
            Command::OpenInManager | Command::SelectAll => false,
            Command::Edit => {
                self.start_edit();
                true
            }
            Command::ToggleFavorite => {
                self.toggle_favorite();
                true
            }
            Command::New => {
                self.new_item(0);
                true
            }
            Command::Generator => {
                self.open_detail_generator();
                true
            }
            Command::Escape => self.manager_escape(),
            Command::Settings
            | Command::FilterKind(_)
            | Command::Lock
            | Command::ToggleSidebar
            | Command::FocusSearch
            | Command::QuickPanel
            | Command::CloseWindow
            | Command::Quit => self.shared_command(command),
        }
    }

    /// Keys while Sends are listed: Return copies the link, item-only copies do nothing.
    fn send_command(&self, command: Command) -> bool {
        if self.editing_send() {
            return match command {
                Command::Escape => self.send_escape(),
                Command::Lock => {
                    self.lock();
                    true
                }
                Command::CloseWindow => {
                    self.close_manager();
                    true
                }
                _ => false,
            };
        }
        match command {
            Command::Up => self.move_send_selection(-1),
            Command::Down => self.move_send_selection(1),
            Command::CopyPassword => {
                self.copy_selected_send_link();
                true
            }
            Command::CopyUsername
            | Command::CopyTotp
            | Command::AutoType
            | Command::ToggleFavorite => true,
            Command::Edit => {
                self.start_send_edit();
                true
            }
            Command::New => {
                self.new_send();
                true
            }
            Command::Generator => {
                self.open_generator_window();
                true
            }
            Command::Escape => self.send_escape(),
            Command::SelectAll => false,
            Command::OpenInManager
            | Command::Settings
            | Command::FilterKind(_)
            | Command::Lock
            | Command::ToggleSidebar
            | Command::FocusSearch
            | Command::QuickPanel
            | Command::CloseWindow
            | Command::Quit => self.shared_command(command),
        }
    }

    /// Commands that act the same whatever the list shows.
    pub(super) fn shared_command(&self, command: Command) -> bool {
        match command {
            Command::Settings => {
                self.open_settings();
                true
            }
            Command::FilterKind(number) => {
                let kind = SHORTCUT_KINDS
                    .get(usize::from(number).saturating_sub(1))
                    .copied();
                kind.is_some_and(|kind| self.select_sidebar_key(&SidebarKey::Kind(kind)))
            }
            Command::Lock => {
                self.lock();
                true
            }
            Command::ToggleSidebar => {
                if let Some(manager) = self.manager.borrow().as_ref() {
                    let collapsed = manager.window.get_sidebar_collapsed();
                    manager.window.set_sidebar_collapsed(!collapsed);
                }
                true
            }
            Command::FocusSearch => {
                if let Some(manager) = self.manager.borrow().as_ref() {
                    manager.window.invoke_focus_search();
                }
                true
            }
            Command::QuickPanel => {
                self.toggle_quick_panel();
                true
            }
            Command::CloseWindow => {
                self.close_manager();
                true
            }
            Command::Quit => {
                self.quit();
                true
            }
            Command::Up
            | Command::Down
            | Command::CopyPassword
            | Command::CopyUsername
            | Command::CopyTotp
            | Command::AutoType
            | Command::OpenInManager
            | Command::Edit
            | Command::ToggleFavorite
            | Command::New
            | Command::Generator
            | Command::SelectAll
            | Command::Escape => false,
        }
    }

    fn manager_escape(&self) -> bool {
        let (has_query, generator) = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return false;
            };
            (
                !manager.window.get_query().is_empty(),
                manager.window.get_detail_mode() == 3,
            )
        };
        if generator {
            self.close_detail_generator();
        } else if has_query {
            if let Some(manager) = self.manager.borrow().as_ref() {
                manager.window.set_query(SharedString::new());
            }
            self.refresh_list();
        } else {
            return false;
        }
        true
    }

    fn open_selected_uri(&self) {
        let uri = self.manager.borrow().as_ref().and_then(|manager| {
            manager
                .selected_row()
                .and_then(|row| manager.rows.item(row))
                .and_then(|item| item.primary_uri)
        });
        if let Some(uri) = uri
            && let Err(error) = self.hooks.opener.open(&uri)
        {
            self.toast(&error.to_string(), true);
        }
    }

    /// Selects an item from outside (Quick Panel ⌘O): clears search and filter so it is listed.
    pub(super) fn reveal_in_manager(&self, id: &ItemId) {
        self.open_manager();
        if self.batch_busy() {
            return;
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_query(SharedString::new());
        }
        self.select_sidebar_key(&SidebarKey::All);
        let row = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.rows.position(id));
        if let Some(row) = row {
            self.select_row(to_i32(row));
        }
    }
}

pub(super) fn folder_options(folders: &[FolderView]) -> (Vec<SharedString>, Vec<Option<Arc<str>>>) {
    let sorted: Vec<&FolderView> = crate::sidebar::nest_folders(folders)
        .into_iter()
        .map(|nested| nested.folder)
        .collect();
    let labels = std::iter::once(SharedString::from(vk_i18n::t("sidebar-no-folder")))
        .chain(sorted.iter().map(|folder| folder.name.as_ref().into()))
        .collect();
    let choices = std::iter::once(None)
        .chain(sorted.iter().map(|folder| Some(Arc::clone(&folder.id))))
        .collect();
    (labels, choices)
}

/// Screen coordinates are far below 2^24, where f32 stops being exact.
fn lossless_f32(value: impl Into<i64>) -> f32 {
    let value: i64 = value.into().clamp(-(1 << 24), 1 << 24);
    #[allow(
        clippy::cast_precision_loss,
        reason = "clamped to the exactly representable range"
    )]
    let value = value as f32;
    value
}

/// Rounds a logical coordinate to whole pixels, saturating out-of-range values.
fn pixels(value: f32) -> i32 {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "rounded first; `as` saturates"
    )]
    let value = value.round() as i32;
    value
}

fn empty_text(query: &str, filter: &Filter) -> String {
    vk_i18n::t(if !query.is_empty() {
        "browser-picker-no-matches"
    } else if filter.trash {
        "manager-empty-trash"
    } else if filter.archive {
        "manager-empty-archive"
    } else if filter.kind == Some(ItemKind::SshKey) {
        "manager-empty-ssh"
    } else {
        "manager-no-items"
    })
}
