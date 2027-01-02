//! Manager edit form: start from the detail draft or an empty one, save through the vault.

use std::rc::Rc;

use chrono::{Local, TimeZone};
use slint::{Model, ModelRc, SharedString, VecModel};
use vk_vault::{
    VaultService,
    model::{DraftPasskey, ItemData, ItemDraft, ItemId, ItemKind, ItemSummary, LINKED_FIELD},
};

use super::{App, handler, reprompt::Pending};
use crate::{
    edit_form, linked,
    settings::BrowserMatch,
    sidebar::SidebarKey,
    ui::{EditField, ManagerWindow},
    viewmodel::NEW_KINDS,
};

fn edit_title(kind: ItemKind, creating: bool) -> String {
    use vk_vault::model::RecordKind;
    let key = match (creating, kind) {
        (true, ItemKind::Login) => "edit-title-new-login",
        (false, ItemKind::Login) => "edit-title-edit-login",
        (true, ItemKind::SecureNote) => "edit-title-new-note",
        (false, ItemKind::SecureNote) => "edit-title-edit-note",
        (true, ItemKind::Card) => "edit-title-new-card",
        (false, ItemKind::Card) => "edit-title-edit-card",
        (true, ItemKind::Identity) => "edit-title-new-identity",
        (false, ItemKind::Identity) => "edit-title-edit-identity",
        (true, ItemKind::SshKey) => "edit-title-new-ssh-key",
        (false, ItemKind::SshKey) => "edit-title-edit-ssh-key",
        (true, ItemKind::Record(RecordKind::BankAccount)) => "edit-title-new-bank-account",
        (false, ItemKind::Record(RecordKind::BankAccount)) => "edit-title-edit-bank-account",
        (true, ItemKind::Record(RecordKind::DriversLicense)) => "edit-title-new-drivers-license",
        (false, ItemKind::Record(RecordKind::DriversLicense)) => "edit-title-edit-drivers-license",
        (true, ItemKind::Record(RecordKind::Passport)) => "edit-title-new-passport",
        (false, ItemKind::Record(RecordKind::Passport)) => "edit-title-edit-passport",
        (true, ItemKind::Unsupported(_)) => "edit-title-new-unsupported",
        (false, ItemKind::Unsupported(_)) => "edit-title-edit-unsupported",
    };
    vk_i18n::t(key)
}

/// What saving a draft writes.
#[derive(Clone)]
pub(super) enum SaveTarget {
    New,
    /// A new item that takes over what the draft does not show from this one.
    CloneOf(ItemId),
    Existing(ItemId),
}

impl SaveTarget {
    pub(super) fn existing(&self) -> Option<&ItemId> {
        match self {
            Self::Existing(id) => Some(id),
            Self::New | Self::CloneOf(_) => None,
        }
    }
}

pub(super) struct Edit {
    pub(super) target: SaveTarget,
    kind: ItemKind,
    /// Message id of the line under the title.
    notice: Option<&'static str>,
    /// The draft the form started from; fields not shown in the form are kept from it.
    base: ItemDraft,
    pub(super) fields: Rc<VecModel<EditField>>,
    /// The picked folder by id: the picker's index points into a list rebuilt in name order on
    /// every folder change.
    pub(super) folder_id: Option<std::sync::Arc<str>>,
}

/// The passkey row's text; empty hides the row.
fn passkey_text<Tz: TimeZone>(passkey: Option<&DraftPasskey>, zone: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    match passkey {
        None => String::new(),
        Some(DraftPasskey {
            created: Some(created),
            ..
        }) => {
            let date = super::manager_history::history_date(created, zone);
            vk_i18n::t1("detail-passkey-created", "date", date)
        }
        Some(_) => vk_i18n::t("detail-passkey-saved"),
    }
}

fn show_form_labels(window: &ManagerWindow, draft: &ItemDraft) {
    let linkable: Vec<SharedString> = linked::labels(&draft.data)
        .into_iter()
        .map(SharedString::from)
        .collect();
    window.set_edit_linked_options(ModelRc::from(Rc::new(VecModel::from(linkable))));
    window.set_edit_passkey(passkey_text(draft.passkey.as_ref(), &Local).into());
}

fn folder_index(
    choices: &[Option<std::sync::Arc<str>>],
    folder_id: Option<&std::sync::Arc<str>>,
) -> i32 {
    choices
        .iter()
        .position(|choice| choice.as_ref() == folder_id)
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(0)
}

impl<S: VaultService> App<S> {
    pub(super) fn bind_manager_edit(&self, window: &ManagerWindow) {
        window.on_new_item(handler!(self, |app, kind| app.new_item(kind)));
        window.on_edit_generate(handler!(self, |app, index| app.open_generator_for(index)));
        window.on_edit_field_edited(handler!(self, |app, index, text| {
            app.edit_field_edited(index, &text);
        }));
        window.on_edit_add_uri(handler!(self, |app| app.add_uri_field()));
        window.on_edit_add_custom(handler!(self, |app, kind| app.add_custom_field(kind)));
        window.on_edit_remove_custom(handler!(self, |app, index| app.remove_custom_field(index)));
        window.on_edit_save(handler!(self, |app| app.save_edit()));
        window.on_edit_cancel(handler!(self, |app| app.cancel_edit()));
        window.on_leave_save(handler!(self, |app| app.leave_save()));
        window.on_leave_discard(handler!(self, |app| app.leave_discard()));
        window.on_leave_cancel(handler!(self, |app| app.leave_cancel()));
        window.on_edit_folder_selected(handler!(self, |app, index| app.pick_edit_folder(index)));
    }

    /// Every way into the editor (button, ⌘E, double-click, Quick Panel ⌘E) ends here, so the
    /// re-prompt is asked here: the form reveals every secret and can untick the re-prompt.
    pub(super) fn start_edit(&self) {
        if let Some((summary, draft)) = self.editable_detail(Pending::Edit) {
            self.open_edit(SaveTarget::Existing(summary.id), draft, summary.kind, None);
        }
    }

    pub(super) fn start_clone(&self) {
        let Some((summary, draft)) = self.editable_detail(Pending::Clone) else {
            return;
        };
        let collections = self.vault.collections().unwrap_or_default();
        if !edit_form::can_clone(&summary, &draft, &collections) {
            return;
        }
        let has_attachments = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.detail.as_ref())
            .is_some_and(|detail| !detail.attachments.is_empty());
        let notice = match (draft.passkey.is_some(), has_attachments) {
            (true, true) => Some("edit-clone-notice-both"),
            (true, false) => Some("edit-clone-notice-passkey"),
            (false, true) => Some("edit-clone-notice-attachments"),
            (false, false) => None,
        };
        self.open_edit(
            SaveTarget::CloneOf(summary.id),
            edit_form::clone_draft(&draft, &collections),
            summary.kind,
            notice,
        );
    }

    /// The shown item when it can be edited and its secrets may be seen; otherwise asks for the
    /// master password, which resumes with `then`.
    fn editable_detail(&self, then: Pending) -> Option<(ItemSummary, ItemDraft)> {
        if self.batch_busy() {
            return None;
        }
        let editable = |detail: &&super::manager_detail::Detail| {
            detail.summary.editable && !detail.summary.deleted
        };
        let summary = self.manager.borrow().as_ref().and_then(|manager| {
            manager
                .detail
                .as_ref()
                .filter(editable)
                .map(|detail| detail.summary.clone())
        })?;
        if !self.reprompt_cleared(&summary) {
            self.request_reprompt(&summary, then);
            return None;
        }
        let draft = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.detail.as_ref().map(|detail| detail.draft.clone()))?;
        Some((summary, draft))
    }

    /// `kind` indexes [`NEW_KINDS`]; the item starts in the folder selected in the sidebar.
    pub(super) fn new_item(&self, kind: i32) {
        if self.batch_busy() {
            return;
        }
        if kind == crate::send_view::NEW_SEND_INDEX {
            self.new_send();
            return;
        }
        if (self.in_send_mode() || self.in_emergency_mode())
            && !self.select_sidebar_key(&SidebarKey::All)
        {
            return;
        }
        let Some(kind) = usize::try_from(kind)
            .ok()
            .and_then(|index| NEW_KINDS.get(index))
            .copied()
        else {
            return;
        };
        let folder =
            self.manager
                .borrow()
                .as_ref()
                .and_then(|manager| match &manager.sidebar_key {
                    SidebarKey::Folder(id) => Some(std::sync::Arc::clone(id)),
                    _ => None,
                });
        let mut draft = match edit_form::new_draft(kind, folder) {
            Ok(draft) => draft,
            Err(error) => {
                self.toast(error.message(), true);
                return;
            }
        };
        if kind == ItemKind::SshKey {
            match self.hooks.ssh_keys.generate() {
                Ok((private_key, public_key, fingerprint)) => {
                    draft.data = ItemData::SshKey {
                        private_key,
                        public_key,
                        fingerprint,
                    };
                }
                Err(error) => self.toast(error.message(), true),
            }
        }
        self.open_edit(SaveTarget::New, draft, kind, None);
    }

    fn open_edit(
        &self,
        target: SaveTarget,
        draft: ItemDraft,
        kind: ItemKind,
        notice: Option<&'static str>,
    ) {
        self.stop_selecting();
        self.close_detail_naming();
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        let fields = Rc::new(VecModel::from(edit_form::edit_fields(&draft)));
        let folder_index = folder_index(&manager.folder_choices, draft.folder_id.as_ref());
        let window = &manager.window;
        window.set_edit_title(edit_title(kind, target.existing().is_none()).into());
        window.set_edit_notice(notice.map_or_default(vk_i18n::t).into());
        window.set_edit_fields(ModelRc::from(Rc::clone(&fields)));
        window.set_edit_error(SharedString::new());
        window.set_edit_favorite(draft.favorite);
        window.set_edit_reprompt(draft.reprompt);
        window.set_edit_allow_cli_access(draft.allows_cli_access());
        window.set_edit_skip_ssh_approval(draft.skips_ssh_approval());
        window.set_edit_skip_ssh_approval_forwarding(draft.skips_ssh_approval_when_forwarded());
        self.show_edit_settings(window);
        window.set_edit_folder_index(folder_index);
        window.set_edit_passkey_remove(false);
        show_form_labels(window, &draft);
        window.set_can_add_uri(matches!(draft.data, ItemData::Login { .. }));
        // Organization keys always ask (`Vault::ssh_skips_approval`), so they get no option.
        window.set_can_skip_ssh_approval(
            matches!(draft.data, ItemData::SshKey { .. }) && draft.organization_id.is_none(),
        );
        // Organization logins are never available to the CLI (`allowed_key`), so they get no option.
        window.set_can_allow_cli_access(
            matches!(draft.data, ItemData::Login { .. }) && draft.organization_id.is_none(),
        );
        window.set_saving(false);
        window.set_detail_mode(2);
        manager.edit = Some(Edit {
            target,
            kind,
            notice,
            folder_id: draft.folder_id.clone(),
            base: draft,
            fields,
        });
        drop(guard);
        self.update_ticker();
    }

    pub(super) fn relabel_edit(&self) {
        if let Some(manager) = self.manager.borrow().as_ref()
            && let Some(edit) = manager.edit.as_ref()
        {
            edit_form::relabel(&edit.fields, &edit.base);
            let title = edit_title(edit.kind, edit.target.existing().is_none());
            manager.window.set_edit_title(title.into());
            show_form_labels(&manager.window, &edit.base);
            let notice = edit.notice.map_or_default(vk_i18n::t);
            manager.window.set_edit_notice(notice.into());
        }
    }

    /// The edit form's hints follow the settings they describe while the form is open.
    pub(super) fn refresh_edit_settings(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            self.show_edit_settings(&manager.window);
        }
    }

    fn show_edit_settings(&self, window: &ManagerWindow) {
        let settings = self.settings.borrow();
        window.set_edit_ssh_biometric(settings.ssh_touch_id);
        window.set_edit_match_by_host(settings.browser_default_match == BrowserMatch::Host);
    }

    /// The detail pane was not reloaded while the form was open; re-read it so it shows any
    /// change that arrived meanwhile (and the version a conflicting save was refused against).
    pub(super) fn cancel_edit(&self) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.edit = None;
            manager.switch_to = None;
            manager.window.set_confirm_leave(false);
            manager.window.set_edit_fields(ModelRc::default());
            manager
                .window
                .set_detail_mode(i32::from(manager.detail.is_some()));
        }
        self.reload_detail();
        self.update_ticker();
    }

    pub(super) fn ask_before_leaving_edit(&self, target: ItemId) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.switch_to = Some(target);
            manager.window.set_confirm_leave(true);
        }
    }

    fn take_switch_target(&self) -> Option<ItemId> {
        let mut guard = self.manager.borrow_mut();
        let manager = guard.as_mut()?;
        manager.window.set_confirm_leave(false);
        manager.switch_to.take()
    }

    fn leave_cancel(&self) {
        self.take_switch_target();
    }

    fn leave_discard(&self) {
        let target = self.take_switch_target();
        self.cancel_edit();
        if let Some(target) = target {
            self.select_item_row(&target);
        }
    }

    fn leave_save(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_confirm_leave(false);
        }
        self.save_edit();
    }

    fn pick_edit_folder(&self, index: i32) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            let choice = usize::try_from(index)
                .ok()
                .and_then(|index| manager.folder_choices.get(index).cloned());
            if let (Some(edit), Some(folder_id)) = (manager.edit.as_mut(), choice) {
                edit.folder_id = folder_id;
            }
        }
    }

    /// After the folder list was rebuilt: point the picker at the stored folder again.
    pub(super) fn resync_edit_folder(&self) {
        if let Some(manager) = self.manager.borrow().as_ref()
            && let Some(edit) = manager.edit.as_ref()
        {
            manager.window.set_edit_folder_index(folder_index(
                &manager.folder_choices,
                edit.folder_id.as_ref(),
            ));
        }
    }

    /// A pasted private key in another format becomes OpenSSH with its public key and
    /// fingerprint. An unchanged key is left alone: re-encoding OpenSSH picks a new random
    /// check value, so every save would rewrite the item.
    fn normalize_ssh_key(&self, draft: ItemDraft) -> Result<ItemDraft, vk_i18n::Message> {
        let ItemData::SshKey { private_key, .. } = &draft.data else {
            return Ok(draft);
        };
        let unchanged = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.edit.as_ref())
            .is_some_and(|edit| {
                matches!(&edit.base.data, ItemData::SshKey { private_key: base, .. } if base == private_key)
            });
        if unchanged || private_key.trim().is_empty() {
            return Ok(draft);
        }
        match self.hooks.ssh_keys.import(private_key) {
            Ok(Some((private_key, public_key, fingerprint))) => Ok(ItemDraft {
                data: ItemData::SshKey {
                    private_key,
                    public_key,
                    fingerprint,
                },
                ..draft
            }),
            Ok(None) => Ok(draft),
            Err(error) => Err(error.message()),
        }
    }

    /// The form's current values applied to its base draft.
    fn edited_draft(&self) -> Option<(SaveTarget, Result<ItemDraft, edit_form::EditError>)> {
        let guard = self.manager.borrow();
        let manager = guard.as_ref()?;
        let edit = manager.edit.as_ref()?;
        let window = &manager.window;
        let values: Vec<EditField> = edit.fields.iter().collect();
        let folder_id = edit.folder_id.clone();
        let missing_custom_name = values
            .iter()
            .any(|row| row.custom && row.custom_name.trim().is_empty());
        let draft = edit_form::apply(
            edit.base.clone(),
            values
                .iter()
                .map(|field| (field.key.as_str(), field.value.as_str())),
        )
        .map(|draft| edit_form::with_match_rules(draft, &values))
        .and_then(|draft| {
            if missing_custom_name {
                Err(edit_form::EditError::CustomNameRequired)
            } else if values
                .iter()
                .any(|row| row.custom && draft.is_reserved_field(&row.custom_name))
            {
                Err(edit_form::EditError::ReservedCustomName)
            } else {
                Ok(draft)
            }
        })
        .map(|mut draft| {
            let mut fields: Vec<_> = values
                .iter()
                .filter(|row| row.custom)
                .map(|row| {
                    let old = row
                        .key
                        .strip_prefix("custom:")
                        .and_then(|n| n.parse::<usize>().ok())
                        .and_then(|i| edit.base.fields.get(i));
                    // A link this version can't show stays as it is until another one is picked.
                    let linked_id = (row.custom_type == i32::from(LINKED_FIELD))
                        .then(|| {
                            linked::id_at(&edit.base.data, row.linked_index)
                                .or_else(|| old.and_then(|field| field.linked_id))
                        })
                        .flatten();
                    vk_vault::model::CustomField {
                        name: row.custom_name.to_string(),
                        value: zeroize::Zeroizing::new(row.value.to_string()),
                        hidden: row.custom_type == 1,
                        field_type: u8::try_from(row.custom_type).unwrap_or(0),
                        source_index: old.and_then(|field| field.source_index),
                        withheld: old.is_some_and(|field| field.withheld),
                        linked_id,
                    }
                })
                .collect();
            let reserved: Vec<_> = draft
                .fields
                .iter()
                .filter(|field| draft.is_reserved_field(&field.name))
                .cloned()
                .collect();
            fields.extend(reserved);
            draft.fields = fields;
            let reprompt = window.get_edit_reprompt();
            if window.get_can_allow_cli_access() {
                draft.set_allow_cli_access(window.get_edit_allow_cli_access() && !reprompt);
            }
            if window.get_can_skip_ssh_approval() {
                draft.set_skip_ssh_approval(
                    window.get_edit_skip_ssh_approval() && !reprompt,
                    window.get_edit_skip_ssh_approval_forwarding(),
                );
            }
            if let Some(passkey) = &mut draft.passkey {
                passkey.remove = window.get_edit_passkey_remove();
            }
            ItemDraft {
                favorite: window.get_edit_favorite(),
                reprompt: window.get_edit_reprompt(),
                folder_id,
                ..draft
            }
        });
        Some((edit.target.clone(), draft))
    }

    fn save_edit(&self) {
        let Some((target, draft)) = self.edited_draft() else {
            return;
        };
        let draft = match draft
            .map_err(|error| error.message())
            .and_then(|draft| self.normalize_ssh_key(draft))
        {
            Ok(draft) => draft,
            Err(error) => {
                if let Some(manager) = self.manager.borrow().as_ref() {
                    self.show_text(
                        &manager.window,
                        ManagerWindow::get_edit_error,
                        ManagerWindow::set_edit_error,
                        error,
                    );
                }
                return;
            }
        };
        if self.vault.is_offline() {
            if let Some(manager) = self.manager.borrow().as_ref() {
                self.show_text(
                    &manager.window,
                    ManagerWindow::get_edit_error,
                    ManagerWindow::set_edit_error,
                    vk_i18n::msg("edit-offline-save"),
                );
            }
            return;
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_saving(true);
        }
        self.save_item(target, draft, Self::edit_saved);
    }

    fn edit_saved(&self, result: &vk_vault::Result<ItemId>) {
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        manager.window.set_saving(false);
        let mut switch_to = None;
        match result {
            Ok(id) => {
                manager.edit = None;
                manager.selected = Some(id.clone());
                switch_to = manager.switch_to.take();
                manager.window.set_edit_fields(ModelRc::default());
                // `on_vault_changed` runs next and reloads the detail in view mode.
                manager.window.set_detail_mode(1);
            }
            // The form stays open with the user's values so nothing typed is lost; saving it
            // again is refused the same way, and Cancel shows the version from elsewhere.
            Err(vk_vault::Error::Conflict) => {
                manager.switch_to = None;
                self.show_text(
                    &manager.window,
                    ManagerWindow::get_edit_error,
                    ManagerWindow::set_edit_error,
                    vk_i18n::msg("edit-conflict-hint")
                        .with("message", vk_i18n::msg("error-conflict")),
                );
            }
            Err(error) => {
                manager.switch_to = None;
                self.show_text(
                    &manager.window,
                    ManagerWindow::get_edit_error,
                    ManagerWindow::set_edit_error,
                    crate::viewmodel::error_text(error),
                );
            }
        }
        drop(guard);
        if let Some(target) = switch_to {
            self.select_item_row(&target);
        }
    }

    fn select_item_row(&self, id: &ItemId) {
        let row = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.rows.position(id));
        if let Some(row) = row {
            self.select_row(i32::try_from(row).unwrap_or(i32::MAX));
        }
    }

    /// Editing an SSH private key refreshes its public key and fingerprint as soon as the text
    /// is a key the tool can read; while it isn't (half pasted, wrong passphrase-less format)
    /// they keep their last values. The private key text itself stays as typed until save.
    fn edit_field_edited(&self, index: i32, text: &str) {
        let is_private_key = {
            let guard = self.manager.borrow();
            guard
                .as_ref()
                .and_then(|manager| manager.edit.as_ref())
                .and_then(|edit| {
                    usize::try_from(index)
                        .ok()
                        .and_then(|i| edit.fields.row_data(i))
                })
                .is_some_and(|field| field.key == "private_key")
        };
        if !is_private_key || text.trim().is_empty() {
            return;
        }
        let Ok(Some((_, public_key, fingerprint))) = self.hooks.ssh_keys.import(text) else {
            return;
        };
        let guard = self.manager.borrow();
        let Some(edit) = guard.as_ref().and_then(|manager| manager.edit.as_ref()) else {
            return;
        };
        for row in 0..edit.fields.row_count() {
            if let Some(mut field) = edit.fields.row_data(row) {
                let value = match field.key.as_str() {
                    "public_key" => &public_key,
                    "fingerprint" => &fingerprint,
                    _ => continue,
                };
                field.value = value.as_str().into();
                edit.fields.set_row_data(row, field);
            }
        }
    }

    /// The field's generate button: the generator slide-over, whose "Use this password" fills
    /// this field and returns to the form (its copy button works as everywhere).
    fn open_generator_for(&self, index: i32) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            let state =
                slint::ComponentHandle::global::<crate::ui::GeneratorState>(&manager.window);
            state.set_use_target(index);
            state.set_can_use(true);
        }
        self.open_detail_generator();
    }

    /// Fills edit-form row `target` from the generator slide-over.
    pub(super) fn use_generated(&self, target: i32, value: &str) -> bool {
        let guard = self.manager.borrow();
        let Some(edit) = guard.as_ref().and_then(|manager| manager.edit.as_ref()) else {
            return false;
        };
        let Some(index) = usize::try_from(target)
            .ok()
            .filter(|index| *index < edit.fields.row_count())
        else {
            return false;
        };
        if let Some(mut field) = edit.fields.row_data(index) {
            field.value = value.into();
            edit.fields.set_row_data(index, field);
        }
        true
    }

    fn add_custom_field(&self, kind: i32) {
        if !(0..=i32::from(LINKED_FIELD)).contains(&kind) {
            return;
        }
        let guard = self.manager.borrow();
        if let Some(edit) = guard.as_ref().and_then(|manager| manager.edit.as_ref()) {
            edit.fields.push(edit_form::custom_field(kind));
        }
    }

    fn remove_custom_field(&self, index: i32) {
        let guard = self.manager.borrow();
        if let Some(edit) = guard.as_ref().and_then(|manager| manager.edit.as_ref())
            && let Ok(index) = usize::try_from(index)
            && let Some(row) = edit.fields.row_data(index)
            && row.custom
            && !row.withheld
        {
            edit.fields.remove(index);
        }
    }

    fn add_uri_field(&self) {
        let guard = self.manager.borrow();
        let Some(edit) = guard.as_ref().and_then(|manager| manager.edit.as_ref()) else {
            return;
        };
        let uris = edit
            .fields
            .iter()
            .filter(|field| field.key.starts_with("uri:"))
            .count();
        let last_uri = edit
            .fields
            .iter()
            .enumerate()
            .filter(|(_, field)| field.key.starts_with("uri:"))
            .last();
        let after_last = last_uri.map_or(edit.fields.row_count(), |(index, _)| index + 1);
        edit.fields.insert(after_last, edit_form::uri_field(uris));
    }
}

#[cfg(test)]
mod tests {
    use chrono::FixedOffset;

    use super::*;

    #[test]
    fn the_passkey_row_shows_the_day_it_was_made_in_the_users_zone() {
        let made = |created: Option<&str>| DraftPasskey {
            created: created.map(std::sync::Arc::from),
            remove: false,
        };
        let utc = FixedOffset::east_opt(0).expect("offset");
        let auckland_summer = FixedOffset::east_opt(13 * 3600).expect("offset");
        let noon = made(Some("2026-11-08T12:00:00.000Z"));
        assert_eq!(passkey_text(Some(&noon), &utc), "Created 8 Nov 2026");
        assert_eq!(
            passkey_text(Some(&noon), &auckland_summer),
            "Created 9 Nov 2026"
        );
        assert_eq!(
            passkey_text(Some(&made(None)), &utc),
            "Saved in this login",
            "an undated passkey still gets its row"
        );
        assert_eq!(passkey_text(None, &utc), "");
    }
}
