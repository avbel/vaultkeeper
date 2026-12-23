//! The read-only viewer of a grantor's vault, opened by "View vault". The decrypted drafts live in
//! the [`Viewer`] only: closing it, leaving the section or locking drops them.

use std::collections::HashSet;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vk_vault::{
    VaultService,
    model::{EmergencyItem, EmergencyReply, EmergencyRequest, EmergencyVault, ItemData},
};
use zeroize::Zeroizing;

use super::{App, manager_emergency::View};
use crate::{
    detail::{self, FieldKind, FieldSpec},
    emergency_view as view,
    ui::{DetailField, EmergencyState, RowData},
    viewmodel,
};

pub(super) struct Viewer {
    items: Vec<EmergencyItem>,
    selected: Option<usize>,
    /// The selected item's fields, in the order the pane lists them.
    specs: Vec<FieldSpec>,
    revealed: HashSet<usize>,
    unreadable: usize,
}

impl Viewer {
    fn new(vault: EmergencyVault) -> Self {
        Self {
            items: vault.items,
            selected: None,
            specs: Vec::new(),
            revealed: HashSet::new(),
            unreadable: vault.unreadable,
        }
    }

    fn selected_item(&self) -> Option<&EmergencyItem> {
        self.selected.and_then(|index| self.items.get(index))
    }

    pub(super) fn strings(&self) -> Vec<String> {
        self.items
            .iter()
            .flat_map(|item| {
                let secrets = detail::fields(&item.draft).into_iter().flat_map(|spec| {
                    let secret = spec
                        .secret
                        .and_then(|secret| detail::secret_value(&item.draft, secret))
                        .map(str::to_owned);
                    [Some(spec.value), secret].into_iter().flatten()
                });
                [item.draft.name.clone(), view::item_subtitle(&item.draft)]
                    .into_iter()
                    .chain(secrets)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn rows(&self) -> Vec<RowData> {
        self.items
            .iter()
            .map(|item| RowData {
                kind: item_kind_code(&item.draft.data),
                name: item.draft.name.as_str().into(),
                subtitle: view::item_subtitle(&item.draft).into(),
                b1: -1,
                b2: -1,
                ..RowData::default()
            })
            .collect()
    }

    fn fields(&self) -> Vec<DetailField> {
        let Some(item) = self.selected_item() else {
            return Vec::new();
        };
        self.specs
            .iter()
            .enumerate()
            .map(|(index, spec)| {
                let revealed = self
                    .revealed
                    .contains(&index)
                    .then(|| {
                        spec.secret
                            .and_then(|secret| detail::secret_value(&item.draft, secret))
                    })
                    .flatten();
                spec.to_ui(revealed)
            })
            .collect()
    }

    fn select(&mut self, index: usize) -> bool {
        let Some(item) = self.items.get(index) else {
            return false;
        };
        // TOTP codes are not computed here; the raw secret is not shown either.
        self.specs = viewer_specs(item);
        self.selected = Some(index);
        self.revealed.clear();
        true
    }

    fn copy_value(&self, field: usize) -> Option<(vk_i18n::Message, Zeroizing<String>)> {
        let item = self.selected_item()?;
        let spec = self.specs.get(field).filter(|spec| spec.copyable)?;
        let value = spec
            .secret
            .and_then(|secret| detail::secret_value(&item.draft, secret))
            .unwrap_or(&spec.value);
        Some((spec.copy_label(), Zeroizing::new(value.to_owned())))
    }
}

fn viewer_specs(item: &EmergencyItem) -> Vec<FieldSpec> {
    detail::fields(&item.draft)
        .into_iter()
        .filter(|spec| spec.kind != FieldKind::Totp)
        .collect()
}

fn item_kind_code(data: &ItemData) -> i32 {
    use vk_vault::model::ItemKind;
    let kind = match data {
        ItemData::Login { .. } => ItemKind::Login,
        ItemData::SecureNote => ItemKind::SecureNote,
        ItemData::Card { .. } => ItemKind::Card,
        ItemData::Identity(_) => ItemKind::Identity,
        ItemData::SshKey { .. } => ItemKind::SshKey,
        ItemData::Record(record) => ItemKind::Record(record.kind()),
    };
    viewmodel::kind_code(kind)
}

fn unreadable_notice(count: usize) -> String {
    if count == 0 {
        String::new()
    } else {
        vk_i18n::tn(
            "emergency-vault-unreadable",
            "count",
            i64::try_from(count).unwrap_or(i64::MAX),
        )
    }
}

fn viewer_owner(pane: &super::manager_emergency::EmergencyPane) -> String {
    pane.selected
        .as_ref()
        .and_then(|id| view::find_grant(&pane.overview, id))
        .map_or_else(String::new, |(_, grant)| {
            view::display_name(grant).to_owned()
        })
}

fn label_viewer(state: &EmergencyState<'_>, viewer: &Viewer, owner: &str) {
    state.set_viewer_title(vk_i18n::t1("emergency-vault-owner-title", "owner", owner).into());
    state.set_viewer_notice(unreadable_notice(viewer.unreadable).into());
    state.set_items(ModelRc::new(VecModel::from(viewer.rows())));
}

impl<S: VaultService> App<S> {
    /// The open viewer in the current language; the picked item and revealed values stay.
    pub(super) fn relabel_viewer(&self) {
        if let Some(manager) = self.manager.borrow_mut().as_mut()
            && let owner = viewer_owner(&manager.emergency)
            && let Some(viewer) = manager.emergency.viewer.as_mut()
        {
            let state = manager.window.global::<EmergencyState>();
            label_viewer(&state, viewer, &owner);
            if let Some(specs) = viewer.selected_item().map(viewer_specs) {
                viewer.specs = specs;
                state.set_item_fields(ModelRc::new(VecModel::from(viewer.fields())));
            }
        }
    }

    pub(super) fn view_selected_vault(&self) {
        let Some(id) = self.selected_grant_id() else {
            return;
        };
        self.emergency_read(EmergencyRequest::View { id }, |app, reply| {
            if let EmergencyReply::Vault(vault) = reply {
                app.open_viewer(vault);
            }
        });
    }

    fn open_viewer(&self, vault: EmergencyVault) {
        let viewer = Viewer::new(vault);
        {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            let pane = &manager.emergency;
            let owner = viewer_owner(pane);
            let state = manager.window.global::<EmergencyState>();
            label_viewer(&state, &viewer, &owner);
            state.set_item_selected(-1);
            state.set_item_title(SharedString::new());
            state.set_item_fields(ModelRc::default());
            manager.emergency.viewer = Some(viewer);
        }
        self.set_emergency_view(View::Vault);
    }

    pub(super) fn select_viewer_item(&self, row: i32) {
        let Some(index) = usize::try_from(row).ok() else {
            return;
        };
        if let Some(manager) = self.manager.borrow_mut().as_mut()
            && let Some(viewer) = manager.emergency.viewer.as_mut()
            && viewer.select(index)
        {
            let state = manager.window.global::<EmergencyState>();
            state.set_item_selected(row);
            state.set_item_title(
                viewer
                    .selected_item()
                    .map(|item| item.draft.name.as_str())
                    .unwrap_or_default()
                    .into(),
            );
            state.set_item_fields(ModelRc::new(VecModel::from(viewer.fields())));
        }
    }

    pub(super) fn toggle_viewer_field(&self, field: i32) {
        let Some(field) = usize::try_from(field).ok() else {
            return;
        };
        if let Some(manager) = self.manager.borrow_mut().as_mut()
            && let Some(viewer) = manager.emergency.viewer.as_mut()
            && viewer
                .specs
                .get(field)
                .is_some_and(|spec| spec.secret.is_some())
        {
            if !viewer.revealed.remove(&field) {
                viewer.revealed.insert(field);
            }
            manager
                .window
                .global::<EmergencyState>()
                .set_item_fields(ModelRc::new(VecModel::from(viewer.fields())));
        }
    }

    /// The copied secret gets the same auto-clear as any other copy.
    pub(super) fn copy_viewer_field(&self, field: i32) -> bool {
        let copied = usize::try_from(field).ok().and_then(|field| {
            self.manager
                .borrow()
                .as_ref()
                .and_then(|manager| manager.emergency.viewer.as_ref())
                .and_then(|viewer| viewer.copy_value(field))
        });
        copied.is_some_and(|(label, value)| self.copy_text(label, &value))
    }

    pub(super) fn close_viewer(&self) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.emergency.viewer = None;
        }
        self.clear_viewer_ui();
        self.set_emergency_view(View::Grant);
    }

    /// Empties what the viewer put into the window, so no value stays in a hidden model.
    pub(super) fn clear_viewer_ui(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            let state = manager.window.global::<EmergencyState>();
            state.set_viewer_title(SharedString::new());
            state.set_viewer_notice(SharedString::new());
            state.set_items(ModelRc::default());
            state.set_item_selected(-1);
            state.set_item_title(SharedString::new());
            state.set_item_fields(ModelRc::default());
        }
    }

    fn emergency_read(
        &self,
        request: EmergencyRequest,
        done: impl FnOnce(&Self, EmergencyReply) + 'static,
    ) {
        if self
            .manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.window.global::<EmergencyState>().get_busy())
        {
            return;
        }
        self.emergency_call(request, false, move |app, result| match result {
            Ok(reply) => done(app, reply),
            Err(error) => app.emergency_failed(&error),
        });
    }
}
