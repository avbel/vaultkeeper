//! Edit form: linked custom fields and removing a login's passkey.

use std::sync::Arc;

use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::Model;
use vaultkeeper::{ui::ManagerWindow, viewmodel::NEW_KINDS};
use vk_vault::{
    VaultService,
    model::{CustomField, DraftPasskey, Filter, ItemDraft, ItemId, ItemKind},
};

use crate::common::{
    Harness, Setup, block_on, click, control_exists, exists, harness, pump, set_size, type_into,
    value_of,
};

fn open() -> (Harness, ManagerWindow) {
    let h = harness(Setup::default());
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    // Element queries skip scrolled-out items, so the window is tall enough for every control.
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn select(manager: &ManagerWindow, name: &str) {
    let row = manager
        .get_rows()
        .iter()
        .position(|row| row.name == name)
        .unwrap_or_else(|| panic!("{name} not listed"));
    manager.invoke_row_clicked(i32::try_from(row).expect("small"));
    pump();
}

fn change(h: &Harness, name: &str, edit: impl FnOnce(&mut ItemDraft)) -> ItemId {
    let items = h.vault.search("", &Filter::default()).expect("search");
    let id = items
        .iter()
        .find(|item| &*item.name == name)
        .expect("item")
        .id
        .clone();
    let mut draft = h.vault.draft(&id).expect("draft");
    edit(&mut draft);
    block_on(h.vault.save(Some(id.clone()), draft)).expect("save");
    h.app.on_vault_changed();
    pump();
    id
}

fn link(name: &str, linked_id: u32) -> CustomField {
    CustomField {
        name: name.to_owned(),
        value: zeroize::Zeroizing::new(String::new()),
        hidden: false,
        field_type: 3,
        source_index: None,
        withheld: false,
        linked_id: Some(linked_id),
    }
}

/// Picks `option` in the open popup; a form input can carry the same label.
fn pick(manager: &ManagerWindow, option: &str) {
    ElementHandle::find_by_accessible_label(manager, option)
        .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
        .unwrap_or_else(|| panic!("no option {option:?}"))
        .invoke_accessible_default_action();
    pump();
}

fn saved_links(h: &Harness) -> Vec<(String, u8, Option<u32>)> {
    let saved = h.vault.last_saved().expect("save");
    saved
        .fields
        .iter()
        .filter(|field| field.field_type == 3)
        .map(|field| (field.name.clone(), field.field_type, field.linked_id))
        .collect()
}

#[test]
fn a_linked_field_is_added_shown_and_pointed_elsewhere() {
    let (h, manager) = open();
    select(&manager, "GitHub");
    click(&manager, "Edit");
    click(&manager, "+ Linked field");
    assert_eq!(value_of(&manager, "Linked to"), "Username");
    let names = manager.get_edit_fields();
    let row = names
        .iter()
        .position(|field| field.key == "custom:new")
        .expect("the new row");
    let mut field = names.row_data(row).expect("row");
    field.custom_name = "user_email".into();
    names.set_row_data(row, field);
    click(&manager, "Linked to");
    pick(&manager, "Password");
    assert_eq!(value_of(&manager, "Linked to"), "Password");
    click(&manager, "Save");
    assert_eq!(saved_links(&h), [("user_email".to_owned(), 3, Some(101))]);

    let shown = manager
        .get_detail_fields()
        .iter()
        .find(|field| field.label == "user_email")
        .expect("detail row");
    assert_eq!(shown.value, "Linked: Password");
    assert_eq!(shown.copy, -1, "nothing of its own to copy");

    click(&manager, "Edit");
    assert_eq!(value_of(&manager, "Linked to"), "Password");
    click(&manager, "Linked to");
    pick(&manager, "Username");
    click(&manager, "Save");
    assert_eq!(saved_links(&h), [("user_email".to_owned(), 3, Some(100))]);
}

#[test]
fn a_link_this_version_does_not_know_survives_an_edit() {
    let (h, manager) = open();
    change(&h, "GitHub", |draft| draft.fields.push(link("later", 199)));
    select(&manager, "GitHub");
    click(&manager, "Edit");
    assert_eq!(value_of(&manager, "Linked to"), "");
    type_into(&manager, "Name", "GitHub 2");
    click(&manager, "Save");
    assert_eq!(saved_links(&h), [("later".to_owned(), 3, Some(199))]);
}

#[test]
fn only_kinds_with_linkable_fields_offer_a_linked_field() {
    let (_h, manager) = open();
    for (kind, index) in NEW_KINDS.iter().zip(0..) {
        manager.invoke_new_item(index);
        pump();
        let linkable = matches!(kind, ItemKind::Login | ItemKind::Card | ItemKind::Identity);
        assert_eq!(
            control_exists(&manager, "+ Linked field"),
            linkable,
            "{kind:?}"
        );
    }
}

fn hold_passkey(h: &Harness) -> ItemId {
    change(h, "GitHub", |draft| {
        draft.passkey = Some(DraftPasskey {
            created: Some(Arc::from("2026-11-08T12:00:00.000Z")),
            remove: false,
        });
    })
}

/// The row's text; its caption carries the same label without a value.
fn passkey_row(manager: &ManagerWindow) -> String {
    ElementHandle::find_by_accessible_label(manager, "Passkey")
        .filter_map(|element| element.accessible_value())
        .map(|value| value.to_string())
        .find(|value| !value.is_empty())
        .expect("passkey row")
}

#[test]
fn a_removed_passkey_is_deleted_only_by_saving() {
    let (h, manager) = open();
    let id = hold_passkey(&h);
    let stored = || h.vault.draft(&id).expect("draft").passkey;
    select(&manager, "GitHub");
    click(&manager, "Edit");
    assert_eq!(passkey_row(&manager), "Created 8 Nov 2026");
    click(&manager, "Remove passkey");
    assert_eq!(passkey_row(&manager), "Deleted when you save");
    click(&manager, "Cancel");
    assert!(stored().is_some(), "cancel keeps it");

    click(&manager, "Edit");
    assert_eq!(passkey_row(&manager), "Created 8 Nov 2026");
    click(&manager, "Remove passkey");
    click(&manager, "Keep passkey");
    click(&manager, "Save");
    assert!(stored().is_some(), "taken back before saving");

    click(&manager, "Edit");
    click(&manager, "Remove passkey");
    click(&manager, "Save");
    assert!(stored().is_none());
    click(&manager, "Edit");
    assert!(!exists(&manager, "Passkey"), "no row without a passkey");
}

#[test]
fn a_login_without_a_passkey_has_no_passkey_row() {
    let (_h, manager) = open();
    select(&manager, "GitHub");
    click(&manager, "Edit");
    assert!(!exists(&manager, "Passkey"));
}
