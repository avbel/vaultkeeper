//! Password history in the Manager detail pane: the panel, its reprompt gate, and restoring an
//! old password.

use crate::common;

use common::{Harness, Setup, click, harness, pump, set_size, type_into};
use slint::Model;
use vaultkeeper::{mock::MockCall, ui::ManagerWindow};
use vk_vault::{
    VaultService,
    model::{CopyField, Filter, ItemData, ItemId},
};

fn open(setup: Setup) -> (Harness, ManagerWindow) {
    let h = harness(setup);
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn show(h: &Harness, manager: &ManagerWindow, name: &str) -> ItemId {
    type_into(manager, "Search vault", name);
    let rows = manager.get_rows();
    let row = (0..rows.row_count())
        .find(|row| rows.row_data(*row).is_some_and(|item| item.name == name))
        .unwrap_or_else(|| panic!("{name} not listed"));
    manager.invoke_row_clicked(i32::try_from(row).expect("small"));
    pump();
    h.vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .expect("item")
        .id
        .clone()
}

fn shown_passwords(manager: &ManagerWindow) -> Vec<String> {
    let rows = manager.get_history_rows();
    (0..rows.row_count())
        .filter_map(|row| rows.row_data(row))
        .map(|row| row.password.to_string())
        .collect()
}

fn saves(h: &Harness) -> usize {
    h.vault
        .calls()
        .iter()
        .filter(|call| matches!(call, MockCall::Save { .. }))
        .count()
}

#[test]
fn history_reveals_copies_and_restores_an_old_password() {
    let (h, manager) = open(Setup::default());
    let id = show(&h, &manager, "GitHub");
    let history = h.vault.password_history(&id).expect("history");
    assert!(!history.is_empty());
    assert_eq!(
        manager.get_history_count(),
        i32::try_from(history.len()).expect("small")
    );
    assert!(!manager.get_history_visible());

    manager.invoke_history_toggle();
    assert!(manager.get_history_visible());
    assert!(
        shown_passwords(&manager)
            .iter()
            .all(|password| password == "••••••••")
    );
    manager.invoke_history_reveal(0);
    assert_eq!(shown_passwords(&manager)[0], history[0].password.as_str());
    assert!(manager.invoke_history_copy(0));
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(history[0].password.as_str())
    );

    let current = h.vault.reveal(&id, CopyField::Password).expect("password");
    let revision = h.vault.draft(&id).expect("draft").revision_date;
    manager.invoke_history_restore(0);
    pump();
    let saved = h.vault.last_saved().expect("saved");
    let ItemData::Login { password, .. } = &saved.data else {
        panic!("a login");
    };
    assert_eq!(password.as_str(), history[0].password.as_str());
    assert_eq!(
        saved.revision_date, revision,
        "saved over the version shown"
    );

    let after = h.vault.password_history(&id).expect("history");
    assert_eq!(after[0].password.as_str(), current.as_str());
    assert!(
        after
            .iter()
            .all(|entry| entry.password != history[0].password)
    );
    assert!(
        manager.get_history_visible(),
        "the panel stays open on the reloaded item"
    );
    assert_eq!(manager.get_history_confirm(), -1);
}

#[test]
fn a_reprompt_item_asks_for_the_master_password_before_the_history_opens() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "PayPal");
    assert!(manager.get_history_count() > 0);
    let before = h.clipboard.last();

    manager.invoke_history_toggle();
    assert!(manager.get_reprompt_visible());
    assert!(!manager.get_history_visible());
    assert!(!manager.invoke_history_copy(0));
    manager.invoke_history_restore(0);
    pump();
    assert_eq!(h.clipboard.last(), before);
    assert_eq!(saves(&h), 0);

    type_into(
        &manager,
        "Reprompt master password",
        vaultkeeper::mock::MOCK_MASTER_PASSWORD,
    );
    click(&manager, "Confirm master password");
    pump();
    assert!(!manager.get_reprompt_visible());
    assert!(manager.get_history_visible());
}

#[test]
fn offline_restore_saves_nothing() {
    let (h, manager) = open(Setup {
        offline: true,
        ..Setup::default()
    });
    show(&h, &manager, "GitHub");
    manager.invoke_history_toggle();
    assert!(
        manager.get_history_visible(),
        "viewing works from the cache"
    );
    manager.invoke_history_restore(0);
    pump();
    assert_eq!(saves(&h), 0);
}

#[test]
fn items_without_a_password_history_have_no_history_button() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "Personal Visa");
    assert_eq!(manager.get_history_count(), 0);
    manager.invoke_history_toggle();
    assert!(!manager.get_history_visible());
}
