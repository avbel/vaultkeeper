//! Manager select mode: checking rows, Select all / Deselect all, and the batch actions on the
//! checked items.

use crate::common;

use common::{CMD, Harness, Setup, click, harness, key, pump, set_size, special, type_into};
use slint::{Model, platform::Key};
use vaultkeeper::{mock::MockCall, ui::ManagerWindow};
use vk_vault::{
    VaultService,
    model::{BatchAction, Filter, ItemId},
};

fn open() -> (Harness, ManagerWindow) {
    let h = harness(Setup::default());
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn row_names(manager: &ManagerWindow) -> Vec<String> {
    let rows = manager.get_rows();
    (0..rows.row_count())
        .filter_map(|row| rows.row_data(row))
        .map(|row| row.name.to_string())
        .collect()
}

fn row_of(manager: &ManagerWindow, name: &str) -> i32 {
    let position = row_names(manager)
        .iter()
        .position(|candidate| candidate == name)
        .unwrap_or_else(|| panic!("{name} not listed"));
    i32::try_from(position).expect("small")
}

fn check(manager: &ManagerWindow, names: &[&str]) {
    for name in names {
        manager.invoke_row_check_clicked(row_of(manager, name));
        pump();
    }
}

fn id_of(h: &Harness, name: &str, filter: &Filter) -> ItemId {
    h.vault
        .search(name, filter)
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .unwrap_or_else(|| panic!("no item {name}"))
        .id
        .clone()
}

fn read_only_name(h: &Harness) -> String {
    h.vault
        .search("", &Filter::default())
        .expect("search")
        .iter()
        .find(|item| !item.editable)
        .expect("a read-only item")
        .name
        .to_string()
}

fn batches(h: &Harness) -> Vec<(Vec<ItemId>, BatchAction)> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::Batch { ids, action } => Some((ids, action)),
            _ => None,
        })
        .collect()
}

fn sorted(mut ids: Vec<ItemId>) -> Vec<ItemId> {
    ids.sort_by(|a, b| a.0.cmp(&b.0));
    ids
}

#[test]
fn checked_items_move_to_a_folder_in_one_batch() {
    let (h, manager) = open();
    click(&manager, "Select items");
    assert!(manager.get_selecting());
    check(&manager, &["GitHub", "Slack"]);
    assert_eq!(manager.get_checked_count(), 2);

    let travel = manager
        .get_folder_options()
        .iter()
        .position(|option| option == "Travel")
        .expect("Travel option");
    manager.invoke_batch_move(i32::try_from(travel).expect("small"));
    pump();

    let wanted = sorted(vec![
        id_of(&h, "GitHub", &Filter::default()),
        id_of(&h, "Slack", &Filter::default()),
    ]);
    let sent = batches(&h);
    assert_eq!(sent.len(), 1, "one batch for every checked item");
    assert_eq!(sorted(sent[0].0.clone()), wanted);
    assert_eq!(sent[0].1, BatchAction::Move(Some("f-travel".into())));
    assert_eq!(manager.get_toast_text(), "Moved 2 items");
    assert!(
        !manager.get_selecting(),
        "a finished batch leaves select mode"
    );
    let in_travel = Filter {
        folder: Some(Some("f-travel".into())),
        ..Filter::default()
    };
    let names: Vec<String> = h
        .vault
        .search("", &in_travel)
        .expect("search")
        .iter()
        .map(|item| item.name.to_string())
        .collect();
    assert!(names.contains(&"GitHub".to_owned()) && names.contains(&"Slack".to_owned()));
}

#[test]
fn select_all_skips_read_only_rows_and_deselect_all_clears_everything() {
    let (h, manager) = open();
    let read_only = read_only_name(&h);
    click(&manager, "Select items");

    check(&manager, &[&read_only]);
    assert_eq!(
        manager.get_checked_count(),
        0,
        "read-only rows cannot be checked"
    );

    click(&manager, "Select all");
    let editable = h
        .vault
        .search("", &Filter::default())
        .expect("search")
        .iter()
        .filter(|item| item.editable)
        .count();
    assert_eq!(
        usize::try_from(manager.get_checked_count()).expect("count"),
        editable
    );
    assert!(manager.get_all_checked());

    click(&manager, "Deselect all");
    assert_eq!(manager.get_checked_count(), 0);
    assert!(manager.get_selecting(), "Deselect all keeps select mode");

    click(&manager, "Leave select mode");
    assert!(!manager.get_selecting());
    assert_eq!(batches(&h), Vec::new());
}

#[test]
fn trash_asks_first_and_a_cancelled_confirm_sends_nothing() {
    let (h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub", "Slack"]);

    click(&manager, "Move selected items to the trash");
    click(&manager, "Cancel move to trash");
    assert_eq!(batches(&h), Vec::new());
    assert!(manager.get_selecting());

    click(&manager, "Move selected items to the trash");
    click(&manager, "Confirm move to trash");
    assert_eq!(batches(&h).len(), 1);
    assert_eq!(batches(&h)[0].1, BatchAction::Trash);
    assert!(!row_names(&manager).contains(&"GitHub".to_owned()));
    assert_eq!(manager.get_toast_text(), "Moved to the trash: 2 items");
}

#[test]
fn the_trash_offers_restore_and_a_confirmed_permanent_delete() {
    let (h, manager) = open();
    click(&manager, "Trash");
    click(&manager, "Select items");
    click(&manager, "Select all");
    assert_eq!(manager.get_checked_count(), 1);

    click(&manager, "Delete selected items permanently");
    click(&manager, "Confirm permanent delete");

    assert_eq!(batches(&h)[0].1, BatchAction::DeletePermanently);
    assert_eq!(row_names(&manager), Vec::<String>::new());

    click(&manager, "Archive");
    assert_eq!(
        manager.get_list_pane(),
        vaultkeeper::ui::ListPane::Archive,
        "the bar follows the view"
    );
}

#[test]
fn archive_and_restore_run_without_a_confirm() {
    let (h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub"]);
    click(&manager, "Archive selected items");
    assert_eq!(batches(&h)[0].1, BatchAction::Archive);

    click(&manager, "Archive");
    click(&manager, "Select items");
    check(&manager, &["GitHub"]);
    click(&manager, "Unarchive selected items");
    assert_eq!(batches(&h)[1].1, BatchAction::Unarchive);
}

#[test]
fn checks_survive_a_search_and_count_as_hidden() {
    let (h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub", "Slack"]);

    type_into(&manager, "Search vault", "GitHub");
    pump();
    assert_eq!(manager.get_checked_count(), 2);
    assert_eq!(manager.get_hidden_count(), 1);

    click(&manager, "Archive selected items");
    assert_eq!(
        batches(&h)[0].0.len(),
        2,
        "hidden checks are part of the batch"
    );
}

#[test]
fn escape_leaves_select_mode_and_cmd_a_checks_everything_only_inside_it() {
    let (_h, manager) = open();
    key(&manager, "a", CMD);
    assert!(
        !manager.get_selecting(),
        "⌘A outside select mode is the text field's"
    );

    click(&manager, "Select items");
    key(&manager, "a", CMD);
    assert!(manager.get_all_checked());

    key(&manager, &special(Key::Escape), common::Mods::default());
    assert!(!manager.get_selecting());
    assert_eq!(manager.get_checked_count(), 0);
}

#[test]
fn a_modifier_click_starts_select_mode_on_that_row() {
    let (_h, manager) = open();
    manager.invoke_row_check_clicked(row_of(&manager, "GitHub"));
    pump();
    assert!(manager.get_selecting());
    assert_eq!(manager.get_checked_count(), 1);
}

#[test]
fn another_sidebar_entry_leaves_select_mode() {
    let (_h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub"]);
    click(&manager, "Favorites");
    assert!(!manager.get_selecting());
    assert_eq!(manager.get_checked_count(), 0);
}

#[test]
fn a_running_batch_takes_every_key() {
    let (_h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub"]);

    manager.set_batch_busy(true);
    key(&manager, &special(Key::Escape), common::Mods::default());
    key(&manager, "a", CMD);
    assert!(manager.get_selecting(), "Esc waits for the batch");
    assert_eq!(manager.get_checked_count(), 1, "so does ⌘A");

    manager.set_batch_busy(false);
    key(&manager, &special(Key::Escape), common::Mods::default());
    assert!(!manager.get_selecting());
}

#[test]
fn a_new_item_form_ends_select_mode() {
    let (_h, manager) = open();
    click(&manager, "Select items");
    check(&manager, &["GitHub"]);

    manager.invoke_new_item(0);
    pump();

    assert!(!manager.get_selecting());
    assert_eq!(manager.get_checked_count(), 0);
}

#[test]
fn arrows_move_a_cursor_and_return_checks_the_row_under_it() {
    let (_h, manager) = open();
    click(&manager, "Select items");
    let enter = special(Key::Return);

    key(&manager, &special(Key::DownArrow), common::Mods::default());
    key(&manager, &enter, common::Mods::default());
    assert_eq!(manager.get_checked_count(), 1);
    assert_eq!(manager.get_detail_mode(), 0, "the cursor opens nothing");

    key(&manager, &enter, common::Mods::default());
    assert_eq!(manager.get_checked_count(), 0, "Return again unchecks it");
}
