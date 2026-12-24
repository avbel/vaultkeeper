//! Moving into a folder named on the spot: the batch Move's and the detail pane's "New folder…".

use crate::common;

use common::{Harness, Setup, click, find, harness, key, pump, set_size, special};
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

fn row_of(manager: &ManagerWindow, name: &str) -> i32 {
    let rows = manager.get_rows();
    let position = (0..rows.row_count())
        .position(|row| rows.row_data(row).is_some_and(|data| data.name == name))
        .unwrap_or_else(|| panic!("{name} not listed"));
    i32::try_from(position).expect("small")
}

fn id_of(h: &Harness, name: &str) -> ItemId {
    h.vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .unwrap_or_else(|| panic!("no item {name}"))
        .id
        .clone()
}

fn created_folders(h: &Harness) -> Vec<String> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::CreateFolder(name) => Some(name),
            _ => None,
        })
        .collect()
}

fn batch_actions(h: &Harness) -> Vec<BatchAction> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::Batch { action, .. } => Some(action),
            _ => None,
        })
        .collect()
}

fn folder_id(h: &Harness, name: &str) -> String {
    h.vault
        .folders()
        .expect("folders")
        .iter()
        .find(|folder| folder.name.as_ref() == name)
        .unwrap_or_else(|| panic!("no folder {name}"))
        .id
        .to_string()
}

fn select(manager: &ManagerWindow, names: &[&str]) {
    click(manager, "Select items");
    for name in names {
        manager.invoke_row_check_clicked(row_of(manager, name));
        pump();
    }
}

#[test]
fn the_checked_items_move_into_a_folder_created_for_them() {
    let (h, manager) = open();
    select(&manager, &["GitHub", "Slack"]);
    manager.set_batch_naming(true);

    manager.invoke_batch_move_new(" Trips / 2026 ".into());
    pump();

    assert_eq!(created_folders(&h), ["Trips/2026"], "each part is trimmed");
    let trips = folder_id(&h, "Trips/2026");
    assert_eq!(
        batch_actions(&h),
        [BatchAction::Move(Some(trips.as_str().into()))]
    );
    assert_eq!(
        manager.get_toast_text(),
        "Moved 2 items to new folder Trips/2026"
    );
    assert!(!manager.get_selecting());
    assert!(!manager.get_batch_naming());
    let draft = h.vault.draft(&id_of(&h, "GitHub")).expect("draft");
    assert_eq!(draft.folder_id.as_deref(), Some(trips.as_str()));
}

#[test]
fn the_batch_field_keeps_its_height_instead_of_filling_the_list() {
    let (_h, manager) = open();
    select(&manager, &["GitHub", "Slack"]);
    manager.set_batch_naming(true);
    pump();

    // Reported 2026-12-11: the list bar had no height of its own, so it took the whole pane and
    // the field stretched behind the rows with its buttons at the bottom of the window.
    let field = find(&manager, "New folder name");
    let button = find(&manager, "Cancel new folder");
    let field_bottom = field.absolute_position().y + field.size().height;
    assert!(
        field.size().height < 64.0,
        "field is {}px high",
        field.size().height
    );
    assert!(
        button.absolute_position().y - field_bottom < 64.0,
        "buttons sit {}px under the field",
        button.absolute_position().y - field_bottom
    );
    assert!(manager.get_first_visible() == 0 && field_bottom < 200.0);
}

#[test]
fn a_name_that_exists_even_by_case_reuses_the_folder() {
    let (h, manager) = open();
    let check = manager.invoke_check_folder_name("travel".into());
    assert_eq!((check.state, check.existing.as_str()), (2, "Travel"));
    select(&manager, &["GitHub"]);
    manager.set_batch_naming(true);

    manager.invoke_batch_move_new("travel".into());
    pump();

    assert_eq!(
        created_folders(&h),
        Vec::<String>::new(),
        "no near-duplicate folder"
    );
    assert_eq!(
        batch_actions(&h),
        [BatchAction::Move(Some("f-travel".into()))]
    );
    assert_eq!(manager.get_toast_text(), "Moved 1 item to Travel");
}

#[test]
fn only_a_real_folder_path_can_be_submitted() {
    let (h, manager) = open();
    assert_eq!(manager.invoke_check_folder_name("Receipts".into()).state, 1);
    for bad in ["", "  ", "/Receipts", "Receipts/", "Work//Infra"] {
        assert_eq!(
            manager.invoke_check_folder_name(bad.into()).state,
            0,
            "{bad:?}"
        );
    }
    select(&manager, &["GitHub"]);
    manager.invoke_batch_move_new("Work//Infra".into());
    pump();
    assert_eq!(created_folders(&h), Vec::<String>::new());
    assert_eq!(batch_actions(&h), Vec::new());
    assert!(manager.get_selecting());
}

#[test]
fn escape_closes_the_field_but_keeps_the_selection() {
    let (_h, manager) = open();
    select(&manager, &["GitHub"]);
    manager.set_batch_naming(true);

    key(&manager, &special(Key::Escape), common::Mods::default());

    assert!(!manager.get_batch_naming());
    assert!(manager.get_selecting(), "Esc only closes the field");
    assert_eq!(manager.get_checked_count(), 1);
}

#[test]
fn unchecking_everything_closes_the_field() {
    let (_h, manager) = open();
    select(&manager, &["GitHub"]);
    manager.set_batch_naming(true);
    manager.invoke_row_check_clicked(row_of(&manager, "GitHub"));
    pump();
    assert_eq!(manager.get_checked_count(), 0);
    assert!(!manager.get_batch_naming());
}

#[test]
fn a_list_filtered_to_a_folder_prefills_it_as_the_parent() {
    let (_h, manager) = open();
    click(&manager, "Travel");
    select(&manager, &[]);
    assert_eq!(manager.get_batch_naming_prefix(), "Travel/");
    click(&manager, "All items");
    assert_eq!(manager.get_batch_naming_prefix(), "");
}

#[test]
fn the_shown_item_moves_into_a_folder_created_for_it() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    manager.set_detail_naming_folder(true);

    manager.invoke_move_to_new_folder("Receipts".into());
    pump();

    assert_eq!(created_folders(&h), ["Receipts"]);
    let draft = h.vault.draft(&id_of(&h, "GitHub")).expect("draft");
    assert_eq!(
        draft.folder_id.as_deref(),
        Some(folder_id(&h, "Receipts").as_str())
    );
    assert_eq!(manager.get_toast_text(), "Moved to new folder Receipts");
    assert!(!manager.get_detail_naming_folder());
    assert!(!manager.get_detail_folder_busy());
}

#[test]
fn showing_another_item_closes_the_detail_field() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    manager.set_detail_naming_folder(true);
    manager.invoke_row_clicked(row_of(&manager, "Slack"));
    pump();
    assert!(!manager.get_detail_naming_folder());
}

#[test]
fn return_belongs_to_the_open_field_not_to_the_row_under_the_cursor() {
    let (_h, manager) = open();
    select(&manager, &[]);
    key(&manager, &special(Key::DownArrow), common::Mods::default());
    manager.set_batch_naming(true);

    key(&manager, &special(Key::Return), common::Mods::default());

    assert_eq!(manager.get_checked_count(), 0, "the row stays unchecked");
}

#[test]
fn editing_closes_the_detail_field_so_escape_cancels_the_edit() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    manager.set_detail_naming_folder(true);

    manager.invoke_edit();
    pump();
    assert!(!manager.get_detail_naming_folder());
    let editing = manager.get_detail_mode();
    assert_ne!(editing, 1, "the edit form is open");

    key(&manager, &special(Key::Escape), common::Mods::default());
    assert_eq!(manager.get_detail_mode(), 1, "Esc cancelled the edit");
}

#[test]
fn a_folder_the_server_refuses_keeps_the_field_open_with_the_error() {
    let (h, manager) = open();
    h.vault.refuse_folders(true);
    select(&manager, &["GitHub"]);
    manager.set_batch_naming(true);

    manager.invoke_batch_move_new("Trips".into());
    pump();

    assert!(manager.get_batch_naming(), "the name stays for another try");
    assert!(
        manager
            .get_batch_naming_error()
            .contains("Couldn't create the folder"),
        "{}",
        manager.get_batch_naming_error()
    );
    assert!(!manager.get_batch_busy());
    assert_eq!(batch_actions(&h), Vec::new(), "nothing moved");
    assert!(manager.get_selecting());

    key(&manager, &special(Key::Escape), common::Mods::default());
    assert!(!manager.get_batch_naming());
    assert_eq!(
        manager.get_batch_naming_error(),
        "",
        "a reopened field starts clean"
    );
}

#[test]
fn naming_the_folder_the_item_is_already_in_saves_nothing() {
    let (h, manager) = open();
    let in_travel = Filter {
        folder: Some(Some("f-travel".into())),
        ..Filter::default()
    };
    let item = h.vault.search("", &in_travel).expect("search")[0].clone();
    manager.invoke_row_clicked(row_of(&manager, &item.name));
    pump();
    manager.set_detail_naming_folder(true);

    manager.invoke_move_to_new_folder("travel".into());
    pump();

    assert!(!manager.get_detail_naming_folder());
    assert!(
        !h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Save { .. })),
        "no save of an unchanged item"
    );
}
