//! Manager scenarios: search, sidebar filters and folders, one-click copy, edit, delete,
//! attachments, offline mode, TOTP timer and window lifetime.

use crate::common;

use std::{path::PathBuf, sync::PoisonError, time::Duration};

use common::{
    CMD, Harness, Setup, block_on, click, control_exists, elapse, enabled, find, harness, key,
    pump, set_size, special, type_into, value_of,
};
use i_slint_backend_testing::{AccessibleRole, ElementHandle};
use slint::{ComponentHandle, Model, platform::Key};
use vaultkeeper::{
    hooks::{HookError, HookResult},
    mock::MockCall,
    ui::ManagerWindow,
};
use vk_vault::{
    VaultService,
    model::{CLI_ACCESS_FIELD, CopyField, Filter, ItemData, ItemKind},
};

fn open() -> (Harness, ManagerWindow) {
    let h = harness(Setup::default());
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    // Element queries skip scrolled-out items, so the window is tall enough for every control.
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

fn sidebar_index(manager: &ManagerWindow, label: &str) -> i32 {
    let entries = manager.get_sidebar_entries();
    let index = (0..entries.row_count())
        .find(|row| {
            entries
                .row_data(*row)
                .is_some_and(|entry| entry.label == label)
        })
        .unwrap_or_else(|| panic!("no sidebar entry {label}"));
    i32::try_from(index).expect("small")
}

fn sidebar_count(manager: &ManagerWindow, label: &str) -> String {
    let index = usize::try_from(sidebar_index(manager, label)).expect("index");
    manager
        .get_sidebar_entries()
        .row_data(index)
        .expect("entry")
        .count
        .to_string()
}

fn reveal(h: &Harness, name: &str, field: CopyField) -> String {
    let item = h
        .vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .expect("item")
        .clone();
    h.vault.reveal(&item.id, field).expect("reveal").to_string()
}

#[test]
fn search_filters_the_list_and_esc_clears_it() {
    let (_h, manager) = open();
    let all = manager.get_rows().row_count();
    assert!(all > 400 - 20, "{all}");
    type_into(&manager, "Search vault", "github");
    let names = row_names(&manager);
    assert_eq!(names[0], "GitHub");
    assert!(
        names
            .iter()
            .all(|name| name.to_lowercase().contains("github"))
    );
    type_into(&manager, "Search vault", "zzzz-nothing");
    assert_eq!(manager.get_rows().row_count(), 0);
    assert_eq!(manager.get_empty_kind(), 1, "no-results empty state");
    key(&manager, &special(Key::Escape), common::Mods::default());
    assert_eq!(manager.get_query(), "");
    assert_eq!(manager.get_rows().row_count(), all);
}

#[test]
fn sidebar_selection_filters_by_type_folder_and_trash() {
    let (_h, manager) = open();
    click(&manager, "Cards");
    let rows = manager.get_rows();
    assert_eq!(rows.row_count(), 20);
    assert!((0..20).all(|row| rows.row_data(row).is_some_and(|data| data.kind == 2)));
    click(&manager, "Dev");
    assert_eq!(
        manager.get_rows().row_count(),
        sidebar_count(&manager, "Dev")
            .parse::<usize>()
            .expect("count")
    );
    click(&manager, "Trash");
    assert_eq!(row_names(&manager), ["Old router login"]);
    key(&manager, "4", CMD);
    let rows = manager.get_rows();
    assert_eq!(rows.row_count(), 40, "⌘4 = secure notes");
    assert_eq!(
        manager.get_sidebar_selected(),
        sidebar_index(&manager, "Secure notes")
    );
}

#[test]
fn one_click_copy_buttons_put_the_right_value_on_the_clipboard() {
    let (h, manager) = open();
    let github = row_of(&manager, "GitHub");
    // The first row's real "Copy password" button, then the same callback for other fields.
    click(&manager, "Copy password");
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(reveal(&h, "GitHub", CopyField::Password).as_str())
    );
    assert!(manager.invoke_copy_row(github, 0));
    assert_eq!(h.clipboard.last().as_deref(), Some("octocat"));
    let tailscale = row_of(&manager, "Tailscale");
    assert!(manager.invoke_copy_row(tailscale, 2));
    let expected = h
        .vault
        .totp(
            &h.vault.search("Tailscale", &Filter::default()).expect("s")[0].id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_secs(),
        )
        .expect("totp");
    assert_eq!(h.clipboard.last().as_deref(), Some(expected.code.as_str()));
    assert_eq!(
        value_of(&manager, "Clipboard"),
        "Copied TOTP · clears in 30s"
    );
    let card = row_of(&manager, "Personal Visa");
    assert!(manager.invoke_copy_row(card, 5));
    assert_eq!(h.clipboard.last().as_deref(), Some("4242 4242 4242 4242"));
    let copies = h
        .clipboard
        .copies
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        copies
            .iter()
            .all(|(_, clear)| *clear == Some(Duration::from_secs(30)))
    );
}

#[test]
fn keyboard_moves_the_selection_and_enter_copies_the_password() {
    let (h, manager) = open();
    key(&manager, &special(Key::DownArrow), common::Mods::default());
    assert_eq!(manager.get_selected(), 0);
    assert!(manager.get_keyboard_nav());
    key(&manager, &special(Key::DownArrow), common::Mods::default());
    assert_eq!(manager.get_selected(), 1);
    key(&manager, &special(Key::Return), common::Mods::default());
    let second = row_names(&manager)[1].clone();
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(reveal(&h, &second, CopyField::Password).as_str())
    );
    assert_eq!(manager.get_detail_header().name, second.as_str());
}

#[test]
fn totp_timer_runs_only_while_the_detail_shows_a_code() {
    let (h, manager) = open();
    let tailscale = row_of(&manager, "Tailscale");
    let row = manager
        .get_rows()
        .row_data(usize::try_from(tailscale).expect("row"))
        .expect("row");
    assert!(row.has_totp, "the list offers a TOTP copy button");
    assert!(!h.app.totp_timer_running(), "list rows never compute codes");
    manager.invoke_row_clicked(tailscale);
    pump();
    assert_eq!(manager.get_detail_totp_code().len(), 7);
    assert!(h.app.totp_timer_running());
    let weak = manager.as_weak();
    drop(manager);
    h.app
        .manager_window()
        .expect("manager")
        .window()
        .dispatch_event(slint::platform::WindowEvent::CloseRequested);
    pump();
    assert!(h.app.manager_window().is_none());
    assert!(
        weak.upgrade().is_none(),
        "the closed Manager is dropped, not hidden"
    );
    assert!(!h.app.totp_timer_running());
}

#[test]
fn the_totp_timer_resumes_after_the_generator_slide_over_closes() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "Tailscale"));
    pump();
    assert!(h.app.totp_timer_running());
    key(&manager, "g", CMD);
    assert_eq!(manager.get_detail_mode(), 3);
    elapse(Duration::from_secs(1));
    assert!(
        !h.app.totp_timer_running(),
        "no code shown under the generator"
    );
    key(&manager, &special(Key::Escape), common::Mods::default());
    assert_eq!(manager.get_detail_mode(), 1);
    assert!(h.app.totp_timer_running(), "the code counts down again");
}

#[test]
fn edit_and_save_sends_the_edited_draft() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    assert_eq!(manager.get_detail_mode(), 2);
    type_into(&manager, "Password", "correct horse battery");
    type_into(&manager, "Name", "GitHub (personal)");
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save called");
    assert_eq!(saved.name, "GitHub (personal)");
    let ItemData::Login {
        password, username, ..
    } = &saved.data
    else {
        panic!("login draft expected");
    };
    assert_eq!(password.as_str(), "correct horse battery");
    assert_eq!(username, "octocat", "untouched fields are kept");
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "GitHub (personal)");
}

#[test]
fn a_reprompt_item_is_saved_without_cli_access() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    manager.set_edit_allow_cli_access(true);
    manager.set_edit_reprompt(true);
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save called");
    assert!(saved.reprompt);
    assert!(!saved.allows_cli_access());
}

#[test]
fn only_a_personal_login_offers_cli_access() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    assert!(manager.get_can_allow_cli_access());
    click(&manager, "Cancel");

    manager.invoke_row_clicked(row_of(&manager, "Acme AWS Console"));
    pump();
    click(&manager, "Edit");
    assert!(!manager.get_can_allow_cli_access());
    manager.set_edit_allow_cli_access(true);
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save called");
    assert!(saved.organization_id.is_some());
    assert!(!saved.allows_cli_access());
    assert!(saved.fields.iter().all(|f| f.name != CLI_ACCESS_FIELD));
}

fn edit_name(manager: &ManagerWindow) -> String {
    manager
        .get_edit_fields()
        .row_data(0)
        .expect("name field")
        .value
        .to_string()
}

fn start_dirty_edit(manager: &ManagerWindow) {
    manager.invoke_row_clicked(row_of(manager, "GitHub"));
    pump();
    click(manager, "Edit");
    type_into(manager, "Name", "GitHub (draft)");
    manager.invoke_row_clicked(row_of(manager, "Slack"));
    pump();
}

#[test]
fn clicking_another_row_while_editing_asks_before_discarding() {
    let (h, manager) = open();
    start_dirty_edit(&manager);
    assert!(manager.get_confirm_leave());
    assert_eq!(manager.get_detail_mode(), 2, "the form stays open");
    assert_eq!(edit_name(&manager), "GitHub (draft)");
    click(&manager, "Keep editing");
    assert!(!manager.get_confirm_leave());
    assert_eq!(manager.get_detail_mode(), 2);
    assert_eq!(edit_name(&manager), "GitHub (draft)");
    assert!(h.vault.last_saved().is_none());
}

#[test]
fn discarding_switches_to_the_clicked_row_and_clears_the_edit_model() {
    let (h, manager) = open();
    start_dirty_edit(&manager);
    click(&manager, "Discard changes and switch");
    pump();
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "Slack");
    assert!(!manager.get_confirm_leave());
    assert_eq!(manager.get_edit_fields().row_count(), 0);
    assert!(h.vault.last_saved().is_none());
}

#[test]
fn saving_from_the_prompt_stores_the_edit_then_switches() {
    let (h, manager) = open();
    start_dirty_edit(&manager);
    click(&manager, "Save changes and switch");
    pump();
    let saved = h.vault.last_saved().expect("saved");
    assert_eq!(saved.name, "GitHub (draft)");
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "Slack");
    assert_eq!(manager.get_edit_fields().row_count(), 0);
}

#[test]
fn choosing_login_in_the_new_menu_opens_the_new_login_form() {
    let (_h, manager) = open();
    click(&manager, "New item");
    pump();
    click(&manager, "Login");
    pump();
    assert_eq!(manager.get_detail_mode(), 2, "the edit form is open");
    assert_eq!(manager.get_edit_title(), "New login");
}

#[test]
fn a_long_password_does_not_widen_its_field() {
    let (_h, manager) = open();
    click(&manager, "New item");
    pump();
    click(&manager, "Login");
    pump();
    let input_width = |label: &str| {
        ElementHandle::find_by_accessible_label(&manager, label)
            .find(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
            .unwrap_or_else(|| panic!("no {label} input"))
            .size()
            .width
    };
    let before = input_width("Password");
    type_into(&manager, "Password", &"x".repeat(400));
    assert_eq!(input_width("Password"), before);
    assert!(input_width("Password") <= input_width("Name"));
}

#[test]
fn add_account_in_the_account_menu_opens_the_login_window() {
    let (h, manager) = open();
    click(&manager, "Accounts");
    pump();
    click(&manager, "Add account");
    pump();
    assert!(h.app.login_window().is_some());
}

#[test]
fn picking_an_account_in_the_account_menu_switches_to_it() {
    let (h, manager) = open();
    click(&manager, "Accounts");
    pump();
    let label = h
        .vault
        .accounts()
        .into_iter()
        .find(|account| &*account.email == "bob@work.example.org")
        .map(|account| {
            format!(
                "{} @ {}",
                account.email,
                vaultkeeper::viewmodel::host(&account.server)
            )
        })
        .expect("bob");
    click(&manager, &label);
    pump();
    assert!(
        matches!(h.vault.state(), vk_vault::model::SessionState::Locked { ref email, .. } if email == "bob@work.example.org")
    );
}

#[test]
fn the_password_generate_button_opens_the_generator_whose_use_fills_the_field() {
    let (h, manager) = open();
    click(&manager, "New item");
    pump();
    click(&manager, "Login");
    pump();
    click(&manager, "Generate Password");
    pump();
    assert_eq!(manager.get_detail_mode(), 3, "the generator slide-over");
    let state = manager.global::<vaultkeeper::ui::GeneratorState>();
    assert!(state.get_can_use());
    let generated = state.get_result().to_string();
    assert_ne!(generated, "");
    click(&manager, "Copy generated value");
    assert_eq!(h.clipboard.last().as_deref(), Some(generated.as_str()));
    click(&manager, "Use this password");
    pump();
    assert_eq!(manager.get_detail_mode(), 2, "back to the form");
    let fields = manager.get_edit_fields();
    let password = (0..fields.row_count())
        .filter_map(|row| fields.row_data(row))
        .find(|field| field.key == "password")
        .expect("password row");
    assert_eq!(password.value.as_str(), generated);
    assert!(
        !state.get_can_use(),
        "no Use button when opened another way"
    );
}

#[test]
fn generator_shortcuts_copy_and_return_to_the_editor() {
    let (h, manager) = open();
    manager.invoke_new_item(0);
    pump();
    click(&manager, "Generate Password");
    let generated = manager
        .global::<vaultkeeper::ui::GeneratorState>()
        .get_result()
        .to_string();
    key(&manager, "c", CMD);
    assert_eq!(h.clipboard.last(), Some(generated));
    key(&manager, &special(Key::Escape), common::Mods::default());
    assert_eq!(manager.get_detail_mode(), 2);
}

#[test]
fn new_item_requires_a_name_and_saves_into_the_selected_folder() {
    let (h, manager) = open();
    click(&manager, "Dev");
    manager.invoke_new_item(0);
    pump();
    click(&manager, "Save");
    assert_eq!(value_of(&manager, "Edit error"), "Name is required");
    type_into(&manager, "Name", "New service");
    type_into(&manager, "Username", "me");
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save");
    assert_eq!(saved.name, "New service");
    assert_eq!(saved.folder_id.as_deref(), Some("f-dev"));
    assert!(row_names(&manager).contains(&"New service".to_owned()));
}

#[test]
fn delete_needs_the_inline_confirm() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "Slack"));
    pump();
    click(&manager, "Delete");
    assert!(manager.get_confirm_delete());
    click(&manager, "Cancel delete");
    assert!(!manager.get_confirm_delete());
    assert!(
        !h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Trash(_)))
    );
    click(&manager, "Delete");
    click(&manager, "Confirm delete");
    assert!(
        h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Trash(_)))
    );
    assert!(!row_names(&manager).contains(&"Slack".to_owned()));
    assert_eq!(manager.get_detail_mode(), 0);
    assert_eq!(sidebar_count(&manager, "Trash"), "2");
}

#[test]
fn empty_trash_asks_first_then_deletes_everything_in_the_trash() {
    let (h, manager) = open();
    assert_eq!(
        manager.get_trash_count(),
        0,
        "the bar belongs to the Trash list only"
    );
    click(&manager, "Trash");
    assert_eq!(row_names(&manager), ["Old router login"]);
    assert_eq!(manager.get_trash_count(), 1);
    let emptied = || {
        h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::EmptyTrash))
    };

    click(&manager, "Empty trash");
    assert!(manager.get_confirm_empty_trash());
    click(&manager, "Cancel empty trash");
    assert!(!manager.get_confirm_empty_trash());
    assert!(!emptied());

    click(&manager, "Empty trash");
    click(&manager, "Confirm empty trash");
    assert!(emptied());
    assert_eq!(row_names(&manager), Vec::<String>::new());
    assert_eq!(sidebar_count(&manager, "Trash"), "0");
    assert_eq!(manager.get_trash_count(), 0);
}

#[test]
fn inline_delete_confirm_cancels_itself_after_six_seconds() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "Slack"));
    pump();
    click(&manager, "Delete");
    assert!(manager.get_confirm_delete());
    elapse(Duration::from_secs(7));
    assert!(!manager.get_confirm_delete());
}

#[test]
fn attachments_list_save_attach_and_delete_with_confirm() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "Server runbook"));
    pump();
    let attachments = manager.get_attachments();
    assert_eq!(attachments.row_count(), 1);
    let first = attachments.row_data(0).expect("attachment");
    assert_eq!(
        (first.name.as_str(), first.size.as_str()),
        ("runbook.pdf", "248.0 KB")
    );
    let dest = PathBuf::from("/tmp/runbook-copy.pdf");
    *h.files
        .save_to
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(dest.clone());
    click(&manager, "Save runbook.pdf");
    assert!(
        h.vault.calls().contains(&MockCall::Download {
            item: h
                .vault
                .search("Server runbook", &Filter::default())
                .expect("s")[0]
                .id
                .clone(),
            attachment: "att-runbook".to_owned(),
            dest,
        })
    );
    let source = PathBuf::from("/nonexistent/notes.txt");
    *h.files.open.lock().unwrap_or_else(PoisonError::into_inner) = Some(source.clone());
    click(&manager, "Attach file");
    assert!(
        h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Upload { source: s, .. } if *s == source))
    );
    assert_eq!(manager.get_attachments().row_count(), 2);
    assert!(!manager.get_attach_busy());
    click(&manager, "Delete runbook.pdf");
    assert_eq!(manager.get_attachment_confirm(), 0);
    click(&manager, "Confirm delete runbook.pdf");
    assert!(h.vault.calls().iter().any(|call| matches!(call, MockCall::DeleteAttachment { attachment, .. } if attachment == "att-runbook")));
    assert_eq!(manager.get_attachments().row_count(), 1);
}

/// The headless executor runs the continuation as soon as the outcome is there.
fn copy_behind_a_permission_dialog(outcome: HookResult<()>) -> (Harness, ManagerWindow) {
    let (h, manager) = open();
    let (answer, pending) = std::sync::mpsc::sync_channel(1);
    answer.send(outcome).expect("send");
    *h.clipboard.pending.lock().expect("lock") = Some(pending);
    let github = row_of(&manager, "GitHub");
    assert!(
        !manager.invoke_copy_row(github, 0),
        "no tick before the user answered"
    );
    (h, manager)
}

#[test]
fn a_copy_that_waited_for_permission_reports_when_it_lands() {
    let (_h, manager) = copy_behind_a_permission_dialog(Ok(()));
    assert_eq!(manager.get_toast_text(), "Copied username");
    assert!(!manager.get_toast_error());
    assert_eq!(
        value_of(&manager, "Clipboard"),
        "Copied username · clears in 30s"
    );
}

#[test]
fn a_refused_permission_is_the_only_failure_a_waiting_copy_reports() {
    let (_h, manager) =
        copy_behind_a_permission_dialog(Err(HookError::Failed("permission refused".into())));
    assert_eq!(manager.get_toast_text(), "Copy failed: permission refused");
    assert!(manager.get_toast_error());
}

#[test]
fn offline_shows_the_toast_and_disables_writes() {
    let h = harness(Setup {
        offline: true,
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    assert!(manager.get_toast_shown());
    assert_eq!(
        manager.get_toast_text(),
        "Offline mode — showing cached vault"
    );
    assert!(!manager.get_online());
    assert!(value_of(&manager, "Status").starts_with("Offline"));
    manager.invoke_row_clicked(row_of(&manager, "Server runbook"));
    pump();
    assert!(!enabled(&manager, "Attach file"));
    assert!(!enabled(&manager, "Save runbook.pdf"));
    assert!(!enabled(&manager, "Edit"));
    assert!(!enabled(&manager, "New folder"));
    manager.invoke_create_folder("Ops".into());
    manager.invoke_attach_file();
    pump();
    assert!(
        !h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::CreateFolder(_) | MockCall::Upload { .. }))
    );
    elapse(Duration::from_secs(5));
    assert!(!manager.get_toast_shown(), "the toast dismisses itself");
}

#[test]
fn folders_create_rename_and_delete_inline() {
    let (h, manager) = open();
    let no_folder_before: usize = sidebar_count(&manager, "No folder").parse().expect("count");
    click(&manager, "New folder");
    assert!(manager.get_sidebar_adding());
    type_into(&manager, "New folder name", "Ops");
    key(&manager, &special(Key::Return), common::Mods::default());
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::CreateFolder("Ops".to_owned()))
    );
    assert_eq!(sidebar_count(&manager, "Ops"), "0");
    let ops = sidebar_index(&manager, "Ops");
    manager.set_sidebar_renaming(ops);
    pump();
    type_into(&manager, "Folder name", "Operations");
    key(&manager, &special(Key::Return), common::Mods::default());
    let ops_id = h
        .vault
        .folders()
        .expect("folders")
        .iter()
        .find(|folder| folder.name.as_ref() == "Operations")
        .expect("renamed")
        .id
        .to_string();
    assert!(h.vault.calls().contains(&MockCall::RenameFolder {
        id: ops_id,
        name: "Operations".to_owned()
    }));
    let dev_count: usize = sidebar_count(&manager, "Dev").parse().expect("count");
    manager.set_sidebar_confirm_delete(sidebar_index(&manager, "Dev"));
    pump();
    click(&manager, "Cancel delete folder");
    assert!(
        !h.vault
            .calls()
            .contains(&MockCall::DeleteFolder("f-dev".to_owned()))
    );
    manager.set_sidebar_confirm_delete(sidebar_index(&manager, "Dev"));
    pump();
    click(&manager, "Confirm delete folder");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::DeleteFolder("f-dev".to_owned()))
    );
    assert!(!control_exists(&manager, "Dev"));
    let no_folder_after: usize = sidebar_count(&manager, "No folder").parse().expect("count");
    assert_eq!(
        no_folder_after,
        no_folder_before + dev_count,
        "counts update after the change"
    );
}

#[test]
fn a_type_leaves_the_sidebar_with_its_last_item_and_returns_with_the_next_one() {
    let (h, manager) = open();
    click(&manager, "Passports");
    assert_eq!(row_names(&manager), ["Passport"]);
    let passport = item_id(&h, "Passport");

    block_on(h.vault.trash(&passport)).expect("trash");
    h.app.on_vault_changed();
    pump();
    assert!(!control_exists(&manager, "Passports"));
    assert_eq!(
        manager.get_sidebar_selected(),
        sidebar_index(&manager, "All items")
    );
    assert_eq!(
        manager.get_rows().row_count().to_string(),
        sidebar_count(&manager, "All items"),
        "the list follows the selection"
    );

    block_on(h.vault.restore(&passport)).expect("restore");
    h.app.on_vault_changed();
    pump();
    assert_eq!(sidebar_count(&manager, "Passports"), "1");
}

#[test]
fn an_open_folder_rename_or_delete_stays_on_its_folder_when_a_type_disappears() {
    let (h, manager) = open();
    let passport = item_id(&h, "Passport");
    let dev = sidebar_index(&manager, "Dev");
    manager.set_sidebar_confirm_delete(dev);
    pump();

    block_on(h.vault.trash(&passport)).expect("trash elsewhere");
    h.app.on_vault_changed();
    pump();
    assert_eq!(sidebar_index(&manager, "Dev"), dev - 1);
    assert_eq!(manager.get_sidebar_confirm_delete(), dev - 1);
    assert_eq!(manager.get_sidebar_renaming(), -1);

    manager.set_sidebar_confirm_delete(-1);
    manager.set_sidebar_renaming(dev - 1);
    block_on(h.vault.restore(&passport)).expect("restore elsewhere");
    h.app.on_vault_changed();
    pump();
    assert_eq!(manager.get_sidebar_renaming(), dev);
    assert_eq!(manager.get_sidebar_confirm_delete(), -1);

    manager.set_sidebar_renaming(-1);
    manager.set_sidebar_confirm_delete(dev);
    pump();
    click(&manager, "Confirm delete folder");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::DeleteFolder("f-dev".to_owned()))
    );
}

#[test]
fn sidebar_collapses_with_cmd_backslash() {
    let (_h, manager) = open();
    assert!(!manager.get_sidebar_collapsed());
    key(&manager, "\\", CMD);
    assert!(manager.get_sidebar_collapsed());
    click(&manager, "Show sidebar");
    assert!(!manager.get_sidebar_collapsed());
}

/// The collapsed rail's own button, not the hidden full-width sidebar row of the same name.
fn click_rail(manager: &ManagerWindow, label: &str) {
    i_slint_backend_testing::ElementHandle::find_by_accessible_label(manager, label)
        .find(|element| {
            element.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::Button)
        })
        .unwrap_or_else(|| panic!("no rail button {label:?}"))
        .invoke_accessible_default_action();
    pump();
}

#[test]
fn the_collapsed_rail_keeps_all_items_favorites_and_types() {
    let (_h, manager) = open();
    let all = manager.get_rows().row_count();
    key(&manager, "\\", CMD);
    assert!(manager.get_sidebar_collapsed());

    click_rail(&manager, "Favorites");
    let rows = manager.get_rows();
    assert!(rows.row_count() > 0 && rows.row_count() < all);
    assert!(
        rows.iter().all(|row| row.favorite),
        "only favorites are listed"
    );

    click_rail(&manager, "Cards");
    let cards = manager.get_rows();
    assert!(cards.row_count() > 0 && cards.row_count() < all);
    assert!(
        cards.iter().all(|row| row.kind == 2),
        "only cards are listed"
    );

    click_rail(&manager, "All items");
    assert_eq!(manager.get_rows().row_count(), all);
}

#[test]
fn move_to_folder_from_the_detail_pane_saves_the_new_folder() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    let options: Vec<String> = manager
        .get_folder_options()
        .iter()
        .map(|option| option.to_string())
        .collect();
    let travel = options
        .iter()
        .position(|option| option == "Travel")
        .expect("Travel option");
    manager.invoke_move_to_folder(i32::try_from(travel).expect("small"));
    pump();
    assert_eq!(
        h.vault.last_saved().expect("save").folder_id.as_deref(),
        Some("f-travel")
    );
}

#[test]
fn reveal_toggles_a_masked_field_from_the_draft() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    let fields = manager.get_detail_fields();
    let password = (0..fields.row_count())
        .find(|row| fields.row_data(*row).is_some_and(|f| f.label == "Password"))
        .expect("password row");
    assert_eq!(fields.row_data(password).expect("f").value, "••••••••");
    manager.invoke_reveal_field(i32::try_from(password).expect("small"));
    assert_eq!(
        fields.row_data(password).expect("f").value.as_str(),
        reveal(&h, "GitHub", CopyField::Password)
    );
    manager.invoke_reveal_field(i32::try_from(password).expect("small"));
    assert_eq!(fields.row_data(password).expect("f").value, "••••••••");
    let _ = find(&manager, "Item name");
    assert_eq!(value_of(&manager, "Item name"), "GitHub");
    assert!(
        h.vault
            .search(
                "",
                &Filter {
                    kind: Some(ItemKind::Login),
                    ..Filter::default()
                }
            )
            .is_ok()
    );
}

#[test]
fn reprompt_items_need_the_master_password_before_secrets_are_copied() {
    let (h, manager) = open();
    type_into(&manager, "Search vault", "paypal");
    let row = row_of(&manager, "PayPal");
    assert!(
        manager.invoke_copy_row(row, 0),
        "the username is not a secret"
    );
    assert!(
        !manager.invoke_copy_row(row, 1),
        "the password is held back"
    );
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(reveal(&h, "PayPal", CopyField::Username).as_str())
    );
    assert!(manager.get_reprompt_visible());
    assert_eq!(manager.get_detail_header().name, "PayPal");
    type_into(&manager, "Reprompt master password", "wrong");
    assert_eq!(manager.get_reprompt_password(), "wrong");
    click(&manager, "Confirm master password");
    assert_eq!(
        value_of(&manager, "Reprompt error"),
        "Wrong master password · try again"
    );
    assert_eq!(
        manager.get_reprompt_password(),
        "",
        "a wrong password is wiped"
    );
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(reveal(&h, "PayPal", CopyField::Username).as_str())
    );
    type_into(
        &manager,
        "Reprompt master password",
        vaultkeeper::mock::MOCK_MASTER_PASSWORD,
    );
    click(&manager, "Confirm master password");
    assert!(!manager.get_reprompt_visible());
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some(reveal(&h, "PayPal", CopyField::Password).as_str())
    );
    assert!(
        manager.invoke_copy_row(row, 1),
        "confirmed until the next lock"
    );
    h.app.lock();
    pump();
    assert!(h.app.manager_window().is_none());
}

#[test]
fn reprompt_also_guards_reveal_in_the_detail_pane() {
    let (h, manager) = open();
    type_into(&manager, "Search vault", "paypal");
    manager.invoke_row_clicked(row_of(&manager, "PayPal"));
    pump();
    let fields = manager.get_detail_fields();
    let password = (0..fields.row_count())
        .find(|row| fields.row_data(*row).is_some_and(|f| f.label == "Password"))
        .expect("password row");
    let index = i32::try_from(password).expect("small");
    manager.invoke_reveal_field(index);
    assert_eq!(
        fields.row_data(password).expect("f").value,
        "••••••••",
        "still masked"
    );
    assert!(manager.get_reprompt_visible());
    type_into(
        &manager,
        "Reprompt master password",
        vaultkeeper::mock::MOCK_MASTER_PASSWORD,
    );
    click(&manager, "Confirm master password");
    let fields = manager.get_detail_fields();
    assert_eq!(
        fields.row_data(password).expect("f").value.as_str(),
        reveal(&h, "PayPal", CopyField::Password)
    );
}

#[test]
fn a_collection_lists_only_its_items_not_the_whole_organization() {
    let (_h, manager) = open();
    // The mock organization holds 24 items: every third in Finance, the rest in Engineering.
    click(&manager, "Acme Corp");
    assert_eq!(manager.get_rows().row_count(), 24);
    // A folder is also called "Finance"; the collection is the entry under the organization.
    let entries = manager.get_sidebar_entries();
    let organization = sidebar_index(&manager, "Acme Corp");
    let collection = |label: &str| {
        (usize::try_from(organization).expect("index")..entries.row_count())
            .find(|row| {
                entries
                    .row_data(*row)
                    .is_some_and(|entry| entry.label == label)
            })
            .and_then(|row| i32::try_from(row).ok())
            .unwrap_or_else(|| panic!("no collection {label}"))
    };
    manager.invoke_sidebar_select(collection("Finance"));
    pump();
    let finance = row_names(&manager);
    assert_eq!(finance.len(), 8);
    manager.invoke_sidebar_select(collection("Engineering"));
    pump();
    let engineering = row_names(&manager);
    assert_eq!(engineering.len(), 16);
    assert!(finance.iter().all(|name| !engineering.contains(name)));
    assert!(
        finance
            .iter()
            .chain(&engineering)
            .all(|name| name.starts_with("Acme "))
    );
}

#[test]
fn a_pasted_private_key_is_stored_as_openssh_with_its_public_key() {
    let h = harness(Setup {
        ssh_keys: Some(std::sync::Arc::new(vaultkeeper::os::SshKeys)),
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    let (pasted, public_key, fingerprint) = vk_ssh::generate_ed25519().expect("key");
    manager.invoke_new_item(4);
    pump();
    type_into(&manager, "Name", "pasted key");
    click(&manager, "Show Private key");
    type_into(&manager, "Private key", &pasted);
    type_into(&manager, "Public key", "stale");
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save");
    let ItemData::SshKey {
        public_key: saved_public,
        fingerprint: saved_fingerprint,
        ..
    } = &saved.data
    else {
        panic!("SSH key draft expected");
    };
    assert_eq!(saved_public, &public_key, "derived from the private key");
    assert_eq!(saved_fingerprint, &fingerprint);

    manager.invoke_new_item(4);
    pump();
    type_into(&manager, "Name", "garbage");
    click(&manager, "Show Private key");
    type_into(&manager, "Private key", "-----BEGIN NOTHING-----");
    click(&manager, "Save");
    assert!(value_of(&manager, "Edit error").contains("Not a usable private key"));
}

#[test]
fn an_ssh_key_is_used_without_approval_unless_it_asks_for_the_master_password() {
    let h = harness(Setup {
        ssh_keys: Some(std::sync::Arc::new(vaultkeeper::os::SshKeys)),
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    manager.invoke_new_item(4);
    pump();
    assert!(manager.get_can_skip_ssh_approval());
    type_into(&manager, "Name", "deploy key");
    manager.set_edit_skip_ssh_approval(true);
    manager.set_edit_skip_ssh_approval_forwarding(true);
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save");
    assert!(saved.skips_ssh_approval_when_forwarded());

    manager.invoke_new_item(4);
    pump();
    type_into(&manager, "Name", "protected key");
    manager.set_edit_skip_ssh_approval(true);
    manager.set_edit_reprompt(true);
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("save");
    assert!(saved.reprompt);
    assert!(
        saved.fields.is_empty(),
        "a re-prompt key stores no approval marker"
    );
}

#[test]
fn editing_the_private_key_recomputes_its_public_key_and_fingerprint_at_once() {
    let h = harness(Setup {
        ssh_keys: Some(std::sync::Arc::new(vaultkeeper::os::SshKeys)),
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    let (pasted, public_key, fingerprint) = vk_ssh::generate_ed25519().expect("key");
    manager.invoke_new_item(4);
    pump();
    click(&manager, "Show Private key");
    let field = |key: &str| {
        let fields = manager.get_edit_fields();
        (0..fields.row_count())
            .filter_map(|row| fields.row_data(row))
            .find(|field| field.key == key)
            .map(|field| field.value.to_string())
            .expect("field")
    };
    let generated_public = field("public_key");
    type_into(&manager, "Private key", "-----BEGIN OPENSSH PRIVATE");
    assert_eq!(
        field("public_key"),
        generated_public,
        "kept while unreadable"
    );
    type_into(&manager, "Private key", &pasted);
    assert_eq!(field("public_key"), public_key);
    assert_eq!(field("fingerprint"), fingerprint);
    assert_eq!(
        field("private_key"),
        pasted.as_str(),
        "the typed text is left as is"
    );
}

fn item_id(h: &Harness, name: &str) -> vk_vault::model::ItemId {
    h.vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .expect("item")
        .id
        .clone()
}

fn field_row(manager: &ManagerWindow, label: &str) -> usize {
    let fields = manager.get_detail_fields();
    (0..fields.row_count())
        .find(|row| fields.row_data(*row).is_some_and(|f| f.label == label))
        .unwrap_or_else(|| panic!("no {label} row"))
}

/// The value of the text input labelled `label`, if one is shown (its caption is a `Text` with
/// the same label).
fn input_value(manager: &ManagerWindow, label: &str) -> Option<String> {
    i_slint_backend_testing::ElementHandle::find_by_accessible_label(manager, label)
        .find(|element| {
            element.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::TextInput)
        })
        .and_then(|element| element.accessible_value())
        .map(|value| value.to_string())
}

fn confirm_reprompt(manager: &ManagerWindow) {
    type_into(
        manager,
        "Reprompt master password",
        vaultkeeper::mock::MOCK_MASTER_PASSWORD,
    );
    click(manager, "Confirm master password");
}

#[test]
fn every_way_into_the_editor_asks_for_the_master_password_of_a_reprompt_item() {
    type Start = fn(&ManagerWindow);
    let entries: [(&str, Start); 3] = [
        ("Edit button", |manager| click(manager, "Edit")),
        ("⌘E", |manager| key(manager, "e", CMD)),
        ("double-click", |manager| {
            manager.invoke_row_double_clicked(row_of(manager, "PayPal"));
            pump();
        }),
    ];
    for (entry, start) in entries {
        let (_h, manager) = open();
        type_into(&manager, "Search vault", "paypal");
        manager.invoke_row_clicked(row_of(&manager, "PayPal"));
        pump();
        start(&manager);
        assert_eq!(manager.get_detail_mode(), 1, "{entry}: no form yet");
        assert_eq!(manager.get_edit_fields().row_count(), 0, "{entry}");
        assert!(manager.get_reprompt_visible(), "{entry}");
        confirm_reprompt(&manager);
        assert_eq!(manager.get_detail_mode(), 2, "{entry}: the form opens");
        assert!(manager.get_edit_reprompt(), "{entry}");
    }
}

#[test]
fn reprompt_hides_notes_and_totp_codes_until_the_password_is_confirmed() {
    let (h, manager) = open();
    type_into(&manager, "Search vault", "paypal");
    let row = usize::try_from(row_of(&manager, "PayPal")).expect("row");
    let listed = manager.get_rows().row_data(row).expect("row");
    assert!(listed.has_totp);
    manager.invoke_row_clicked(row_of(&manager, "PayPal"));
    pump();
    assert_eq!(manager.get_detail_totp_code(), "••• •••");
    let notes = field_row(&manager, "Notes");
    let fields = manager.get_detail_fields();
    assert_eq!(fields.row_data(notes).expect("f").value, "••••••••");
    assert!(fields.row_data(notes).expect("f").secret);
    let copies = h.clipboard.count();
    assert!(!manager.invoke_copy_field(i32::try_from(notes).expect("small")));
    assert_eq!(h.clipboard.count(), copies, "notes are not copied");
    assert!(manager.get_reprompt_visible());

    confirm_reprompt(&manager);
    assert_eq!(
        h.clipboard.last().as_deref(),
        Some("Security answer: blue heron")
    );
    assert_eq!(
        manager.get_detail_totp_code().len(),
        7,
        "{}",
        manager.get_detail_totp_code()
    );
    manager.invoke_reveal_field(i32::try_from(notes).expect("small"));
    assert_eq!(
        manager
            .get_detail_fields()
            .row_data(notes)
            .expect("f")
            .value,
        "Security answer: blue heron"
    );
}

#[test]
fn the_ssh_private_key_is_masked_in_the_editor_until_shown() {
    let (h, manager) = open();
    type_into(&manager, "Search vault", "homelab");
    let name = "homelab";
    manager.invoke_row_clicked(row_of(&manager, name));
    pump();
    click(&manager, "Edit");
    assert_eq!(manager.get_detail_mode(), 2);
    let private = reveal(&h, name, CopyField::SshPrivateKey);
    let masked = input_value(&manager, "Private key");
    assert!(
        masked.as_deref().is_none_or(str::is_empty),
        "masked: {masked:?}"
    );
    click(&manager, "Show Private key");
    assert_eq!(input_value(&manager, "Private key"), Some(private));
}

#[test]
fn a_save_after_the_item_changed_elsewhere_is_refused_and_keeps_the_form() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    type_into(&manager, "Name", "GitHub (desktop)");
    h.vault
        .edit_elsewhere(&item_id(&h, "GitHub"), "GitHub (phone)")
        .expect("remote edit");
    h.app.on_vault_changed();
    pump();
    assert_eq!(
        manager.get_detail_mode(),
        2,
        "the open form is not replaced"
    );

    click(&manager, "Save");
    assert_eq!(manager.get_detail_mode(), 2, "the form stays open");
    assert!(
        value_of(&manager, "Edit error").starts_with(vk_vault::CONFLICT_MESSAGE),
        "{}",
        value_of(&manager, "Edit error")
    );
    assert_eq!(
        input_value(&manager, "Name").as_deref(),
        Some("GitHub (desktop)"),
        "nothing typed is lost"
    );
    assert!(
        !h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Save { .. })),
        "nothing was written"
    );

    click(&manager, "Cancel");
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "GitHub (phone)");
    click(&manager, "Edit");
    type_into(&manager, "Name", "GitHub (desktop)");
    click(&manager, "Save");
    assert_eq!(
        h.vault.last_saved().expect("saved").name,
        "GitHub (desktop)",
        "an edit of the latest version saves"
    );
    assert_eq!(manager.get_detail_mode(), 1);
}

#[test]
fn the_edit_form_keeps_the_picked_folder_when_the_folder_list_changes() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    let options = |manager: &ManagerWindow| -> Vec<String> {
        manager
            .get_folder_options()
            .iter()
            .map(|option| option.to_string())
            .collect()
    };
    let travel = options(&manager)
        .iter()
        .position(|option| option == "Travel")
        .expect("Travel option");
    let travel = i32::try_from(travel).expect("small");
    manager.set_edit_folder_index(travel);
    manager.invoke_edit_folder_selected(travel);
    block_on(h.vault.create_folder("Aardvark")).expect("folder");
    h.app.on_vault_changed();
    pump();
    let index = usize::try_from(manager.get_edit_folder_index()).expect("index");
    assert_eq!(
        options(&manager)[index],
        "Travel",
        "the picker follows the id"
    );
    click(&manager, "Save");
    assert_eq!(
        h.vault.last_saved().expect("save").folder_id.as_deref(),
        Some("f-travel")
    );
}

#[test]
fn a_hidden_custom_field_without_a_visible_value_has_no_reveal_or_copy() {
    let (h, manager) = open();
    let draft = vk_vault::model::ItemDraft {
        name: "Shared note".to_owned(),
        notes: zeroize::Zeroizing::new(String::new()),
        folder_id: None,
        organization_id: None,
        collection_ids: Vec::new(),
        favorite: false,
        reprompt: false,
        fields: vec![vk_vault::model::CustomField {
            name: "Locked PIN".to_owned(),
            value: zeroize::Zeroizing::new(String::new()),
            hidden: true,
            field_type: 1,
            source_index: None,
            withheld: true,
            linked_id: None,
        }],
        data: ItemData::SecureNote,
        revision_date: None,
        passkey: None,
    };
    block_on(h.vault.save(None, draft)).expect("save");
    h.app.on_vault_changed();
    pump();
    manager.invoke_row_clicked(row_of(&manager, "Shared note"));
    pump();
    let row = field_row(&manager, "Locked PIN");
    let field = manager.get_detail_fields().row_data(row).expect("field");
    assert!(!field.secret, "no mask, so no reveal control");
    assert_eq!(field.copy, -1, "no copy control");
    assert_eq!(field.value, "");
}

#[test]
fn a_long_hidden_custom_field_scrolls_inside_a_capped_editor() {
    let (h, manager) = open();
    let field = |name: &str, value: String| vk_vault::model::CustomField {
        name: name.to_owned(),
        value: zeroize::Zeroizing::new(value),
        hidden: true,
        field_type: 1,
        source_index: None,
        withheld: false,
        linked_id: None,
    };
    let draft = vk_vault::model::ItemDraft {
        name: "Key blob".to_owned(),
        notes: zeroize::Zeroizing::new(String::new()),
        folder_id: None,
        organization_id: None,
        collection_ids: Vec::new(),
        favorite: false,
        reprompt: false,
        fields: vec![
            field("Blob", "{ \"secret\": \"0123456789abcdef\" }\n".repeat(60)),
            field("After", "x".to_owned()),
        ],
        data: ItemData::SecureNote,
        revision_date: None,
        passkey: None,
    };
    block_on(h.vault.save(None, draft)).expect("save");
    h.app.on_vault_changed();
    pump();
    manager.invoke_row_clicked(row_of(&manager, "Key blob"));
    pump();
    click(&manager, "Edit");
    click(&manager, "Show Blob");
    let input = ElementHandle::find_by_accessible_label(&manager, "Blob")
        .find(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
        .expect("Blob editor");
    let after = ElementHandle::find_by_accessible_label(&manager, "Show After")
        .next()
        .expect("next field");
    let gap = after.absolute_position().y - input.absolute_position().y;
    assert!(input.size().height > 600.0, "the whole value is laid out");
    assert!(
        gap < 320.0,
        "the editor stops growing and scrolls, gap {gap}"
    );
}

/// Hovers the folder's row and clicks its chevron, as a user opens the folder menu.
fn open_folder_menu(manager: &ManagerWindow, path: &str) {
    use slint::{
        LogicalPosition,
        platform::{PointerEventButton, WindowEvent},
    };
    let row = ElementHandle::find_by_accessible_label(manager, path)
        .find(|element| element.accessible_role() == Some(AccessibleRole::ListItem))
        .unwrap_or_else(|| panic!("no {path} row"));
    let (origin, height) = (row.absolute_position(), row.size().height);
    manager.window().dispatch_event(WindowEvent::PointerMoved {
        position: LogicalPosition::new(origin.x + 20.0, origin.y + height / 2.0),
    });
    pump();
    let chevron = find(manager, &format!("Folder actions for {path}"));
    let (at, extent) = (chevron.absolute_position(), chevron.size());
    let position = LogicalPosition::new(at.x + extent.width / 2.0, at.y + extent.height / 2.0);
    let window = manager.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    window.dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
    pump();
    elapse(Duration::from_millis(300));
}

#[test]
fn the_folder_chevron_opens_its_menu_and_deletes_the_folder() {
    let (h, manager) = open();
    open_folder_menu(&manager, "Dev");
    assert!(
        control_exists(&manager, "Delete"),
        "the folder menu stays open"
    );
    click(&manager, "Delete");
    click(&manager, "Confirm delete folder");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::DeleteFolder("f-dev".to_owned()))
    );
}

#[test]
fn new_subfolder_starts_with_the_parent_path_and_nests_under_it() {
    let (h, manager) = open();
    let typed = |text: &str| {
        for char in text.chars() {
            key(&manager, &char.to_string(), common::Mods::default());
        }
    };
    click(&manager, "New folder");
    typed("X");
    open_folder_menu(&manager, "Dev");
    click(&manager, "New subfolder");
    assert!(manager.get_sidebar_adding());
    assert_eq!(
        value_of(&manager, "New folder name"),
        "Dev/",
        "the open field restarts with the parent path"
    );
    key(&manager, &special(Key::Return), common::Mods::default());
    assert!(
        manager.get_sidebar_adding(),
        "the parent path alone creates nothing"
    );
    typed("CI");
    assert_eq!(value_of(&manager, "New folder name"), "Dev/CI");
    key(&manager, &special(Key::Return), common::Mods::default());
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::CreateFolder("Dev/CI".to_owned()))
    );
    let ci = usize::try_from(sidebar_index(&manager, "CI")).expect("index");
    let entries = manager.get_sidebar_entries();
    let entry = entries.row_data(ci).expect("CI");
    assert_eq!((entry.path.as_str(), entry.depth), ("Dev/CI", 1));
    assert_eq!(entries.row_data(ci - 1).expect("parent").label, "Dev");
    assert!(
        control_exists(&manager, "Dev/CI"),
        "the row is announced by its path"
    );
    let options: Vec<String> = manager
        .get_folder_options()
        .iter()
        .map(|option| option.to_string())
        .collect();
    let dev = options
        .iter()
        .position(|option| option == "Dev")
        .expect("Dev");
    assert_eq!(
        options[dev + 1],
        "Dev/CI",
        "pickers list the path under its parent"
    );
}

#[test]
fn a_background_change_keeps_reveals_busy_state_and_confirmations_of_the_shown_item() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    let password = field_row(&manager, "Password");
    let secret = reveal(&h, "GitHub", CopyField::Password);
    manager.invoke_reveal_field(i32::try_from(password).expect("small"));
    manager.set_confirm_delete(true);
    manager.set_attach_busy(true);
    let id = item_id(&h, "GitHub");
    h.vault
        .edit_elsewhere(&id, "GitHub (synced)")
        .expect("sync");
    h.app.on_vault_changed();
    pump();
    assert_eq!(manager.get_detail_header().name, "GitHub (synced)");
    let field = |manager: &ManagerWindow| {
        manager
            .get_detail_fields()
            .row_data(field_row(manager, "Password"))
            .expect("field")
            .value
            .to_string()
    };
    assert_eq!(field(&manager), secret, "still revealed");
    assert!(manager.get_confirm_delete(), "the open confirmation stays");
    assert!(manager.get_attach_busy(), "the upload is still running");

    let draft = h.vault.draft(&id).expect("draft");
    block_on(h.vault.save(
        Some(id),
        vk_vault::model::ItemDraft {
            reprompt: true,
            ..draft
        },
    ))
    .expect("save");
    h.app.on_vault_changed();
    pump();
    assert_eq!(
        field(&manager),
        "••••••••",
        "masked again once the item asks for the master password"
    );
}

#[test]
fn a_vault_change_refreshes_the_sidebar_without_fetching_every_item() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    let before = h.vault.searches();
    h.app.on_vault_changed();
    pump();
    assert_eq!(
        h.vault.searches() - before,
        1,
        "only the shown list is searched again"
    );
}

#[test]
fn sidebar_counts_follow_a_change_from_another_device_while_an_edit_form_is_open() {
    let (h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    let all_before: usize = sidebar_count(&manager, "All items").parse().expect("count");
    assert_eq!(sidebar_count(&manager, "Trash"), "1");
    block_on(h.vault.trash(&item_id(&h, "Slack"))).expect("trash elsewhere");
    h.app.on_vault_changed();
    pump();
    let all_after: usize = sidebar_count(&manager, "All items").parse().expect("count");
    assert_eq!(all_after, all_before - 1);
    assert_eq!(sidebar_count(&manager, "Trash"), "2");
    assert_eq!(manager.get_detail_mode(), 2, "the edit form stays open");
}

#[test]
fn a_new_custom_field_takes_the_focus_on_its_name() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    click(&manager, "+ Text field");
    key(&manager, "x", common::Mods::default());
    pump();
    let names: Vec<String> = ElementHandle::find_by_accessible_label(&manager, "Custom field name")
        .filter(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
        .filter_map(|element| element.accessible_value().map(|value| value.to_string()))
        .collect();
    assert_eq!(
        names.last().map(String::as_str),
        Some("x"),
        "names {names:?}"
    );
}

#[test]
fn a_new_hidden_custom_field_opens_its_value_for_typing() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    click(&manager, "+ Hidden field");
    assert!(
        enabled(&manager, "Custom field"),
        "the empty value is editable"
    );
    assert!(control_exists(&manager, "Hide Custom field"));
    type_into(&manager, "Custom field", "s3cret");
    assert_eq!(value_of(&manager, "Custom field"), "s3cret");
}

#[test]
fn a_hidden_new_field_stays_hidden_after_a_generator_round_trip() {
    let (_h, manager) = open();
    manager.invoke_row_clicked(row_of(&manager, "GitHub"));
    pump();
    click(&manager, "Edit");
    click(&manager, "+ Hidden field");
    type_into(&manager, "Custom field", "1234");
    click(&manager, "Hide Custom field");
    click(&manager, "Generate Password");
    click(&manager, "Use this password");
    assert_eq!(manager.get_detail_mode(), 2);
    assert!(
        control_exists(&manager, "Show Custom field"),
        "the user's Hide holds"
    );
    key(&manager, "x", common::Mods::default());
    pump();
    let names: Vec<String> = ElementHandle::find_by_accessible_label(&manager, "Custom field name")
        .filter(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
        .filter_map(|element| element.accessible_value().map(|value| value.to_string()))
        .collect();
    assert_eq!(
        names.last().map(String::as_str),
        Some(""),
        "focus stays put, names {names:?}"
    );
}

#[test]
fn archive_moves_item_to_archive_directory_excludes_quick_search_and_unarchives() {
    let (h, manager) = open();
    assert_eq!(sidebar_count(&manager, "Archive"), "0");
    manager.invoke_row_clicked(row_of(&manager, "Slack"));
    pump();
    click(&manager, "Archive item");
    assert!(
        h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Archive(_)))
    );
    assert!(!row_names(&manager).contains(&"Slack".to_owned()));
    assert_eq!(sidebar_count(&manager, "Archive"), "1");
    assert!(
        !h.vault
            .search("Slack", &vk_vault::model::Filter::default())
            .expect("quick search filter")
            .iter()
            .any(|item| item.name.as_ref() == "Slack"),
        "archived items must not appear in quick search"
    );

    click(&manager, "Archive");
    assert_eq!(row_names(&manager), vec!["Slack"]);
    manager.invoke_row_clicked(row_of(&manager, "Slack"));
    pump();
    click(&manager, "Unarchive item");
    assert!(
        h.vault
            .calls()
            .iter()
            .any(|call| matches!(call, MockCall::Unarchive(_)))
    );
    assert_eq!(sidebar_count(&manager, "Archive"), "0");
    click(&manager, "All items");
    assert!(row_names(&manager).contains(&"Slack".to_owned()));
}
