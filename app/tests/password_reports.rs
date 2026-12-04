//! Password reports in the Manager: which entry runs which report, and when a loaded report
//! is reused, refreshed or dropped.

mod common;

use std::time::Duration;

use common::{Harness, Setup, block_on, click, elapse, harness, pump, set_size};
use slint::{ComponentHandle, Model};
use vaultkeeper::{mock::MockCall, settings::Settings, ui::ManagerWindow};
use vk_vault::{VaultService, model::ItemData};

fn open_with(settings: Settings) -> (Harness, ManagerWindow) {
    let h = harness(Setup {
        settings,
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    // Element queries skip scrolled-out items, so the window is tall enough for every control.
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn open() -> (Harness, ManagerWindow) {
    open_with(Settings::default())
}

fn opted_in() -> Settings {
    Settings {
        check_exposed_passwords: true,
        ..Settings::default()
    }
}

fn row_names(manager: &ManagerWindow) -> Vec<String> {
    let rows = manager.get_rows();
    (0..rows.row_count())
        .filter_map(|row| rows.row_data(row))
        .map(|row| row.name.to_string())
        .collect()
}

fn sidebar_count(manager: &ManagerWindow, label: &str) -> String {
    let entries = manager.get_sidebar_entries();
    (0..entries.row_count())
        .filter_map(|row| entries.row_data(row))
        .find(|entry| entry.label == label)
        .unwrap_or_else(|| panic!("no sidebar entry {label}"))
        .count
        .to_string()
}

fn report_calls(h: &Harness) -> Vec<MockCall> {
    h.vault
        .calls()
        .into_iter()
        .filter(|call| matches!(call, MockCall::PasswordReport { .. }))
        .collect()
}

const LOCAL: MockCall = MockCall::PasswordReport { exposed: false };
const BREACH: MockCall = MockCall::PasswordReport { exposed: true };

fn save_login(h: &Harness, name: &str, password: &str) {
    let draft = vk_vault::model::ItemDraft {
        name: name.to_owned(),
        notes: zeroize::Zeroizing::new(String::new()),
        folder_id: None,
        organization_id: None,
        collection_ids: Vec::new(),
        favorite: false,
        reprompt: false,
        fields: Vec::new(),
        data: ItemData::Login {
            username: "me".to_owned(),
            password: zeroize::Zeroizing::new(password.to_owned()),
            totp: zeroize::Zeroizing::new(String::new()),
            uris: Vec::new(),
        },
        revision_date: None,
    };
    block_on(h.vault.save(None, draft)).expect("save");
    h.app.on_vault_changed();
    pump();
}

fn has_sidebar_entry(manager: &ManagerWindow, label: &str) -> bool {
    let entries = manager.get_sidebar_entries();
    (0..entries.row_count()).any(|row| entries.row_data(row).is_some_and(|e| e.label == label))
}

fn sorted_row_names(manager: &ManagerWindow) -> Vec<String> {
    let mut names = row_names(manager);
    names.sort();
    names
}

#[test]
fn reports_list_weak_and_reused_logins_and_hide_the_exposed_entry_until_opted_in() {
    let (h, manager) = open();
    save_login(&h, "Short pw", "abc");
    save_login(&h, "Twin A", "shared-Passphrase-for-two-1");
    save_login(&h, "Twin B", "shared-Passphrase-for-two-1");
    assert!(!has_sidebar_entry(&manager, "Exposed"));
    assert_eq!(
        sidebar_count(&manager, "Weak"),
        "",
        "nothing runs until a report is opened"
    );
    assert!(
        h.vault
            .calls()
            .iter()
            .all(|call| !matches!(call, MockCall::PasswordReport { .. }))
    );

    click(&manager, "Weak");
    assert_eq!(row_names(&manager), ["Short pw"]);
    assert_eq!(sidebar_count(&manager, "Weak"), "1");
    click(&manager, "Reused");
    assert_eq!(sorted_row_names(&manager), ["Twin A", "Twin B"]);
    assert_eq!(sidebar_count(&manager, "Reused"), "2");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::PasswordReport { exposed: false })
    );
    assert!(
        !h.vault
            .calls()
            .contains(&MockCall::PasswordReport { exposed: true })
    );

    click(&manager, "All items");
    assert!(
        manager.get_rows().row_count() > 3,
        "the plain list is whole again"
    );
}

#[test]
fn the_exposed_entry_appears_with_the_opt_in_and_asks_for_the_breach_check() {
    let (h, manager) = open_with(opted_in());
    save_login(&h, "Leaked", "password");
    save_login(&h, "Fine", "a-long-unique-Passphrase-77");
    click(&manager, "Exposed");
    assert_eq!(row_names(&manager), ["Leaked"]);
    assert_eq!(sidebar_count(&manager, "Exposed"), "1");
    assert!(
        h.vault
            .calls()
            .contains(&MockCall::PasswordReport { exposed: true })
    );
}

#[test]
fn switching_between_entries_reuses_the_report_and_reselecting_refreshes_it() {
    let (h, manager) = open();
    save_login(&h, "Short pw", "abc");
    click(&manager, "Weak");
    click(&manager, "Reused");
    click(&manager, "Weak");
    assert_eq!(report_calls(&h), [LOCAL], "one run serves both entries");
    click(&manager, "Weak");
    assert_eq!(
        report_calls(&h),
        [LOCAL, LOCAL],
        "selecting it again refreshes"
    );
    assert_eq!(row_names(&manager), ["Short pw"]);
}

#[test]
fn with_the_opt_in_only_the_exposed_entry_asks_for_the_breach_check() {
    let (h, manager) = open_with(opted_in());
    save_login(&h, "Leaked", "password");
    click(&manager, "Weak");
    click(&manager, "Reused");
    assert_eq!(report_calls(&h), [LOCAL]);
    assert_eq!(
        sidebar_count(&manager, "Exposed"),
        "",
        "no breach count before the check ran"
    );

    click(&manager, "Exposed");
    assert_eq!(report_calls(&h), [LOCAL, BREACH]);
    assert_eq!(row_names(&manager), ["Leaked"]);
    click(&manager, "Weak");
    assert_eq!(
        report_calls(&h),
        [LOCAL, BREACH],
        "the breach report covers Weak"
    );
}

#[test]
fn a_shown_report_runs_again_shortly_after_the_vault_changes() {
    let (h, manager) = open();
    save_login(&h, "Short pw", "abc");
    click(&manager, "Weak");
    assert_eq!(row_names(&manager), ["Short pw"]);

    save_login(&h, "Also short", "xyz");
    assert_eq!(report_calls(&h), [LOCAL], "debounced");
    elapse(Duration::from_millis(600));
    assert_eq!(report_calls(&h), [LOCAL, LOCAL]);
    let mut names = row_names(&manager);
    names.sort();
    assert_eq!(names, ["Also short", "Short pw"]);
    assert_eq!(sidebar_count(&manager, "Weak"), "2");
}

#[test]
fn a_report_not_on_screen_is_dropped_when_the_vault_changes() {
    let (h, manager) = open();
    save_login(&h, "Short pw", "abc");
    click(&manager, "Weak");
    click(&manager, "All items");
    save_login(&h, "Also short", "xyz");
    elapse(Duration::from_millis(600));
    assert_eq!(report_calls(&h), [LOCAL], "nothing runs in the background");
    assert_eq!(sidebar_count(&manager, "Weak"), "", "no stale count");
    click(&manager, "Weak");
    assert_eq!(report_calls(&h), [LOCAL, LOCAL]);
    assert_eq!(sidebar_count(&manager, "Weak"), "2");
}

#[test]
fn turning_the_breach_check_off_runs_a_shown_report_again_without_it() {
    let (h, manager) = open_with(opted_in());
    save_login(&h, "Leaked", "password");
    save_login(&h, "Short pw", "abc");
    click(&manager, "Weak");
    click(&manager, "Exposed");
    assert_eq!(report_calls(&h), [LOCAL, BREACH]);
    click(&manager, "Weak");

    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    settings
        .window()
        .set_size(slint::LogicalSize::new(520.0, 1600.0));
    pump();
    click(&settings, "Check passwords against known breaches");
    assert_eq!(report_calls(&h), [LOCAL, BREACH, LOCAL]);
    assert_eq!(row_names(&manager), ["Short pw"], "Weak is still listed");
    let entries = manager.get_sidebar_entries();
    assert!(
        (0..entries.row_count())
            .filter_map(|row| entries.row_data(row))
            .all(|entry| entry.label != "Exposed")
    );
}
