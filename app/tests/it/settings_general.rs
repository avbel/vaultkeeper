//! The General tab names the account server's software, its encryption and this app's version.

use crate::common;

use common::{Setup, click, exists, harness, pump, set_size, type_into};
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};
use vaultkeeper::mock::MOCK_MASTER_PASSWORD;

/// The row's value; the row's own label text carries the same accessible label but no value.
fn row_value(root: &impl ElementRoot, label: &str) -> String {
    ElementHandle::find_by_accessible_label(root, label)
        .filter_map(|element| element.accessible_value())
        .map(|value| value.to_string())
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

#[test]
fn general_tab_shows_the_server_software_the_encryption_and_the_app_version() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    set_size(&settings, 520.0, 6000.0);
    pump();
    assert_eq!(
        row_value(&settings, "Server software"),
        format!("Vaultwarden {}", vaultkeeper::mock::MOCK_SERVER_VERSION)
    );
    assert_eq!(row_value(&settings, "Encryption"), "V1");
    assert_eq!(
        row_value(&settings, "Vaultkeeper version"),
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn about_links_open_the_site_and_the_repository() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    set_size(&settings, 520.0, 6000.0);
    pump();
    for label in ["Website", "GitHub"] {
        ElementHandle::find_by_accessible_label(&settings, label)
            .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
            .unwrap_or_else(|| panic!("no {label} link"))
            .invoke_accessible_default_action();
    }
    assert_eq!(
        *h.opener.opened.lock().expect("opened"),
        [
            "https://avbel.github.io/vaultkeeper",
            "https://github.com/avbel/vaultkeeper"
        ]
    );
}

#[test]
fn a_finished_upgrade_warns_that_other_apps_need_a_new_login() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    set_size(&settings, 520.0, 6000.0);
    pump();
    click(&settings, "Upgrade to the new encryption");

    type_into(&settings, "Master password", "not the password");
    click(&settings, "Upgrade to the new encryption");
    assert_eq!(row_value(&settings, "Encryption"), "V1");
    assert!(!exists(&settings, "Warning"));

    type_into(&settings, "Master password", MOCK_MASTER_PASSWORD);
    click(&settings, "Upgrade to the new encryption");
    assert!(row_value(&settings, "Encryption").starts_with("V2"));
    assert!(row_value(&settings, "Warning").contains("Log out and log in again"));
}
