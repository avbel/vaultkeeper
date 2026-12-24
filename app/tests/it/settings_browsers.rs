use crate::common;

use common::{Setup, click, exists, harness, set_size, settings_tab, value_of};
use slint::Model as _;
use vaultkeeper::{
    browser_status::{start_blocker, state_line},
    hooks::SettingsStore as _,
    settings::BrowserMatch,
};

fn saved(h: &common::Harness) -> vaultkeeper::settings::Settings {
    h.settings.load()
}

#[test]
fn the_browsers_section_writes_every_setting() {
    let h = harness(Setup::default());
    h.app.open_settings();
    let window = h.app.settings_window().expect("settings window");
    settings_tab(&window, "Browsers");
    set_size(&window, 520.0, 6000.0);
    assert_eq!(window.get_browser_state(), "Off");
    let detected: Vec<_> = window
        .get_detected_browsers()
        .iter()
        .map(|row| (row.name.to_string(), row.on))
        .collect();
    assert_eq!(
        detected,
        [
            ("Google Chrome".to_owned(), false),
            ("Microsoft Edge".to_owned(), false),
            ("Brave".to_owned(), false),
            ("Chromium".to_owned(), false),
            ("Firefox".to_owned(), false),
        ],
        "the mock's browsers, in the Settings order, off until the user enables them"
    );
    assert!(!window.get_browser_unverified());
    assert!(
        !exists(&window, "Warning"),
        "no warning while unverified browsers are off"
    );
    assert!(
        exists(&window, "Require Touch ID to fill"),
        "Touch ID is available in the mock"
    );

    click(&window, "Browser integration");
    assert!(saved(&h).browser_integration);
    assert_eq!(
        window.get_browser_state(),
        state_line(true, start_blocker())
    );

    assert!(
        value_of(&window, "Extension notice").contains("GitHub release page"),
        "says where the extension comes from"
    );
    click(&window, "Use with Firefox");
    click(&window, "Use with Google Chrome");
    click(&window, "Use with Microsoft Edge");
    click(&window, "Use with Brave");
    click(&window, "Allow unverified browsers");
    assert!(
        exists(&window, "Warning"),
        "the weak-security warning shows while it is on"
    );
    click(&window, "Require Touch ID to fill");
    click(&window, "Offer to save logins");
    click(&window, "Copy TOTP code after filling");
    click(&window, "Fill at once when only one login matches");
    click(&window, "Fill remembered logins when a page opens");
    click(&window, "Save and use passkeys");
    window.invoke_browser_match_selected(1);
    let settings = saved(&h);
    assert!(settings.browser_firefox, "off until enabled");
    assert!(settings.browser_chrome);
    assert!(settings.browser_edge);
    assert!(settings.browser_brave);
    assert!(!settings.browser_chromium, "untouched");
    assert!(settings.browser_unverified);
    assert!(settings.browser_touch_id);
    assert!(!settings.browser_save_prompts);
    assert!(!settings.browser_copy_totp);
    assert!(!settings.browser_fill_single);
    assert!(settings.browser_autofill);
    assert!(!settings.browser_passkeys);
    assert_eq!(settings.browser_default_match, BrowserMatch::Host);
}

#[test]
fn removing_a_paired_browser_updates_the_list() {
    let h = harness(Setup::default());
    h.app.open_settings();
    let window = h.app.settings_window().expect("settings window");
    settings_tab(&window, "Browsers");
    set_size(&window, 520.0, 6000.0);
    let rows = window.get_paired_browsers();
    assert_eq!(rows.row_count(), 2);
    let first = rows.row_data(0).expect("first row");
    assert_eq!(first.name, "Firefox");
    assert_eq!(first.fingerprint, "A1B2-C3D4-E5F6-0718");
    click(&window, "Remove Firefox");
    let rows = window.get_paired_browsers();
    assert_eq!(rows.row_count(), 1);
    assert_eq!(rows.row_data(0).expect("remaining").name, "Google Chrome");
}
