//! The Settings window shows one tab at a time.

use crate::common;

use common::{CMD, Harness, Mods, Setup, exists, harness, key, settings_tab, special};
use slint::platform::Key;

const NEXT: Mods = CMD;
const PREVIOUS: Mods = Mods {
    cmd: true,
    shift: true,
};

fn open() -> (Harness, vaultkeeper::ui::SettingsWindow) {
    let h = harness(Setup::default());
    h.app.open_settings();
    let window = h.app.settings_window().expect("settings window");
    (h, window)
}

#[test]
fn settings_opens_on_general_and_shows_only_that_tab() {
    let (_h, window) = open();
    assert!(exists(&window, "Start at login"));
    assert!(!exists(&window, "Lock on sleep or screen lock"));
    settings_tab(&window, "Security");
    assert!(exists(&window, "Lock on sleep or screen lock"));
    assert!(!exists(&window, "Start at login"));
}

#[test]
fn control_tab_moves_between_tabs_and_wraps() {
    let (_h, window) = open();
    let tab = special(Key::Tab);
    key(&window, &tab, NEXT);
    assert!(exists(&window, "Show site icons"), "General → Appearance");
    key(&window, &tab, PREVIOUS);
    key(&window, &tab, PREVIOUS);
    assert!(
        exists(&window, "SSH agent"),
        "General wraps back to SSH & CLI"
    );
}
