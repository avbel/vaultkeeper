//! PIN unlock (Settings, lock screen, Quick Panel), "Log in with device" and answering another
//! device's login request.

use crate::common;

use std::time::Duration;

use common::{
    Setup, block_on, click, elapse, exists, harness, pump, settings_tab, type_into, value_of,
};
use slint::ComponentHandle as _;
use vaultkeeper::UiCommand;
use vaultkeeper::mock::{
    MOCK_2FA_CODE, MOCK_FINGERPRINT, MOCK_MASTER_PASSWORD, MOCK_PIN, MockCall,
};
use vaultkeeper::settings::Settings;
use vk_vault::{
    VaultService,
    model::{AuthRequestView, SessionState},
};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_secs(3);

fn with_pin(settings: Settings) -> common::Harness {
    let h = harness(Setup {
        settings,
        ..Setup::default()
    });
    h.app.start(false);
    block_on(h.vault.set_pin(Zeroizing::new(MOCK_PIN.to_owned()))).expect("set PIN");
    h
}

fn open_login_for_new_account(h: &common::Harness) -> vaultkeeper::ui::LoginWindow {
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    manager.invoke_add_account();
    pump();
    h.app.login_window().expect("login window")
}

fn unlocked(h: &common::Harness) -> bool {
    matches!(h.vault.state(), SessionState::Unlocked { .. })
}

#[test]
fn a_pin_set_in_settings_unlocks_the_lock_screen() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    settings
        .window()
        .set_size(slint::LogicalSize::new(520.0, 6000.0));
    pump();
    settings_tab(&settings, "Security");
    click(&settings, "Set PIN");
    type_into(&settings, "New PIN", MOCK_PIN);
    type_into(&settings, "Repeat PIN", "1357");
    click(&settings, "Save PIN");
    assert!(value_of(&settings, "PIN error").contains("differ"));
    type_into(&settings, "New PIN", "12");
    type_into(&settings, "Repeat PIN", "12");
    click(&settings, "Save PIN");
    assert!(value_of(&settings, "PIN error").contains("at least 4"));
    type_into(&settings, "New PIN", MOCK_PIN);
    type_into(&settings, "Repeat PIN", MOCK_PIN);
    click(&settings, "Save PIN");
    assert!(settings.get_pin_enabled());
    assert!(!settings.get_pin_editing());

    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    assert!(lock.get_pin_available());
    assert!(lock.get_pin_mode(), "the PIN is the default once set");
    type_into(&lock, "PIN", "0000");
    click(&lock, "Unlock");
    assert!(value_of(&lock, "Unlock error").contains("4 more tries"));
    assert!(!unlocked(&h));
    type_into(&lock, "PIN", MOCK_PIN);
    click(&lock, "Unlock");
    assert!(unlocked(&h));
    assert!(h.app.lock_window().is_none());
}

#[test]
fn five_wrong_pins_turn_pin_unlock_off_and_the_password_still_works() {
    let h = with_pin(Settings::default());
    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    for _ in 0..5 {
        type_into(&lock, "PIN", "0000");
        click(&lock, "Unlock");
    }
    assert!(value_of(&lock, "Unlock error").contains("PIN unlock is off"));
    assert!(!lock.get_pin_mode(), "back to the master password");
    assert!(!h.vault.accounts().iter().any(|account| account.pin_unlock));
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    assert!(unlocked(&h));
}

#[test]
fn the_master_password_can_be_chosen_instead_of_the_pin() {
    let h = with_pin(Settings::default());
    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    click(&lock, "Use master password instead");
    assert!(!lock.get_pin_mode());
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    assert!(unlocked(&h));
}

#[test]
fn require_master_password_on_start_keeps_the_pin_for_later_unlocks() {
    let h = with_pin(Settings {
        require_master_password_on_start: true,
        ..Settings::default()
    });
    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    assert!(!lock.get_pin_available(), "no unlock since the app started");
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    h.app.lock();
    let lock = h.app.lock_window().expect("lock again");
    assert!(
        lock.get_pin_available(),
        "the PIN is back after one password unlock"
    );
}

#[test]
fn the_locked_quick_panel_takes_the_pin() {
    let h = with_pin(Settings::default());
    h.app.set_first_unlock(false);
    h.app.lock();
    h.app.handle(UiCommand::ShowQuickPanel { target: None });
    let quick = h.app.quick_panel().expect("quick panel");
    assert!(quick.get_pin_mode());
    quick.invoke_unlock_pin(MOCK_PIN.into());
    pump();
    assert!(unlocked(&h));
}

#[test]
fn login_with_device_waits_for_the_approval_then_signs_in() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "dave@example.com");
    click(&login, "Log in with device");
    assert_eq!(login.get_step(), 3);
    assert_eq!(value_of(&login, "Fingerprint phrase"), MOCK_FINGERPRINT);
    elapse(POLL);
    pump();
    assert_eq!(login.get_step(), 3, "not approved on the first poll");
    elapse(POLL);
    pump();
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "dave@example.com")
    );
    assert!(h.app.login_window().is_none());
}

#[test]
fn login_with_device_still_asks_for_the_second_step() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "dave+2fa@example.com");
    click(&login, "Log in with device");
    elapse(POLL);
    elapse(POLL);
    pump();
    assert_eq!(login.get_step(), 1, "two-step login after the approval");
    elapse(POLL * 3);
    pump();
    assert_eq!(login.get_step(), 1, "no polling once approved");
    type_into(&login, "Verification code", MOCK_2FA_CODE);
    click(&login, "Continue");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "dave+2fa@example.com")
    );
}

#[test]
fn back_stops_the_device_login_and_an_unknown_device_is_explained() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "dave@example.com");
    click(&login, "Log in with device");
    click(&login, "Back");
    assert_eq!(login.get_step(), 0);
    elapse(POLL * 3);
    pump();
    assert_eq!(login.get_step(), 0);
    assert!(!unlocked(&h), "the request was dropped");

    type_into(&login, "Email", "unknown@example.com");
    click(&login, "Log in with device");
    assert_eq!(login.get_step(), 0);
    assert!(value_of(&login, "Login error").contains("from a device that has logged in"));
}

fn request(id: &str, device: &str) -> AuthRequestView {
    AuthRequestView {
        id: id.into(),
        device: device.to_owned(),
        ip_address: "192.0.2.7".to_owned(),
        created: "10:00".to_owned(),
        fingerprint: MOCK_FINGERPRINT.to_owned(),
    }
}

#[test]
fn login_requests_are_confirmed_or_denied_one_at_a_time() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.vault.add_auth_request(request("r1", "Android"));
    h.vault.add_auth_request(request("r2", "Chrome"));
    h.app.handle(UiCommand::ShowLoginRequests);
    let prompt = h.app.login_request_window().expect("prompt");
    assert_eq!(value_of(&prompt, "Fingerprint phrase"), MOCK_FINGERPRINT);
    assert!(value_of(&prompt, "Request").starts_with("Android"));
    assert_eq!(prompt.get_waiting(), 1);
    click(&prompt, "Confirm login");
    assert!(h.vault.calls().iter().any(|call| matches!(
        call,
        MockCall::AnswerAuthRequest { id, approve: true } if id == "r1"
    )));
    let prompt = h.app.login_request_window().expect("the next request");
    assert!(value_of(&prompt, "Request").starts_with("Chrome"));
    click(&prompt, "Deny login");
    assert!(h.vault.calls().iter().any(|call| matches!(
        call,
        MockCall::AnswerAuthRequest { id, approve: false } if id == "r2"
    )));
    pump();
    assert!(h.app.login_request_window().is_none());
}

#[test]
fn a_locked_vault_shows_no_login_request_and_a_lock_closes_the_prompt() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.vault.add_auth_request(request("r1", "Android"));
    h.app.handle(UiCommand::ShowLoginRequests);
    assert!(h.app.login_request_window().is_some());
    h.app.lock();
    pump();
    assert!(h.app.login_request_window().is_none());
    h.app.handle(UiCommand::ShowLoginRequests);
    assert!(h.app.login_request_window().is_none());
    assert!(!exists(
        &h.app.lock_window().expect("lock"),
        "Fingerprint phrase"
    ));
}
