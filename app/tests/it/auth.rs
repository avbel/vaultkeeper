//! Lock screen, login (2FA, new device, server URL), accounts and logout scenarios.

use crate::common;

use common::{
    Setup, click, control_exists, enabled, exists, harness, has_role, pump, settings_tab,
    type_into, value_of,
};
use slint::{ComponentHandle as _, Model};
use vaultkeeper::hooks::{HookError, KeyEvent};
use vaultkeeper::last_login::{self, LastLogin};
use vaultkeeper::mock::{
    MOCK_2FA_CODE, MOCK_DEVICE_CODE, MOCK_DUO_AUTH_URL, MOCK_MASTER_PASSWORD, MockCall,
};
use vaultkeeper::settings::Settings;
use vk_vault::{VaultService, model::SessionState};

fn locked() -> common::Harness {
    harness(Setup {
        unlocked: false,
        ..Setup::default()
    })
}

/// The scroll view only lays out what fits the window, and Windows has more rows above the
/// biometric one than macOS, so the button must be given room before it can be found.
fn enrol_touch_id(settings: &impl slint::ComponentHandle) {
    settings
        .window()
        .set_size(slint::LogicalSize::new(520.0, 6000.0));
    pump();
    settings_tab(settings, "Security");
    click(settings, "Enrol Touch ID");
}

#[test]
fn unlock_success_closes_the_lock_screen_and_opens_the_manager() {
    let h = locked();
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock window");
    assert_eq!(lock.get_email(), "alice@example.com");
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    pump();
    assert!(matches!(h.vault.state(), SessionState::Unlocked { .. }));
    assert!(h.app.lock_window().is_none());
    assert!(h.app.manager_window().is_some());
}

#[test]
fn a_masked_password_is_not_exposed_to_accessibility_clients() {
    use i_slint_backend_testing::{AccessibleRole, ElementHandle};

    let h = locked();
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock window");
    type_into(&lock, "Master password", "s3cret typed");
    assert_eq!(lock.get_password(), "s3cret typed");
    let exposed = || {
        ElementHandle::find_by_accessible_label(&lock, "Master password")
            .find(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
            .expect("password input")
            .accessible_value()
            .map(|value| value.to_string())
    };
    assert_eq!(exposed().as_deref(), Some(""), "masked");
    click(&lock, "Show Master password");
    assert_eq!(
        exposed().as_deref(),
        Some("s3cret typed"),
        "revealed on purpose"
    );
}

#[test]
fn wrong_password_shows_the_attempt_count_and_shakes_without_unlocking() {
    let h = locked();
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock window");
    type_into(&lock, "Master password", "nope");
    click(&lock, "Unlock");
    assert_eq!(lock.get_failed_attempts(), 1);
    assert!(value_of(&lock, "Unlock error").contains("attempt 1"));
    assert_eq!(
        lock.get_password(),
        "",
        "the field is cleared after a failure"
    );
    type_into(&lock, "Master password", "still wrong");
    click(&lock, "Unlock");
    assert_eq!(lock.get_failed_attempts(), 2);
    assert!(value_of(&lock, "Unlock error").contains("attempt 2"));
    assert!(matches!(h.vault.state(), SessionState::Locked { .. }));
    assert!(h.app.manager_window().is_none());
}

#[test]
fn touch_id_unlock_after_enrolment() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    enrol_touch_id(&settings);
    assert!(settings.get_biometric_enrolled());
    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    assert!(lock.get_biometric_available());
    click(&lock, "Unlock with Touch ID");
    assert!(matches!(h.vault.state(), SessionState::Unlocked { .. }));
}

fn open_login_for_new_account(h: &common::Harness) -> vaultkeeper::ui::LoginWindow {
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    manager.invoke_add_account();
    pump();
    h.app.login_window().expect("login window")
}

#[test]
fn add_account_prefills_the_server_and_cancel_returns_to_the_lock_screen() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    assert_eq!(login.get_server(), "https://vault.example.com");
    assert!(login.get_can_cancel());
    assert!(
        h.app.manager_window().is_none(),
        "the unlocked account's views are dropped"
    );
    let suggestions: Vec<String> = login
        .get_server_suggestions()
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert!(suggestions.contains(&"https://vault.work.example.org".to_owned()));
    click(&login, "Cancel");
    assert!(h.app.login_window().is_none());
    let lock = h
        .app
        .lock_window()
        .expect("lock window for the previous account");
    assert_eq!(lock.get_email(), "alice@example.com");
}

#[test]
fn login_with_two_factor_step() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "dave+2fa@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert_eq!(login.get_step(), 1);
    let providers: Vec<String> = login
        .get_providers()
        .iter()
        .map(|p| p.to_string())
        .collect();
    assert_eq!(providers, ["Authenticator", "Email", "Recovery code"]);
    type_into(&login, "Verification code", "000000");
    click(&login, "Continue");
    assert_eq!(login.get_step(), 1, "a wrong code stays on the 2FA step");
    assert!(value_of(&login, "Login error").contains("Two-step token is invalid"));
    type_into(&login, "Verification code", MOCK_2FA_CODE);
    click(&login, "Continue");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "dave+2fa@example.com")
    );
    assert!(h.app.login_window().is_none());
    assert!(h.app.manager_window().is_some());
}

#[test]
fn login_with_a_security_key_needs_only_a_touch() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "frank+key@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "frank+key@example.com"),
        "the key starts on its own and its answer logs in"
    );
    assert!(h.app.login_window().is_none());
}

fn key_login() -> (common::Harness, vaultkeeper::ui::LoginWindow) {
    let h = harness(Setup {
        scripted_security_key: true,
        ..Setup::default()
    });
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "frank+key@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    (h, login)
}

#[test]
fn security_key_prompts_follow_the_key_and_the_pin_reaches_it() {
    let (h, login) = key_login();
    let key = h.security_key.clone().expect("scripted key");
    assert_eq!(login.get_step(), 1);
    let providers: Vec<String> = login
        .get_providers()
        .iter()
        .map(|p| p.to_string())
        .collect();
    assert_eq!(
        providers,
        ["Security key", "Authenticator", "Recovery code"]
    );
    {
        let requests = key.requests.lock().expect("requests");
        assert_eq!(requests.len(), 1, "the key starts with the first challenge");
        let (options, origin) = &requests[0];
        assert_eq!(origin, "https://vault.example.com");
        assert_eq!(options.rp_id.as_deref(), Some("vault.example.com"));
    }
    assert!(!control_exists(&login, "Verification code"));
    assert_eq!(
        value_of(&login, "Security key status"),
        if cfg!(windows) {
            "Follow the Windows prompt"
        } else {
            "Plug in your security key and touch it, or hold it to the NFC reader"
        }
    );
    assert!(!enabled(&login, "Waiting for key…"));

    key.send(KeyEvent::Pin {
        wrong: false,
        attempts_left: None,
    });
    assert_eq!(
        value_of(&login, "Security key status"),
        "Enter your security key's PIN"
    );
    type_into(&login, "Security key PIN", "1234");
    click(&login, "Continue");
    assert_eq!(*key.pins.lock().expect("pins"), ["1234"]);
    assert!(!control_exists(&login, "Security key PIN"));

    key.send(KeyEvent::Pin {
        wrong: true,
        attempts_left: Some(3),
    });
    assert_eq!(
        value_of(&login, "Security key status"),
        "Wrong PIN, 3 attempts left"
    );
    key.send(KeyEvent::Touch);
    assert_eq!(
        value_of(&login, "Security key status"),
        "Touch your security key"
    );
    assert!(!control_exists(&login, "Security key PIN"));

    key.touch();
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "frank+key@example.com")
    );
}

#[test]
fn another_provider_cancels_the_key_and_a_retry_fetches_a_fresh_challenge() {
    let (h, login) = key_login();
    let key = h.security_key.clone().expect("scripted key");

    click(&login, "Authenticator");
    assert_eq!(key.cancels(), 1);
    assert!(control_exists(&login, "Verification code"));
    assert!(!exists(&login, "Security key status"));

    click(&login, "Security key");
    assert_eq!(
        key.requests.lock().expect("requests").len(),
        1,
        "no restart on its own"
    );
    click(&login, "Use security key");
    assert_eq!(key.requests.lock().expect("requests").len(), 2);
    let login_calls = h
        .vault
        .calls()
        .iter()
        .filter(|call| matches!(call, MockCall::Login { .. }))
        .count();
    assert_eq!(
        login_calls, 2,
        "the retry asked the server for a new challenge"
    );

    key.send(KeyEvent::Done(Err(HookError::Failed(
        "No registered security key answered in time".into(),
    ))));
    assert_eq!(
        value_of(&login, "Login error"),
        "No registered security key answered in time"
    );
    assert!(enabled(&login, "Use security key"));

    click(&login, "Back");
    assert_eq!(login.get_step(), 0);
}

#[test]
fn a_bluetooth_key_is_looked_for_only_when_asked() {
    let (h, login) = key_login();
    let key = h.security_key.clone().expect("scripted key");
    assert_eq!(*key.bluetooth.lock().expect("bluetooth"), [false]);

    click(&login, "Use a Bluetooth key");
    assert_eq!(key.cancels(), 1, "the running request stops first");
    assert_eq!(
        *key.bluetooth.lock().expect("bluetooth"),
        [false, true],
        "a fresh challenge goes to a request that includes Bluetooth"
    );
    assert!(value_of(&login, "Security key status").starts_with("Turn on your Bluetooth key"));
    key.touch();
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "frank+key@example.com")
    );
}

fn duo_login() -> (common::Harness, vaultkeeper::ui::LoginWindow) {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "gina+duo@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert_eq!(login.get_step(), 1);
    (h, login)
}

fn choose_provider(login: &vaultkeeper::ui::LoginWindow, label: &str) {
    let index = login
        .get_providers()
        .iter()
        .position(|provider| provider == label)
        .expect("offered");
    let index = i32::try_from(index).expect("index");
    login.set_provider_index(index);
    login.invoke_provider_selected(index);
    pump();
    assert_eq!(value_of(login, "Two-step provider"), label);
}

#[test]
fn duo_opens_a_fresh_prompt_and_logs_in_with_the_pasted_address() {
    let (h, login) = duo_login();
    let providers: Vec<String> = login
        .get_providers()
        .iter()
        .map(|p| p.to_string())
        .collect();
    assert_eq!(
        providers,
        ["Authenticator", "Duo", "YubiKey OTP", "Recovery code"]
    );
    assert!(
        has_role(
            &login,
            "Two-step provider",
            i_slint_backend_testing::AccessibleRole::Combobox
        ),
        "four methods are offered in a list"
    );
    choose_provider(&login, "Duo");
    assert!(value_of(&login, "Two-step hint").contains("copy the address"));
    assert!(h.opener.opened.lock().expect("opened").is_empty());

    click(&login, "Open Duo in your browser");
    assert_eq!(
        *h.opener.opened.lock().expect("opened"),
        [MOCK_DUO_AUTH_URL]
    );
    let login_calls = h
        .vault
        .calls()
        .iter()
        .filter(|call| matches!(call, MockCall::Login { .. }))
        .count();
    assert_eq!(login_calls, 2, "the prompt came from a fresh round");
    assert_eq!(
        value_of(&login, "Two-step provider"),
        "Duo",
        "the fresh round keeps Duo selected"
    );

    type_into(&login, "Duo page address", "123456");
    click(&login, "Continue");
    assert!(value_of(&login, "Login error").starts_with("Paste the whole address"));
    assert_eq!(login.get_step(), 1);

    type_into(
        &login,
        "Duo page address",
        "https://vault.example.com/duo-redirect-connector.html?client=desktop&code=mock-duo-code&state=mock-duo-state",
    );
    click(&login, "Continue");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "gina+duo@example.com")
    );
}

#[test]
fn yubikey_otp_is_typed_into_the_code_field() {
    let (h, login) = duo_login();
    choose_provider(&login, "YubiKey OTP");
    assert!(value_of(&login, "Two-step hint").contains("YubiKey"));
    assert!(!exists(&login, "Open Duo in your browser"));
    type_into(&login, "Verification code", MOCK_2FA_CODE);
    click(&login, "Continue");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "gina+duo@example.com")
    );
}

#[test]
fn closing_the_login_window_cancels_a_waiting_key() {
    let (h, login) = key_login();
    let key = h.security_key.clone().expect("scripted key");
    login
        .window()
        .dispatch_event(slint::platform::WindowEvent::CloseRequested);
    pump();
    assert!(h.app.login_window().is_none());
    assert_eq!(key.cancels(), 1);
}

#[test]
fn login_with_new_device_step() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Email", "erin+newdevice@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert_eq!(login.get_step(), 2);
    type_into(&login, "Device verification code", MOCK_DEVICE_CODE);
    click(&login, "Continue");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "erin+newdevice@example.com")
    );
}

#[test]
fn server_url_is_validated_inline_and_normalized() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Server URL", "http://vault.example.org");
    assert!(value_of(&login, "Server error").contains("https"));
    type_into(&login, "Server URL", "http://localhost:8080");
    assert!(!exists(&login, "Server error"));
    assert!(value_of(&login, "Server warning").contains("Unencrypted"));
    type_into(&login, "Server URL", "not a url at all");
    assert_eq!(value_of(&login, "Server error"), "Not a valid URL");
    type_into(&login, "Server URL", "https://vault.example.com/#/login");
    type_into(&login, "Email", "frank@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    let login_call = h
        .vault
        .calls()
        .into_iter()
        .find_map(|call| match call {
            MockCall::Login { server, email } if email == "frank@example.com" => Some(server),
            _ => None,
        })
        .expect("login call");
    assert_eq!(login_call, "https://vault.example.com/");
}

#[test]
fn unreachable_server_is_reported_under_the_server_field() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Server URL", "https://unreachable.example");
    type_into(&login, "Email", "gina@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert_eq!(value_of(&login, "Server error"), "Can't reach server");
    assert!(!exists(&login, "Login error"));
    type_into(&login, "Server URL", "https://notbitwarden.example");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    assert_eq!(
        value_of(&login, "Server error"),
        "Not a Bitwarden-compatible server"
    );
}

fn assert_no_alice_strings(h: &common::Harness, alice_names: &[String]) {
    let strings = h.app.view_strings();
    for name in alice_names {
        assert!(!strings.contains(name), "{name} is still in a UI model");
    }
    if let Some(lock) = h.app.lock_window() {
        for account in lock.get_accounts().iter() {
            assert!(!alice_names.contains(&account.email.to_string()));
        }
    }
}

#[test]
fn switching_account_locks_and_shows_the_target_lock_screen_with_no_previous_data() {
    let h = harness(Setup::default());
    let alice_names = h.vault.item_names("alice@example.com");
    h.app.start(false);
    h.app.open_generator_window();
    assert_ne!(h.app.view_strings(), Vec::<String>::new());
    let manager = h.app.manager_window().expect("manager");
    let accounts: Vec<_> = manager.get_accounts().iter().collect();
    let badges: Vec<(String, String)> = accounts
        .iter()
        .map(|a| (a.email.to_string(), a.badge.to_string()))
        .collect();
    assert_eq!(
        badges,
        [
            ("alice@example.com".to_owned(), String::new()),
            ("bob@work.example.org".to_owned(), "locked".to_owned()),
            ("carol@home.example.net".to_owned(), "logged out".to_owned()),
        ]
    );
    assert!(accounts[0].active);
    manager.invoke_switch_account(1);
    pump();
    assert!(
        matches!(h.vault.state(), SessionState::Locked { ref email, .. } if email == "bob@work.example.org")
    );
    assert!(h.app.manager_window().is_none());
    let lock = h.app.lock_window().expect("bob's lock screen");
    assert_eq!(lock.get_email(), "bob@work.example.org");
    assert_no_alice_strings(&h, &alice_names);
    assert!(
        h.clipboard.clears() >= 1,
        "the clipboard is cleared if it still holds our value"
    );
}

#[test]
fn logout_with_confirm_activates_the_next_account_then_shows_login_when_none_is_left() {
    let h = harness(Setup::default());
    let alice_names = h.vault.item_names("alice@example.com");
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    let first = manager.get_rows().row_data(0).expect("row");
    assert!(manager.invoke_copy_row(0, 1), "copy a password first");
    assert!(alice_names.contains(&first.name.to_string()));
    manager.set_confirm_logout(true);
    manager.invoke_logout_confirmed();
    pump();
    assert!(
        matches!(h.vault.state(), SessionState::Locked { ref email, .. } if email == "bob@work.example.org")
    );
    let lock = h.app.lock_window().expect("next account's lock screen");
    assert_eq!(lock.get_email(), "bob@work.example.org");
    assert_no_alice_strings(&h, &alice_names);
    assert!(
        h.app.view_strings().is_empty(),
        "every model is empty after logout"
    );
    assert!(h.clipboard.clears() >= 1);
    lock.set_confirm_logout(true);
    click(&lock, "Confirm log out");
    assert!(matches!(h.vault.state(), SessionState::LoggedOut));
    assert!(h.app.lock_window().is_none());
    let login = h.app.login_window().expect("login when no account is left");
    assert!(!login.get_can_cancel());
}

#[test]
fn the_login_form_remembers_the_last_server_and_email_encrypted() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    type_into(&login, "Server URL", "https://vault.example.com");
    type_into(&login, "Email", "frank@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    click(&login, "Log in");
    let saved = h
        .settings
        .saved
        .lock()
        .expect("settings")
        .as_ref()
        .and_then(|settings| settings.last_login.clone())
        .expect("saved on submit");
    assert!(!saved.contains("frank"), "not stored in plain text");
    assert_eq!(
        last_login::open(&saved),
        Some(LastLogin {
            server: "https://vault.example.com".to_owned(),
            email: "frank@example.com".to_owned(),
        })
    );
}

#[test]
fn the_login_shown_after_the_last_logout_is_filled_from_the_remembered_entry() {
    let bob = harness(Setup::default())
        .vault
        .accounts()
        .into_iter()
        .find(|account| &*account.email == "bob@work.example.org")
        .expect("bob");
    let server = vaultkeeper::server_url::display(&bob.server);
    let sealed = last_login::seal(&LastLogin {
        server: server.clone(),
        email: "bob@work.example.org".to_owned(),
    });
    let h = harness(Setup {
        settings: Settings {
            last_login: sealed,
            ..Settings::default()
        },
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    manager.set_confirm_logout(true);
    manager.invoke_logout_confirmed();
    pump();
    let lock = h.app.lock_window().expect("bob's lock screen");
    lock.set_confirm_logout(true);
    click(&lock, "Confirm log out");
    let login = h.app.login_window().expect("login when no account is left");
    assert_eq!(login.get_server(), server);
    assert_eq!(login.get_email(), "bob@work.example.org");
}

#[test]
fn an_unreadable_remembered_login_leaves_the_fields_empty() {
    let h = harness(Setup {
        settings: Settings {
            last_login: Some("2.not|really|sealed".to_owned()),
            ..Settings::default()
        },
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    manager.set_confirm_logout(true);
    manager.invoke_logout_confirmed();
    pump();
    let lock = h.app.lock_window().expect("bob's lock screen");
    lock.set_confirm_logout(true);
    click(&lock, "Confirm log out");
    let login = h.app.login_window().expect("login still opens");
    assert_eq!(login.get_email(), "");
}

#[test]
fn lock_screen_switcher_picks_another_account_before_unlocking() {
    let h = locked();
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock");
    lock.invoke_switch_account(1);
    pump();
    let lock = h.app.lock_window().expect("lock");
    assert_eq!(lock.get_email(), "bob@work.example.org");
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { ref email, .. } if email == "bob@work.example.org")
    );
    let manager = h.app.manager_window().expect("manager");
    assert_eq!(manager.get_account_email(), "bob@work.example.org");
}

#[test]
fn enter_on_an_empty_field_uses_touch_id_when_enrolled() {
    let h = harness(Setup::default());
    h.app.start(false);
    h.app.open_settings();
    enrol_touch_id(&h.app.settings_window().expect("settings"));
    h.app.lock();
    let lock = h.app.lock_window().expect("lock window");
    assert!(lock.get_biometric_available());
    assert!(common::control_exists(&lock, "Unlock with Touch ID"));
    common::key(
        &lock,
        &common::special(slint::platform::Key::Return),
        common::Mods::default(),
    );
    assert!(matches!(h.vault.state(), SessionState::Unlocked { .. }));
}

#[test]
fn ask_to_unlock_on_start_offers_touch_id_once_and_stays_in_the_tray() {
    let h = harness(Setup {
        unlocked: true,
        settings: vaultkeeper::settings::Settings {
            ask_unlock_on_start: true,
            ..vaultkeeper::settings::Settings::default()
        },
        ..Setup::default()
    });
    h.app.open_settings();
    enrol_touch_id(&h.app.settings_window().expect("settings"));
    h.app.lock();
    h.app.start(true);
    assert!(
        matches!(h.vault.state(), SessionState::Unlocked { .. }),
        "Touch ID ran right away"
    );
    assert!(h.app.lock_window().is_none());
    assert!(
        h.app.manager_window().is_none(),
        "an unlock at login opens no window"
    );
}

#[test]
fn ask_to_unlock_on_start_waits_for_the_password_when_it_is_required() {
    let h = harness(Setup {
        unlocked: true,
        settings: vaultkeeper::settings::Settings {
            ask_unlock_on_start: true,
            require_master_password_on_start: true,
            ..vaultkeeper::settings::Settings::default()
        },
        ..Setup::default()
    });
    h.app.open_settings();
    enrol_touch_id(&h.app.settings_window().expect("settings"));
    h.app.lock();
    h.app.start(true);
    assert!(matches!(h.vault.state(), SessionState::Locked { .. }));
    let lock = h.app.lock_window().expect("lock window shown at start");
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    assert!(matches!(h.vault.state(), SessionState::Unlocked { .. }));
}

#[test]
fn the_server_line_names_the_server_once_typing_pauses() {
    let h = harness(Setup::default());
    let login = open_login_for_new_account(&h);
    assert_eq!(
        value_of(&login, "Server status"),
        format!(
            "Reachable · Vaultwarden {}",
            vaultkeeper::mock::MOCK_SERVER_VERSION
        ),
        "the prefilled server is probed right away"
    );
    type_into(&login, "Server URL", "https://unreachable.example");
    assert!(!exists(&login, "Server status"), "cleared while typing");
    common::elapse(std::time::Duration::from_millis(300));
    assert!(!exists(&login, "Server status"), "still debouncing");
    common::elapse(std::time::Duration::from_millis(400));
    assert_eq!(value_of(&login, "Server status"), "Can't reach server");
    assert!(!login.get_server_probe_ok());
    type_into(&login, "Server URL", "https://vw.example.net");
    common::elapse(std::time::Duration::from_millis(700));
    assert!(login.get_server_probe_ok());
    assert!(value_of(&login, "Server status").starts_with("Reachable"));
}

#[test]
fn require_master_password_hides_touch_id_until_the_first_unlock() {
    let h = harness(Setup {
        settings: vaultkeeper::settings::Settings {
            require_master_password_on_start: true,
            ..vaultkeeper::settings::Settings::default()
        },
        ..Setup::default()
    });
    h.app.start(false);
    h.app.open_settings();
    enrol_touch_id(&h.app.settings_window().expect("settings"));
    h.app.lock();
    let lock = h.app.lock_window().expect("lock");
    assert!(
        !lock.get_biometric_available(),
        "the app has not been unlocked since it started"
    );
    type_into(&lock, "Master password", MOCK_MASTER_PASSWORD);
    click(&lock, "Unlock");
    h.app.lock();
    let lock = h.app.lock_window().expect("lock again");
    assert!(
        lock.get_biometric_available(),
        "after one password unlock Touch ID is back"
    );

    // A UI process the daemon starts after an unlock already happened (no `--first-unlock`).
    let later = harness(Setup {
        settings: vaultkeeper::settings::Settings {
            require_master_password_on_start: true,
            ..vaultkeeper::settings::Settings::default()
        },
        ..Setup::default()
    });
    later.app.start(false);
    later.app.open_settings();
    enrol_touch_id(&later.app.settings_window().expect("settings"));
    later.app.lock();
    assert!(
        !later
            .app
            .lock_window()
            .expect("lock")
            .get_biometric_available()
    );
    later.app.set_first_unlock(false);
    assert!(
        later
            .app
            .lock_window()
            .expect("lock")
            .get_biometric_available(),
        "the daemon said an unlock already happened"
    );
}

/// The daemon announces the new session as soon as it is stored, which can reach the UI before
/// the login reply does; the form was opened by the tray, so nothing else asked for a Manager.
#[test]
fn a_vault_change_that_beats_the_login_reply_still_opens_the_manager() {
    let h = harness(Setup::default());
    h.app.start(true);
    assert!(h.app.manager_window().is_none());
    h.app.handle(vaultkeeper::UiCommand::ShowLogin);
    let login = h.app.login_window().expect("login window");
    type_into(&login, "Email", "grace@example.com");
    type_into(&login, "Master password", MOCK_MASTER_PASSWORD);
    let request = vk_vault::model::LoginRequest {
        server: "https://vault.example.com".parse().expect("url"),
        email: "grace@example.com".to_owned(),
        password: MOCK_MASTER_PASSWORD.to_owned().into(),
    };
    common::block_on(h.vault.login(request, None, None)).expect("login");
    h.app.on_vault_changed();
    assert!(h.app.login_window().is_none());
    assert!(h.app.manager_window().is_some());
}
