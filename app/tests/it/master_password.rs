//! Changing the master password in Settings, the password hint links, and logging out on timeout
//! as the windows see it.

use crate::common;

use common::{
    Harness, Setup, block_on, click, elapse, enabled, exists, harness, pump, set_size,
    settings_tab, type_into, value_of,
};
use slint::ComponentHandle as _;
use vaultkeeper::{
    hooks::SettingsStore as _,
    mock::{MOCK_2FA_CODE, MOCK_MASTER_PASSWORD, MockCall},
    settings::{LockTimeout, Settings},
    ui::{LoginWindow, MasterPasswordState, SettingsWindow},
};
use vk_vault::{VaultService, model::SessionState};
use zeroize::Zeroizing;

const NEW_PASSWORD: &str = "a new correct horse";

fn security_tab(h: &Harness) -> SettingsWindow {
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings");
    set_size(&settings, 520.0, 6000.0);
    pump();
    settings_tab(&settings, "Security");
    settings
}

fn fill_change(settings: &SettingsWindow, current: &str, repeat: &str) {
    type_into(settings, "Current master password", current);
    type_into(settings, "New master password", NEW_PASSWORD);
    type_into(settings, "Repeat new master password", repeat);
    type_into(settings, "Password hint (optional)", "the usual");
}

fn unlocked(h: &Harness) -> bool {
    matches!(h.vault.state(), SessionState::Unlocked { .. })
}

fn unlocks_with(h: &Harness, password: &str) -> bool {
    h.vault.lock();
    block_on(
        h.vault
            .unlock_with_password(Zeroizing::new(password.to_owned())),
    )
    .is_ok()
}

fn open_login(h: &Harness) -> LoginWindow {
    let manager = h.app.manager_window().expect("manager");
    manager.invoke_add_account();
    pump();
    h.app.login_window().expect("login window")
}

fn log_in(login: &LoginWindow, email: &str) {
    type_into(login, "Server URL", "vault.example.com");
    type_into(login, "Email", email);
    type_into(login, "Master password", MOCK_MASTER_PASSWORD);
    click(login, "Log in");
}

#[test]
fn a_change_in_settings_keeps_the_session_and_clears_the_form() {
    let h = harness(Setup::default());
    h.app.start(false);
    let settings = security_tab(&h);
    click(&settings, "Change master password");

    fill_change(&settings, MOCK_MASTER_PASSWORD, "something else");
    click(&settings, "Change master password");
    assert_eq!(
        value_of(&settings, "Master password error"),
        "The passwords do not match"
    );
    fill_change(&settings, "wrong", NEW_PASSWORD);
    click(&settings, "Change master password");
    assert_eq!(
        value_of(&settings, "Master password error"),
        "Wrong master password"
    );

    fill_change(&settings, MOCK_MASTER_PASSWORD, NEW_PASSWORD);
    click(&settings, "Change master password");
    assert!(!exists(&settings, "Current master password"), "form closed");
    assert!(unlocked(&h), "the session goes on");
    assert!(h.app.manager_window().is_some());
    let changes: Vec<_> = h
        .vault
        .calls()
        .into_iter()
        .filter(|call| matches!(call, MockCall::ChangeMasterPassword { .. }))
        .collect();
    assert_eq!(
        changes,
        [MockCall::ChangeMasterPassword {
            hint: "the usual".to_owned()
        }]
    );

    click(&settings, "Change master password");
    assert_eq!(value_of(&settings, "Current master password"), "");
    assert_eq!(value_of(&settings, "New master password"), "");
    assert!(unlocks_with(&h, NEW_PASSWORD));
    assert!(!unlocks_with(&h, MOCK_MASTER_PASSWORD));
}

/// The Settings window stays open over a locked vault.
#[test]
fn a_lock_takes_typed_passwords_off_the_screen() {
    let h = harness(Setup::default());
    h.app.start(false);
    let settings = security_tab(&h);
    click(&settings, "Change master password");
    fill_change(&settings, MOCK_MASTER_PASSWORD, NEW_PASSWORD);
    h.vault.lock();
    h.app.on_vault_changed();
    assert!(h.app.settings_window().is_some());
    assert!(!exists(&settings, "Current master password"));
    let typed = settings.global::<MasterPasswordState>();
    for text in [
        typed.get_current(),
        typed.get_new_password(),
        typed.get_repeat(),
        typed.get_hint(),
    ] {
        assert_eq!(text, "");
    }
}

#[test]
fn an_unconfirmed_change_is_still_reported_when_the_vault_locks_meanwhile() {
    let h = harness(Setup::default());
    h.app.start(false);
    let settings = security_tab(&h);
    click(&settings, "Change master password");
    fill_change(&settings, MOCK_MASTER_PASSWORD, NEW_PASSWORD);
    h.vault.lose_password_changes();
    click(&settings, "Change master password");
    h.app.on_vault_changed();
    assert!(!exists(&settings, "Current master password"), "form closed");
    let error = value_of(&settings, "Master password error");
    assert!(
        error.contains("either password may be the right one"),
        "{error}"
    );
}

#[test]
fn with_two_step_login_the_change_goes_on_at_the_code() {
    let h = harness(Setup::default());
    h.app.start(false);
    let login = open_login(&h);
    log_in(&login, "dora+2fa@example.com");
    type_into(&login, "Verification code", MOCK_2FA_CODE);
    click(&login, "Continue");
    assert!(unlocked(&h));

    let settings = security_tab(&h);
    click(&settings, "Change master password");
    fill_change(&settings, MOCK_MASTER_PASSWORD, NEW_PASSWORD);
    click(&settings, "Change master password");

    let login = h.app.login_window().expect("the login goes on");
    assert_eq!(login.get_step(), 1, "the new password was already sent");
    assert_eq!(login.get_email(), "dora+2fa@example.com");
    assert!(
        login.get_info_text().contains("password is changed"),
        "{}",
        login.get_info_text()
    );
    assert!(h.app.settings_window().is_none());
    type_into(&login, "Verification code", MOCK_2FA_CODE);
    click(&login, "Continue");
    assert!(unlocked(&h));
    assert!(h.app.login_window().is_none());
    assert!(h.app.manager_window().is_some());
}

#[test]
fn the_login_window_asks_the_typed_server_for_the_hint() {
    let h = harness(Setup::default());
    h.app.start(false);
    let login = open_login(&h);
    type_into(&login, "Server URL", "nomail.example.com");
    click(&login, "Get password hint");
    assert_eq!(value_of(&login, "Login error"), "Enter your email first");

    type_into(&login, "Email", "alice@example.com");
    click(&login, "Get password hint");
    assert!(!exists(&login, "Login error"));
    assert_eq!(
        value_of(&login, "Message"),
        "Password hint for alice@example.com: it is mock"
    );

    type_into(&login, "Server URL", "vault.example.com");
    click(&login, "Get password hint");
    assert_eq!(
        value_of(&login, "Message"),
        "If this account has a password hint, the server emails it to alice@example.com"
    );
    assert!(h.vault.calls().contains(&MockCall::RequestPasswordHint {
        server: "https://vault.example.com/".to_owned(),
        email: "alice@example.com".to_owned(),
    }));

    type_into(&login, "Server URL", "unreachable.example.com");
    click(&login, "Get password hint");
    assert!(!exists(&login, "Message"), "the last answer is gone");
    assert_eq!(value_of(&login, "Server error"), "Can't reach server");
}

#[test]
fn the_lock_window_asks_for_the_hint_of_its_account() {
    let h = harness(Setup {
        unlocked: false,
        ..Setup::default()
    });
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock window");
    click(&lock, "Get password hint");
    assert_eq!(
        value_of(&lock, "Message"),
        "If this account has a password hint, the server emails it to alice@example.com"
    );
}

#[test]
fn another_accounts_hint_message_goes_with_the_switch() {
    let h = harness(Setup {
        unlocked: false,
        ..Setup::default()
    });
    h.app.start(false);
    let lock = h.app.lock_window().expect("lock window");
    click(&lock, "Get password hint");
    assert!(exists(&lock, "Message"));
    h.app.switch_account("acc-bob");
    pump();
    let lock = h.app.lock_window().expect("lock window");
    assert_eq!(lock.get_email(), "bob@work.example.org");
    assert!(!exists(&lock, "Message"));
}

#[test]
fn logging_out_on_timeout_is_off_until_chosen_and_needs_a_timeout() {
    let h = harness(Setup::default());
    h.app.start(false);
    let settings = security_tab(&h);
    assert!(!settings.get_logout_on_timeout());
    assert!(enabled(&settings, "Log out instead of locking"));
    click(&settings, "Log out instead of locking");
    assert!(h.settings.load().logout_on_timeout);
    drop(settings);

    let h = harness(Setup {
        settings: Settings {
            lock_timeout: LockTimeout::Never,
            ..Settings::default()
        },
        ..Setup::default()
    });
    h.app.start(false);
    let settings = security_tab(&h);
    assert!(!enabled(&settings, "Log out instead of locking"));
}

/// What the daemon's timer does; the windows only hear that the vault changed.
fn time_out(h: &Harness) {
    block_on(h.vault.logout()).expect("log out");
    h.app.on_vault_changed();
    elapse(std::time::Duration::from_millis(10));
}

#[test]
fn a_timeout_log_out_replaces_an_open_window_and_opens_none_otherwise() {
    // Alice is logged out and Bob's locked account is next.
    let h = harness(Setup::default());
    h.app.start(false);
    time_out(&h);
    assert!(h.app.manager_window().is_none());
    assert!(h.app.lock_window().is_some(), "the Manager was open");
    time_out(&h);
    assert!(h.app.lock_window().is_none());
    assert!(h.app.login_window().is_some(), "the lock window was open");

    let h = harness(Setup::default());
    h.app.start(true);
    assert!(h.app.manager_window().is_none());
    time_out(&h);
    assert!(h.app.lock_window().is_none(), "nothing was open");
    time_out(&h);
    assert!(h.app.login_window().is_none(), "nothing was open");
}
