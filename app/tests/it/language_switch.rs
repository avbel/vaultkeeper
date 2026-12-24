//! Changing the language while the app runs must show every open window exactly as it would look
//! had it been opened in that language, with what the user typed and picked left alone.
//!
//! The language is process-wide, so these tests take turns.

use crate::common;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use common::{Harness, Setup, harness, pump, set_size, type_into};
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery, ElementRoot};
use slint::{ComponentHandle, Model};
use tokio::sync::oneshot;
use vaultkeeper::{
    SshApprovalRequest, UiCommand,
    app::BrowserPromptRequest,
    hooks::{HookError, HookFuture, SecurityReportDto, SecurityStatus, SettingsStore},
    mock::MOCK_MASTER_PASSWORD,
    send_view::NewSendPrefill,
    settings::{Settings, SshApproval, TextScale},
    ui::{BackupState, EmergencyState, ManagerWindow, SettingsWindow},
};
use vk_ipc::{BrowserPrompt, browser::protocol::UNVERIFIED_BROWSER, dto::ItemSummaryDto};
use vk_vault::{
    VaultService,
    model::{Filter, SendDraft},
};
use zeroize::Zeroizing;

const PSEUDO: &str = "pseudo";

fn my_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn texts(root: &impl ElementRoot) -> Vec<String> {
    ElementQuery::from_root(root)
        .match_descendants()
        .find_all()
        .iter()
        .flat_map(|element| {
            [
                element.accessible_label(),
                element.accessible_value(),
                element.accessible_description(),
                element.accessible_placeholder_text(),
            ]
        })
        .flatten()
        .filter(|text| !text.is_empty())
        .map(|text| without_clock(&text))
        .collect()
}

/// The mock stamps some rows from the real clock, whose minute can pass between two readings.
fn without_clock(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            let is_clock = word.len() == 5
                && word.char_indices().all(|(at, c)| match at {
                    2 => c == ':',
                    _ => c.is_ascii_digit(),
                });
            if is_clock { "HH:MM" } else { word }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn switch_to(h: &Harness, language: Option<&str>) {
    h.settings
        .save(&Settings {
            language: language.map(str::to_owned),
            ..h.settings.load()
        })
        .expect("settings saved");
    h.app.handle(UiCommand::ReloadSettings);
    pump();
}

/// `open` brings the app to the screen under test, `read` collects what it shows.
fn assert_switches_live(
    setup: impl Fn() -> Setup,
    open: impl Fn(&Harness),
    read: impl Fn(&Harness) -> Vec<String>,
) {
    let _turn = my_turn();
    let mut pseudo = setup();
    pseudo.settings.language = Some(PSEUDO.to_owned());
    let h = harness(pseudo);
    open(&h);
    pump();
    let fresh = read(&h);
    drop(h);

    vk_i18n::set_language(None);
    let h = harness(setup());
    open(&h);
    pump();
    let english = read(&h);
    switch_to(&h, Some(PSEUDO));
    let live = read(&h);
    switch_to(&h, None);
    let back = read(&h);

    assert!(
        fresh.iter().any(|text| text.contains("[!!")),
        "the screen shows no translated text: {fresh:?}"
    );
    assert_same(&live, &fresh, "after the switch");
    assert_same(&back, &english, "after switching back");
}

fn assert_same(actual: &[String], expected: &[String], when: &str) {
    let missing_from = |texts: &[String], others: &[String]| -> Vec<String> {
        texts
            .iter()
            .filter(|text| !others.contains(text))
            .cloned()
            .collect()
    };
    assert!(
        actual == expected,
        "{when}, {} texts for {} expected; shown only: {:#?}; expected only: {:#?}",
        actual.len(),
        expected.len(),
        missing_from(actual, expected),
        missing_from(expected, actual),
    );
}

fn manager(h: &Harness) -> ManagerWindow {
    h.app.manager_window().expect("manager")
}

fn manager_texts(h: &Harness) -> Vec<String> {
    texts(&manager(h))
}

fn start(h: &Harness) {
    // The mock dates its Sends from the real clock.
    *h.clock.0.lock().unwrap_or_else(PoisonError::into_inner) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    h.app.start(false);
    set_size(&manager(h), 1120.0, 1600.0);
}

fn select_sidebar(h: &Harness, key: &str) {
    let label = vk_i18n::t(key);
    let entries = manager(h).get_sidebar_entries();
    let index = (0..entries.row_count())
        .find(|row| {
            entries
                .row_data(*row)
                .is_some_and(|entry| entry.label == label)
        })
        .unwrap_or_else(|| panic!("no sidebar entry {label}"));
    manager(h).invoke_sidebar_select(i32::try_from(index).expect("small"));
    pump();
}

#[test]
fn the_item_list_and_each_kind_of_detail() {
    let kinds: Vec<i32> = {
        let _turn = my_turn();
        let h = harness(Setup::default());
        start(&h);
        manager(&h).get_rows().iter().map(|row| row.kind).collect()
    };
    let first_of_kind = (0..kinds.len()).filter(|row| !kinds[..*row].contains(&kinds[*row]));
    for row in first_of_kind {
        assert_switches_live(
            Setup::default,
            |h| {
                start(h);
                manager(h).invoke_row_clicked(i32::try_from(row).expect("small"));
            },
            manager_texts,
        );
    }
}

#[test]
fn an_open_detail_keeps_its_revealed_values() {
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            let window = manager(h);
            window.invoke_row_clicked(0);
            pump();
            let fields = window.get_detail_fields();
            let secret = (0..fields.row_count())
                .find(|row| fields.row_data(*row).is_some_and(|field| field.secret))
                .expect("a secret field");
            window.invoke_reveal_field(i32::try_from(secret).expect("small"));
            pump();
            assert!(fields_revealed(&window));
        },
        |h| {
            assert!(fields_revealed(&manager(h)), "the value stays revealed");
            manager_texts(h)
        },
    );
}

fn fields_revealed(window: &ManagerWindow) -> bool {
    window
        .get_detail_fields()
        .iter()
        .any(|field| field.revealed)
}

#[test]
fn every_new_item_form_keeps_what_was_typed() {
    for kind in 0..8 {
        assert_switches_live(
            Setup::default,
            |h| {
                start(h);
                let window = manager(h);
                window.invoke_new_item(kind);
                type_into(&window, &vk_i18n::t("field-name"), "Typed name");
                pump();
            },
            |h| {
                let window = manager(h);
                let name = window.get_edit_fields().row_data(0).expect("a name row");
                assert_eq!(name.value, "Typed name");
                // A new SSH key is a random one each time.
                manager_texts(h)
                    .into_iter()
                    .filter(|text| {
                        !text.starts_with("ssh-ed25519 ") && !text.starts_with("SHA256:")
                    })
                    .collect()
            },
        );
    }
}

#[test]
fn the_lists_that_are_not_plain_items() {
    for key in [
        "sidebar-archive",
        "sidebar-trash",
        "sidebar-send",
        "sidebar-emergency-access",
    ] {
        assert_switches_live(
            Setup::default,
            |h| {
                start(h);
                select_sidebar(h, key);
            },
            manager_texts,
        );
    }
}

#[test]
fn a_send_and_its_form() {
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            select_sidebar(h, "sidebar-send");
            manager(h).invoke_row_clicked(0);
        },
        manager_texts,
    );
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            select_sidebar(h, "sidebar-send");
            manager(h).invoke_new_item(0);
            manager(h).set_send_name("Typed name".into());
        },
        |h| {
            assert_eq!(manager(h).get_send_name(), "Typed name");
            manager_texts(h)
        },
    );
}

#[test]
fn emergency_access_and_the_vault_viewer() {
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            select_sidebar(h, "sidebar-emergency-access");
            let window = manager(h);
            let state = window.global::<EmergencyState>();
            let erin = state
                .get_rows()
                .iter()
                .position(|row| row.name == "Erin")
                .expect("Erin");
            state.invoke_select(i32::try_from(erin).expect("small"));
            pump();
            state.invoke_view_vault();
            pump();
            state.invoke_item_select(0);
        },
        manager_texts,
    );
}

#[test]
fn a_prefilled_send_keeps_the_deletion_time_it_shows() {
    let _turn = my_turn();
    vk_i18n::set_language(None);
    let h = harness(Setup::default());
    start(&h);
    let deletion = |h: &Harness| -> (Vec<String>, i32) {
        let options = manager(h).get_send_deletion_options();
        (
            options.iter().map(|option| option.to_string()).collect(),
            manager(h).get_send_deletion_index(),
        )
    };
    for lifetime in [7 * 24 * 3600, 90 * 60] {
        h.app.handle(UiCommand::ShowNewSend(Some(NewSendPrefill {
            lifetime,
            draft: SendDraft {
                name: "Wi-Fi".to_owned(),
                text: Zeroizing::new("secret".to_owned()),
                hidden: false,
                notes: Zeroizing::default(),
                deletion_date: 0,
                expiration_date: None,
                max_access_count: None,
                hide_email: false,
                disabled: false,
                password: None,
                has_password: false,
            },
        })));
        pump();
        let before = deletion(&h);
        *h.clock.0.lock().unwrap_or_else(PoisonError::into_inner) += 30 * 60;
        switch_to(&h, Some(PSEUDO));
        let (options, index) = deletion(&h);
        assert_eq!((options.len(), index), (before.0.len(), before.1));
        switch_to(&h, None);
        assert_eq!(deletion(&h), before);
        manager(&h).invoke_send_cancel();
        pump();
    }
}

#[test]
fn the_results_of_an_export_and_a_restore() {
    for restore in [false, true] {
        assert_switches_live(
            Setup::default,
            |h| {
                start(h);
                h.app.open_settings();
                let window = settings_window(h);
                let state = window.global::<BackupState>();
                let file = Some(std::path::PathBuf::from("/b/vault.json"));
                if restore {
                    *h.files.open.lock().unwrap_or_else(PoisonError::into_inner) = file;
                    state.invoke_restore_backup();
                } else {
                    let folder = Some(std::path::PathBuf::from("/b"));
                    *h.files
                        .save_to
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = file;
                    *h.files
                        .folder
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = folder;
                    state.invoke_export_vault(
                        MOCK_MASTER_PASSWORD.into(),
                        "file password".into(),
                        "file password".into(),
                    );
                }
            },
            |h| {
                let state = settings_window(h);
                let state = state.global::<BackupState>();
                let result = state.get_export_result().to_string();
                assert!(!result.is_empty(), "error: {}", state.get_export_error());
                vec![result]
            },
        );
    }
}

#[test]
fn the_waiting_times_of_emergency_access() {
    let read = |h: &Harness| -> Vec<String> {
        let window = manager(h);
        let state = window.global::<EmergencyState>();
        let mut shown: Vec<String> = state
            .get_wait_options()
            .iter()
            .chain(state.get_update_wait_options().iter())
            .map(|option| option.to_string())
            .collect();
        shown.push(state.get_invite_wait_index().to_string());
        shown.push(state.get_update_wait_index().to_string());
        shown
    };
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            select_sidebar(h, "sidebar-emergency-access");
            let window = manager(h);
            let state = window.global::<EmergencyState>();
            state.invoke_invite_open();
            state.set_invite_wait_index(3);
        },
        read,
    );
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            select_sidebar(h, "sidebar-emergency-access");
            let window = manager(h);
            let state = window.global::<EmergencyState>();
            for row in 0..state.get_rows().row_count() {
                state.invoke_select(i32::try_from(row).expect("small"));
                pump();
                if state.get_grant().can_update {
                    break;
                }
            }
            assert!(state.get_grant().can_update);
            state.set_update_wait_index(4);
        },
        read,
    );
}

/// Fails once, then answers.
#[derive(Default)]
struct RecoveringDaemon(std::sync::atomic::AtomicBool);

impl SecurityStatus for RecoveringDaemon {
    fn report(&self) -> HookFuture<SecurityReportDto> {
        let recovered = self.0.swap(true, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if recovered {
                Ok(SecurityReportDto::default())
            } else {
                Err(HookError::Failed(vk_i18n::msg("error-offline")))
            }
        })
    }
}

#[test]
fn a_good_security_check_clears_an_error_shown_in_another_language() {
    let _turn = my_turn();
    vk_i18n::set_language(None);
    let h = harness(Setup {
        security: Some(Arc::new(RecoveringDaemon::default())),
        ..Setup::default()
    });
    start(&h);
    h.app.open_settings();
    pump();
    let window = settings_window(&h);
    assert!(!window.get_error_text().is_empty());
    switch_to(&h, Some(PSEUDO));
    assert!(window.get_error_text().contains("[!!"));
    window.invoke_security_recheck();
    pump();
    assert_eq!(window.get_error_text(), "");
}

#[test]
fn errors_are_logged_in_english() {
    let _turn = my_turn();
    vk_i18n::set_language(Some(PSEUDO));
    let error = HookError::Failed(vk_i18n::msg("error-offline"));
    assert!(error.message().to_string().contains("[!!"));
    assert_eq!(error.to_string(), error.message().english());
    vk_i18n::set_language(None);
}

#[test]
fn selecting_items_and_a_shown_toast() {
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            let window = manager(h);
            window.invoke_start_selecting();
            window.invoke_row_check_clicked(0);
            window.invoke_row_check_clicked(1);
            h.app.sync_now();
        },
        manager_texts,
    );
}

fn settings_window(h: &Harness) -> SettingsWindow {
    h.app.settings_window().expect("settings")
}

#[test]
fn every_settings_tab() {
    assert_switches_live(
        Setup::default,
        |h| {
            start(h);
            h.app.open_settings();
            let window = settings_window(h);
            set_size(&window, 520.0, 6000.0);
            window.invoke_pin_set("1".into(), "1".into());
        },
        |h| {
            let window = settings_window(h);
            let tabs = |window: &SettingsWindow| -> Vec<ElementHandle> {
                ElementQuery::from_root(window)
                    .match_descendants()
                    .match_accessible_role(AccessibleRole::Tab)
                    .find_all()
            };
            let mut shown = Vec::new();
            for index in 0..tabs(&window).len() {
                tabs(&window)[index].invoke_accessible_default_action();
                pump();
                shown.extend(texts(&window));
            }
            shown
        },
    );
}

#[test]
fn the_language_list_switches_and_saves_the_choice() {
    let _turn = my_turn();
    vk_i18n::set_language(None);
    let h = harness(Setup::default());
    start(&h);
    h.app.open_settings();
    let window = settings_window(&h);
    assert_eq!(window.get_language_index(), 0);
    let options: Vec<String> = window
        .get_language_options()
        .iter()
        .map(|option| option.to_string())
        .collect();
    assert_eq!(options[..2], ["System (default)", "English"]);

    let pseudo = i32::try_from(options.len() - 1).expect("small");
    window.invoke_language_selected(pseudo);
    pump();
    assert_eq!(h.settings.load().language.as_deref(), Some(PSEUDO));
    assert_eq!(window.get_language_index(), pseudo);
    assert!(texts(&window).iter().any(|text| text.contains("[!!")));

    window.invoke_language_selected(0);
    pump();
    assert_eq!(h.settings.load().language, None);
    assert!(
        !texts(&window)
            .iter()
            .any(|text| text.contains("[!!") && !options.contains(text))
    );
}

#[test]
fn a_machine_translation_says_so_and_links_to_the_issues() {
    let _turn = my_turn();
    vk_i18n::set_language(None);
    let h = harness(Setup::default());
    start(&h);
    h.app.open_settings();
    let window = settings_window(&h);
    assert!(!window.get_language_unverified(), "English is the original");

    switch_to(&h, Some("de"));
    assert!(window.get_language_unverified());
    window.invoke_report_translation();
    assert_eq!(
        *h.opener.opened.lock().expect("opened"),
        ["https://github.com/avbel/vaultkeeper/issues"]
    );

    switch_to(&h, None);
    assert!(!window.get_language_unverified());
}

#[test]
fn the_quick_panel_and_the_generator() {
    assert_switches_live(
        Setup::default,
        |h| h.app.toggle_quick_panel(),
        |h| texts(&h.app.quick_panel().expect("quick panel")),
    );
    assert_switches_live(
        Setup::default,
        |h| h.app.open_generator_window(),
        |h| {
            // The generated value differs on every run.
            let value = h.app.generator_window().expect("generator");
            texts(&value)
                .into_iter()
                .filter(|text| text.contains("[!!") || text.contains(' '))
                .collect()
        },
    );
}

#[test]
fn the_lock_screen_with_an_error() {
    assert_switches_live(
        || Setup {
            unlocked: false,
            ..Setup::default()
        },
        |h| {
            h.app.start(false);
            let window = h.app.lock_window().expect("lock");
            window.invoke_unlock(format!("not {MOCK_MASTER_PASSWORD}").into());
        },
        |h| texts(&h.app.lock_window().expect("lock")),
    );
}

#[test]
fn the_login_window_with_its_errors() {
    for server in ["", "ftp://example.com", "http://192.168.1.2"] {
        assert_switches_live(
            || Setup {
                unlocked: false,
                ..Setup::default()
            },
            |h| {
                h.app.start(false);
                h.app.lock_window().expect("lock").invoke_add_account();
                pump();
                let window = h.app.login_window().expect("login");
                window.set_server(server.into());
                window.invoke_server_edited(server.into());
                window.invoke_submit_credentials();
            },
            |h| texts(&h.app.login_window().expect("login")),
        );
    }
}

#[test]
fn the_ssh_prompt() {
    let (reply, _answer) = oneshot::channel();
    let reply = Mutex::new(Some(reply));
    assert_switches_live(
        || Setup {
            settings: Settings {
                ssh_approval: SshApproval::AllowRemember,
                ..Settings::default()
            },
            ..Setup::default()
        },
        |h| {
            let reply = reply
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .unwrap_or_else(|| oneshot::channel().0);
            h.app.request_ssh_approval(SshApprovalRequest {
                process: "git".into(),
                pid: Some(4242),
                key_name: "github-signing".into(),
                fingerprint: "SHA256:aaa".to_owned(),
                cipher_id: "c1".to_owned(),
                reprompt: false,
                purpose: Some("git commit signing".into()),
                return_to: None,
                reply,
            });
        },
        |h| texts(&h.app.ssh_prompt().expect("prompt")),
    );
}

fn browser_prompt(h: &Harness, prompt: BrowserPrompt) {
    h.app.request_browser_prompt(BrowserPromptRequest {
        prompt,
        reply: oneshot::channel().0,
    });
}

#[test]
fn an_unverified_browser_has_a_translated_name() {
    let _turn = my_turn();
    vk_i18n::set_language(None);
    let h = harness(Setup::default());
    start(&h);
    browser_prompt(
        &h,
        BrowserPrompt::Pair {
            browser: UNVERIFIED_BROWSER.into(),
            fingerprint: "A1B2".into(),
        },
    );
    let pair = h.app.browser_pair_prompt().expect("pair");
    assert_eq!(pair.get_browser(), "an unverified browser");
    switch_to(&h, Some(PSEUDO));
    assert!(pair.get_browser().contains("[!!"));
    pair.invoke_deny();
    pump();
    browser_prompt(
        &h,
        BrowserPrompt::Fill {
            browser: UNVERIFIED_BROWSER.into(),
            host: "github.com".into(),
            insecure: false,
            matches: vec![],
            touch_id: false,
            return_to: None,
        },
    );
    let picker = h.app.browser_picker().expect("picker");
    assert!(picker.get_browser().contains("[!!"));
    switch_to(&h, None);
    assert_eq!(picker.get_browser(), "Unverified browser");
}

#[test]
fn a_refused_start_is_translated_on_screen_and_english_in_the_terminal() {
    use vk_platform::security::{Chain, Link, Probe, Report, Required};
    let _turn = my_turn();
    let chain = |id, why: &'static str, fix: &str| Chain {
        id,
        name: "Raw name",
        required: Required::Refuse,
        minimum: 0,
        links: vec![Link::new("link", "link", move || {
            Probe::Unavailable(why.to_owned())
        })],
        fix: Some(fix.to_owned()),
    };
    let report = Report::evaluate(&[
        chain(
            "runtime-dir",
            "XDG_RUNTIME_DIR is not set",
            "log in through a session manager (logind) or export XDG_RUNTIME_DIR=/run/user/$(id -u)",
        ),
        chain(
            "wayland",
            "WAYLAND_DISPLAY is not set",
            "log in to the \"Ubuntu\" (Wayland) session",
        ),
    ]);
    vk_i18n::set_language(Some(PSEUDO));
    let refusal = vaultkeeper::os::security_gate::refusal(&report);
    let english = refusal.to_string();
    assert!(!english.contains("[!!"), "{english}");
    assert!(english.contains(
        "\nWayland session: WAYLAND_DISPLAY is not set — log in to the \"Ubuntu\" (Wayland) session\n"
    ));
    let error = anyhow::Error::from(refusal);
    let shown = vaultkeeper::refusal::on_screen(&error);
    vk_i18n::set_language(None);
    assert_eq!(shown.lines().count(), english.lines().count());
    for line in shown.lines().filter(|line| !line.is_empty()) {
        assert!(line.contains("[!!"), "{line}");
    }
    for raw in ["Wayland session", "is not set", "log in"] {
        assert!(!shown.contains(raw), "{raw} in {shown}");
    }
}

#[test]
fn feature_and_window_names_inside_an_error_follow_the_language() {
    use vaultkeeper::{
        hooks::TypingTarget,
        os::autotype::{NOT_ACTIVATED, stopped},
    };
    let _turn = my_turn();
    let unnamed = TypingTarget {
        pid: 1,
        name: String::new(),
    };
    let errors = [
        HookError::Unavailable("feature-auto-type"),
        stopped(&unnamed, NOT_ACTIVATED),
    ];
    vk_i18n::set_language(Some(PSEUDO));
    let shown = errors.each_ref().map(|error| error.message().to_string());
    let logged = errors.each_ref().map(ToString::to_string);
    vk_i18n::set_language(None);
    assert_eq!(logged[0], "Auto-type is not available");
    assert!(!shown[0].contains("Auto-type"), "{}", shown[0]);
    assert!(!logged[1].contains("[!!"), "{}", logged[1]);
    for name in ["the previous window", "The app"] {
        assert!(!shown[1].contains(name), "{}", shown[1]);
    }
}

#[test]
fn the_browser_prompts() {
    assert_switches_live(
        Setup::default,
        |h| {
            browser_prompt(
                h,
                BrowserPrompt::Pair {
                    browser: UNVERIFIED_BROWSER.into(),
                    fingerprint: "A1B2".into(),
                },
            );
        },
        |h| texts(&h.app.browser_pair_prompt().expect("pair")),
    );
    assert_switches_live(
        Setup::default,
        |h| {
            browser_prompt(
                h,
                BrowserPrompt::Fill {
                    browser: "Firefox".into(),
                    host: "github.com".into(),
                    insecure: true,
                    matches: vec![],
                    touch_id: false,
                    return_to: None,
                },
            );
            // Not one of the matches, so the picker asks before it fills another site's login.
            h.app
                .browser_picker()
                .expect("picker")
                .invoke_search_edited("git".into());
            h.app.browser_picker().expect("picker").invoke_pick(0);
        },
        |h| texts(&h.app.browser_picker().expect("picker")),
    );
    assert_switches_live(
        Setup::default,
        |h| {
            let items = h.vault.search("github", &Filter::default());
            let item = items.expect("search").first().expect("GitHub").clone();
            browser_prompt(
                h,
                BrowserPrompt::Save {
                    browser: "Firefox".into(),
                    host: "example.com".into(),
                    username: "user".into(),
                    update_of: None,
                    choices: vec![ItemSummaryDto::from(&item)],
                    return_to: None,
                    generated: false,
                    allow_new: true,
                },
            );
            h.app
                .browser_save_prompt()
                .expect("save")
                .set_choice_index(1);
        },
        |h| {
            let window = h.app.browser_save_prompt().expect("save");
            let mut shown: Vec<String> = window
                .get_choices()
                .iter()
                .map(|choice| choice.to_string())
                .collect();
            assert_eq!(shown.len(), 2);
            shown.push(window.get_choice_index().to_string());
            shown
        },
    );
    assert_switches_live(
        Setup::default,
        |h| {
            browser_prompt(
                h,
                BrowserPrompt::Save {
                    browser: "Firefox".into(),
                    host: "example.com".into(),
                    username: "user".into(),
                    update_of: None,
                    choices: vec![],
                    return_to: None,
                    generated: false,
                    allow_new: false,
                },
            );
        },
        |h| texts(&h.app.browser_save_prompt().expect("save")),
    );
}

/// Texts wider than the window they are in. The pseudo-language is about a third longer than
/// English, as real translations are.
fn overflowing(root: &impl ElementRoot, width: f32) -> Vec<String> {
    ElementQuery::from_root(root)
        .match_descendants()
        .match_accessible_role(AccessibleRole::Text)
        .find_all()
        .iter()
        .filter(|element| {
            let (left, extent) = (element.absolute_position().x, element.size().width);
            extent > 0.0 && (left < -0.5 || left + extent > width + 0.5)
        })
        .filter_map(ElementHandle::accessible_label)
        .map(|label| label.to_string())
        .collect()
}

#[test]
fn a_longer_language_fits_the_windows_at_every_text_size() {
    let _turn = my_turn();
    let mut problems = Vec::new();
    for text_scale in [TextScale::Default, TextScale::Larger] {
        let h = harness(Setup {
            settings: Settings {
                language: Some(PSEUDO.to_owned()),
                text_scale,
                ..Settings::default()
            },
            ..Setup::default()
        });
        let mut check = |place: String, texts: Vec<String>| {
            for text in texts {
                let problem = format!("{text_scale:?}, {place}: {text}");
                if !problems.contains(&problem) {
                    problems.push(problem);
                }
            }
        };
        start(&h);
        let window = manager(&h);
        window.invoke_row_clicked(0);
        pump();
        check("detail".to_owned(), overflowing(&window, 1120.0));
        window.invoke_new_item(0);
        pump();
        check("form".to_owned(), overflowing(&window, 1120.0));

        h.app.open_settings();
        let window = settings_window(&h);
        set_size(&window, 520.0, 6000.0);
        let tabs = |window: &SettingsWindow| -> Vec<ElementHandle> {
            ElementQuery::from_root(window)
                .match_descendants()
                .match_accessible_role(AccessibleRole::Tab)
                .find_all()
        };
        for index in 0..tabs(&window).len() {
            tabs(&window)[index].invoke_accessible_default_action();
            pump();
            check(format!("settings tab {index}"), overflowing(&window, 520.0));
        }
    }
    assert!(
        problems.is_empty(),
        "past the window's edge:\n{}",
        problems.join("\n")
    );
}
