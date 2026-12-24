//! Manager Emergency access section against the mock: the two groups, inviting, accepting and
//! confirming, the actions each grant offers, taking over, and the vault viewer.

use crate::common;

use common::{Harness, Setup, find, harness, pump, set_size};
use slint::{ComponentHandle, Model};
use vaultkeeper::{
    mock::MockCall,
    ui::{EmergencyState, ManagerWindow},
};

const FINGERPRINT: &str = "alpha-bravo-charlie-delta-echo";
const VIEW_NOTHING: i32 = 0;
const VIEW_GRANT: i32 = 1;
const VIEW_VAULT: i32 = 4;

fn open() -> (Harness, ManagerWindow) {
    let h = harness(Setup::default());
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    select_sidebar(&manager, "Emergency access");
    (h, manager)
}

fn select_sidebar(manager: &ManagerWindow, label: &str) {
    let entries = manager.get_sidebar_entries();
    let index = (0..entries.row_count())
        .find(|row| {
            entries
                .row_data(*row)
                .is_some_and(|entry| entry.label == label)
        })
        .unwrap_or_else(|| panic!("no sidebar entry {label}"));
    manager.invoke_sidebar_select(i32::try_from(index).expect("small"));
    pump();
}

fn listed(manager: &ManagerWindow) -> Vec<(i32, String, String)> {
    let rows = manager.global::<EmergencyState>().get_rows();
    (0..rows.row_count())
        .filter_map(|row| rows.row_data(row))
        .map(|row| (row.kind, row.name.to_string(), row.badge.to_string()))
        .collect()
}

fn row_of(manager: &ManagerWindow, name: &str) -> i32 {
    let position = listed(manager)
        .iter()
        .position(|(kind, candidate, _)| *kind == 1 && candidate == name)
        .unwrap_or_else(|| panic!("{name} not listed"));
    i32::try_from(position).expect("small")
}

fn select_grant(manager: &ManagerWindow, name: &str) {
    manager
        .global::<EmergencyState>()
        .invoke_select(row_of(manager, name));
    pump();
}

fn badge_of(manager: &ManagerWindow, name: &str) -> String {
    let Some((_, _, badge)) = listed(manager)
        .into_iter()
        .find(|(kind, candidate, _)| *kind == 1 && candidate == name)
    else {
        panic!("{name} not listed");
    };
    badge
}

fn emergency_calls(h: &Harness) -> Vec<(&'static str, Option<String>)> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::Emergency { action, target } => Some((action, target)),
            _ => None,
        })
        .collect()
}

fn field_index(manager: &ManagerWindow, label: &str) -> i32 {
    let fields = manager.global::<EmergencyState>().get_item_fields();
    let position = (0..fields.row_count())
        .position(|row| {
            fields
                .row_data(row)
                .is_some_and(|field| field.label == label)
        })
        .unwrap_or_else(|| panic!("no field {label}"));
    i32::try_from(position).expect("small")
}

#[test]
fn the_entry_lists_both_groups_with_status_badges() {
    let (h, manager) = open();
    assert!(manager.get_emergency_mode());
    let rows = listed(&manager);
    let summary: Vec<(i32, &str, &str)> = rows
        .iter()
        .map(|(kind, name, badge)| (*kind, name.as_str(), badge.as_str()))
        .collect();
    assert_eq!(
        summary,
        [
            (0, "Trusted contacts", ""),
            (1, "Carol", "Invited"),
            (1, "Dave", "Confirmed"),
            (0, "You are trusted by", ""),
            (1, "Erin", "Recovery approved"),
            (1, "Gina", "Recovery approved"),
            (1, "Frank", "Confirmed"),
        ]
    );
    assert_eq!(emergency_calls(&h), [("overview", None)]);

    select_sidebar(&manager, "All items");
    assert!(!manager.get_emergency_mode());
}

#[test]
fn the_rows_stack_one_under_another() {
    let (_h, manager) = open();

    // Reported 2026-12-11: each row sat in a bare Rectangle the layout gave no height, so every
    // row was drawn at the top of the list, one over another.
    let tops: Vec<f32> = ["Carol, Invited", "Dave, Confirmed", "Frank, Confirmed"]
        .iter()
        .map(|label| {
            let row = find(&manager, label);
            assert!(row.size().height > 0.0, "{label} has no height");
            row.absolute_position().y
        })
        .collect();
    assert!(
        tops.windows(2).all(|pair| pair[1] - pair[0] >= 20.0),
        "rows overlap: {tops:?}"
    );
}

#[test]
fn inviting_validates_the_email_then_lists_the_contact() {
    let (h, manager) = open();
    let state = manager.global::<EmergencyState>();
    state.invoke_invite_open();
    pump();
    assert_eq!(state.get_view(), 2);

    state.invoke_invite_submit();
    assert_eq!(state.get_error(), "Enter the contact's email address");
    state.set_invite_email("nobody".into());
    state.invoke_invite_submit();
    assert_eq!(
        state.get_error(),
        "That does not look like an email address"
    );
    assert_eq!(emergency_calls(&h), [("overview", None)]);

    state.set_invite_email("zoe@example.org".into());
    state.set_invite_access(1);
    state.set_invite_wait_index(3);
    state.invoke_invite_submit();
    pump();

    assert_eq!(
        emergency_calls(&h).last(),
        Some(&("overview", None)),
        "the overview is read again after the change"
    );
    assert!(emergency_calls(&h).contains(&("invite", Some("zoe@example.org".to_owned()))));
    assert_eq!(badge_of(&manager, "zoe"), "Invited");
    assert_eq!(state.get_view(), VIEW_NOTHING);
    assert_eq!(state.get_invite_email(), "");
}

#[test]
fn accepting_an_invitation_link_then_confirming_the_fingerprint() {
    let (h, manager) = open();
    let state = manager.global::<EmergencyState>();
    state.invoke_accept_open();
    state.set_accept_link("https://vault.example.com/#/accept-emergency?token=only".into());
    state.invoke_accept_submit();
    assert_eq!(
        state.get_error(),
        "That is not an emergency access invitation link"
    );
    assert!(
        !emergency_calls(&h)
            .iter()
            .any(|(action, _)| *action == "accept")
    );

    state.set_accept_link(
        "https://vault.example.com/#/accept-emergency?id=grant-carol&name=Carol&token=jwt".into(),
    );
    state.invoke_accept_submit();
    pump();
    assert!(emergency_calls(&h).contains(&("accept", Some("grant-carol".to_owned()))));
    assert_eq!(badge_of(&manager, "Carol"), "Accepted");

    select_grant(&manager, "Carol");
    assert_eq!(state.get_view(), VIEW_GRANT);
    assert!(state.get_grant().can_confirm);
    state.invoke_confirm_open();
    pump();
    assert_eq!(state.get_fingerprint(), FINGERPRINT);
    state.invoke_confirm_submit();
    pump();
    assert_eq!(badge_of(&manager, "Carol"), "Confirmed");
    assert_eq!(state.get_fingerprint(), "");
    assert!(state.get_grant().can_update);
}

#[test]
fn a_view_grant_offers_the_vault_and_a_takeover_grant_the_takeover() {
    let (h, manager) = open();
    let state = manager.global::<EmergencyState>();
    select_grant(&manager, "Erin");
    let erin = state.get_grant();
    assert!(erin.can_view && !erin.can_takeover);
    assert_eq!(erin.remove_label, "Leave");

    state.invoke_takeover_open();
    state.set_takeover_password("new password".into());
    state.set_takeover_repeat("new password".into());
    state.invoke_takeover_submit();
    pump();
    assert_eq!(
        manager.get_toast_text(),
        "This contact may only view the vault, not take it over"
    );
    assert_eq!(
        state.get_takeover_password(),
        "",
        "cleared right after the call"
    );
    assert_eq!(state.get_takeover_repeat(), "");
    assert_eq!(badge_of(&manager, "Erin"), "Recovery approved");

    select_grant(&manager, "Gina");
    let gina = state.get_grant();
    assert!(gina.can_takeover && !gina.can_view);
    state.invoke_view_vault();
    pump();
    assert_eq!(
        manager.get_toast_text(),
        "This contact may only take over the account, not view the vault"
    );
    assert_ne!(state.get_view(), VIEW_VAULT);

    state.invoke_takeover_open();
    state.set_takeover_password("a long passphrase".into());
    state.set_takeover_repeat("another passphrase".into());
    state.invoke_takeover_submit();
    assert_eq!(state.get_error(), "The passwords do not match");
    let takeovers = |h: &Harness| {
        emergency_calls(h)
            .iter()
            .filter(|(action, _)| *action == "takeover")
            .count()
    };
    assert_eq!(takeovers(&h), 1, "only Erin's refused attempt was sent");

    state.set_takeover_repeat("a long passphrase".into());
    state.invoke_takeover_submit();
    pump();
    assert!(emergency_calls(&h).contains(&("takeover", Some("grant-gina".to_owned()))));
    assert_eq!(badge_of(&manager, "Gina"), "Confirmed");
    assert!(
        !h.app
            .view_strings()
            .iter()
            .any(|text| text == "a long passphrase")
    );
}

#[test]
fn the_viewer_shows_items_copies_secrets_and_forgets_them_on_leaving() {
    let (h, manager) = open();
    let state = manager.global::<EmergencyState>();
    select_grant(&manager, "Erin");
    state.invoke_view_vault();
    pump();
    assert_eq!(state.get_view(), VIEW_VAULT);
    let items = state.get_items();
    let names: Vec<String> = (0..items.row_count())
        .filter_map(|row| items.row_data(row))
        .map(|row| row.name.to_string())
        .collect();
    assert_eq!(names, ["Bank", "Router admin", "Safe combination"]);
    assert_eq!(items.row_data(0).expect("row").subtitle, "erin@example.com");

    state.invoke_item_select(0);
    let password = field_index(&manager, "Password");
    let shown = state
        .get_item_fields()
        .row_data(usize::try_from(password).expect("index"))
        .expect("field");
    assert!(shown.secret && !shown.revealed);
    assert!(!shown.value.contains("correct"));

    assert!(state.invoke_item_copy(password));
    assert_eq!(h.clipboard.last().as_deref(), Some("correct-horse-battery"));
    state.invoke_item_reveal(password);
    let shown = state
        .get_item_fields()
        .row_data(usize::try_from(password).expect("index"))
        .expect("field");
    assert_eq!(shown.value, "correct-horse-battery");

    assert!(
        h.app
            .view_strings()
            .iter()
            .any(|text| text == "correct-horse-battery")
    );
    state.invoke_back();
    assert_eq!(state.get_view(), VIEW_GRANT);
    assert!(
        !h.app
            .view_strings()
            .iter()
            .any(|text| text == "correct-horse-battery")
    );
    assert_eq!(state.get_item_fields().row_count(), 0);

    state.invoke_view_vault();
    pump();
    state.invoke_item_select(0);
    select_sidebar(&manager, "All items");
    assert!(
        !h.app
            .view_strings()
            .iter()
            .any(|text| text == "correct-horse-battery")
    );
}

#[test]
fn removing_a_contact_asks_first_and_drops_the_selection() {
    let (h, manager) = open();
    let state = manager.global::<EmergencyState>();
    select_grant(&manager, "Dave");
    assert!(state.get_grant().can_update && state.get_grant().can_remove);
    assert_eq!(state.get_confirm(), 0);
    state.invoke_remove();
    pump();
    assert!(emergency_calls(&h).contains(&("remove", Some("grant-dave".to_owned()))));
    assert!(!listed(&manager).iter().any(|(_, name, _)| name == "Dave"));
    assert_eq!(state.get_view(), VIEW_NOTHING);
}

#[test]
fn changes_are_refused_while_offline() {
    let h = harness(Setup {
        offline: true,
        ..Setup::default()
    });
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    select_sidebar(&manager, "Emergency access");
    let state = manager.global::<EmergencyState>();
    state.invoke_invite_open();
    assert_eq!(state.get_view(), VIEW_NOTHING);
    assert_eq!(
        manager.get_toast_text(),
        "Emergency access can't be changed while offline"
    );
}
