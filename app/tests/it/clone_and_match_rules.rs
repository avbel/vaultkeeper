//! Manager detail "Clone" and the match rule picker beside each web address in the edit form.

use crate::common;

use common::{
    Harness, Setup, block_on, click, control_exists, exists, harness, pump, set_size, type_into,
};
use slint::Model;
use vaultkeeper::{
    mock::{MOCK_MASTER_PASSWORD, MockCall},
    settings::{BrowserMatch, Settings},
    ui::{EditField, ManagerWindow},
};
use vk_vault::{
    VaultService,
    model::{DraftPasskey, Filter, ItemData, ItemDraft, ItemId, ItemUri},
};

const PASSKEY_NOTICE: &str = "The passkey is not copied";
const DOMAIN_HINT: &str =
    "Settings → Browsers compares sites by exact host, so this address does too";

fn open(setup: Setup) -> (Harness, ManagerWindow) {
    let h = harness(setup);
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn show(h: &Harness, manager: &ManagerWindow, name: &str) -> ItemId {
    let rows = manager.get_rows();
    let row = (0..rows.row_count())
        .position(|row| rows.row_data(row).is_some_and(|data| data.name == name))
        .unwrap_or_else(|| panic!("{name} not listed"));
    manager.invoke_row_clicked(i32::try_from(row).expect("small"));
    pump();
    h.vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .map(|item| item.id.clone())
        .expect("item")
}

fn hold_passkey(h: &Harness, id: &ItemId) {
    let draft = ItemDraft {
        passkey: Some(DraftPasskey {
            created: None,
            remove: false,
        }),
        ..h.vault.draft(id).expect("draft")
    };
    block_on(h.vault.save(Some(id.clone()), draft)).expect("save");
    h.app.on_vault_changed();
    pump();
}

fn clones(h: &Harness) -> Vec<(ItemId, String)> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::SaveClone { source, name } => Some((source, name)),
            _ => None,
        })
        .collect()
}

fn uris(draft: &ItemDraft) -> &[ItemUri] {
    match &draft.data {
        ItemData::Login { uris, .. } => uris,
        _ => panic!("login expected"),
    }
}

fn uri_row(manager: &ManagerWindow, number: usize) -> EditField {
    manager
        .get_edit_fields()
        .iter()
        .filter(|row| row.uri)
        .nth(number - 1)
        .expect("a URI row")
}

fn pick_rule(manager: &ManagerWindow, number: usize, rule: &str) {
    click(manager, &format!("Match rule for URI {number}"));
    click(manager, rule);
}

#[test]
fn a_clone_opens_as_a_new_item_and_is_shown_once_saved() {
    let (h, manager) = open(Setup::default());
    let source = show(&h, &manager, "GitHub");
    let original = h.vault.draft(&source).expect("draft");

    click(&manager, "Clone item");
    assert_eq!(manager.get_detail_mode(), 2);
    assert_eq!(manager.get_edit_title(), "New login");
    assert!(!exists(&manager, PASSKEY_NOTICE), "nothing is left behind");
    assert!(clones(&h).is_empty(), "nothing is written before Save");

    click(&manager, "Save");
    assert_eq!(clones(&h), [(source.clone(), "GitHub - Clone".to_owned())]);
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "GitHub - Clone");
    let saved = h.vault.last_saved().expect("saved");
    assert!(saved.data == original.data);
    assert_eq!(saved.folder_id, original.folder_id);
    assert_eq!(h.vault.draft(&source).expect("draft").name, "GitHub");
}

#[test]
fn a_clone_says_that_the_passkey_stays_behind_and_offers_no_removal() {
    let (h, manager) = open(Setup::default());
    let id = show(&h, &manager, "GitHub");
    hold_passkey(&h, &id);

    click(&manager, "Clone item");
    assert!(exists(&manager, PASSKEY_NOTICE));
    assert!(!control_exists(&manager, "Remove passkey"));
    click(&manager, "Save");
    assert!(h.vault.last_saved().expect("saved").passkey.is_none());
    assert!(h.vault.draft(&id).expect("draft").passkey.is_some());

    click(&manager, "Edit");
    assert!(
        !exists(&manager, PASSKEY_NOTICE),
        "only a clone's form says so"
    );
}

#[test]
fn a_clone_says_that_attachments_stay_behind() {
    let (h, manager) = open(Setup::default());
    for (name, notice) in [
        ("Alice Smith", "Attachments are not copied"),
        ("AWS Console", "Attachments and the passkey are not copied"),
    ] {
        let id = show(&h, &manager, name);
        if name == "AWS Console" {
            hold_passkey(&h, &id);
        }
        click(&manager, "Clone item");
        assert!(exists(&manager, notice), "{name}");
        click(&manager, "Cancel");
    }
}

#[test]
fn cancelling_a_clone_returns_to_the_original() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "GitHub");
    click(&manager, "Clone item");
    click(&manager, "Cancel");
    assert_eq!(manager.get_detail_mode(), 1);
    assert_eq!(manager.get_detail_header().name, "GitHub");
    assert!(h.vault.last_saved().is_none());
}

#[test]
fn clicking_the_original_while_cloning_it_asks_before_discarding() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "GitHub");
    click(&manager, "Clone item");
    show(&h, &manager, "GitHub");
    assert!(manager.get_confirm_leave());
    assert_eq!(manager.get_detail_mode(), 2);
}

#[test]
fn a_reprompt_item_asks_for_the_master_password_before_it_is_cloned() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "PayPal");
    click(&manager, "Clone item");
    assert!(manager.get_reprompt_visible());
    assert_eq!(manager.get_detail_mode(), 1);

    type_into(&manager, "Reprompt master password", MOCK_MASTER_PASSWORD);
    click(&manager, "Confirm master password");
    pump();
    assert_eq!(manager.get_detail_mode(), 2);
    assert_eq!(manager.get_edit_title(), "New login");
    click(&manager, "Save");
    assert!(h.vault.last_saved().expect("saved").reprompt);
}

#[test]
fn an_organization_item_is_cloned_into_its_collections_and_a_read_only_one_is_not() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "Acme GitHub");
    assert!(!manager.get_detail_header().can_clone);
    assert!(!control_exists(&manager, "Clone item"));

    show(&h, &manager, "Acme AWS Console");
    click(&manager, "Clone item");
    click(&manager, "Save");
    let saved = h.vault.last_saved().expect("saved");
    assert!(saved.organization_id.is_some());
    assert_eq!(saved.collection_ids, ["col-eng".into()]);
}

#[test]
fn a_match_rule_is_picked_kept_and_reset_per_address() {
    let (h, manager) = open(Setup::default());
    let id = show(&h, &manager, "GitHub");
    click(&manager, "Edit");
    assert_eq!(uri_row(&manager, 1).match_index, 0);
    pick_rule(&manager, 1, "Never");
    click(&manager, "+ Add URI");
    type_into(&manager, "URI 2", "https://gist.github.com");
    pick_rule(&manager, 2, "Host");
    click(&manager, "Save");
    let rules = |h: &Harness| {
        let draft = h.vault.draft(&id).expect("draft");
        uris(&draft)
            .iter()
            .map(|saved| saved.match_rule)
            .collect::<Vec<_>>()
    };
    assert_eq!(rules(&h), [Some(5), Some(1)]);

    click(&manager, "Edit");
    assert_eq!(uri_row(&manager, 1).match_index, 6);
    pick_rule(&manager, 1, "Default");
    click(&manager, "Save");
    assert_eq!(rules(&h), [None, Some(1)]);
}

#[test]
fn a_rule_this_app_treats_differently_says_so() {
    let (h, manager) = open(Setup {
        settings: Settings {
            browser_default_match: BrowserMatch::Host,
            ..Settings::default()
        },
        ..Setup::default()
    });
    show(&h, &manager, "GitHub");
    click(&manager, "Edit");
    let regex_hint = "Vaultkeeper ignores patterns; other Bitwarden apps use them";
    assert!(!exists(&manager, DOMAIN_HINT) && !exists(&manager, regex_hint));
    pick_rule(&manager, 1, "Base domain");
    assert!(exists(&manager, DOMAIN_HINT));
    pick_rule(&manager, 1, "Regular expression");
    assert!(exists(&manager, regex_hint) && !exists(&manager, DOMAIN_HINT));
}

#[test]
fn the_base_domain_hint_follows_the_setting_while_the_form_is_open() {
    let (h, manager) = open(Setup::default());
    show(&h, &manager, "GitHub");
    click(&manager, "Edit");
    pick_rule(&manager, 1, "Base domain");
    assert!(!exists(&manager, DOMAIN_HINT));
    h.app.open_settings();
    let settings = h.app.settings_window().expect("settings window");
    settings.invoke_browser_match_selected(1);
    pump();
    assert!(exists(&manager, DOMAIN_HINT));
    settings.invoke_browser_match_selected(0);
    pump();
    assert!(!exists(&manager, DOMAIN_HINT));
}
