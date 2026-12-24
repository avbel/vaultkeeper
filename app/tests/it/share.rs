//! Manager detail "Share": a login, card, SSH key, bank account, driver's license or passport
//! becomes a one-view Send deleted after a day, and its link is copied without the auto-clear.

use crate::common;

use common::{Harness, Setup, harness, pump, set_size};
use slint::Model;
use vaultkeeper::{mock::MockCall, ui::ManagerWindow};
use vk_vault::{
    VaultService,
    model::{CopyField, Filter, ItemKind, ItemSummary, RecordKind, SendDraft},
};

fn open_with(setup: Setup) -> (Harness, ManagerWindow) {
    let h = harness(setup);
    h.app.start(false);
    let manager = h.app.manager_window().expect("manager");
    set_size(&manager, 1120.0, 1600.0);
    (h, manager)
}

fn first_of(h: &Harness, kind: ItemKind) -> ItemSummary {
    h.vault
        .search("", &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.kind == kind && !item.reprompt)
        .cloned()
        .expect("an item of that kind")
}

fn named(h: &Harness, name: &str) -> ItemSummary {
    h.vault
        .search(name, &Filter::default())
        .expect("search")
        .iter()
        .find(|item| item.name.as_ref() == name)
        .cloned()
        .expect("item")
}

fn show(manager: &ManagerWindow, item: &ItemSummary) {
    let rows = manager.get_rows();
    let row = (0..rows.row_count())
        .position(|row| {
            rows.row_data(row)
                .is_some_and(|data| data.name.as_str() == item.name.as_ref())
        })
        .unwrap_or_else(|| panic!("{} not listed", item.name));
    manager.invoke_row_clicked(i32::try_from(row).expect("small"));
    pump();
    assert_eq!(manager.get_detail_header().name, item.name.as_ref());
}

fn sends_saved(h: &Harness) -> Vec<String> {
    h.vault
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            MockCall::SaveSend { name, .. } => Some(name),
            _ => None,
        })
        .collect()
}

/// Shares the shown item and returns the Send it created.
fn share(h: &Harness, manager: &ManagerWindow, name: &str) -> SendDraft {
    assert!(manager.get_detail_header().shareable);
    manager.invoke_share();
    pump();
    let send = h
        .vault
        .sends()
        .expect("sends")
        .into_iter()
        .find(|send| send.name.as_ref() == name && send.id.starts_with("send-new-"))
        .expect("the shared Send");
    h.vault.send_draft(&send.id).expect("draft")
}

#[test]
fn a_login_becomes_a_one_view_send_and_its_link_stays_on_the_clipboard() {
    let (h, manager) = open_with(Setup::default());
    let item = first_of(&h, ItemKind::Login);
    show(&manager, &item);
    let now = i64::try_from(h.clock.0.lock().map(|now| *now).expect("clock")).expect("time");

    let send = share(&h, &manager, &item.name);

    assert_eq!(sends_saved(&h), [item.name.to_string()]);
    assert_eq!(send.max_access_count, Some(1));
    assert_eq!(send.deletion_date, now + 86_400);
    assert!(send.hide_email);
    let username = h.vault.reveal(&item.id, CopyField::Username).expect("user");
    let password = h.vault.reveal(&item.id, CopyField::Password).expect("pw");
    assert!(
        send.text
            .contains(&format!("Username: {}\n", username.as_str()))
    );
    assert!(
        send.text
            .contains(&format!("Password: {}\n", password.as_str()))
    );
    assert!(!send.text.contains("TOTP"));

    let copies = h.clipboard.copies.lock().expect("copies").clone();
    let (link, clear_after) = copies.last().expect("copied").clone();
    assert!(link.contains("/#/send/send-new-"), "{link}");
    assert_eq!(clear_after, None, "the link is not auto-cleared");
    let toast = manager.get_toast_text().to_string();
    let key = link.rsplit('/').next().expect("key");
    assert!(toast.ends_with("/… was copied to the clipboard"), "{toast}");
    assert!(!toast.contains(key), "the toast never shows the link's key");
    assert!(!manager.get_share_busy());
}

#[test]
fn a_card_and_an_ssh_key_share_their_secrets() {
    let (h, manager) = open_with(Setup::default());
    let card = first_of(&h, ItemKind::Card);
    show(&manager, &card);
    let number = h
        .vault
        .reveal(&card.id, CopyField::CardNumber)
        .expect("number");
    assert!(
        share(&h, &manager, &card.name)
            .text
            .contains(number.as_str())
    );

    let ssh = first_of(&h, ItemKind::SshKey);
    show(&manager, &ssh);
    let private_key = h
        .vault
        .reveal(&ssh.id, CopyField::SshPrivateKey)
        .expect("key");
    let text = share(&h, &manager, &ssh.name).text;
    assert!(text.contains(private_key.trim_end()));
    assert!(text.contains("Public key:\n"));
}

#[test]
fn bank_accounts_licenses_and_passports_share_their_fields() {
    let (h, manager) = open_with(Setup::default());
    let cases = [
        (RecordKind::BankAccount, "accountNumber", "Account number"),
        (
            RecordKind::DriversLicense,
            "licenseNumber",
            "License number",
        ),
        (RecordKind::Passport, "passportNumber", "Passport number"),
    ];
    for (kind, key, label) in cases {
        let item = first_of(&h, ItemKind::Record(kind));
        show(&manager, &item);
        let index = kind.index_of(key).expect("a field of the kind");
        let number = h
            .vault
            .reveal(&item.id, CopyField::Record(kind, index))
            .expect("number");
        let text = share(&h, &manager, &item.name).text;
        assert!(
            text.contains(&format!("{label}: {}\n", number.as_str())),
            "{kind:?}: {}",
            text.as_str()
        );
    }
}

#[test]
fn reprompt_items_and_notes_offer_no_share() {
    let (h, manager) = open_with(Setup::default());
    for item in [named(&h, "PayPal"), first_of(&h, ItemKind::SecureNote)] {
        show(&manager, &item);
        assert!(!manager.get_detail_header().shareable, "{}", item.name);
        manager.invoke_share();
        pump();
    }
    assert_eq!(sends_saved(&h), Vec::<String>::new());
    assert!(
        !manager.get_reprompt_visible(),
        "no master password is asked for"
    );
}

#[test]
fn offline_no_send_is_created() {
    let (h, manager) = open_with(Setup {
        offline: true,
        ..Setup::default()
    });
    show(&manager, &first_of(&h, ItemKind::Login));
    manager.invoke_share();
    pump();
    assert_eq!(sends_saved(&h), Vec::<String>::new());
    assert!(manager.get_toast_error());
}
