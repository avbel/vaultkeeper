//! "Share": a login, card, SSH key, bank account, driver's license or passport as a one-view
//! text Send that is deleted after a day.
//! Pure parts only: whether an item can be shared, the text the recipient reads and the Send draft.

use std::borrow::Cow;

use vk_vault::model::{
    CustomField, ItemData, ItemDraft, ItemSummary, LINKED_FIELD, RESERVED_FIELDS, SendDraft,
};
use zeroize::Zeroizing;

use crate::viewmodel::{record_display_value, record_field_label};

/// The server deletes the Send this long after it is created.
pub const SHARE_LIFETIME_SECS: i64 = 86_400;

/// Bitwarden's server refuses Send text whose encrypted string is longer than this
/// (`SendTextModel.Text`, `[EncryptedStringLength(1000)]`); Vaultwarden takes more, but a share
/// must work on both.
const MAX_ENCRYPTED_TEXT_CHARS: usize = 1000;

/// The text to share, or `None` when the item is not offered for sharing: a note or identity, an
/// item that asks for the master password, one whose password the
/// member may not see, or nothing to send or too much for a Send.
#[must_use]
pub fn share_text(summary: &ItemSummary, draft: &ItemDraft) -> Option<Zeroizing<String>> {
    if summary.deleted || summary.reprompt || !summary.view_password {
        return None;
    }
    let text = item_text(draft)?;
    (!text.is_empty() && fits_in_send(&text)).then_some(text)
}

/// One "Label: value" line per non-empty field, the SSH keys under their own heading line. Never
/// the TOTP seed or the notes.
fn item_text(draft: &ItemDraft) -> Option<Zeroizing<String>> {
    let mut lines = Lines::default();
    let expires;
    match &draft.data {
        ItemData::Login {
            username,
            password,
            uris,
            ..
        } => {
            lines.field(vk_i18n::t("field-username"), username);
            lines.field(vk_i18n::t("field-password"), password.as_str());
            for uri in uris {
                lines.field(vk_i18n::t("field-url"), uri);
            }
            lines.custom_fields(&draft.fields);
        }
        ItemData::Record(record) => {
            for (field, value) in record.entries() {
                lines.field(
                    record_field_label(field),
                    record_display_value(field, value),
                );
            }
            lines.custom_fields(&draft.fields);
        }
        ItemData::Card {
            cardholder_name,
            brand,
            number,
            exp_month,
            exp_year,
            code,
        } => {
            expires = [exp_month.as_str(), exp_year.as_str()]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("/");
            lines.field(vk_i18n::t("field-cardholder"), cardholder_name);
            lines.field(vk_i18n::t("field-brand"), brand);
            lines.field(vk_i18n::t("field-number"), number.as_str());
            lines.field(vk_i18n::t("field-expires"), &expires);
            lines.field(vk_i18n::t("field-security-code"), code.as_str());
        }
        ItemData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            lines.block(vk_i18n::t("field-private-key"), private_key);
            lines.block(vk_i18n::t("field-public-key"), public_key);
            lines.field(vk_i18n::t("field-fingerprint"), fingerprint);
        }
        ItemData::SecureNote | ItemData::Identity(_) => return None,
    }
    Some(lines.join())
}

/// The lines of the share text, borrowed until they are written out at once.
#[derive(Default)]
struct Lines<'a> {
    /// Label, value and whether the value starts on its own line.
    parts: Vec<(Cow<'a, str>, Cow<'a, str>, bool)>,
}

impl<'a> Lines<'a> {
    fn field(&mut self, label: impl Into<Cow<'a, str>>, value: impl Into<Cow<'a, str>>) {
        let value = value.into();
        if !value.is_empty() {
            self.parts.push((label.into(), value, false));
        }
    }

    fn custom_fields(&mut self, fields: &'a [CustomField]) {
        for field in fields.iter().filter(|field| is_shared_field(field)) {
            self.field(field.name.as_str(), field.value.as_str());
        }
    }

    fn block(&mut self, label: impl Into<Cow<'a, str>>, value: &'a str) {
        let value = value.trim_end();
        if !value.is_empty() {
            self.parts.push((label.into(), Cow::Borrowed(value), true));
        }
    }

    /// Sized up front: a `String` that grows leaves unwiped copies of the secrets behind.
    fn join(&self) -> Zeroizing<String> {
        let capacity = self
            .parts
            .iter()
            .map(|(label, value, _)| label.len() + value.len() + ": \n".len())
            .sum();
        let mut text = Zeroizing::new(String::with_capacity(capacity));
        for (label, value, block) in &self.parts {
            text.push_str(label);
            text.push_str(if *block { ":\n" } else { ": " });
            text.push_str(value);
            text.push('\n');
        }
        text
    }
}

/// Whether the server accepts `text` as a Send's text once it is encrypted.
fn fits_in_send(text: &str) -> bool {
    encrypted_len(text.len()) <= MAX_ENCRYPTED_TEXT_CHARS
}

/// Length of `2.<iv>|<ciphertext>|<mac>` in base64 for `plain_bytes` of text: a 16-byte IV, AES-CBC
/// with PKCS#7 padding (always at least one byte) and a 32-byte HMAC.
const fn encrypted_len(plain_bytes: usize) -> usize {
    const fn base64_len(bytes: usize) -> usize {
        bytes.div_ceil(3) * 4
    }
    let cipher_bytes = (plain_bytes / 16 + 1) * 16;
    "2.".len() + base64_len(16) + 1 + base64_len(cipher_bytes) + 1 + base64_len(32)
}

/// A Send that opens once, keeps its text hidden until the recipient reveals it, is deleted a day
/// after `now` and does not show the sender's email.
#[must_use]
pub fn share_draft(name: &str, text: Zeroizing<String>, now: i64) -> SendDraft {
    SendDraft {
        name: name.to_owned(),
        text,
        hidden: true,
        notes: Zeroizing::new(String::new()),
        deletion_date: now + SHARE_LIFETIME_SECS,
        expiration_date: None,
        max_access_count: Some(1),
        hide_email: true,
        disabled: false,
        password: None,
        has_password: false,
    }
}

/// The link without its decryption key, safe to show on screen: `https://host/#/send/<id>/…`.
#[must_use]
pub fn short_link(link: &str) -> String {
    link.rsplit_once('/')
        .map_or_else(|| "…".to_owned(), |(head, _key)| format!("{head}/…"))
}

/// Custom fields the recipient gets: not the app's own flags, not linked fields (they only point
/// at another field) and not values the vault withholds from this member.
fn is_shared_field(field: &CustomField) -> bool {
    !RESERVED_FIELDS.contains(&field.name.as_str())
        && field.field_type != LINKED_FIELD
        && !field.withheld
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vk_vault::model::{
        CLI_ACCESS_FIELD, ItemId, ItemKind, RecordData, RecordKind, SSH_SKIP_APPROVAL_FIELD,
        SSH_SKIP_APPROVAL_FORWARDING_FIELD,
    };

    use super::*;

    fn field(name: &str, value: &str, field_type: u8, withheld: bool) -> CustomField {
        CustomField {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_owned()),
            hidden: field_type == 1,
            field_type,
            source_index: None,
            withheld,
            linked_id: None,
        }
    }

    fn draft(data: ItemData, fields: Vec<CustomField>) -> ItemDraft {
        ItemDraft {
            name: "GitHub".to_owned(),
            notes: Zeroizing::new("private notes".to_owned()),
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: false,
            fields,
            data,
            revision_date: None,
            passkey: None,
        }
    }

    fn summary() -> ItemSummary {
        ItemSummary {
            keyless: false,
            id: ItemId(Arc::from("i1")),
            kind: ItemKind::Login,
            name: Arc::from("GitHub"),
            subtitle: Arc::from(""),
            favorite: false,
            folder_id: None,
            organization_id: None,
            primary_uri: None,
            has_password: true,
            has_totp: false,
            reprompt: false,
            deleted: false,
            archived: false,
            editable: true,
            view_password: true,
        }
    }

    fn login(password: &str) -> ItemDraft {
        draft(
            ItemData::Login {
                username: "octocat".to_owned(),
                password: Zeroizing::new(password.to_owned()),
                totp: Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned()),
                uris: vec!["https://github.com".to_owned(), String::new()],
            },
            Vec::new(),
        )
    }

    fn shared(draft: &ItemDraft) -> String {
        share_text(&summary(), draft)
            .expect("the item is shared")
            .to_string()
    }

    #[test]
    fn a_login_shares_its_credentials_urls_and_fields_but_not_the_totp_or_notes() {
        let mut item = login("hunter2");
        item.fields = vec![
            field("PIN", "1234", 1, false),
            field("Region", "eu", 0, false),
            field("Admin", "true", 2, false),
            field("Linked", "100", LINKED_FIELD, false),
            field("Secret", "", 1, true),
            field(CLI_ACCESS_FIELD, "true", 2, false),
        ];
        assert_eq!(
            shared(&item),
            "Username: octocat\nPassword: hunter2\nURL: https://github.com\nPIN: 1234\n\
             Region: eu\nAdmin: true\n"
        );
    }

    #[test]
    fn a_card_shares_every_field_with_the_expiry_joined() {
        let card = draft(
            ItemData::Card {
                cardholder_name: "Mona Lisa".to_owned(),
                brand: "Visa".to_owned(),
                number: Zeroizing::new("4111111111111111".to_owned()),
                exp_month: "07".to_owned(),
                exp_year: "2029".to_owned(),
                code: Zeroizing::new("123".to_owned()),
            },
            Vec::new(),
        );
        assert_eq!(
            shared(&card),
            "Cardholder: Mona Lisa\nBrand: Visa\nNumber: 4111111111111111\nExpires: 07/2029\n\
             Security code: 123\n"
        );
    }

    #[test]
    fn an_ssh_key_shares_both_keys_and_the_fingerprint() {
        let ssh = draft(
            ItemData::SshKey {
                private_key: Zeroizing::new("-----BEGIN-----\nabc\n-----END-----\n".to_owned()),
                public_key: "ssh-ed25519 AAAA me@host".to_owned(),
                fingerprint: "SHA256:xyz".to_owned(),
            },
            vec![
                field(SSH_SKIP_APPROVAL_FIELD, "true", 2, false),
                field(SSH_SKIP_APPROVAL_FORWARDING_FIELD, "true", 2, false),
            ],
        );
        assert_eq!(
            shared(&ssh),
            "Private key:\n-----BEGIN-----\nabc\n-----END-----\nPublic key:\n\
             ssh-ed25519 AAAA me@host\nFingerprint: SHA256:xyz\n"
        );
    }

    #[test]
    fn the_text_never_reallocates() {
        let text = share_text(&summary(), &login("hunter2")).expect("shared");
        assert_eq!(text.capacity(), text.len());
    }

    fn record(kind: RecordKind, values: &[(&str, &str)]) -> ItemDraft {
        let mut record = RecordData::new(kind);
        for (key, value) in values {
            record.set(kind.index_of(key).expect("known key"), value);
        }
        draft(ItemData::Record(record), Vec::new())
    }

    #[test]
    fn a_bank_account_shares_its_fields_and_custom_fields_but_not_the_notes() {
        let mut bank = record(
            RecordKind::BankAccount,
            &[
                ("bankName", "First Bank"),
                ("accountType", "savings"),
                ("accountNumber", "000123456789"),
                ("iban", "GB33BUKB20201555555555"),
            ],
        );
        bank.fields = vec![
            field("Online ID", "ada", 0, false),
            field("Secret", "", 1, true),
        ];
        assert_eq!(
            shared(&bank),
            "Bank name: First Bank\nAccount type: Savings\nAccount number: 000123456789\n\
             IBAN: GB33BUKB20201555555555\nOnline ID: ada\n"
        );
    }

    #[test]
    fn a_drivers_license_shares_every_filled_field() {
        let license = record(
            RecordKind::DriversLicense,
            &[
                ("firstName", "Ada"),
                ("lastName", "Lovelace"),
                ("licenseNumber", "D1234567"),
                ("expirationDate", "2031-05-01"),
            ],
        );
        assert_eq!(
            shared(&license),
            "First name: Ada\nLast name: Lovelace\nLicense number: D1234567\n\
             Expiration date: 2031-05-01\n"
        );
    }

    #[test]
    fn a_fully_filled_passport_fits_in_a_send() {
        let kind = RecordKind::Passport;
        let values: Vec<(&str, &str)> = kind
            .fields()
            .iter()
            .map(|field| (field.key, "Abcdefghijklmnopqrstuvwx"))
            .collect();
        let passport = record(kind, &values);
        let text = shared(&passport);
        assert!(text.starts_with("Given name: Abcdefghijklmnopqrstuvwx\n"));
        assert!(text.contains("National ID number: Abcdefghijklmnopqrstuvwx\n"));
        assert_eq!(text.lines().count(), kind.fields().len());
    }

    #[test]
    fn notes_and_identities_are_not_shared() {
        assert!(share_text(&summary(), &draft(ItemData::SecureNote, Vec::new())).is_none());
        let identity = draft(ItemData::Identity(Box::default()), Vec::new());
        assert!(share_text(&summary(), &identity).is_none());
    }

    #[test]
    fn reprompt_hidden_password_and_deleted_items_are_not_shared() {
        let item = login("hunter2");
        let reprompt = ItemSummary {
            keyless: false,
            reprompt: true,
            ..summary()
        };
        let hidden = ItemSummary {
            keyless: false,
            view_password: false,
            ..summary()
        };
        let deleted = ItemSummary {
            keyless: false,
            deleted: true,
            ..summary()
        };
        for summary in [reprompt, hidden, deleted] {
            assert!(share_text(&summary, &item).is_none());
        }
    }

    #[test]
    fn an_item_with_nothing_to_send_is_not_shared() {
        let empty = draft(
            ItemData::Login {
                username: String::new(),
                password: Zeroizing::default(),
                totp: Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned()),
                uris: Vec::new(),
            },
            Vec::new(),
        );
        assert!(share_text(&summary(), &empty).is_none());
    }

    #[test]
    fn an_item_too_large_for_a_send_is_not_shared() {
        let without_password = shared(&login("")).len() + "Password: \n".len();
        let longest = 687 - without_password;
        assert!(share_text(&summary(), &login(&"p".repeat(longest))).is_some());
        assert!(share_text(&summary(), &login(&"p".repeat(longest + 1))).is_none());
    }

    #[test]
    fn the_size_limit_follows_the_encrypted_length() {
        // 687 bytes pad to 688 bytes of ciphertext: 920 base64 chars plus 72 around them.
        assert!(fits_in_send(&"a".repeat(687)));
        assert!(!fits_in_send(&"a".repeat(688)));
        assert!(!fits_in_send(&"é".repeat(344)), "counted in UTF-8 bytes");
    }

    #[test]
    fn the_encrypted_length_matches_real_encryption() {
        let key = vk_crypto::SymmetricKey::generate();
        for len in [0, 1, 15, 16, 17, 47, 48, 687, 688, 800] {
            let encrypted = vk_crypto::EncString::encrypt("a".repeat(len).as_bytes(), &key)
                .expect("encrypts")
                .to_string();
            assert_eq!(encrypted.len(), encrypted_len(len), "{len} bytes");
        }
    }

    #[test]
    fn the_send_opens_once_and_is_deleted_after_a_day() {
        let send = share_draft("GitHub", Zeroizing::new("x".to_owned()), 1_000);
        assert_eq!(send.name, "GitHub");
        assert_eq!(send.text.as_str(), "x");
        assert_eq!(send.max_access_count, Some(1));
        assert_eq!(send.deletion_date, 1_000 + 86_400);
        assert_eq!(send.expiration_date, None);
        assert!(send.hide_email && send.hidden && !send.disabled);
        assert!(send.password.is_none());
    }

    #[test]
    fn the_short_link_drops_the_key() {
        assert_eq!(
            short_link("https://vault.example/#/send/AbC123/secretKey"),
            "https://vault.example/#/send/AbC123/…"
        );
    }
}
