//! Bank accounts, driver's licenses and passports: flat lists of text fields described by a table
//! instead of one struct each, so storage, the forms and sharing treat all three alike.

use serde_json::Value;
use vk_api::models::{Cipher, Extra, cipher_type};
use vk_crypto::SymmetricKey;
use zeroize::Zeroizing;

use crate::{Error, Result, keys::decrypt_text, passthrough::UNDECRYPTABLE_PASSTHROUGH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    BankAccount,
    DriversLicense,
    Passport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordField {
    /// The property name on the wire, inside the cipher's `bankAccount` / `driversLicense` /
    /// `passport` object.
    pub key: &'static str,
    pub label: &'static str,
    /// Masked until revealed, as the official clients show it.
    pub secret: bool,
}

const fn text(key: &'static str, label: &'static str) -> RecordField {
    RecordField {
        key,
        label,
        secret: false,
    }
}

const fn secret(key: &'static str, label: &'static str) -> RecordField {
    RecordField {
        key,
        label,
        secret: true,
    }
}

// Field order and masking follow the official clients' item views.
const BANK_ACCOUNT: [RecordField; 10] = [
    text("bankName", "Bank name"),
    text("nameOnAccount", "Name on account"),
    text("accountType", "Account type"),
    secret("accountNumber", "Account number"),
    text("routingNumber", "Routing number"),
    text("branchNumber", "Branch number"),
    secret("pin", "PIN"),
    secret("swiftCode", "SWIFT code"),
    secret("iban", "IBAN"),
    text("bankContactPhone", "Bank contact phone"),
];

const DRIVERS_LICENSE: [RecordField; 11] = [
    text("firstName", "First name"),
    text("middleName", "Middle name"),
    text("lastName", "Last name"),
    secret("licenseNumber", "License number"),
    text("dateOfBirth", "Date of birth"),
    text("issuingCountry", "Issuing country"),
    text("issuingState", "Issuing state"),
    text("issuingAuthority", "Issuing authority"),
    text("issueDate", "Issue date"),
    text("expirationDate", "Expiration date"),
    text("licenseClass", "License class"),
];

const PASSPORT: [RecordField; 13] = [
    text("givenName", "Given name"),
    text("surname", "Surname"),
    text("dateOfBirth", "Date of birth"),
    text("sex", "Sex"),
    text("birthPlace", "Place of birth"),
    text("nationality", "Nationality"),
    secret("passportNumber", "Passport number"),
    text("passportType", "Passport type"),
    secret("nationalIdentificationNumber", "National ID number"),
    text("issuingCountry", "Issuing country"),
    text("issuingAuthority", "Issuing authority"),
    text("issueDate", "Issue date"),
    text("expirationDate", "Expiration date"),
];

/// The official clients store a bank account type as one of these ids and show the label.
const ACCOUNT_TYPES: [(&str, &str); 7] = [
    ("checking", "Checking"),
    ("savings", "Savings"),
    ("certificateOfDeposit", "Certificate of deposit"),
    ("lineOfCredit", "Line of credit"),
    ("investmentBrokerage", "Investment / brokerage"),
    ("moneyMarket", "Money market"),
    ("other", "Other"),
];

impl RecordKind {
    pub const ALL: [Self; 3] = [Self::BankAccount, Self::DriversLicense, Self::Passport];

    #[must_use]
    pub const fn fields(self) -> &'static [RecordField] {
        match self {
            Self::BankAccount => &BANK_ACCOUNT,
            Self::DriversLicense => &DRIVERS_LICENSE,
            Self::Passport => &PASSPORT,
        }
    }

    #[must_use]
    pub const fn cipher_type(self) -> u8 {
        match self {
            Self::BankAccount => cipher_type::BANK_ACCOUNT,
            Self::DriversLicense => cipher_type::DRIVERS_LICENSE,
            Self::Passport => cipher_type::PASSPORT,
        }
    }

    #[must_use]
    pub const fn from_cipher_type(raw: u8) -> Option<Self> {
        match raw {
            cipher_type::BANK_ACCOUNT => Some(Self::BankAccount),
            cipher_type::DRIVERS_LICENSE => Some(Self::DriversLicense),
            cipher_type::PASSPORT => Some(Self::Passport),
            _ => None,
        }
    }

    #[must_use]
    pub fn index_of(self, key: &str) -> Option<usize> {
        self.fields().iter().position(|field| field.key == key)
    }

    /// The list row's subtitle, joined with spaces: never a number, since summaries hold no
    /// secrets.
    #[must_use]
    pub const fn subtitle_keys(self) -> &'static [&'static str] {
        match self {
            Self::BankAccount => &["bankName"],
            Self::DriversLicense => &["firstName", "lastName"],
            Self::Passport => &["givenName", "surname"],
        }
    }
}

/// How a stored value reads: a bank account type id becomes its label, anything else is as is.
#[must_use]
pub fn display_value<'a>(field: &RecordField, value: &'a str) -> &'a str {
    if field.key != "accountType" {
        return value;
    }
    ACCOUNT_TYPES
        .iter()
        .find(|(id, _)| *id == value)
        .map_or(value, |(_, label)| label)
}

/// The decrypted values of one record, `values[i]` belonging to `kind.fields()[i]`.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordData {
    kind: RecordKind,
    values: Vec<Zeroizing<String>>,
}

impl RecordData {
    #[must_use]
    pub fn new(kind: RecordKind) -> Self {
        Self::from_values(kind, Vec::new())
    }

    /// Missing values are empty and surplus ones dropped, so every field has exactly one value.
    #[must_use]
    pub fn from_values(kind: RecordKind, mut values: Vec<Zeroizing<String>>) -> Self {
        values.resize_with(kind.fields().len(), Zeroizing::default);
        Self { kind, values }
    }

    #[must_use]
    pub const fn kind(&self) -> RecordKind {
        self.kind
    }

    #[must_use]
    pub fn values(&self) -> &[Zeroizing<String>] {
        &self.values
    }

    #[must_use]
    pub fn into_values(self) -> Vec<Zeroizing<String>> {
        self.values
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        self.values.get(index).map(|value| value.as_str())
    }

    /// Ignores an index past the kind's fields.
    pub fn set(&mut self, index: usize, value: &str) {
        if let Some(slot) = self.values.get_mut(index) {
            *slot = Zeroizing::new(value.to_owned());
        }
    }

    /// Each field with its value, in display order.
    pub fn entries(&self) -> impl Iterator<Item = (&'static RecordField, &str)> {
        self.kind
            .fields()
            .iter()
            .zip(self.values.iter().map(|value| value.as_str()))
    }
}

pub(crate) const fn stored(cipher: &Cipher, kind: RecordKind) -> Option<&Extra> {
    match kind {
        RecordKind::BankAccount => cipher.bank_account.as_ref(),
        RecordKind::DriversLicense => cipher.drivers_license.as_ref(),
        RecordKind::Passport => cipher.passport.as_ref(),
    }
}

/// The EncString under `key`. A value of another JSON type is refused rather than read as empty,
/// which a save would then erase.
pub(crate) fn stored_text<'a>(record: Option<&'a Extra>, key: &str) -> Result<Option<&'a str>> {
    match record.and_then(|record| record.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(Error::unsupported(UNDECRYPTABLE_PASSTHROUGH)),
    }
}

pub(crate) fn decrypt_record(
    cipher: &Cipher,
    kind: RecordKind,
    key: &SymmetricKey,
) -> Result<RecordData> {
    let record = stored(cipher, kind);
    let values = kind
        .fields()
        .iter()
        .map(|field| decrypt_text(stored_text(record, field.key)?, key))
        .collect::<Result<Vec<_>>>()?;
    Ok(RecordData::from_values(kind, values))
}

pub(crate) fn decrypt_subtitle(
    cipher: &Cipher,
    kind: RecordKind,
    key: &SymmetricKey,
) -> Result<Zeroizing<String>> {
    let record = stored(cipher, kind);
    let mut subtitle = Zeroizing::new(String::new());
    for name in kind.subtitle_keys() {
        let part = decrypt_text(stored_text(record, name)?, key)?;
        if part.is_empty() {
            continue;
        }
        if !subtitle.is_empty() {
            subtitle.push(' ');
        }
        subtitle.push_str(&part);
    }
    Ok(subtitle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        encrypt::prepare,
        keys::{KeyRing, parse},
        model::{CopyField, ItemData, ItemDraft, ItemKind},
        reveal,
        testutil::{self, bank_account, ring},
    };

    fn record_of(draft: &ItemDraft) -> &RecordData {
        let ItemData::Record(record) = &draft.data else {
            panic!("not a record");
        };
        record
    }

    fn value<'a>(record: &'a RecordData, key: &str) -> &'a str {
        record
            .get(record.kind().index_of(key).expect("known key"))
            .expect("a value")
    }

    fn item_key(wrapped: Option<&str>, keys: &KeyRing) -> SymmetricKey {
        let bytes = parse(wrapped.expect("an item key"))
            .unwrap()
            .decrypt(&keys.user())
            .unwrap();
        SymmetricKey::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn a_bank_account_decrypts_under_its_wire_names() {
        let keys = ring();
        let (cipher, _) = bank_account("b1", "Savings", &keys);
        let draft = reveal::draft(&cipher, &keys).unwrap();
        let record = record_of(&draft);
        assert_eq!(record.kind(), RecordKind::BankAccount);
        assert_eq!(value(record, "bankName"), "First Bank");
        assert_eq!(value(record, "accountNumber"), "000123456789");
        assert_eq!(value(record, "iban"), "GB33BUKB20201555555555");
        assert_eq!(value(record, "branchNumber"), "");
        assert_eq!(value(record, "swiftCode"), "");
    }

    #[test]
    fn a_record_value_copies_only_from_its_own_kind() {
        let keys = ring();
        let (cipher, _) = bank_account("b1", "Savings", &keys);
        let account = RecordKind::BankAccount.index_of("accountNumber").unwrap();
        let copied = reveal::reveal(
            &cipher,
            &keys,
            CopyField::Record(RecordKind::BankAccount, account),
            0,
        )
        .unwrap();
        assert_eq!(copied.as_str(), "000123456789");
        for wrong in [
            CopyField::Record(RecordKind::Passport, 0),
            CopyField::Record(RecordKind::BankAccount, 99),
            CopyField::Record(RecordKind::BankAccount, 5),
        ] {
            assert!(
                matches!(
                    reveal::reveal(&cipher, &keys, wrong, 0),
                    Err(Error::NoSuchField)
                ),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn the_list_shows_the_bank_name_and_never_the_number() {
        let keys = ring();
        let (cipher, _) = bank_account("b1", "Savings", &keys);
        let data = crate::index::VaultData::build(testutil::sync(vec![cipher], vec![]), &keys);
        let summary = &data.entry("b1").unwrap().summary;
        assert_eq!(summary.kind, ItemKind::Record(RecordKind::BankAccount));
        assert_eq!(&*summary.subtitle, "First Bank");
    }

    #[test]
    fn an_edit_writes_wire_names_drops_cleared_values_and_keeps_unknown_ones() {
        let keys = ring();
        let (base, item) = bank_account("b1", "Savings", &keys);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        let ItemData::Record(record) = &mut draft.data else {
            panic!("not a record");
        };
        record.set(RecordKind::BankAccount.index_of("pin").unwrap(), "");
        record.set(
            RecordKind::BankAccount.index_of("swiftCode").unwrap(),
            "BUKBGB22",
        );
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert_eq!(request.r#type, 6);
        let sent = request.bank_account.expect("bank account data");
        let text = |name: &str| {
            let stored = stored_text(Some(&sent), name).unwrap();
            decrypt_text(stored, &item).unwrap().to_string()
        };
        assert_eq!(text("swiftCode"), "BUKBGB22");
        assert_eq!(text("bankName"), "First Bank");
        assert_eq!(text("futureBank"), "kept");
        assert!(!sent.contains_key("pin"), "a cleared value is left out");
        assert!(request.passport.is_none() && request.login.is_none());
    }

    #[test]
    fn a_new_record_round_trips_and_a_rekey_re_encrypts_unknown_values() {
        let keys = ring();
        let mut passport = RecordData::new(RecordKind::Passport);
        passport.set(0, "Ada");
        passport.set(6, "P1234567");
        let draft = ItemDraft {
            name: "Passport".into(),
            notes: Zeroizing::default(),
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: false,
            fields: Vec::new(),
            data: ItemData::Record(passport.clone()),
            revision_date: None,
            passkey: None,
        };
        let request = prepare(&draft, None, &keys).unwrap().request;
        assert_eq!(request.r#type, 8);
        let item = item_key(request.key.as_deref(), &keys);
        let sent = request.passport.expect("passport data");
        let number = stored_text(Some(&sent), "passportNumber").unwrap();
        assert_eq!(decrypt_text(number, &item).unwrap().as_str(), "P1234567");
        assert_eq!(sent.len(), 2, "empty values are not sent");

        // A legacy item (encrypted with the user key) gets its own key on save.
        let user = keys.user();
        let (mut legacy, _) = bank_account("b2", "Old", &keys);
        legacy.key = None;
        legacy.name = testutil::enc("Old", &user);
        legacy.bank_account = Some(Extra::from_iter([
            (
                "bankName".to_owned(),
                testutil::enc("Old Bank", &user).into(),
            ),
            ("futureBank".to_owned(), testutil::enc("kept", &user).into()),
        ]));
        let draft = reveal::draft(&legacy, &keys).unwrap();
        assert_eq!(value(record_of(&draft), "bankName"), "Old Bank");
        let request = prepare(&draft, Some(&legacy), &keys).unwrap().request;
        let item = item_key(request.key.as_deref(), &keys);
        let sent = request.bank_account.expect("bank account data");
        let future = stored_text(Some(&sent), "futureBank").unwrap();
        assert_eq!(decrypt_text(future, &item).unwrap().as_str(), "kept");
    }

    #[test]
    fn a_value_that_is_not_text_is_refused() {
        let keys = ring();
        let (mut cipher, _) = bank_account("b1", "Savings", &keys);
        if let Some(record) = &mut cipher.bank_account {
            record.insert("bankName".to_owned(), Value::from(7));
        }
        assert!(reveal::draft(&cipher, &keys).is_err());
    }

    #[test]
    fn every_kind_maps_to_its_cipher_type_and_back() {
        for kind in RecordKind::ALL {
            assert_eq!(RecordKind::from_cipher_type(kind.cipher_type()), Some(kind));
        }
        assert_eq!(RecordKind::from_cipher_type(cipher_type::IDENTITY), None);
    }

    #[test]
    fn subtitle_keys_name_non_secret_fields() {
        for kind in RecordKind::ALL {
            for key in kind.subtitle_keys() {
                let index = kind.index_of(key).expect("a field of the kind");
                assert!(!kind.fields()[index].secret, "{kind:?} {key}");
            }
        }
    }

    #[test]
    fn values_always_match_the_fields() {
        let short =
            RecordData::from_values(RecordKind::Passport, vec![Zeroizing::new("Ada".to_owned())]);
        assert_eq!(short.values().len(), PASSPORT.len());
        assert_eq!(short.get(0), Some("Ada"));
        let long = RecordData::from_values(
            RecordKind::BankAccount,
            vec![Zeroizing::default(); BANK_ACCOUNT.len() + 3],
        );
        assert_eq!(long.values().len(), BANK_ACCOUNT.len());
    }

    #[test]
    fn set_ignores_an_index_past_the_fields() {
        let mut record = RecordData::new(RecordKind::DriversLicense);
        record.set(DRIVERS_LICENSE.len(), "x");
        record.set(3, "D123");
        assert_eq!(record.get(3), Some("D123"));
        assert!(
            record
                .entries()
                .all(|(field, value)| value.is_empty() || field.key == "licenseNumber")
        );
    }

    #[test]
    fn a_known_account_type_shows_its_label() {
        let field = BANK_ACCOUNT[2];
        assert_eq!(
            display_value(&field, "certificateOfDeposit"),
            "Certificate of deposit"
        );
        assert_eq!(display_value(&field, "Joint"), "Joint");
        assert_eq!(display_value(&BANK_ACCOUNT[0], "checking"), "checking");
    }
}
