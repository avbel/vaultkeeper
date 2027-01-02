//! Personal items of V2 accounts are "blob" ciphers: `cipher.data` holds
//! `{"format_version":1,"wrapped_cek":"2.…","envelope":"…"}`, whose DataEnvelope seals the whole
//! item as CBOR under a single-use content key (sdk-internal `cipher/blob`); `name`, `notes`,
//! `fields`, `passwordHistory` and the per-type objects are null.
//!
//! [`project`] opens a blob into a legacy-shaped cipher whose fields are encrypted again here,
//! type 2 under the item key. Every read path (list, search, reveal, autofill, SSH agent, export)
//! then works unchanged, and secrets stay encrypted in memory until they are revealed, as for
//! legacy items. Unknown format or content versions fail with
//! [`UnsupportedEncryption::ItemNewerFormat`]: the item is listed as saved by a newer version.
//!
//! [`seal_request`] is the way back: a personal item's request, built field by field under the
//! item key as for a V1 account, is decrypted again and sealed as a blob under a new content key,
//! as official clients write personal items at security version 2.

use std::{collections::BTreeMap, fmt, str::FromStr};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, IgnoredAny, MapAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::Value;
use vk_api::models::{
    Card, Cipher, CipherRequest, Extra, Field, Identity, Login, LoginUri, PasswordHistory,
    SecureNote, SshKey, cipher_type,
};
use vk_crypto::{ContentKey, DataEnvelope, DataEnvelopeNamespace, SymmetricKey};
use zeroize::Zeroizing;

use crate::{
    Error, Result, UnsupportedEncryption,
    keys::{KeyRing, decrypt_text, encrypt_opt, encrypt_text, parse},
    model::RecordKind,
    passthrough::uri_checksum,
};

/// The cipher property holding the sealed blob.
pub(crate) const DATA: &str = "data";
/// The only sealed-container version upstream writes at the pinned commit.
const FORMAT_VERSION: u64 = 1;
/// The only blob content version upstream writes at the pinned commit.
const CONTENT_VERSION: &str = "1";
/// Vaultwarden's own limit on `data` (`ciphers.rs`), so nothing larger is a legitimate item.
const MAX_DATA_CHARS: usize = 500_000;

type Text = Zeroizing<String>;

/// The sealed container of a blob cipher, when `cipher` is one: `data` is a JSON object with a
/// `format_version` key (the rule of upstream `from_opaque_string` and Vaultwarden). Anything
/// else, including the `data` copy servers keep of legacy items, is not a blob.
fn sealed(cipher: &Cipher) -> Result<Option<Sealed>> {
    let Some(data) = cipher.extra.get(DATA).and_then(Value::as_str) else {
        return Ok(None);
    };
    if data.len() > MAX_DATA_CHARS * 4 || data.chars().count() > MAX_DATA_CHARS {
        return Err(Error::protocol("an item's sealed data is too large"));
    }
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(data) else {
        return Ok(None);
    };
    let Some(version) = object.get("format_version") else {
        return Ok(None);
    };
    if version.as_u64() != Some(FORMAT_VERSION) {
        return Err(UnsupportedEncryption::ItemNewerFormat.into());
    }
    let text = |name: &str| {
        object
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Error::protocol("an item's sealed data is incomplete"))
    };
    Ok(Some(Sealed {
        wrapped_cek: text("wrapped_cek")?,
        envelope: text("envelope")?,
    }))
}

struct Sealed {
    wrapped_cek: String,
    envelope: String,
}

/// True for a blob cipher, whether or not this client can open it.
pub(crate) fn is_blob(cipher: &Cipher) -> bool {
    !matches!(sealed(cipher), Ok(None))
}

/// The legacy-shaped projection of a blob cipher (`None` for a legacy cipher): its fields
/// encrypted under the item key, `data` removed, everything else kept.
pub(crate) fn project(cipher: &Cipher, keys: &KeyRing) -> Result<Option<Cipher>> {
    let Some(sealed) = sealed(cipher)? else {
        return Ok(None);
    };
    let key = keys.cipher_key(cipher)?;
    let cek =
        ContentKey::unwrap(&parse(&sealed.wrapped_cek)?, &key).map_err(|error| match error {
            // An XAES or XChaCha content key: older blobs upstream still reads (R12).
            vk_crypto::Error::UnsupportedKeyAlgorithm(_) => {
                UnsupportedEncryption::ItemNewerFormat.into()
            }
            other => Error::Crypto(other),
        })?;
    let envelope = DataEnvelope::from_str(&sealed.envelope)?;
    let blob = match envelope.unseal::<Versioned>(DataEnvelopeNamespace::VaultItem, &cek)? {
        Versioned::V1(blob) => blob,
        Versioned::Newer => return Err(UnsupportedEncryption::ItemNewerFormat.into()),
    };
    let mut projected = cipher.clone();
    projected.extra.remove(DATA);
    blob.apply(&mut projected, &key)?;
    Ok(Some(projected))
}

/// The adjacently tagged `{"version": "1", "content": CipherBlobV1}`. Read by hand, so an unknown
/// version is told apart from damage and its content is skipped without being decoded.
enum Versioned {
    V1(Box<CipherBlobV1>),
    Newer,
}

impl<'de> Deserialize<'de> for Versioned {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct VersionedVisitor;

        impl<'de> Visitor<'de> for VersionedVisitor {
            type Value = Versioned;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a versioned cipher blob")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Versioned, A::Error> {
                let Some(tag) = map.next_key::<String>()? else {
                    return Err(de::Error::missing_field("version"));
                };
                if tag != "version" {
                    return Err(de::Error::custom("the blob version must come first"));
                }
                let version: String = map.next_value()?;
                match map.next_key::<String>()?.as_deref() {
                    Some("content") => {}
                    _ => return Err(de::Error::missing_field("content")),
                }
                let blob = if version == CONTENT_VERSION {
                    Versioned::V1(Box::new(map.next_value()?))
                } else {
                    map.next_value::<IgnoredAny>()?;
                    Versioned::Newer
                };
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(blob)
            }
        }

        deserializer.deserialize_map(VersionedVisitor)
    }
}

/// Upstream `CipherBlobV1` (`cipher/blob/v1.rs`); every secret is decoded straight into a
/// zeroizing string. Serialized with upstream's field names, order and omissions.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CipherBlobV1 {
    name: Text,
    notes: Option<Text>,
    type_data: TypeData,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fields: Vec<FieldData>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<PasswordHistoryData>,
}

/// Internally tagged by `type`. Read by hand: serde's own internally tagged enums buffer the whole
/// object, secrets included, in copies that are never zeroized. Upstream writes the tag first.
enum TypeData {
    Login(LoginData),
    Card(CardData),
    Identity(Box<IdentityData>),
    SecureNote(SecureNoteData),
    SshKey(SshKeyData),
    BankAccount(RecordData),
    Passport(RecordData),
    DriversLicense(RecordData),
    Newer,
}

impl<'de> Deserialize<'de> for TypeData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct TypeVisitor;

        impl<'de> Visitor<'de> for TypeVisitor {
            type Value = TypeData;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the type data of a cipher blob")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<TypeData, A::Error> {
                match map.next_key::<String>()?.as_deref() {
                    Some("type") => {}
                    _ => return Err(de::Error::custom("the item type must come first")),
                }
                let kind: String = map.next_value()?;
                if !TYPE_NAMES.contains(&kind.as_str()) {
                    // A kind added after this client: skipped unread, shown as a newer format.
                    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    return Ok(TypeData::Newer);
                }
                let rest = MapAccessDeserializer::new(map);
                Ok(match kind.as_str() {
                    "login" => TypeData::Login(LoginData::deserialize(rest)?),
                    "card" => TypeData::Card(CardData::deserialize(rest)?),
                    "identity" => TypeData::Identity(Box::new(IdentityData::deserialize(rest)?)),
                    "secureNote" => TypeData::SecureNote(SecureNoteData::deserialize(rest)?),
                    "sshKey" => TypeData::SshKey(SshKeyData::deserialize(rest)?),
                    "bankAccount" => TypeData::BankAccount(RecordData::deserialize(rest)?),
                    "passport" => TypeData::Passport(RecordData::deserialize(rest)?),
                    "driversLicense" => TypeData::DriversLicense(RecordData::deserialize(rest)?),
                    _ => TypeData::Newer,
                })
            }
        }

        deserializer.deserialize_map(TypeVisitor)
    }
}

impl Serialize for TypeData {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "camelCase")]
        enum Tagged<'a> {
            Login(&'a LoginData),
            Card(&'a CardData),
            Identity(&'a IdentityData),
            SecureNote(&'a SecureNoteData),
            SshKey(&'a SshKeyData),
            BankAccount(&'a RecordData),
            Passport(&'a RecordData),
            DriversLicense(&'a RecordData),
        }

        match self {
            Self::Login(data) => Tagged::Login(data),
            Self::Card(data) => Tagged::Card(data),
            Self::Identity(data) => Tagged::Identity(data),
            Self::SecureNote(data) => Tagged::SecureNote(data),
            Self::SshKey(data) => Tagged::SshKey(data),
            Self::BankAccount(data) => Tagged::BankAccount(data),
            Self::Passport(data) => Tagged::Passport(data),
            Self::DriversLicense(data) => Tagged::DriversLicense(data),
            Self::Newer => {
                return Err(serde::ser::Error::custom(
                    "an item type this client can't write",
                ));
            }
        }
        .serialize(serializer)
    }
}

const TYPE_NAMES: &[&str] = &[
    "login",
    "card",
    "identity",
    "secureNote",
    "sshKey",
    "bankAccount",
    "passport",
    "driversLicense",
];

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginData {
    username: Option<Text>,
    password: Option<Text>,
    password_revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    uris: Vec<UriData>,
    totp: Option<Text>,
    autofill_on_page_load: Option<bool>,
    /// Off for blobs sealed before the setting existed, as upstream reads them.
    #[serde(default)]
    http_authentication_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fido2_credentials: Vec<Fido2Data>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct UriData {
    uri: Option<Text>,
    r#match: Option<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Fido2Data {
    credential_id: Text,
    key_type: Text,
    key_algorithm: Text,
    key_curve: Text,
    key_value: Text,
    rp_id: Text,
    user_handle: Option<Text>,
    user_name: Option<Text>,
    counter: u64,
    rp_name: Option<Text>,
    user_display_name: Option<Text>,
    discoverable: bool,
    creation_date: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CardData {
    cardholder_name: Option<Text>,
    exp_month: Option<Text>,
    exp_year: Option<Text>,
    code: Option<Text>,
    brand: Option<Text>,
    number: Option<Text>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityData {
    title: Option<Text>,
    first_name: Option<Text>,
    middle_name: Option<Text>,
    last_name: Option<Text>,
    address1: Option<Text>,
    address2: Option<Text>,
    address3: Option<Text>,
    city: Option<Text>,
    state: Option<Text>,
    postal_code: Option<Text>,
    country: Option<Text>,
    company: Option<Text>,
    email: Option<Text>,
    phone: Option<Text>,
    ssn: Option<Text>,
    username: Option<Text>,
    passport_number: Option<Text>,
    license_number: Option<Text>,
}

#[derive(Deserialize, Serialize)]
struct SecureNoteData {
    #[serde(rename = "secureNoteType")]
    r#type: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyData {
    private_key: Text,
    public_key: Text,
    fingerprint: Text,
}

/// Bank account, passport and driver's license: flat objects of optional text under the same
/// camelCase names the legacy format uses.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
struct RecordData(BTreeMap<String, Option<Text>>);

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldData {
    name: Option<Text>,
    value: Option<Text>,
    r#type: u8,
    linked_id: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordHistoryData {
    password: Text,
    last_used_date: String,
}

fn opt(text: Option<&Text>, key: &SymmetricKey) -> Result<Option<String>> {
    match text {
        Some(text) => encrypt_opt(text, key),
        None => Ok(None),
    }
}

impl CipherBlobV1 {
    /// Writes the blob's content into `cipher` as legacy EncStrings under `key`.
    fn apply(self, cipher: &mut Cipher, key: &SymmetricKey) -> Result<()> {
        if matches!(self.type_data, TypeData::Newer) {
            return Err(UnsupportedEncryption::ItemNewerFormat.into());
        }
        cipher.name = Some(encrypt_text(&self.name, key)?);
        cipher.notes = opt(self.notes.as_ref(), key)?;
        cipher.login = None;
        cipher.card = None;
        cipher.identity = None;
        cipher.secure_note = None;
        cipher.ssh_key = None;
        cipher.bank_account = None;
        cipher.drivers_license = None;
        cipher.passport = None;
        match self.type_data {
            TypeData::Login(login) => cipher.login = Some(login.project(key)?),
            TypeData::Card(card) => cipher.card = Some(card.project(key)?),
            TypeData::Identity(identity) => cipher.identity = Some(identity.project(key)?),
            TypeData::SecureNote(note) => {
                cipher.secure_note = Some(SecureNote {
                    r#type: note.r#type,
                    extra: Extra::new(),
                });
            }
            TypeData::SshKey(ssh) => {
                cipher.ssh_key = Some(SshKey {
                    private_key: encrypt_opt(&ssh.private_key, key)?,
                    public_key: encrypt_opt(&ssh.public_key, key)?,
                    key_fingerprint: encrypt_opt(&ssh.fingerprint, key)?,
                    extra: Extra::new(),
                });
            }
            TypeData::BankAccount(record) => cipher.bank_account = Some(record.project(key)?),
            TypeData::Passport(record) => cipher.passport = Some(record.project(key)?),
            TypeData::DriversLicense(record) => {
                cipher.drivers_license = Some(record.project(key)?);
            }
            TypeData::Newer => unreachable!("refused above"),
        }
        cipher.fields = if self.fields.is_empty() {
            None
        } else {
            Some(
                self.fields
                    .iter()
                    .map(|field| {
                        Ok(Field {
                            r#type: field.r#type,
                            name: opt(field.name.as_ref(), key)?,
                            value: opt(field.value.as_ref(), key)?,
                            linked_id: field.linked_id,
                            extra: Extra::new(),
                        })
                    })
                    .collect::<Result<_>>()?,
            )
        };
        cipher.password_history = if self.password_history.is_empty() {
            None
        } else {
            Some(
                self.password_history
                    .iter()
                    .map(|entry| {
                        Ok(PasswordHistory {
                            password: encrypt_text(&entry.password, key)?,
                            last_used_date: entry.last_used_date.clone(),
                            extra: Extra::new(),
                        })
                    })
                    .collect::<Result<_>>()?,
            )
        };
        Ok(())
    }
}

impl LoginData {
    fn project(self, key: &SymmetricKey) -> Result<Login> {
        let uris = self
            .uris
            .iter()
            .map(|uri| {
                let checksum = match uri.uri.as_deref() {
                    Some(text) if !text.is_empty() => Some(uri_checksum(text, key)?),
                    _ => None,
                };
                Ok(LoginUri {
                    uri: opt(uri.uri.as_ref(), key)?,
                    r#match: uri.r#match,
                    uri_checksum: checksum,
                    extra: Extra::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut extra = Extra::new();
        extra.insert(
            "autofillOnPageLoad".to_owned(),
            self.autofill_on_page_load.map_or(Value::Null, Value::Bool),
        );
        extra.insert(
            HTTP_AUTHENTICATION.to_owned(),
            Value::Bool(self.http_authentication_enabled),
        );
        if !self.fido2_credentials.is_empty() {
            let passkeys = self
                .fido2_credentials
                .iter()
                .map(|passkey| passkey.project(key))
                .collect::<Result<Vec<_>>>()?;
            extra.insert(crate::encrypt::PASSKEYS.to_owned(), Value::Array(passkeys));
        }
        Ok(Login {
            username: opt(self.username.as_ref(), key)?,
            password: opt(self.password.as_ref(), key)?,
            password_revision_date: self.password_revision_date,
            totp: opt(self.totp.as_ref(), key)?,
            uris: (!uris.is_empty()).then_some(uris),
            extra,
        })
    }
}

impl Fido2Data {
    /// The legacy passkey object: every value an EncString except `creationDate`.
    fn project(&self, key: &SymmetricKey) -> Result<Value> {
        let counter = Zeroizing::new(self.counter.to_string());
        let discoverable = Zeroizing::new(self.discoverable.to_string());
        let required = [
            ("credentialId", &self.credential_id),
            ("keyType", &self.key_type),
            ("keyAlgorithm", &self.key_algorithm),
            ("keyCurve", &self.key_curve),
            ("keyValue", &self.key_value),
            ("rpId", &self.rp_id),
            ("counter", &counter),
            ("discoverable", &discoverable),
        ];
        let optional = [
            ("userHandle", self.user_handle.as_ref()),
            ("userName", self.user_name.as_ref()),
            ("rpName", self.rp_name.as_ref()),
            ("userDisplayName", self.user_display_name.as_ref()),
        ];
        let mut object = Extra::new();
        for (name, text) in required {
            object.insert(name.to_owned(), Value::String(encrypt_text(text, key)?));
        }
        for (name, text) in optional {
            let value = match text {
                Some(text) => Value::String(encrypt_text(text, key)?),
                None => Value::Null,
            };
            object.insert(name.to_owned(), value);
        }
        object.insert(
            "creationDate".to_owned(),
            Value::String(self.creation_date.clone()),
        );
        Ok(Value::Object(object))
    }
}

impl CardData {
    fn project(&self, key: &SymmetricKey) -> Result<Card> {
        Ok(Card {
            cardholder_name: opt(self.cardholder_name.as_ref(), key)?,
            brand: opt(self.brand.as_ref(), key)?,
            number: opt(self.number.as_ref(), key)?,
            exp_month: opt(self.exp_month.as_ref(), key)?,
            exp_year: opt(self.exp_year.as_ref(), key)?,
            code: opt(self.code.as_ref(), key)?,
            extra: Extra::new(),
        })
    }
}

impl IdentityData {
    fn project(&self, key: &SymmetricKey) -> Result<Identity> {
        let enc = |text: &Option<Text>| opt(text.as_ref(), key);
        Ok(Identity {
            title: enc(&self.title)?,
            first_name: enc(&self.first_name)?,
            middle_name: enc(&self.middle_name)?,
            last_name: enc(&self.last_name)?,
            address1: enc(&self.address1)?,
            address2: enc(&self.address2)?,
            address3: enc(&self.address3)?,
            city: enc(&self.city)?,
            state: enc(&self.state)?,
            postal_code: enc(&self.postal_code)?,
            country: enc(&self.country)?,
            company: enc(&self.company)?,
            email: enc(&self.email)?,
            phone: enc(&self.phone)?,
            ssn: enc(&self.ssn)?,
            username: enc(&self.username)?,
            passport_number: enc(&self.passport_number)?,
            license_number: enc(&self.license_number)?,
            extra: Extra::new(),
        })
    }
}

impl RecordData {
    fn project(&self, key: &SymmetricKey) -> Result<Extra> {
        self.0
            .iter()
            .map(|(name, text)| {
                let value = opt(text.as_ref(), key)?.map_or(Value::Null, Value::String);
                Ok((name.clone(), value))
            })
            .collect()
    }
}

/// The login property that carries upstream's `httpAuthenticationEnabled` through a projection.
const HTTP_AUTHENTICATION: &str = "httpAuthenticationEnabled";
/// `autofillOnPageLoad` on a login, as legacy items carry it.
const AUTOFILL_ON_PAGE_LOAD: &str = "autofillOnPageLoad";
/// Upstream's `UriMatchType` values: domain to never.
const MAX_URI_MATCH: u8 = 5;
/// Upstream's `FieldType` values: text, hidden, boolean, linked.
const MAX_FIELD_TYPE: u8 = 3;
/// Upstream's `LinkedIdType`: login, card and identity properties.
const LINKED_IDS: [std::ops::RangeInclusive<u32>; 3] = [100..=101, 300..=305, 400..=418];

/// The sealed container, in upstream's field order (`SealedCipherBlob`).
#[derive(Serialize)]
struct SealedOut {
    format_version: u64,
    wrapped_cek: String,
    envelope: String,
}

/// `{"version": "1", "content": …}`, the versioned enum upstream seals.
#[derive(Serialize)]
struct VersionedOut<'a> {
    version: &'static str,
    content: &'a CipherBlobV1,
}

/// Turns the request of a personal item, its fields encrypted under `key` (the item key), into
/// a blob request: the item sealed in `data` under a new content key wrapped by `key`, and every
/// field that the blob holds set to null, as official clients send them.
///
/// Fails without writing anything when the item holds something upstream can't read back: a date
/// that is not RFC 3339 ([`UnsupportedEncryption::ItemDateInvalid`]), or an out-of-range match
/// rule, field type or linked field.
pub(crate) fn seal_request(request: &mut CipherRequest, key: &SymmetricKey) -> Result<()> {
    seal_request_from(request, key, key)
}

/// [`seal_request`] for a request whose fields are encrypted under `source` while the blob is
/// sealed for the item key `key`: an item without an item key, which gets one as it is sealed.
pub(crate) fn seal_request_from(
    request: &mut CipherRequest,
    source: &SymmetricKey,
    key: &SymmetricKey,
) -> Result<()> {
    let blob = CipherBlobV1::from_request(request, source)?;
    let cek = ContentKey::generate();
    let envelope = DataEnvelope::seal(
        &VersionedOut {
            version: CONTENT_VERSION,
            content: &blob,
        },
        DataEnvelopeNamespace::VaultItem,
        &cek,
    )?;
    drop(blob);
    let sealed = SealedOut {
        format_version: FORMAT_VERSION,
        wrapped_cek: cek.wrap(key)?.to_string(),
        envelope: envelope.to_string(),
    };
    request.data = Some(serde_json::to_string(&sealed)?);
    request.name = None;
    request.notes = None;
    request.login = None;
    request.card = None;
    request.identity = None;
    request.secure_note = None;
    request.ssh_key = None;
    request.bank_account = None;
    request.drivers_license = None;
    request.passport = None;
    request.fields = None;
    request.password_history = None;
    Ok(())
}

/// A request field decrypted; unset or empty is `None`.
fn open(field: Option<&str>, key: &SymmetricKey) -> Result<Option<Text>> {
    let text = decrypt_text(field, key)?;
    Ok((!text.is_empty()).then_some(text))
}

/// A JSON property of a legacy object that holds an EncString, decrypted.
fn open_value(object: &Extra, name: &str, key: &SymmetricKey) -> Result<Option<Text>> {
    open(object.get(name).and_then(Value::as_str), key)
}

/// An RFC 3339 date in the form upstream's `DateTime<Utc>` writes. Anything else is refused,
/// so a blob never holds a date official clients fail to read (plan §8 Q8).
fn date(text: &str) -> Result<String> {
    DateTime::parse_from_rfc3339(text)
        .map(|date| {
            date.with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::AutoSi, true)
        })
        .map_err(|_| UnsupportedEncryption::ItemDateInvalid.into())
}

impl CipherBlobV1 {
    fn from_request(request: &CipherRequest, key: &SymmetricKey) -> Result<Self> {
        let type_data = match request.r#type {
            cipher_type::LOGIN => TypeData::Login(LoginData::from_request(
                request.login.as_ref().ok_or_else(missing)?,
                key,
            )?),
            cipher_type::SECURE_NOTE => {
                // Upstream knows only the generic note, and reads any other number as one.
                TypeData::SecureNote(SecureNoteData { r#type: 0 })
            }
            cipher_type::CARD => {
                let card = request.card.as_ref().ok_or_else(missing)?;
                TypeData::Card(CardData {
                    cardholder_name: open(card.cardholder_name.as_deref(), key)?,
                    exp_month: open(card.exp_month.as_deref(), key)?,
                    exp_year: open(card.exp_year.as_deref(), key)?,
                    code: open(card.code.as_deref(), key)?,
                    brand: open(card.brand.as_deref(), key)?,
                    number: open(card.number.as_deref(), key)?,
                })
            }
            cipher_type::IDENTITY => TypeData::Identity(Box::new(IdentityData::from_request(
                request.identity.as_ref().ok_or_else(missing)?,
                key,
            )?)),
            cipher_type::SSH_KEY => {
                let ssh = request.ssh_key.as_ref().ok_or_else(missing)?;
                let required = |field: Option<&str>| {
                    open(field, key)?.ok_or(Error::unsupported(
                        "An SSH key item needs its private key, public key and fingerprint",
                    ))
                };
                TypeData::SshKey(SshKeyData {
                    private_key: required(ssh.private_key.as_deref())?,
                    public_key: required(ssh.public_key.as_deref())?,
                    fingerprint: required(ssh.key_fingerprint.as_deref())?,
                })
            }
            other => {
                let kind = RecordKind::from_cipher_type(other).ok_or(Error::unsupported(
                    "This item type can't be saved in the new item format",
                ))?;
                let stored = match kind {
                    RecordKind::BankAccount => request.bank_account.as_ref(),
                    RecordKind::DriversLicense => request.drivers_license.as_ref(),
                    RecordKind::Passport => request.passport.as_ref(),
                };
                let empty = Extra::new();
                let stored = stored.unwrap_or(&empty);
                let record = kind
                    .fields()
                    .iter()
                    .map(|field| Ok((field.key.to_owned(), open_value(stored, field.key, key)?)))
                    .collect::<Result<_>>()?;
                let record = RecordData(record);
                match kind {
                    RecordKind::BankAccount => TypeData::BankAccount(record),
                    RecordKind::DriversLicense => TypeData::DriversLicense(record),
                    RecordKind::Passport => TypeData::Passport(record),
                }
            }
        };
        let fields = request
            .fields
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|field| FieldData::from_request(field, key))
            .collect::<Result<_>>()?;
        let password_history = request
            .password_history
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|entry| {
                Ok(PasswordHistoryData {
                    password: decrypt_text(Some(&entry.password), key)?,
                    last_used_date: date(&entry.last_used_date)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            name: decrypt_text(request.name.as_deref(), key)?,
            notes: open(request.notes.as_deref(), key)?,
            type_data,
            fields,
            password_history,
        })
    }
}

/// A request without the object of its own type; [`crate::encrypt`] always writes one.
fn missing() -> Error {
    Error::protocol("an item misses the details of its type")
}

impl LoginData {
    fn from_request(login: &Login, key: &SymmetricKey) -> Result<Self> {
        let uris = login
            .uris
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|uri| {
                if uri.r#match.is_some_and(|rule| rule > MAX_URI_MATCH) {
                    return Err(Error::unsupported(
                        "A website of this item has a match rule the new item format can't hold",
                    ));
                }
                Ok(UriData {
                    uri: open(uri.uri.as_deref(), key)?,
                    r#match: uri.r#match,
                })
            })
            .collect::<Result<_>>()?;
        let fido2_credentials = match login.extra.get(crate::encrypt::PASSKEYS) {
            Some(Value::Array(passkeys)) => passkeys
                .iter()
                .map(|passkey| match passkey {
                    Value::Object(object) => Fido2Data::from_request(object, key),
                    _ => Err(Error::protocol("a passkey is not an object")),
                })
                .collect::<Result<_>>()?,
            _ => Vec::new(),
        };
        Ok(Self {
            username: open(login.username.as_deref(), key)?,
            password: open(login.password.as_deref(), key)?,
            password_revision_date: login
                .password_revision_date
                .as_deref()
                .map(date)
                .transpose()?,
            uris,
            totp: open(login.totp.as_deref(), key)?,
            autofill_on_page_load: login
                .extra
                .get(AUTOFILL_ON_PAGE_LOAD)
                .and_then(Value::as_bool),
            http_authentication_enabled: login
                .extra
                .get(HTTP_AUTHENTICATION)
                .and_then(Value::as_bool)
                .unwrap_or(false),
            fido2_credentials,
        })
    }
}

impl Fido2Data {
    /// From the legacy passkey object: every value an EncString except `creationDate`.
    fn from_request(object: &Extra, key: &SymmetricKey) -> Result<Self> {
        let required = |name: &str| {
            open_value(object, name, key)?.ok_or(Error::protocol(
                "a passkey misses one of its required values",
            ))
        };
        let counter = match open_value(object, "counter", key)? {
            Some(text) => text
                .trim()
                .parse()
                .map_err(|_| Error::protocol("a passkey's counter is not a number"))?,
            None => 0,
        };
        let discoverable = open_value(object, "discoverable", key)?
            .is_some_and(|text| text.trim().eq_ignore_ascii_case("true"));
        let creation_date = object
            .get("creationDate")
            .and_then(Value::as_str)
            .ok_or(UnsupportedEncryption::ItemDateInvalid)?;
        Ok(Self {
            credential_id: required("credentialId")?,
            key_type: required("keyType")?,
            key_algorithm: required("keyAlgorithm")?,
            key_curve: required("keyCurve")?,
            key_value: required("keyValue")?,
            rp_id: required("rpId")?,
            user_handle: open_value(object, "userHandle", key)?,
            user_name: open_value(object, "userName", key)?,
            counter,
            rp_name: open_value(object, "rpName", key)?,
            user_display_name: open_value(object, "userDisplayName", key)?,
            discoverable,
            creation_date: date(creation_date)?,
        })
    }
}

impl IdentityData {
    fn from_request(identity: &Identity, key: &SymmetricKey) -> Result<Self> {
        let dec = |field: &Option<String>| open(field.as_deref(), key);
        Ok(Self {
            title: dec(&identity.title)?,
            first_name: dec(&identity.first_name)?,
            middle_name: dec(&identity.middle_name)?,
            last_name: dec(&identity.last_name)?,
            address1: dec(&identity.address1)?,
            address2: dec(&identity.address2)?,
            address3: dec(&identity.address3)?,
            city: dec(&identity.city)?,
            state: dec(&identity.state)?,
            postal_code: dec(&identity.postal_code)?,
            country: dec(&identity.country)?,
            company: dec(&identity.company)?,
            email: dec(&identity.email)?,
            phone: dec(&identity.phone)?,
            ssn: dec(&identity.ssn)?,
            username: dec(&identity.username)?,
            passport_number: dec(&identity.passport_number)?,
            license_number: dec(&identity.license_number)?,
        })
    }
}

impl FieldData {
    fn from_request(field: &Field, key: &SymmetricKey) -> Result<Self> {
        let linked_known = field
            .linked_id
            .is_none_or(|id| LINKED_IDS.iter().any(|ids| ids.contains(&id)));
        if field.r#type > MAX_FIELD_TYPE || !linked_known {
            return Err(Error::unsupported(
                "A custom field of this item has a type the new item format can't hold",
            ));
        }
        Ok(Self {
            name: open(field.name.as_deref(), key)?,
            value: open(field.value.as_deref(), key)?,
            r#type: field.r#type,
            linked_id: field.linked_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::Serialize;
    use serde_json::json;
    use vk_api::models::cipher_type;
    use vk_crypto::EncString;

    use super::*;
    use crate::{
        model::{CustomField, ItemData},
        reveal,
        testutil::{
            self,
            vectors::{load, text, v2_ring, v2_user},
        },
    };

    /// `(vector name, cipher type, name, notes)`, from upstream `cipher/blob/v1.rs`.
    const UPSTREAM: [(&str, u8, &str, &str); 8] = [
        (
            "SECURE_NOTE",
            cipher_type::SECURE_NOTE,
            "Test Secure Note",
            "Some notes",
        ),
        ("LOGIN", cipher_type::LOGIN, "Test Login", "Login notes"),
        ("CARD", cipher_type::CARD, "Test Card", "Card notes"),
        (
            "IDENTITY",
            cipher_type::IDENTITY,
            "Test Identity",
            "Identity notes",
        ),
        (
            "SSH_KEY",
            cipher_type::SSH_KEY,
            "Test SSH Key",
            "SSH key notes",
        ),
        ("BANK_ACCOUNT", 6, "Test Bank Account", "Bank account notes"),
        ("PASSPORT", 8, "Test Passport", "Passport notes"),
        (
            "DRIVERS_LICENSE",
            7,
            "Test Driver's License",
            "Driver's license notes",
        ),
    ];

    /// A blob cipher of `kind` whose CEK is `cek`, wrapped under a new item key of `ring`.
    fn sealed_cipher(kind: u8, cek: &ContentKey, envelope: &str, ring: &KeyRing) -> Cipher {
        let item = SymmetricKey::generate();
        let data = json!({
            "format_version": 1,
            "wrapped_cek": cek.wrap(&item).unwrap().to_string(),
            "envelope": envelope,
        });
        let mut cipher = Cipher {
            id: "blob".into(),
            r#type: kind,
            edit: true,
            view_password: true,
            revision_date: "2026-11-08T18:00:00.000Z".into(),
            key: Some(
                EncString::wrap_key(&item, &ring.user())
                    .unwrap()
                    .to_string(),
            ),
            ..Cipher::default()
        };
        cipher
            .extra
            .insert(DATA.to_owned(), Value::String(data.to_string()));
        cipher
    }

    #[test]
    fn upstream_blobs_project_to_readable_items() {
        let ring = testutil::ring();
        let vectors = load("cipher-blob/v1-envelopes.json");
        for vector in vectors["vectors"].as_array().unwrap() {
            let label = text(vector, "/name");
            let (_, kind, name, notes) = UPSTREAM.iter().find(|(n, ..)| *n == label).unwrap();
            let cek =
                ContentKey::from_bytes(&STANDARD.decode(text(vector, "/cek")).unwrap()).unwrap();
            let cipher = sealed_cipher(*kind, &cek, text(vector, "/envelope"), &ring);
            assert!(is_blob(&cipher));
            let projected = project(&cipher, &ring).unwrap().unwrap();
            assert!(!projected.extra.contains_key(DATA), "{label}");
            assert!(!is_blob(&projected));
            let draft = reveal::draft(&projected, &ring).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(draft.name, *name);
            assert_eq!(draft.notes.as_str(), *notes);
            if label == "LOGIN" {
                let ItemData::Login {
                    username, password, ..
                } = &draft.data
                else {
                    panic!("a login");
                };
                assert_eq!(username, "testuser@example.com");
                assert_eq!(password.as_str(), "p@ssw0rd123");
            }
        }
    }

    /// Upstream's vector items, opened, edited through `encrypt::prepare` and sealed again:
    /// every type with every field upstream sets reads back the same.
    #[test]
    fn sealed_requests_round_trip_for_every_type() {
        let user = v2_user();
        let ring = v2_ring(&user);
        let vectors = load("cipher-blob/v1-envelopes.json");
        for vector in vectors["vectors"].as_array().unwrap() {
            let label = text(vector, "/name");
            let (_, kind, ..) = UPSTREAM.iter().find(|(n, ..)| *n == label).unwrap();
            let cek =
                ContentKey::from_bytes(&STANDARD.decode(text(vector, "/cek")).unwrap()).unwrap();
            let cipher = sealed_cipher(*kind, &cek, text(vector, "/envelope"), &ring);
            let projected = project(&cipher, &ring).unwrap().unwrap();
            let draft = reveal::draft(&projected, &ring).unwrap();
            let request = crate::encrypt::prepare(&draft, Some(&projected), &ring)
                .unwrap()
                .request;
            assert!(request.name.is_none() && request.notes.is_none(), "{label}");
            assert!(
                request.login.is_none() && request.fields.is_none(),
                "{label}"
            );
            assert_eq!(request.key, cipher.key, "{label}: the item key is kept");

            let mut stored = cipher.clone();
            stored.extra.insert(
                DATA.to_owned(),
                Value::String(request.data.clone().unwrap()),
            );
            assert!(is_blob(&stored));
            let reread = project(&stored, &ring).unwrap().unwrap();
            let again = reveal::draft(&reread, &ring).unwrap();
            assert!(again == draft, "{label}");
            let passkeys = |cipher: &Cipher| {
                cipher
                    .login
                    .as_ref()
                    .and_then(|login| login.extra.get(crate::encrypt::PASSKEYS))
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            };
            assert_eq!(passkeys(&reread), passkeys(&projected), "{label}");
            assert_eq!(
                reread.password_history.as_ref().map(Vec::len),
                projected.password_history.as_ref().map(Vec::len),
                "{label}"
            );
        }
    }

    #[test]
    fn a_sealed_login_loses_a_removed_passkey_and_keeps_a_new_link() {
        let user = v2_user();
        let ring = v2_ring(&user);
        let vectors = load("cipher-blob/v1-envelopes.json");
        let mut edited = 0;
        for vector in vectors["vectors"].as_array().unwrap() {
            let label = text(vector, "/name");
            let (_, kind, ..) = UPSTREAM.iter().find(|(n, ..)| *n == label).unwrap();
            let cek =
                ContentKey::from_bytes(&STANDARD.decode(text(vector, "/cek")).unwrap()).unwrap();
            let cipher = sealed_cipher(*kind, &cek, text(vector, "/envelope"), &ring);
            let projected = project(&cipher, &ring).unwrap().unwrap();
            let mut draft = reveal::draft(&projected, &ring).unwrap();
            let Some(passkey) = &mut draft.passkey else {
                continue;
            };
            passkey.remove = true;
            draft.fields.push(CustomField {
                name: "user".to_owned(),
                value: Zeroizing::default(),
                hidden: false,
                field_type: 3,
                source_index: None,
                withheld: false,
                linked_id: Some(100),
            });
            let request = crate::encrypt::prepare(&draft, Some(&projected), &ring)
                .unwrap()
                .request;
            let mut stored = cipher.clone();
            stored
                .extra
                .insert(DATA.to_owned(), Value::String(request.data.unwrap()));
            let reread = project(&stored, &ring).unwrap().unwrap();
            let again = reveal::draft(&reread, &ring).unwrap();
            assert!(again.passkey.is_none(), "{label}");
            assert_eq!(again.fields.last().unwrap().linked_id, Some(100), "{label}");
            edited += 1;
        }
        assert!(edited > 0, "no vector holds a passkey");
    }

    /// A clone of a sealed item is sealed anew: same contents, its own item key, no passkeys.
    #[test]
    fn a_clone_of_a_sealed_item_is_sealed_under_its_own_key() {
        let user = v2_user();
        let ring = v2_ring(&user);
        let vectors = load("cipher-blob/v1-envelopes.json");
        for vector in vectors["vectors"].as_array().unwrap() {
            let label = text(vector, "/name");
            let (_, kind, ..) = UPSTREAM.iter().find(|(n, ..)| *n == label).unwrap();
            let cek =
                ContentKey::from_bytes(&STANDARD.decode(text(vector, "/cek")).unwrap()).unwrap();
            let cipher = sealed_cipher(*kind, &cek, text(vector, "/envelope"), &ring);
            let projected = project(&cipher, &ring).unwrap().unwrap();
            let mut draft = reveal::draft(&projected, &ring).unwrap();
            let request = crate::encrypt::prepare_clone(&draft, &projected, &ring)
                .unwrap()
                .request;
            assert!(
                request.name.is_none() && request.login.is_none(),
                "{label}: only the sealed form is sent"
            );
            assert_ne!(request.key, cipher.key, "{label}");

            let mut stored = Cipher {
                key: request.key.clone(),
                ..cipher.clone()
            };
            stored
                .extra
                .insert(DATA.to_owned(), Value::String(request.data.unwrap()));
            let reread = project(&stored, &ring).unwrap().unwrap();
            draft.passkey = None;
            assert!(reveal::draft(&reread, &ring).unwrap() == draft, "{label}");
        }
    }

    /// What a sealed request holds, read as plain CBOR: upstream's container, version tag and
    /// field names, with dates in the form `DateTime<Utc>` writes.
    #[test]
    fn a_sealed_login_has_upstreams_shape() {
        let ring = v2_ring(&v2_user());
        let item = SymmetricKey::generate();
        let enc = |text: &str| Some(encrypt_text(text, &item).unwrap());
        let mut login = Login {
            username: enc("me"),
            password: enc("pw"),
            password_revision_date: Some("2026-01-02T03:04:05.000Z".to_owned()),
            uris: Some(vec![LoginUri {
                uri: enc("https://a.example"),
                r#match: Some(3),
                ..LoginUri::default()
            }]),
            ..Login::default()
        };
        login
            .extra
            .insert(AUTOFILL_ON_PAGE_LOAD.to_owned(), Value::Bool(true));
        let mut request = CipherRequest {
            r#type: cipher_type::LOGIN,
            name: enc("Site"),
            login: Some(login),
            password_history: Some(vec![PasswordHistory {
                password: encrypt_text("old", &item).unwrap(),
                last_used_date: "2026-01-01T00:00:00+01:00".to_owned(),
                extra: Extra::new(),
            }]),
            ..CipherRequest::default()
        };
        seal_request(&mut request, &item).unwrap();
        let data: Value = serde_json::from_str(request.data.as_deref().unwrap()).unwrap();
        assert_eq!(data["format_version"], 1);
        assert!(data["wrapped_cek"].as_str().unwrap().starts_with("2."));
        let cek = ContentKey::unwrap(
            &parse(data["wrapped_cek"].as_str().unwrap()).unwrap(),
            &item,
        )
        .unwrap();
        let envelope = DataEnvelope::from_str(data["envelope"].as_str().unwrap()).unwrap();
        let plain: Value = envelope
            .unseal(DataEnvelopeNamespace::VaultItem, &cek)
            .unwrap();
        assert_eq!(plain["version"], "1");
        let content = &plain["content"];
        assert_eq!(content["name"], "Site");
        assert_eq!(content["notes"], Value::Null);
        assert!(content.get("fields").is_none(), "empty lists are left out");
        let login = &content["typeData"];
        assert_eq!(login["type"], "login");
        assert_eq!(login["password"], "pw");
        assert_eq!(login["passwordRevisionDate"], "2026-01-02T03:04:05Z");
        assert_eq!(login["uris"][0]["match"], 3);
        assert_eq!(login["autofillOnPageLoad"], true);
        assert_eq!(login["httpAuthenticationEnabled"], false);
        assert_eq!(
            content["passwordHistory"][0]["lastUsedDate"],
            "2025-12-31T23:00:00Z"
        );
        // Organization items and the legacy format are never sealed.
        let mut org = CipherRequest {
            organization_id: Some("org".to_owned()),
            data: Some("stale".to_owned()),
            ..CipherRequest::default()
        };
        crate::encrypt::finish(&mut org, &item, &ring).unwrap();
        assert!(org.data.is_none());
    }

    #[test]
    fn what_upstream_cant_read_back_is_refused() {
        let item = SymmetricKey::generate();
        let note = |history: Vec<PasswordHistory>, fields: Vec<Field>| CipherRequest {
            r#type: cipher_type::SECURE_NOTE,
            name: Some(encrypt_text("n", &item).unwrap()),
            secure_note: Some(SecureNote::default()),
            password_history: Some(history),
            fields: Some(fields),
            ..CipherRequest::default()
        };
        let dated = |date: &str| PasswordHistory {
            password: encrypt_text("old", &item).unwrap(),
            last_used_date: date.to_owned(),
            extra: Extra::new(),
        };
        for bad in ["yesterday", "2026-13-01T00:00:00Z", "2026-01-01", ""] {
            let error = seal_request(&mut note(vec![dated(bad)], Vec::new()), &item).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::UnsupportedEncryption(UnsupportedEncryption::ItemDateInvalid)
                ),
                "{bad}: {error:?}"
            );
        }
        let field = |r#type: u8, linked_id: Option<u32>| Field {
            r#type,
            name: Some(encrypt_text("f", &item).unwrap()),
            value: None,
            linked_id,
            extra: Extra::new(),
        };
        assert!(seal_request(&mut note(Vec::new(), vec![field(4, None)]), &item).is_err());
        assert!(seal_request(&mut note(Vec::new(), vec![field(3, Some(999))]), &item).is_err());
        let mut fine = note(Vec::new(), vec![field(3, Some(101))]);
        seal_request(&mut fine, &item).unwrap();
        assert!(fine.data.is_some() && fine.name.is_none());
    }

    #[test]
    fn the_vector_accounts_blob_ciphers_project() {
        let user = v2_user();
        let ring = v2_ring(&user);
        for entry in user["vault"]["ciphers"].as_array().unwrap() {
            let cipher: Cipher = serde_json::from_value(entry["encrypted"].clone()).unwrap();
            let decrypted = &entry["decrypted"];
            let projected = project(&cipher, &ring).unwrap().unwrap();
            let draft = reveal::draft(&projected, &ring).unwrap();
            assert_eq!(draft.name, text(decrypted, "/name"));
            assert_eq!(
                draft.notes.as_str(),
                decrypted["notes"].as_str().unwrap_or_default()
            );
            let ItemData::Login {
                username, password, ..
            } = &draft.data
            else {
                panic!("a login");
            };
            assert_eq!(username, text(decrypted, "/login/username"));
            assert_eq!(password.as_str(), text(decrypted, "/login/password"));
            // The unprojected blob drafts through its projection, never as an empty legacy item.
            assert_eq!(reveal::draft(&cipher, &ring).unwrap().name, draft.name);
        }
    }

    #[derive(Serialize)]
    struct Tagged<'a> {
        version: &'a str,
        content: Value,
    }

    fn newer(error: &Error) -> bool {
        matches!(
            error,
            Error::UnsupportedEncryption(UnsupportedEncryption::ItemNewerFormat)
        )
    }

    #[test]
    fn newer_formats_are_told_apart_from_damage() {
        let ring = testutil::ring();
        let cek = ContentKey::generate();
        let future = Tagged {
            version: "2",
            content: json!({"anything": [1, 2, 3]}),
        };
        let envelope = DataEnvelope::seal(&future, DataEnvelopeNamespace::VaultItem, &cek)
            .unwrap()
            .to_string();
        let cipher = sealed_cipher(cipher_type::LOGIN, &cek, &envelope, &ring);
        assert!(newer(&project(&cipher, &ring).unwrap_err()));
        assert!(reveal::draft(&cipher, &ring).is_err_and(|error| newer(&error)));

        let mut container = cipher.clone();
        container.extra.insert(
            DATA.to_owned(),
            Value::String(json!({"format_version": 2}).to_string()),
        );
        assert!(newer(&project(&container, &ring).unwrap_err()));

        let seal = |content: Value| {
            let blob = Tagged {
                version: "1",
                content,
            };
            let envelope = DataEnvelope::seal(&blob, DataEnvelopeNamespace::VaultItem, &cek)
                .unwrap()
                .to_string();
            sealed_cipher(cipher_type::LOGIN, &cek, &envelope, &ring)
        };
        let unknown_type = seal(json!({"name": "x", "typeData": {"type": "hologram", "x": 1}}));
        assert!(newer(&project(&unknown_type, &ring).unwrap_err()));
        let nameless = seal(json!({"typeData": {"type": "secureNote", "secureNoteType": 0}}));
        let error = project(&nameless, &ring).unwrap_err();
        assert!(!newer(&error), "{error:?}");
    }

    #[test]
    fn only_objects_with_a_format_version_are_blobs() {
        let ring = testutil::ring();
        let mut legacy = testutil::note("n", "Note", &ring);
        for data in ["", "{}", "[1]", "\"text\"", "{\"name\":\"x\"}", "not json"] {
            legacy
                .extra
                .insert(DATA.to_owned(), Value::String(data.to_owned()));
            assert!(!is_blob(&legacy), "{data}");
            assert!(project(&legacy, &ring).unwrap().is_none());
        }
        legacy.extra.insert(
            DATA.to_owned(),
            Value::String("x".repeat(MAX_DATA_CHARS + 1)),
        );
        assert!(project(&legacy, &ring).is_err());
    }
}
