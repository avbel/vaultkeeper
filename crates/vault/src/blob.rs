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

use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{
    Deserialize, Deserializer,
    de::{self, IgnoredAny, MapAccess, Visitor, value::MapAccessDeserializer},
};
use serde_json::Value;
use vk_api::models::{
    Card, Cipher, Extra, Field, Identity, Login, LoginUri, PasswordHistory, SecureNote, SshKey,
};
use vk_crypto::{ContentKey, DataEnvelope, DataEnvelopeNamespace, SymmetricKey};
use zeroize::Zeroizing;

use crate::{
    Error, Result, UnsupportedEncryption,
    keys::{KeyRing, encrypt_opt, encrypt_text, parse},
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
/// zeroizing string.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherBlobV1 {
    name: Text,
    notes: Option<Text>,
    type_data: TypeData,
    #[serde(default)]
    fields: Vec<FieldData>,
    #[serde(default)]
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginData {
    username: Option<Text>,
    password: Option<Text>,
    password_revision_date: Option<String>,
    #[serde(default)]
    uris: Vec<UriData>,
    totp: Option<Text>,
    autofill_on_page_load: Option<bool>,
    #[serde(default)]
    fido2_credentials: Vec<Fido2Data>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UriData {
    uri: Option<Text>,
    r#match: Option<u8>,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CardData {
    cardholder_name: Option<Text>,
    exp_month: Option<Text>,
    exp_year: Option<Text>,
    code: Option<Text>,
    brand: Option<Text>,
    number: Option<Text>,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
struct SecureNoteData {
    #[serde(rename = "secureNoteType")]
    r#type: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyData {
    private_key: Text,
    public_key: Text,
    fingerprint: Text,
}

/// Bank account, passport and driver's license: flat objects of optional text under the same
/// camelCase names the legacy format uses.
#[derive(Deserialize)]
#[serde(transparent)]
struct RecordData(BTreeMap<String, Option<Text>>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FieldData {
    name: Option<Text>,
    value: Option<Text>,
    r#type: u8,
    linked_id: Option<u32>,
}

#[derive(Deserialize)]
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

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::Serialize;
    use serde_json::json;
    use vk_api::models::cipher_type;
    use vk_crypto::EncString;

    use super::*;
    use crate::{
        model::ItemData,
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
        let mut cipher = testutil::note("blob", "ignored", ring);
        cipher.r#type = kind;
        cipher.name = None;
        cipher.secure_note = None;
        cipher.key = Some(
            EncString::wrap_key(&item, &ring.user())
                .unwrap()
                .to_string(),
        );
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
