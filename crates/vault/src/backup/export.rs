//! The plain Bitwarden JSON export (`encrypted: false`), field for field as sdk-internal
//! `bitwarden-exporters/src/json.rs` writes it. Organization items are written like personal ones
//! (`organizationId` and `collectionIds` null), so an import puts them in My vault.

use std::{collections::BTreeMap, fmt::Write as _};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use vk_api::models::{Cipher, Field, Folder, cipher_type};
use vk_crypto::SymmetricKey;
use zeroize::Zeroizing;

use crate::{
    Result,
    keys::{KeyRing, decrypt_text},
    model::RESERVED_FIELDS,
    passthrough::{has_unverified_uri, is_keyed, readable_uri},
    record::{self, RecordKind},
};

type Text = Zeroizing<String>;

const PASSKEYS: &str = "fido2Credentials";
const PASSKEY_CREATED: &str = "creationDate";
const FIELD_TEXT: u8 = 0;
const FIELD_HIDDEN: u8 = 1;
const NOTE_GENERIC: u8 = 0;
/// The archive note: its name starts with this, its notes with `Password of <zip name>,`, and the
/// password is the value of its [`ARCHIVE_PASSWORD_FIELD`].
pub(crate) const ARCHIVE_NOTE_NAME: &str = "Vaultkeeper backup attachments";
pub(crate) const ARCHIVE_PASSWORD_FIELD: &str = "Password";

pub(crate) const ARCHIVE_NOTE_INTRO: &str = "Password of ";

pub(crate) fn archive_note_intro(archive_name: &str) -> String {
    format!("{ARCHIVE_NOTE_INTRO}{archive_name},")
}

/// What the export holds; the encrypted cipher and folder rows of the vault at one moment.
pub(crate) struct Contents {
    pub folders: Vec<Folder>,
    /// Live and archived items; the trash is left out, as in Bitwarden's export.
    pub ciphers: Vec<Cipher>,
}

/// An item the export adds that is not in the vault: the attachments archive's password.
pub(crate) struct ArchiveNote {
    pub archive_name: String,
    pub password: Text,
    pub created: DateTime<Utc>,
}

pub(crate) struct Export {
    pub json: Text,
    pub items: usize,
    /// Items that could not be decrypted or have a type this client does not know, and items
    /// written without a web address that fails its checksum. A scheduled backup prunes older
    /// ones only when this count did not grow, so the first to lose an address keeps them.
    pub skipped: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    encrypted: bool,
    folders: Vec<JsonFolder>,
    items: Vec<JsonItem>,
}

#[derive(Serialize)]
struct JsonFolder {
    id: String,
    name: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct JsonItem {
    id: String,
    folder_id: Option<String>,
    organization_id: Option<String>,
    collection_ids: Option<Vec<String>>,
    name: Text,
    notes: Option<Text>,
    r#type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<JsonLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<BTreeMap<&'static str, Option<Text>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<BTreeMap<&'static str, Option<Text>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<JsonSecureNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<JsonSshKey>,
    favorite: bool,
    reprompt: u8,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<JsonField>,
    password_history: Option<Vec<JsonPasswordHistory>>,
    revision_date: String,
    creation_date: String,
    deleted_date: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonLogin {
    username: Option<Text>,
    password: Option<Text>,
    uris: Vec<JsonUri>,
    totp: Option<Text>,
    fido2_credentials: Vec<BTreeMap<String, Option<Text>>>,
}

#[derive(Serialize)]
struct JsonUri {
    uri: Option<Text>,
    r#match: Option<u8>,
}

#[derive(Serialize)]
struct JsonSecureNote {
    r#type: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonSshKey {
    private_key: Option<Text>,
    public_key: Option<Text>,
    key_fingerprint: Option<Text>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonField {
    name: Option<Text>,
    value: Option<Text>,
    r#type: u8,
    linked_id: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonPasswordHistory {
    password: Text,
    last_used_date: String,
}

/// Decrypts `contents` into the plain export, adding `note` as a secure note when given.
pub(crate) fn build(
    contents: &Contents,
    keys: &KeyRing,
    note: Option<&ArchiveNote>,
) -> Result<Export> {
    let folders = contents
        .folders
        .iter()
        .map(|folder| JsonFolder {
            id: folder.id.clone(),
            // A folder is only a label: one that won't decrypt keeps its items together under
            // its id rather than failing the whole backup.
            name: keys
                .open_personal(|key| decrypt_text(Some(&folder.name), key))
                .unwrap_or_else(|_| Zeroizing::new(format!("Folder {}", folder.id))),
        })
        .collect::<Vec<_>>();
    let mut items = Vec::with_capacity(contents.ciphers.len() + 1);
    let mut skipped = 0;
    for cipher in &contents.ciphers {
        match item(cipher, keys) {
            Ok(Some(item)) => {
                if leaves_out_an_address(cipher, keys) {
                    tracing::warn!(item = %cipher.id, "the backup leaves out an unverified address");
                    skipped += 1;
                }
                items.push(item);
            }
            Ok(None) => skipped += 1,
            Err(error) => {
                tracing::warn!(%error, "an item could not be decrypted for the backup");
                skipped += 1;
            }
        }
    }
    let exported = items.len();
    if let Some(note) = note {
        items.push(archive_note(note));
    }
    let document = Document {
        encrypted: false,
        folders,
        items,
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&document)?);
    Ok(Export {
        json,
        items: exported,
        skipped,
    })
}

fn leaves_out_an_address(cipher: &Cipher, keys: &KeyRing) -> bool {
    let uris = cipher
        .login
        .as_ref()
        .and_then(|login| login.uris.as_deref());
    is_keyed(cipher)
        && keys
            .cipher_key(cipher)
            .is_ok_and(|key| has_unverified_uri(uris, &key).is_ok_and(|found| found))
}

/// Changes whenever an item, a folder or an attachment is added, edited or removed; equal
/// digests mean a new backup would hold the same data.
pub(crate) fn digest(contents: &Contents) -> String {
    let mut ciphers: Vec<&Cipher> = contents.ciphers.iter().collect();
    ciphers.sort_by(|a, b| a.id.cmp(&b.id));
    let mut folders: Vec<&Folder> = contents.folders.iter().collect();
    folders.sort_by(|a, b| a.id.cmp(&b.id));
    let mut hash = Sha256::new();
    for folder in folders {
        hash.update(folder.id.as_bytes());
        hash.update(folder.revision_date.as_bytes());
        hash.update(folder.name.as_bytes());
        hash.update([0]);
    }
    for cipher in ciphers {
        hash.update(cipher.id.as_bytes());
        hash.update(cipher.revision_date.as_bytes());
        // Moving an item to a folder or starring it leaves its revision date alone on the server
        // (Bitwarden's partial update), so these are hashed themselves.
        hash.update(cipher.folder_id.as_deref().unwrap_or_default().as_bytes());
        hash.update(
            cipher
                .organization_id
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        );
        hash.update([u8::from(cipher.favorite), cipher.reprompt]);
        for attachment in cipher.attachments.as_deref().unwrap_or_default() {
            hash.update(attachment.id.as_bytes());
        }
        hash.update([1]);
    }
    hash.finalize()
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// One cipher as the plain export writes it; `None` for a type the export leaves out.
pub(crate) fn item(cipher: &Cipher, keys: &KeyRing) -> Result<Option<JsonItem>> {
    let key = keys.cipher_key(cipher)?;
    let mut item = JsonItem {
        id: cipher.id.clone(),
        folder_id: cipher.folder_id.clone(),
        organization_id: None,
        collection_ids: None,
        name: decrypt_text(cipher.name.as_deref(), &key)?,
        notes: optional(cipher.notes.as_deref(), &key)?,
        r#type: cipher.r#type,
        login: None,
        identity: None,
        card: None,
        secure_note: None,
        ssh_key: None,
        favorite: cipher.favorite,
        reprompt: cipher.reprompt,
        fields: fields(
            cipher.fields.as_deref().unwrap_or_default(),
            &key,
            !cipher.view_password,
            cipher.organization_id.is_some(),
        )?,
        password_history: if cipher.view_password {
            password_history(cipher, &key)?
        } else {
            None
        },
        revision_date: millis(&cipher.revision_date),
        creation_date: millis(
            cipher
                .creation_date
                .as_deref()
                .unwrap_or(&cipher.revision_date),
        ),
        deleted_date: None,
    };
    match cipher.r#type {
        cipher_type::LOGIN => item.login = Some(login(cipher, &key, !cipher.view_password)?),
        cipher_type::SECURE_NOTE => {
            item.secure_note = Some(JsonSecureNote {
                r#type: cipher
                    .secure_note
                    .as_ref()
                    .map_or(NOTE_GENERIC, |note| note.r#type),
            });
        }
        cipher_type::CARD => item.card = Some(card(cipher, &key)?),
        cipher_type::IDENTITY => item.identity = Some(identity(cipher, &key)?),
        cipher_type::SSH_KEY => {
            let ssh = cipher.ssh_key.clone().unwrap_or_default();
            item.ssh_key = Some(JsonSshKey {
                private_key: optional(ssh.private_key.as_deref(), &key)?,
                public_key: optional(ssh.public_key.as_deref(), &key)?,
                key_fingerprint: optional(ssh.key_fingerprint.as_deref(), &key)?,
            });
        }
        other => match RecordKind::from_cipher_type(other) {
            Some(kind) => record_as_note(&mut item, cipher, kind, &key)?,
            None => return Ok(None),
        },
    }
    Ok(Some(item))
}

/// Bitwarden's export has no bank account, driver's license or passport type, and its import
/// rejects them; a secure note with the values as custom fields keeps the data.
fn record_as_note(
    item: &mut JsonItem,
    cipher: &Cipher,
    kind: RecordKind,
    key: &SymmetricKey,
) -> Result<()> {
    let data = record::decrypt_record(cipher, kind, key)?;
    let mut values: Vec<JsonField> = data
        .entries()
        .filter(|(_, value)| !value.is_empty())
        .map(|(field, value)| JsonField {
            name: Some(Zeroizing::new(field.label.to_owned())),
            value: Some(Zeroizing::new(
                record::display_value(field, value).to_owned(),
            )),
            r#type: if field.secret {
                FIELD_HIDDEN
            } else {
                FIELD_TEXT
            },
            linked_id: None,
        })
        .collect();
    values.append(&mut item.fields);
    item.fields = values;
    let origin = format!(
        "Exported by Vaultkeeper from a {} item.",
        record_label(kind)
    );
    let notes = match item.notes.take() {
        Some(notes) if !notes.is_empty() => format!("{}\n\n{origin}", notes.as_str()),
        _ => origin,
    };
    item.notes = Some(Zeroizing::new(notes));
    item.r#type = cipher_type::SECURE_NOTE;
    item.secure_note = Some(JsonSecureNote {
        r#type: NOTE_GENERIC,
    });
    Ok(())
}

const fn record_label(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::BankAccount => "bank account",
        RecordKind::DriversLicense => "driver's license",
        RecordKind::Passport => "passport",
    }
}

fn archive_note(note: &ArchiveNote) -> JsonItem {
    let created = note.created.to_rfc3339_opts(SecondsFormat::Millis, true);
    let when = note.created.format("%Y-%m-%d %H:%M UTC");
    let notes = format!(
        "{} the attachments of the Vaultkeeper backup made {when}. Open the zip with 7-Zip, Keka \
         or The Unarchiver and paste this password.",
        archive_note_intro(&note.archive_name)
    );
    JsonItem {
        id: uuid::Uuid::new_v4().hyphenated().to_string(),
        folder_id: None,
        organization_id: None,
        collection_ids: None,
        name: Zeroizing::new(format!("{ARCHIVE_NOTE_NAME} ({when})")),
        notes: Some(Zeroizing::new(notes)),
        r#type: cipher_type::SECURE_NOTE,
        login: None,
        identity: None,
        card: None,
        secure_note: Some(JsonSecureNote {
            r#type: NOTE_GENERIC,
        }),
        ssh_key: None,
        favorite: false,
        reprompt: 0,
        fields: vec![JsonField {
            name: Some(Zeroizing::new(ARCHIVE_PASSWORD_FIELD.to_owned())),
            value: Some(note.password.clone()),
            r#type: FIELD_HIDDEN,
            linked_id: None,
        }],
        password_history: None,
        revision_date: created.clone(),
        creation_date: created,
        deleted_date: None,
    }
}

fn login(cipher: &Cipher, key: &SymmetricKey, withhold: bool) -> Result<JsonLogin> {
    let login = cipher.login.clone().unwrap_or_default();
    let uris = login
        .uris
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|uri| {
            Ok(JsonUri {
                uri: Some(readable_uri(cipher, uri, key)?).filter(|text| !text.is_empty()),
                r#match: uri.r#match,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let passkeys = match login.extra.get(PASSKEYS) {
        Some(Value::Array(passkeys)) => passkeys
            .iter()
            .filter_map(Value::as_object)
            .map(|fields| passkey(fields, key))
            .collect::<Result<Vec<_>>>()?,
        _ => Vec::new(),
    };
    Ok(JsonLogin {
        username: optional(login.username.as_deref(), key)?,
        // A "hide passwords" member (view_password false) never sees these, so neither does an
        // export; this matches reveal::draft, which blanks the password and hidden fields.
        password: if withhold {
            None
        } else {
            optional(login.password.as_deref(), key)?
        },
        uris,
        totp: optional(login.totp.as_deref(), key)?,
        fido2_credentials: passkeys,
    })
}

/// Every passkey property is an EncString except its creation date.
fn passkey(
    fields: &serde_json::Map<String, Value>,
    key: &SymmetricKey,
) -> Result<BTreeMap<String, Option<Text>>> {
    fields
        .iter()
        .map(|(name, value)| {
            let text = value.as_str();
            let plain = if name == PASSKEY_CREATED {
                text.map(|date| Zeroizing::new(millis(date)))
            } else {
                optional(text, key)?
            };
            Ok((name.clone(), plain))
        })
        .collect()
}

fn card(cipher: &Cipher, key: &SymmetricKey) -> Result<BTreeMap<&'static str, Option<Text>>> {
    let card = cipher.card.clone().unwrap_or_default();
    decrypt_all(
        [
            ("cardholderName", card.cardholder_name),
            ("expMonth", card.exp_month),
            ("expYear", card.exp_year),
            ("code", card.code),
            ("brand", card.brand),
            ("number", card.number),
        ],
        key,
    )
}

fn identity(cipher: &Cipher, key: &SymmetricKey) -> Result<BTreeMap<&'static str, Option<Text>>> {
    let id = cipher.identity.clone().unwrap_or_default();
    decrypt_all(
        [
            ("title", id.title),
            ("firstName", id.first_name),
            ("middleName", id.middle_name),
            ("lastName", id.last_name),
            ("address1", id.address1),
            ("address2", id.address2),
            ("address3", id.address3),
            ("city", id.city),
            ("state", id.state),
            ("postalCode", id.postal_code),
            ("country", id.country),
            ("company", id.company),
            ("email", id.email),
            ("phone", id.phone),
            ("ssn", id.ssn),
            ("username", id.username),
            ("passportNumber", id.passport_number),
            ("licenseNumber", id.license_number),
        ],
        key,
    )
}

fn decrypt_all<const N: usize>(
    fields: [(&'static str, Option<String>); N],
    key: &SymmetricKey,
) -> Result<BTreeMap<&'static str, Option<Text>>> {
    fields
        .into_iter()
        .map(|(name, value)| Ok((name, optional(value.as_deref(), key)?)))
        .collect()
}

fn fields(
    fields: &[Field],
    key: &SymmetricKey,
    withhold_hidden: bool,
    organization: bool,
) -> Result<Vec<JsonField>> {
    fields
        .iter()
        .map(|field| {
            let name = optional(field.name.as_deref(), key)?;
            // An organization item's reserved markers are this user's own local choices (CLI
            // access, SSH skip-approval). Dropping them keeps a trusted restore of this backup
            // from turning them into personal grants on the restored copy.
            if organization
                && name
                    .as_deref()
                    .is_some_and(|n| RESERVED_FIELDS.contains(&n.as_str()))
            {
                return Ok(None);
            }
            // A hidden field's value is withheld for the same reason the password is.
            let value = if withhold_hidden && field.r#type == FIELD_HIDDEN {
                None
            } else {
                optional(field.value.as_deref(), key)?
            };
            Ok(Some(JsonField {
                name,
                value,
                r#type: field.r#type,
                linked_id: field.linked_id,
            }))
        })
        .filter_map(Result::transpose)
        .collect()
}

fn password_history(
    cipher: &Cipher,
    key: &SymmetricKey,
) -> Result<Option<Vec<JsonPasswordHistory>>> {
    cipher
        .password_history
        .as_deref()
        .map(|history| {
            history
                .iter()
                .map(|entry| {
                    Ok(JsonPasswordHistory {
                        password: decrypt_text(Some(&entry.password), key)?,
                        last_used_date: millis(&entry.last_used_date),
                    })
                })
                .collect()
        })
        .transpose()
}

/// A missing or empty field stays null, as in Bitwarden's export.
fn optional(field: Option<&str>, key: &SymmetricKey) -> Result<Option<Text>> {
    match field {
        Some(text) if !text.is_empty() => Ok(Some(decrypt_text(Some(text), key)?)),
        _ => Ok(None),
    }
}

/// The server sends up to seven fractional digits; the clients' export writes milliseconds.
/// Anything that does not parse is kept as it came.
fn millis(date: &str) -> String {
    DateTime::parse_from_rfc3339(date).map_or_else(
        |_| date.to_owned(),
        |parsed| {
            parsed
                .with_timezone(&Utc)
                .to_rfc3339_opts(SecondsFormat::Millis, true)
        },
    )
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::testutil::{self, bank_account, card, enc, folder, login, note, ring};

    fn document(
        contents: &Contents,
        keys: &KeyRing,
        note: Option<&ArchiveNote>,
    ) -> (Value, Export) {
        let export = build(contents, keys, note).expect("export");
        (serde_json::from_str(&export.json).expect("json"), export)
    }

    #[test]
    fn a_login_has_the_shape_of_bitwardens_export() {
        let keys = ring();
        let mut item = login(
            "11111111-1111-1111-1111-111111111111",
            "Bank",
            "ada",
            "s3cret",
            &keys,
        );
        item.folder_id = Some("f1".into());
        item.favorite = true;
        item.reprompt = 1;
        item.revision_date = "2026-11-08T17:00:59.3216543Z".into();
        item.creation_date = Some("2026-01-02T03:04:05Z".into());
        let contents = Contents {
            folders: vec![folder("f1", "Money", &keys)],
            ciphers: vec![item],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!((export.items, export.skipped), (1, 0));
        assert_eq!(
            value,
            json!({
                "encrypted": false,
                "folders": [{"id": "f1", "name": "Money"}],
                "items": [{
                    "id": "11111111-1111-1111-1111-111111111111",
                    "folderId": "f1",
                    "organizationId": null,
                    "collectionIds": null,
                    "name": "Bank",
                    "notes": "login notes",
                    "type": 1,
                    "login": {
                        "username": "ada",
                        "password": "s3cret",
                        "uris": [
                            {"uri": "https://Example.com/login", "match": 3},
                            {"uri": "https://second.example.org", "match": null}
                        ],
                        "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                        "fido2Credentials": []
                    },
                    "favorite": true,
                    "reprompt": 1,
                    "fields": [
                        {"name": "pin", "value": "4321", "type": 1, "linkedId": null},
                        {"name": "flag", "value": "true", "type": 2, "linkedId": null}
                    ],
                    "passwordHistory": [
                        {"password": "older", "lastUsedDate": "2026-01-01T00:00:00.000Z"}
                    ],
                    "revisionDate": "2026-11-08T17:00:59.321Z",
                    "creationDate": "2026-01-02T03:04:05.000Z",
                    "deletedDate": null
                }]
            })
        );
        assert!(
            !export.json.contains("\"key\""),
            "the item key must not be exported"
        );
    }

    #[test]
    fn organization_items_are_written_as_personal_ones() {
        let keys = ring();
        let mut item = note("n1", "Shared", &keys);
        item.organization_id = Some("org".into());
        item.collection_ids = vec!["c1".into()];
        // No org key in this ring: the item can't be decrypted and is counted, not dropped quietly.
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item, note("n2", "Mine", &keys)],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!((export.items, export.skipped), (1, 1));
        let item = &value["items"][0];
        assert_eq!(item["organizationId"], Value::Null);
        assert_eq!(item["collectionIds"], Value::Null);
        assert_eq!(item["secureNote"], json!({"type": 0}));
        assert!(value.get("collections").is_none());
    }

    #[test]
    fn cards_and_passkeys_decrypt_every_field() {
        let keys = ring();
        let (mut item, key) = testutil::keyed("p1", 1, "Passkey site", &keys);
        let mut login = vk_api::models::Login::default();
        login.extra.insert(
            PASSKEYS.into(),
            json!([{
                "credentialId": enc("cred", &key),
                "keyValue": enc("pkcs8", &key),
                "counter": enc("7", &key),
                "discoverable": enc("true", &key),
                "rpId": enc("example.com", &key),
                "userName": null,
                "creationDate": "2026-03-04T05:06:07.1234567Z"
            }]),
        );
        item.login = Some(login);
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item, card("c1", "Visa", &keys)],
        };
        let (value, _) = document(&contents, &keys, None);
        assert_eq!(
            value["items"][0]["login"]["fido2Credentials"][0],
            json!({
                "counter": "7",
                "creationDate": "2026-03-04T05:06:07.123Z",
                "credentialId": "cred",
                "discoverable": "true",
                "keyValue": "pkcs8",
                "rpId": "example.com",
                "userName": null
            })
        );
        assert_eq!(
            value["items"][1]["card"],
            json!({
                "brand": "Visa",
                "cardholderName": "Ada Lovelace",
                "code": "123",
                "expMonth": "12",
                "expYear": "2031",
                "number": "4111111111114242"
            })
        );
    }

    #[test]
    fn a_bank_account_becomes_a_secure_note_with_its_values_as_fields() {
        let keys = ring();
        let (item, _) = bank_account("b1", "Savings", &keys);
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!(export.items, 1);
        let item = &value["items"][0];
        assert_eq!(item["type"], 2);
        assert_eq!(item["secureNote"], json!({"type": 0}));
        assert_eq!(
            item["notes"],
            "Exported by Vaultkeeper from a bank account item."
        );
        let fields = item["fields"].as_array().expect("fields");
        assert_eq!(
            fields[0],
            json!({"name": "Bank name", "value": "First Bank", "type": 0, "linkedId": null})
        );
        assert!(fields.contains(
            &json!({"name": "Account number", "value": "000123456789", "type": 1, "linkedId": null})
        ));
        assert!(
            fields.iter().all(|field| field["name"] != "Branch number"),
            "empty values are left out"
        );
    }

    #[test]
    fn an_undecryptable_folder_keeps_its_items_under_its_id() {
        let keys = ring();
        let mut broken = folder("f9", "Lost", &keys);
        broken.name = enc("Lost", &vk_crypto::SymmetricKey::generate()).expect("enc");
        let contents = Contents {
            folders: vec![broken, folder("f1", "Kept", &keys)],
            ciphers: vec![note("n1", "Note", &keys)],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!(export.items, 1);
        assert_eq!(
            value["folders"],
            json!([{"id": "f9", "name": "Folder f9"}, {"id": "f1", "name": "Kept"}])
        );
    }

    #[test]
    fn unknown_types_are_counted_as_skipped() {
        let keys = ring();
        let (item, _) = testutil::keyed("u1", 42, "Future thing", &keys);
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!((export.items, export.skipped), (0, 1));
        assert_eq!(value["items"], json!([]));
    }

    #[test]
    fn the_archive_password_is_added_as_a_note() {
        let keys = ring();
        let contents = Contents {
            folders: Vec::new(),
            ciphers: Vec::new(),
        };
        let created = DateTime::parse_from_rfc3339("2026-12-10T03:04:05Z")
            .expect("date")
            .with_timezone(&Utc);
        let note = ArchiveNote {
            archive_name: "backup_attachments.zip".into(),
            password: Zeroizing::new("Abc123".into()),
            created,
        };
        let (value, export) = document(&contents, &keys, Some(&note));
        assert_eq!(export.items, 0, "the note is not one of the vault's items");
        let item = &value["items"][0];
        assert_eq!(item["type"], 2);
        assert_eq!(
            item["name"],
            "Vaultkeeper backup attachments (2026-12-10 03:04 UTC)"
        );
        assert!(
            item["notes"]
                .as_str()
                .expect("notes")
                .contains("backup_attachments.zip")
        );
        assert_eq!(item["fields"][0]["value"], "Abc123");
        assert_eq!(item["fields"][0]["type"], 1);
    }

    #[test]
    fn the_digest_follows_revisions_and_attachments_but_not_order() {
        let keys = ring();
        let a = note("a", "A", &keys);
        let b = note("b", "B", &keys);
        let contents = |ciphers: Vec<Cipher>| Contents {
            folders: Vec::new(),
            ciphers,
        };
        let base = digest(&contents(vec![a.clone(), b.clone()]));
        assert_eq!(base, digest(&contents(vec![b.clone(), a.clone()])));
        let mut edited = a.clone();
        edited.revision_date = "2026-12-01T00:00:00Z".into();
        assert_ne!(base, digest(&contents(vec![edited, b.clone()])));
        let mut attached = a.clone();
        attached.attachments = Some(vec![testutil::attachment("x", "f.txt", &keys.user())]);
        assert_ne!(base, digest(&contents(vec![attached, b.clone()])));
        let mut moved = a.clone();
        moved.folder_id = Some("f1".into());
        assert_ne!(
            base,
            digest(&contents(vec![moved, b.clone()])),
            "same revision date"
        );
        let mut starred = a;
        starred.favorite = true;
        assert_ne!(
            base,
            digest(&contents(vec![starred, b])),
            "same revision date"
        );
    }

    #[test]
    fn hidden_passwords_and_unverified_uris_are_left_out() {
        let keys = ring();
        let mut item = login("l1", "Shared", "ada", "s3cret", &keys);
        item.view_password = false;
        item.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri_checksum = None;
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item],
        };
        let (value, export) = document(&contents, &keys, None);
        assert_eq!(
            (export.items, export.skipped),
            (1, 1),
            "the address left out counts, so older backups are kept"
        );
        for secret in ["s3cret", "4321", "\"older\"", "Example.com"] {
            assert!(!export.json.contains(secret), "{secret}");
        }
        assert_eq!(value["items"][0]["login"]["username"], "ada");
        assert_eq!(
            value["items"][0]["login"]["uris"][1]["uri"],
            "https://second.example.org"
        );
    }

    #[test]
    fn organization_items_lose_the_markers_a_restore_would_trust() {
        let org_key = SymmetricKey::generate();
        let keys = ring().with_org("org", crate::keys::copy_key(&org_key).unwrap());
        let mut item = note("n1", "Shared", &keys);
        let item_key = crate::keys::copy_key(&keys.cipher_key(&item).unwrap()).unwrap();
        item.organization_id = Some("org".into());
        item.key = Some(
            vk_crypto::EncString::wrap_key(&item_key, &org_key)
                .unwrap()
                .to_string(),
        );
        item.fields = Some(
            crate::model::RESERVED_FIELDS
                .iter()
                .chain(&["kept"])
                .map(|name| Field {
                    r#type: 2,
                    name: enc(name, &item_key),
                    value: enc("true", &item_key),
                    ..Field::default()
                })
                .collect(),
        );
        let contents = Contents {
            folders: Vec::new(),
            ciphers: vec![item],
        };
        let (value, _) = document(&contents, &keys, None);
        let fields = value["items"][0]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 1, "{fields:?}");
        assert_eq!(fields[0]["name"], "kept");
    }
}
