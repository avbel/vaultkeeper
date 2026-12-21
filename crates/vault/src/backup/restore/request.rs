//! A plain item of the file → the encrypted `POST /ciphers` body, under a new item key of its own,
//! as Bitwarden's importer builds it. Organization and collection ids are dropped: everything
//! lands in My vault.

use serde_json::Value;
use vk_api::models::{
    Card, CipherRequest, Field, Identity, Login, LoginUri, PasswordHistory, SecureNote, SshKey,
    cipher_type,
};
use vk_crypto::SymmetricKey;

use super::document::{DocItem, DocLogin, TextMap, filled};
use crate::{
    Result,
    encrypt::{PASSKEYS, finish, new_item_key},
    keys::{KeyRing, encrypt_text},
    model::RESERVED_FIELDS,
    passthrough::uri_checksum,
    util::now_rfc3339,
};

/// Bitwarden's importer names an item without a name this way.
const UNNAMED: &str = "--";
/// The card and identity properties a restore writes; the duplicate check hashes the same ones.
pub(crate) const CARD_KEYS: [&str; 6] = [
    "cardholderName",
    "brand",
    "number",
    "expMonth",
    "expYear",
    "code",
];
pub(crate) const IDENTITY_KEYS: [&str; 18] = [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
];

/// The name the restored item gets.
pub(crate) fn stored_name(item: &DocItem) -> &str {
    filled(item.name.as_ref()).unwrap_or(UNNAMED)
}

/// The URIs the restored login gets: trimmed, blank ones dropped.
pub(crate) fn stored_uris(login: Option<&DocLogin>) -> impl Iterator<Item = (&str, Option<u8>)> {
    login
        .and_then(|login| login.uris.as_deref())
        .unwrap_or_default()
        .iter()
        .filter_map(|uri| filled(uri.uri.as_ref()).map(|text| (text.trim(), uri.match_rule)))
        .filter(|(text, _)| !text.is_empty())
}

/// A card or identity value the restore writes.
pub(crate) fn map_value<'a>(map: Option<&'a TextMap>, name: &str) -> Option<&'a str> {
    map.and_then(|map| map.get(name))
        .and_then(|value| filled(value.as_ref()))
}
const PASSKEY_CREATED: &str = "creationDate";

/// `keep_markers`: keep Vaultkeeper's own custom fields (CLI access, SSH without approval); a file
/// of unknown origin must not switch those on.
pub(crate) fn cipher_request(
    item: &DocItem,
    folder_id: Option<String>,
    keys: &KeyRing,
    keep_markers: bool,
) -> Result<CipherRequest> {
    let (key, wrapped) = new_item_key(keys)?;
    let mut request = CipherRequest {
        r#type: item.kind,
        folder_id,
        name: Some(encrypt_text(stored_name(item), &key)?),
        notes: optional(filled(item.notes.as_ref()), &key)?,
        favorite: item.favorite,
        reprompt: u8::from(item.reprompt != 0),
        key: Some(wrapped),
        fields: fields(item, &key, keep_markers)?,
        password_history: password_history(item, &key)?,
        ..CipherRequest::default()
    };
    match item.kind {
        cipher_type::LOGIN => {
            request.login = Some(login(item.login.as_ref(), &key)?);
        }
        cipher_type::SECURE_NOTE => {
            request.secure_note = Some(SecureNote {
                r#type: item.secure_note.as_ref().map_or(0, |note| note.kind),
                ..SecureNote::default()
            });
        }
        cipher_type::CARD => request.card = Some(card(item.card.as_ref(), &key)?),
        cipher_type::IDENTITY => {
            request.identity = Some(identity(item.identity.as_ref(), &key)?);
        }
        cipher_type::SSH_KEY => {
            let ssh = item.ssh_key.as_ref();
            request.ssh_key = Some(SshKey {
                private_key: optional(ssh.and_then(|s| filled(s.private_key.as_ref())), &key)?,
                public_key: optional(ssh.and_then(|s| filled(s.public_key.as_ref())), &key)?,
                key_fingerprint: optional(
                    ssh.and_then(|s| filled(s.key_fingerprint.as_ref())),
                    &key,
                )?,
                ..SshKey::default()
            });
        }
        _ => {}
    }
    finish(&mut request, &key, keys)?;
    Ok(request)
}

fn optional(value: Option<&str>, key: &SymmetricKey) -> Result<Option<String>> {
    match value {
        Some(text) if !text.is_empty() => Ok(Some(encrypt_text(text, key)?)),
        _ => Ok(None),
    }
}

fn login(login: Option<&DocLogin>, key: &SymmetricKey) -> Result<Login> {
    let Some(login) = login else {
        return Ok(Login::default());
    };
    let uris = stored_uris(Some(login))
        .map(|(text, match_rule)| {
            Ok(LoginUri {
                uri: Some(encrypt_text(text, key)?),
                r#match: match_rule,
                uri_checksum: Some(uri_checksum(text, key)?),
                ..LoginUri::default()
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut request = Login {
        username: optional(filled(login.username.as_ref()), key)?,
        password: optional(filled(login.password.as_ref()), key)?,
        totp: optional(filled(login.totp.as_ref()), key)?,
        uris: Some(uris),
        ..Login::default()
    };
    let passkeys = login
        .fido2_credentials
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|passkey| passkey_request(passkey, key))
        .collect::<Result<Vec<_>>>()?;
    if !passkeys.is_empty() {
        request
            .extra
            .insert(PASSKEYS.to_owned(), Value::Array(passkeys));
    }
    Ok(request)
}

/// Every passkey property is an EncString except its creation date (inverse of the export).
fn passkey_request(passkey: &TextMap, key: &SymmetricKey) -> Result<Value> {
    let mut out = serde_json::Map::new();
    for (name, value) in passkey {
        let value = filled(value.as_ref());
        let encoded = if name == PASSKEY_CREATED {
            value.map(|date| Value::String(date.to_owned()))
        } else {
            optional(value, key)?.map(Value::String)
        };
        out.insert(name.clone(), encoded.unwrap_or(Value::Null));
    }
    Ok(Value::Object(out))
}

fn take(map: Option<&TextMap>, name: &str, key: &SymmetricKey) -> Result<Option<String>> {
    optional(map_value(map, name), key)
}

fn card(map: Option<&TextMap>, key: &SymmetricKey) -> Result<Card> {
    Ok(Card {
        cardholder_name: take(map, "cardholderName", key)?,
        brand: take(map, "brand", key)?,
        number: take(map, "number", key)?,
        exp_month: take(map, "expMonth", key)?,
        exp_year: take(map, "expYear", key)?,
        code: take(map, "code", key)?,
        ..Card::default()
    })
}

fn identity(map: Option<&TextMap>, key: &SymmetricKey) -> Result<Identity> {
    Ok(Identity {
        title: take(map, "title", key)?,
        first_name: take(map, "firstName", key)?,
        middle_name: take(map, "middleName", key)?,
        last_name: take(map, "lastName", key)?,
        address1: take(map, "address1", key)?,
        address2: take(map, "address2", key)?,
        address3: take(map, "address3", key)?,
        city: take(map, "city", key)?,
        state: take(map, "state", key)?,
        postal_code: take(map, "postalCode", key)?,
        country: take(map, "country", key)?,
        company: take(map, "company", key)?,
        email: take(map, "email", key)?,
        phone: take(map, "phone", key)?,
        ssn: take(map, "ssn", key)?,
        username: take(map, "username", key)?,
        passport_number: take(map, "passportNumber", key)?,
        license_number: take(map, "licenseNumber", key)?,
        ..Identity::default()
    })
}

fn fields(item: &DocItem, key: &SymmetricKey, keep_markers: bool) -> Result<Option<Vec<Field>>> {
    let Some(fields) = item.fields.as_deref() else {
        return Ok(None);
    };
    let fields = fields
        .iter()
        .filter(|field| {
            keep_markers
                || !filled(field.name.as_ref()).is_some_and(|name| RESERVED_FIELDS.contains(&name))
        })
        .map(|field| {
            Ok(Field {
                r#type: field.kind,
                name: optional(filled(field.name.as_ref()), key)?,
                value: optional(filled(field.value.as_ref()), key)?,
                linked_id: field.linked_id,
                ..Field::default()
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((!fields.is_empty()).then_some(fields))
}

fn password_history(item: &DocItem, key: &SymmetricKey) -> Result<Option<Vec<PasswordHistory>>> {
    let Some(history) = item.password_history.as_deref() else {
        return Ok(None);
    };
    let history = history
        .iter()
        .filter(|entry| !entry.password.is_empty())
        .map(|entry| {
            Ok(PasswordHistory {
                password: encrypt_text(&entry.password, key)?,
                last_used_date: entry.last_used_date.clone().unwrap_or_else(now_rfc3339),
                ..PasswordHistory::default()
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((!history.is_empty()).then_some(history))
}
