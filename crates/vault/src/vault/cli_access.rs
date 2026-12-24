use std::sync::Arc;

use vk_api::models::{Cipher, LoginUri, cipher_type};
use vk_gen::totp::Totp;
use zeroize::Zeroizing;

use super::{Unlocked, Vault, markers::marker_on};
use crate::{
    Error, Result,
    keys::{CipherKey, KeyRing, decrypt_text},
    model::{
        BOOLEAN_FIELD, CLI_ACCESS_FIELD, CLI_ARGUMENT_MAX, CliFieldRef, CliLoginField, CliLoginKey,
        CliValue,
    },
    passthrough::readable_uri,
};

const CUSTOM_PREFIX: &str = "custom:";

impl Vault {
    /// Only explicitly shared logins in the current unlocked account.
    pub fn cli_login_keys(&self) -> Result<Vec<CliLoginKey>> {
        self.inner.read_unlocked(|_, unlocked| {
            Ok(unlocked
                .data
                .login_entries()
                .filter(|entry| allowed_key(&entry.cipher, &unlocked.keys).is_some())
                .map(|entry| CliLoginKey {
                    key: Arc::clone(&entry.summary.id.0),
                    title: Arc::clone(&entry.summary.name),
                })
                .collect())
        })
    }

    /// The fields that have a value at `unix_time`; `otp` only when the TOTP seed is valid.
    pub fn cli_login_fields(&self, id: &str, unix_time: u64) -> Result<Vec<CliLoginField>> {
        self.inner.read_unlocked(|_, unlocked| {
            let entry = unlocked.data.entry(id).ok_or(Error::NotFound)?;
            let key = allowed_key(&entry.cipher, &unlocked.keys).ok_or(Error::NotFound)?;
            Ok(login_fields(&entry.cipher, &key)
                .into_iter()
                .filter(|(_, source)| {
                    source
                        .value(&key, unix_time)
                        .is_ok_and(|value| !value.is_empty())
                })
                .map(|(field, _)| field)
                .collect())
        })
    }

    /// Returns `None` when the selected field requires explicit private access.
    pub fn cli_login_value(
        &self,
        id: &str,
        field: &str,
        allow_private: bool,
        unix_time: u64,
    ) -> Result<Option<Zeroizing<String>>> {
        self.inner
            .read_unlocked(|_, unlocked| login_value(unlocked, id, field, allow_private, unix_time))
    }

    /// Every field in `wanted`, read under one lock so the answers come from the same vault state.
    pub fn cli_login_values(
        &self,
        wanted: &[CliFieldRef],
        allow_private: bool,
        unix_time: u64,
    ) -> Result<Vec<CliValue>> {
        self.inner.read_unlocked(|_, unlocked| {
            wanted
                .iter()
                .map(|wanted| {
                    match login_value(
                        unlocked,
                        &wanted.key,
                        &wanted.field,
                        allow_private,
                        unix_time,
                    ) {
                        Ok(Some(value)) => Ok(CliValue::Value(value)),
                        Ok(None) => Ok(CliValue::Private),
                        Err(Error::NotFound) => Ok(CliValue::NotFound),
                        Err(Error::NoSuchField) => Ok(CliValue::NoSuchField),
                        Err(error) => Err(error),
                    }
                })
                .collect()
        })
    }
}

/// Where a field's value comes from.
enum Source<'a> {
    Encrypted(&'a str),
    Uri(&'a Cipher, &'a LoginUri),
    /// The current code of this encrypted TOTP seed.
    TotpCode(&'a str),
}

impl Source<'_> {
    fn value(&self, key: &CipherKey<'_>, unix_time: u64) -> Result<Zeroizing<String>> {
        match self {
            Self::Encrypted(encrypted) => decrypt_text(Some(encrypted), key),
            Self::Uri(cipher, uri) => readable_uri(cipher, uri, key),
            Self::TotpCode(seed) => {
                let seed = decrypt_text(Some(seed), key)?;
                let totp = Totp::parse(&seed).map_err(|_| Error::NoSuchField)?;
                Ok(totp.generate(unix_time).code)
            }
        }
    }
}

fn login_value(
    unlocked: &Unlocked,
    id: &str,
    field: &str,
    allow_private: bool,
    unix_time: u64,
) -> Result<Option<Zeroizing<String>>> {
    let entry = unlocked.data.entry(id).ok_or(Error::NotFound)?;
    let key = allowed_key(&entry.cipher, &unlocked.keys).ok_or(Error::NotFound)?;
    let (field, source) = named_field(&entry.cipher, &key, field).ok_or(Error::NoSuchField)?;
    if field.private && !allow_private {
        return Ok(None);
    }
    let value = source.value(&key, unix_time)?;
    if value.is_empty() {
        return Err(Error::NoSuchField);
    }
    Ok(Some(value))
}

/// `custom:<n>` names a custom field by position, `custom:<label>` by its unique label; the other
/// IDs are the ones [`login_fields`] lists.
fn named_field<'a>(
    cipher: &'a Cipher,
    key: &CipherKey<'_>,
    wanted: &str,
) -> Option<(CliLoginField, Source<'a>)> {
    if wanted.starts_with(CUSTOM_PREFIX) {
        let customs = custom_fields(cipher, key);
        let found = find_custom(&customs, wanted)?;
        return Some((found.listed(&customs), Source::Encrypted(found.encrypted?)));
    }
    standard_fields(cipher)
        .into_iter()
        .find(|(field, _)| field.field == wanted)
}

fn login_fields<'a>(cipher: &'a Cipher, key: &CipherKey<'_>) -> Vec<(CliLoginField, Source<'a>)> {
    let customs = custom_fields(cipher, key);
    let listed_customs = customs.iter().filter_map(|custom| {
        Some((
            custom.listed(&customs),
            Source::Encrypted(custom.encrypted?),
        ))
    });
    let mut fields = standard_fields(cipher);
    fields.extend(listed_customs);
    fields
}

fn field(field: impl Into<String>, label: impl Into<String>, private: bool) -> CliLoginField {
    CliLoginField {
        field: field.into(),
        label: label.into(),
        private,
    }
}

/// The built-in fields and URIs, without the custom fields.
fn standard_fields(cipher: &Cipher) -> Vec<(CliLoginField, Source<'_>)> {
    let Some(login) = cipher.login.as_ref() else {
        return Vec::new();
    };
    let builtins = [
        (
            "title",
            "Title",
            false,
            cipher.name.as_deref().map(Source::Encrypted),
        ),
        (
            "username",
            "Username",
            false,
            login.username.as_deref().map(Source::Encrypted),
        ),
        (
            "password",
            "Password",
            true,
            login.password.as_deref().map(Source::Encrypted),
        ),
        (
            "totp",
            "TOTP seed",
            true,
            login.totp.as_deref().map(Source::Encrypted),
        ),
        (
            "otp",
            "TOTP code",
            true,
            login.totp.as_deref().map(Source::TotpCode),
        ),
        (
            "notes",
            "Notes",
            false,
            cipher.notes.as_deref().map(Source::Encrypted),
        ),
    ]
    .into_iter()
    .filter_map(|(id, label, private, source)| Some((field(id, label, private), source?)));
    let uris = login
        .uris
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .filter_map(|(index, uri)| {
            let number = index + 1;
            Some((
                field(format!("uri:{number}"), format!("URI {number}"), false),
                uri.uri.as_ref().map(|_| Source::Uri(cipher, uri))?,
            ))
        });
    builtins.chain(uris).collect()
}

struct CustomField<'a> {
    /// 1-based among all of the item's fields, the reserved and unreadable ones included.
    position: usize,
    name: Zeroizing<String>,
    private: bool,
    encrypted: Option<&'a str>,
}

impl CustomField<'_> {
    /// Listed by label when the label alone names it and reads the same in a quoted shell word
    /// and env-file value, so a reference keeps naming this field after the fields are reordered.
    fn listed(&self, all: &[CustomField<'_>]) -> CliLoginField {
        let unique = all.iter().filter(|other| other.name == self.name).count() == 1;
        let id = if unique && label_names_field(&self.name) {
            format!("{CUSTOM_PREFIX}{}", self.name.as_str())
        } else {
            format!("{CUSTOM_PREFIX}{}", self.position)
        };
        field(id, self.name.as_str(), self.private)
    }
}

/// Letters, digits, inner spaces and `._:@+-` only: dotenv expands `$`, starts a comment at
/// ` #` and unescapes quotes and backslashes, and `/` ends a `vk://` key. A label that reads as a
/// position stays a position.
fn label_names_field(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && !label.bytes().all(|byte| byte.is_ascii_digit())
        && label
            .chars()
            .all(|char| char.is_alphanumeric() || " ._:@+-".contains(char))
        && CUSTOM_PREFIX.len() + label.len() <= CLI_ARGUMENT_MAX
}

/// Every custom field whose name decrypts, the CLI access marker left out.
fn custom_fields<'a>(cipher: &'a Cipher, key: &CipherKey<'_>) -> Vec<CustomField<'a>> {
    cipher
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .filter_map(|(index, field)| {
            let name = decrypt_text(field.name.as_deref(), key).ok()?;
            (name.as_str() != CLI_ACCESS_FIELD).then(|| CustomField {
                position: index + 1,
                name,
                private: !matches!(field.r#type, 0 | BOOLEAN_FIELD),
                encrypted: field.value.as_deref(),
            })
        })
        .collect()
}

/// A label shared by two fields names neither.
fn find_custom<'c, 'a>(
    customs: &'c [CustomField<'a>],
    wanted: &str,
) -> Option<&'c CustomField<'a>> {
    let wanted = wanted.strip_prefix(CUSTOM_PREFIX)?;
    if !wanted.is_empty() && wanted.bytes().all(|byte| byte.is_ascii_digit()) {
        let position = wanted.parse::<usize>().ok()?;
        return customs.iter().find(|custom| custom.position == position);
    }
    let mut named = customs
        .iter()
        .filter(|custom| custom.name.as_str() == wanted);
    let found = named.next()?;
    named.next().is_none().then_some(found)
}

fn allowed_key<'a>(cipher: &Cipher, keys: &'a KeyRing) -> Option<CipherKey<'a>> {
    // Organization items never count as opted in: anyone who can edit a shared item could
    // otherwise switch on this user's CLI exposure from another client, and sharing a personal
    // login would carry its marker into the organization copy. The SSH skip-approval gate
    // excludes organization items for the same reason.
    if cipher.r#type != cipher_type::LOGIN
        || cipher.login.is_none()
        || cipher.organization_id.is_some()
        || cipher.deleted_date.is_some()
        || cipher.archived_date.is_some()
        || !cipher.view_password
        || cipher.reprompt != 0
    {
        return None;
    }
    let key = keys.cipher_key(cipher).ok()?;
    marker_on(cipher, &key, CLI_ACCESS_FIELD).then_some(key)
}

#[cfg(test)]
mod tests {
    use vk_api::models::Field;

    use super::*;
    use crate::testutil::{enc, login, ring};

    #[test]
    fn an_exact_unambiguous_boolean_is_required() {
        let keys = ring();
        let mut cipher = login("a", "Login", "name", "password", &keys);
        assert!(allowed_key(&cipher, &keys).is_none());
        let key = keys.cipher_key(&cipher).expect("item key");
        let marker = |kind, value| Field {
            r#type: kind,
            name: enc(CLI_ACCESS_FIELD, &key),
            value: enc(value, &key),
            ..Field::default()
        };
        for (field, allowed) in [
            (marker(BOOLEAN_FIELD, "true"), true),
            (marker(BOOLEAN_FIELD, "false"), false),
            (marker(BOOLEAN_FIELD, "TRUE"), false),
            (marker(0, "true"), false),
            (
                Field {
                    value: None,
                    ..marker(BOOLEAN_FIELD, "true")
                },
                false,
            ),
        ] {
            cipher.fields = Some(vec![field]);
            assert_eq!(allowed_key(&cipher, &keys).is_some(), allowed);
        }
        cipher.fields = Some(vec![marker(BOOLEAN_FIELD, "true"), marker(0, "false")]);
        assert!(allowed_key(&cipher, &keys).is_none());
        cipher.fields = Some(vec![marker(BOOLEAN_FIELD, "true")]);
        assert!(allowed_key(&cipher, &keys).is_some());

        cipher.view_password = false;
        assert!(allowed_key(&cipher, &keys).is_none());
        cipher.view_password = true;
        cipher.reprompt = 1;
        assert!(allowed_key(&cipher, &keys).is_none());
        cipher.reprompt = 0;
        cipher.deleted_date = Some("deleted".into());
        assert!(allowed_key(&cipher, &keys).is_none());
        cipher.deleted_date = None;
        cipher.r#type = cipher_type::SECURE_NOTE;
        assert!(allowed_key(&cipher, &keys).is_none());
    }

    /// A shared login (marker last) whose custom fields are `fields` as (type, label, value).
    fn shared_login(keys: &KeyRing, fields: &[(u8, &str, Option<&str>)]) -> Cipher {
        let mut cipher = login("a", "Login", "name", "password", keys);
        let key = keys.cipher_key(&cipher).expect("item key");
        let mut custom: Vec<Field> = fields
            .iter()
            .map(|(kind, label, value)| Field {
                r#type: *kind,
                name: enc(label, &key),
                value: value.and_then(|value| enc(value, &key)),
                ..Field::default()
            })
            .collect();
        custom.push(Field {
            r#type: BOOLEAN_FIELD,
            name: enc(CLI_ACCESS_FIELD, &key),
            value: enc("true", &key),
            ..Field::default()
        });
        cipher.fields = Some(custom);
        cipher
    }

    fn value(cipher: &Cipher, keys: &KeyRing, wanted: &str) -> Option<String> {
        let key = allowed_key(cipher, keys).expect("shared");
        let (_, source) = named_field(cipher, &key, wanted)?;
        Some(source.value(&key, 59).expect("value").to_string())
    }

    fn listed(cipher: &Cipher, keys: &KeyRing) -> Vec<(String, bool)> {
        let key = allowed_key(cipher, keys).expect("shared");
        login_fields(cipher, &key)
            .into_iter()
            .filter(|(_, source)| source.value(&key, 59).is_ok_and(|value| !value.is_empty()))
            .map(|(field, _)| (field.field, field.private))
            .collect()
    }

    #[test]
    fn otp_is_the_current_private_code_and_totp_stays_the_seed() {
        let keys = ring();
        let cipher = shared_login(&keys, &[]);
        // RFC 6238, SHA-1 seed "12345678901234567890" at T = 59 s: 94287082.
        assert_eq!(value(&cipher, &keys, "otp").as_deref(), Some("287082"));
        assert_eq!(
            value(&cipher, &keys, "totp").as_deref(),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );
        let fields = listed(&cipher, &keys);
        assert!(fields.contains(&("otp".to_owned(), true)), "{fields:?}");
    }

    #[test]
    fn an_invalid_seed_lists_no_otp_and_reads_as_no_such_field() {
        let keys = ring();
        let mut cipher = shared_login(&keys, &[]);
        let key = keys.cipher_key(&cipher).expect("item key");
        cipher.login.as_mut().expect("login").totp = enc("not a seed!", &key);
        assert!(!listed(&cipher, &keys).iter().any(|(id, _)| id == "otp"));
        let key = allowed_key(&cipher, &keys).expect("shared");
        let (_, source) = named_field(&cipher, &key, "otp").expect("field");
        assert!(matches!(source.value(&key, 59), Err(Error::NoSuchField)));
    }

    #[test]
    fn custom_fields_are_named_by_unique_label_or_position() {
        let keys = ring();
        let cipher = shared_login(
            &keys,
            &[
                (0, "API key", Some("k1")),
                (1, "token", Some("t1")),
                (1, "token", Some("t2")),
                (0, "42", Some("digits")),
                (0, " padded", Some("p")),
                (0, "a/b", Some("slash")),
                (0, "pa$s #x", Some("dollar")),
                (0, "Ключ.v2", Some("letters")),
            ],
        );
        let ids: Vec<String> = listed(&cipher, &keys)
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| id.starts_with(CUSTOM_PREFIX))
            .collect();
        assert_eq!(
            ids,
            [
                "custom:API key",
                "custom:2",
                "custom:3",
                "custom:4",
                "custom:5",
                "custom:6",
                "custom:7",
                "custom:Ключ.v2"
            ]
        );
        assert_eq!(
            value(&cipher, &keys, "custom:API key").as_deref(),
            Some("k1")
        );
        assert_eq!(value(&cipher, &keys, "custom:1").as_deref(), Some("k1"));
        assert_eq!(value(&cipher, &keys, "custom:3").as_deref(), Some("t2"));
        assert_eq!(
            value(&cipher, &keys, "custom:42").as_deref(),
            None,
            "a position"
        );
        assert_eq!(
            value(&cipher, &keys, "custom: padded").as_deref(),
            Some("p")
        );
        assert!(value(&cipher, &keys, "custom:token").is_none(), "ambiguous");
        assert!(
            value(&cipher, &keys, "custom:api key").is_none(),
            "case-sensitive"
        );
        assert_eq!(
            value(&cipher, &keys, "custom:pa$s #x").as_deref(),
            Some("dollar"),
            "listed by position, still named by label"
        );
        assert!(
            value(&cipher, &keys, "custom:9").is_none(),
            "the marker is never named"
        );
    }

    #[test]
    fn a_label_reference_follows_its_field_when_fields_are_reordered() {
        let keys = ring();
        let before = shared_login(&keys, &[(0, "user", Some("u")), (1, "secret", Some("s"))]);
        let after = shared_login(&keys, &[(1, "secret", Some("s")), (0, "user", Some("u"))]);
        assert_eq!(value(&before, &keys, "custom:secret").as_deref(), Some("s"));
        assert_eq!(value(&after, &keys, "custom:secret").as_deref(), Some("s"));
        assert_eq!(value(&after, &keys, "custom:2").as_deref(), Some("u"));
    }

    #[test]
    fn a_label_with_an_empty_twin_is_still_ambiguous() {
        let keys = ring();
        let cipher = shared_login(&keys, &[(0, "token", Some("t")), (0, "token", None)]);
        assert!(value(&cipher, &keys, "custom:token").is_none());
        assert_eq!(
            listed(&cipher, &keys)
                .into_iter()
                .filter(|(id, _)| id.starts_with(CUSTOM_PREFIX))
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            ["custom:1"]
        );
    }

    #[test]
    fn organization_and_keyless_logins_are_never_available() {
        let org_key = vk_crypto::SymmetricKey::generate();
        let org_ring = ring().with_org("org", crate::keys::copy_key(&org_key).unwrap());
        let mut org_login = shared_login(&org_ring, &[]);
        let item_key = crate::keys::copy_key(&org_ring.cipher_key(&org_login).unwrap()).unwrap();
        org_login.organization_id = Some("org".into());
        org_login.key = Some(
            vk_crypto::EncString::wrap_key(&item_key, &org_key)
                .unwrap()
                .to_string(),
        );
        assert!(org_ring.cipher_key(&org_login).is_ok(), "the item opens");
        assert!(allowed_key(&org_login, &org_ring).is_none());

        let keys = ring();
        let mut keyless = crate::testutil::legacy_login("l", "Legacy", "pw", &keys);
        keyless.fields = Some(vec![Field {
            r#type: BOOLEAN_FIELD,
            name: enc(CLI_ACCESS_FIELD, &keys.user()),
            value: enc("true", &keys.user()),
            ..Field::default()
        }]);
        assert!(allowed_key(&keyless, &keys).is_none());
    }

    #[test]
    fn an_unverified_uri_has_no_value() {
        let keys = ring();
        let mut cipher = shared_login(&keys, &[]);
        let verified = value(&cipher, &keys, "uri:1").expect("listed");
        assert_ne!(verified, "");
        let login = cipher.login.as_mut().unwrap();
        let moved = login.password.clone();
        login.uris.as_mut().unwrap()[0].uri = moved;
        assert_eq!(value(&cipher, &keys, "uri:1").as_deref(), Some(""));
    }
}
