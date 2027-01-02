//! Draft → encrypted [`CipherRequest`]. New items get their own random 64-byte item key, wrapped
//! by the user or org key; every field is encrypted with the item key.
//!
//! An update starts from the stored cipher: what the draft edits is replaced, everything else
//! (passkeys, properties this client doesn't model) is carried over through
//! [`crate::passthrough`], re-encrypted when the item key changes.
//!
//! A personal item of a V2 account (security version 2) is then sealed as a blob by
//! [`finish`]: the request is built as for a V1 account and [`crate::blob::seal_request`] turns
//! it into the blob official clients write.

use vk_api::models::{
    Card, Cipher, CipherRequest, Extra, Field, Identity, Login, LoginUri, PasswordHistory,
    SecureNote, SshKey, cipher_type,
};
use vk_crypto::{EncString, SymmetricKey};
use zeroize::Zeroizing;

use crate::{
    Error, LoginName, Result, blob,
    keys::{KeyRing, WriteMode, copy_key, decrypt_text, encrypt_opt, encrypt_text},
    model::{
        CLI_ACCESS_FIELD, CustomField, IdentityData, ItemData, ItemDraft, ItemUri, LINKED_FIELD,
        RecordData, RecordKind,
    },
    passthrough::{Rekey, carry, has_unverified_uri, is_keyed, uri_checksum},
    record,
    util::now_rfc3339,
};

mod clone;

pub(crate) use clone::prepare_clone;

const PASSWORD_HISTORY_LIMIT: usize = 5;
const FIELD_HIDDEN: u8 = 1;
#[cfg(test)]
const FIELD_BOOLEAN: u8 = 2;
/// Typed on the request; a copy from the stored cipher would be serialized after, and win over,
/// the typed value. A carried `data` (the server's copy of a legacy item) would also make the
/// request look like a sealed blob.
pub(crate) const REQUEST_OWNED: [&str; 4] = [
    "lastKnownRevisionDate",
    "encryptedFor",
    "archivedDate",
    crate::blob::DATA,
];
/// Vaultwarden rewrites `login.uri` from `uris[0]` on every read and official clients send none;
/// a carried copy would be a stale URI.
const LEGACY_LOGIN_URI: &str = "uri";

pub(crate) struct Prepared {
    pub request: CipherRequest,
    pub collection_ids: Vec<String>,
}

const fn type_of(data: &ItemData) -> u8 {
    match data {
        ItemData::Login { .. } => cipher_type::LOGIN,
        ItemData::SecureNote => cipher_type::SECURE_NOTE,
        ItemData::Card { .. } => cipher_type::CARD,
        ItemData::Identity(_) => cipher_type::IDENTITY,
        ItemData::SshKey { .. } => cipher_type::SSH_KEY,
        ItemData::Record(record) => record.kind().cipher_type(),
    }
}

/// The keys an update re-encrypts with, and the ones the old ciphertext used.
struct ItemKeys {
    key: SymmetricKey,
    wrapped: Option<String>,
    old: Option<SymmetricKey>,
    /// `old` differs from `key`, so everything carried over must be re-encrypted.
    rekeyed: bool,
}

impl ItemKeys {
    fn new_item(base_key: &SymmetricKey) -> Result<Self> {
        let key = SymmetricKey::generate();
        let wrapped = EncString::wrap_key(&key, base_key)?.to_string();
        Ok(Self {
            key,
            wrapped: Some(wrapped),
            old: None,
            rekeyed: false,
        })
    }

    /// Keeps an existing item key. A legacy item (no item key) is upgraded to one, unless it has
    /// attachments or a hidden password: their keys / ciphertext are bound to the old key.
    fn for_update(base: &Cipher, keys: &KeyRing, base_key: &SymmetricKey) -> Result<Self> {
        let old = copy_key(&*keys.cipher_key(base)?)?;
        let has_key = base.key.as_deref().is_some_and(|key| !key.is_empty());
        let has_attachments = base
            .attachments
            .as_ref()
            .is_some_and(|list| !list.is_empty());
        if has_key || has_attachments || !base.view_password {
            return Ok(Self {
                key: copy_key(&old)?,
                wrapped: base.key.clone().filter(|key| !key.is_empty()),
                old: Some(old),
                rekeyed: false,
            });
        }
        let upgraded = Self::new_item(base_key)?;
        Ok(Self {
            old: Some(old),
            rekeyed: true,
            ..upgraded
        })
    }

    /// Moving a personal item into an organization: an item key is re-wrapped by the org key, so
    /// everything it encrypts (attachment keys included) stays valid. A legacy item gets a new
    /// item key under the org key, unless attachment keys are wrapped by the user key.
    fn for_share(base: &Cipher, keys: &KeyRing, org_key: &SymmetricKey) -> Result<Self> {
        let old = copy_key(&*keys.cipher_key(base)?)?;
        if base.key.as_deref().is_some_and(|key| !key.is_empty()) {
            return Ok(Self {
                key: copy_key(&old)?,
                wrapped: Some(EncString::wrap_key(&old, org_key)?.to_string()),
                old: Some(old),
                rekeyed: false,
            });
        }
        if base
            .attachments
            .as_ref()
            .is_some_and(|list| !list.is_empty())
        {
            return Err(Error::unsupported(
                "This item's attachments use an older encryption: \
                 move it with the official Bitwarden client",
            ));
        }
        let upgraded = Self::new_item(org_key)?;
        Ok(Self {
            old: Some(old),
            rekeyed: true,
            ..upgraded
        })
    }

    fn rekey(&self) -> Option<Rekey<'_>> {
        match &self.old {
            Some(old) if self.rekeyed => Some(Rekey {
                old,
                new: &self.key,
            }),
            _ => None,
        }
    }

    /// The stored cipher's unmodelled properties at one level, ready for the request.
    fn carry(&self, extra: Option<&Extra>) -> Result<Extra> {
        carry(extra, self.rekey())
    }
}

fn check_update(draft: &ItemDraft, base: &Cipher, kind: u8) -> Result<()> {
    if !base.edit {
        return Err(Error::ReadOnly);
    }
    // Re-reading the moved base instead would mix its new fields with the draft's stale ones.
    if draft.revision_date.as_deref() != Some(base.revision_date.as_str()) {
        return Err(Error::Conflict);
    }
    let organization_id = draft.organization_id.as_deref();
    if base.organization_id.as_deref() != organization_id {
        return Err(Error::unsupported(
            "Moving items between the personal vault and an organization is not supported",
        ));
    }
    if base.r#type != kind {
        return Err(Error::unsupported(
            "Changing an item's type is not supported",
        ));
    }
    Ok(())
}

/// A fresh item key and its copy wrapped by the user key, for a new personal item.
pub(crate) fn new_item_key(keys: &KeyRing) -> Result<(SymmetricKey, String)> {
    keys.check_writes(None)?;
    let item = ItemKeys::new_item(&keys.user())?;
    let wrapped = item
        .wrapped
        .ok_or_else(|| Error::unsupported("A new item key has no wrapped copy"))?;
    Ok((item.key, wrapped))
}

pub(crate) fn prepare(
    draft: &ItemDraft,
    base: Option<&Cipher>,
    keys: &KeyRing,
) -> Result<Prepared> {
    let (mut prepared, item) = prepare_keyed(draft, base, keys)?;
    finish(&mut prepared.request, &item.key, keys)?;
    Ok(prepared)
}

/// The last step of every item write: a personal item of an account that stores blobs is sealed
/// under its item key `key`; any other request never carries `data`, so it is never misread as
/// a blob.
pub(crate) fn finish(
    request: &mut CipherRequest,
    key: &SymmetricKey,
    keys: &KeyRing,
) -> Result<()> {
    request.data = None;
    if request.organization_id.is_none() && keys.personal_writes() == WriteMode::Blob {
        // The sealed form has no checksum of its own, so it would make the URI look verified.
        refuse_unverified_uris(request, key)?;
        blob::seal_request(request, key)?;
    }
    Ok(())
}

/// The login's passkeys in a request (`login.fido2Credentials`; every string an EncString).
pub(crate) const PASSKEYS: &str = "fido2Credentials";

/// [`prepare`], then `edit` changes the login's [`PASSKEYS`] under the item key the request is
/// encrypted with, after any re-encryption of the carried ones.
pub(crate) fn prepare_with_passkeys(
    draft: &ItemDraft,
    base: Option<&Cipher>,
    keys: &KeyRing,
    edit: impl FnOnce(&SymmetricKey, &mut Vec<serde_json::Value>) -> Result<()>,
) -> Result<Prepared> {
    let (mut prepared, item) = prepare_keyed(draft, base, keys)?;
    let login = prepared
        .request
        .login
        .as_mut()
        .ok_or_else(|| Error::unsupported("Only logins hold passkeys"))?;
    let mut passkeys = match login.extra.remove(PASSKEYS) {
        Some(serde_json::Value::Array(passkeys)) => passkeys,
        _ => Vec::new(),
    };
    edit(&item.key, &mut passkeys)?;
    login
        .extra
        .insert(PASSKEYS.to_owned(), serde_json::Value::Array(passkeys));
    finish(&mut prepared.request, &item.key, keys)?;
    Ok(prepared)
}

fn prepare_keyed(
    draft: &ItemDraft,
    base: Option<&Cipher>,
    keys: &KeyRing,
) -> Result<(Prepared, ItemKeys)> {
    let kind = type_of(&draft.data);
    let organization_id = draft.organization_id.as_deref();
    keys.check_writes(organization_id)?;
    if let Some(base) = base {
        check_update(draft, base, kind)?;
    }
    let base_key = keys.base_key(organization_id)?;
    let item = match base {
        Some(base) => ItemKeys::for_update(base, keys, &base_key)?,
        None => ItemKeys::new_item(&base_key)?,
    };
    let prepared = Prepared {
        request: build(draft, base, &item, organization_id)?,
        collection_ids: collection_ids(draft),
    };
    Ok((prepared, item))
}

fn collection_ids(draft: &ItemDraft) -> Vec<String> {
    draft
        .collection_ids
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The `/share` body that moves the personal item `base` (decrypted as `draft`) into
/// `organization_id`.
pub(crate) fn prepare_share(
    draft: &ItemDraft,
    base: &Cipher,
    organization_id: &str,
    keys: &KeyRing,
) -> Result<CipherRequest> {
    if base.organization_id.is_some() || draft.organization_id.is_some() {
        return Err(Error::unsupported(
            "The item already belongs to an organization",
        ));
    }
    check_update(draft, base, type_of(&draft.data))?;
    let org_key = keys.base_key(Some(organization_id))?;
    let item = ItemKeys::for_share(base, keys, &org_key)?;
    // Organization keys always ask, and the form offers no way to clear the markers there; other
    // members would only see them as stray custom fields.
    let mut shared = draft.clone();
    shared.set_skip_ssh_approval(false, false);
    // The CLI-access marker is this user's choice for their own machines, not the organization's;
    // carrying it into the shared copy would opt every member who uses the CLI into that login.
    shared.fields.retain(|field| field.name != CLI_ACCESS_FIELD);
    let request = build(&shared, Some(base), &item, Some(organization_id))?;
    // The other members hold this key, so a secret moved into the URI field would reach them.
    refuse_unverified_uris(&request, &item.key)?;
    Ok(request)
}

fn build(
    draft: &ItemDraft,
    base: Option<&Cipher>,
    item: &ItemKeys,
    organization_id: Option<&str>,
) -> Result<CipherRequest> {
    let kind = type_of(&draft.data);
    let key = &item.key;

    let mut request = CipherRequest {
        r#type: kind,
        organization_id: organization_id.map(str::to_owned),
        folder_id: draft.folder_id.as_deref().map(str::to_owned),
        name: Some(encrypt_text(&draft.name, key)?),
        notes: encrypt_opt(&draft.notes, key)?,
        favorite: draft.favorite,
        reprompt: u8::from(draft.reprompt),
        key: item.wrapped.clone(),
        fields: fields(&draft.fields, base, item)?,
        last_known_revision_date: base.and(draft.revision_date.as_deref().map(str::to_owned)),
        archived_date: base.and_then(|base| base.archived_date.clone()),
        extra: top_level_extra(base, item)?,
        ..CipherRequest::default()
    };
    fill_type_data(&mut request, &draft.data, base, item)?;
    if draft.passkey.as_ref().is_some_and(|passkey| passkey.remove) {
        remove_passkeys(&mut request, base)?;
    }
    if request.password_history.is_none() {
        request.password_history = carried_history(base, item)?;
    }
    Ok(request)
}

/// Upstream's clients delete a passkey by sending the login without the property.
fn remove_passkeys(request: &mut CipherRequest, base: Option<&Cipher>) -> Result<()> {
    if base.is_some_and(|base| !base.view_password) {
        return Err(Error::ReadOnly);
    }
    if let Some(login) = &mut request.login {
        login.extra.remove(PASSKEYS);
    }
    Ok(())
}

fn top_level_extra(base: Option<&Cipher>, item: &ItemKeys) -> Result<Extra> {
    let mut extra = item.carry(base.map(|base| &base.extra))?;
    for name in REQUEST_OWNED {
        extra.remove(name);
    }
    Ok(extra)
}

fn fill_type_data(
    request: &mut CipherRequest,
    data: &ItemData,
    base: Option<&Cipher>,
    item: &ItemKeys,
) -> Result<()> {
    let key = &item.key;
    match data {
        ItemData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            let login = LoginParts {
                username,
                password,
                totp,
                uris,
            };
            request.login = Some(login_request(&login, base, item)?);
            request.password_history = password_history(password, base, item)?;
        }
        ItemData::SecureNote => {
            let stored = base.and_then(|base| base.secure_note.as_ref());
            request.secure_note = Some(SecureNote {
                r#type: stored.map_or(0, |note| note.r#type),
                extra: item.carry(stored.map(|note| &note.extra))?,
            });
        }
        ItemData::Card {
            cardholder_name,
            brand,
            number,
            exp_month,
            exp_year,
            code,
        } => {
            let stored = base.and_then(|base| base.card.as_ref());
            request.card = Some(Card {
                cardholder_name: encrypt_opt(cardholder_name, key)?,
                brand: encrypt_opt(brand, key)?,
                number: encrypt_opt(number, key)?,
                exp_month: encrypt_opt(exp_month, key)?,
                exp_year: encrypt_opt(exp_year, key)?,
                code: encrypt_opt(code, key)?,
                extra: item.carry(stored.map(|card| &card.extra))?,
            });
        }
        ItemData::Identity(identity) => {
            let stored = base.and_then(|base| base.identity.as_ref());
            let extra = item.carry(stored.map(|identity| &identity.extra))?;
            request.identity = Some(identity_request(identity, key, extra)?);
        }
        ItemData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            let stored = base.and_then(|base| base.ssh_key.as_ref());
            request.ssh_key = Some(SshKey {
                private_key: encrypt_opt(private_key, key)?,
                public_key: encrypt_opt(public_key, key)?,
                key_fingerprint: encrypt_opt(fingerprint, key)?,
                extra: item.carry(stored.map(|ssh| &ssh.extra))?,
            });
        }
        ItemData::Record(data) => {
            let stored = base.and_then(|base| record::stored(base, data.kind()));
            let encrypted = Some(record_request(data, stored, item)?);
            match data.kind() {
                RecordKind::BankAccount => request.bank_account = encrypted,
                RecordKind::DriversLicense => request.drivers_license = encrypted,
                RecordKind::Passport => request.passport = encrypted,
            }
        }
    }
    Ok(())
}

/// The stored object's other properties carried over, then every known field written anew; an
/// empty value is left out, as the official clients do.
fn record_request(data: &RecordData, stored: Option<&Extra>, item: &ItemKeys) -> Result<Extra> {
    let fields = data.kind().fields();
    let unknown: Option<Extra> = stored.map(|stored| {
        stored
            .iter()
            .filter(|(name, _)| fields.iter().all(|field| field.key != name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    });
    let mut out = item.carry(unknown.as_ref())?;
    for (field, value) in data.entries() {
        if let Some(encrypted) = encrypt_opt(value, &item.key)? {
            out.insert(field.key.to_owned(), encrypted.into());
        }
    }
    Ok(out)
}

struct LoginParts<'a> {
    username: &'a str,
    password: &'a Zeroizing<String>,
    totp: &'a Zeroizing<String>,
    uris: &'a [ItemUri],
}

fn login_request(login: &LoginParts<'_>, base: Option<&Cipher>, item: &ItemKeys) -> Result<Login> {
    let key = &item.key;
    let base_login = base.and_then(|base| base.login.as_ref());
    let hidden = base.is_some_and(|base| !base.view_password);
    let (password, revision) = if hidden {
        // The user never saw it, so the draft carries no password: keep the stored one.
        (
            base_login.and_then(|login| login.password.clone()),
            base_login.and_then(|login| login.password_revision_date.clone()),
        )
    } else {
        let old = old_password(base, item)?;
        let changed = old
            .as_ref()
            .is_some_and(|old| !old.is_empty() && **old != **login.password);
        // Also a first password on a saved login, so the breached-sites report does not fall
        // back to the item's creation date for it.
        let had_password = base_login
            .and_then(|login| login.password.as_deref())
            .is_some_and(|stored| !stored.is_empty());
        let first_set = base.is_some() && !had_password && !login.password.is_empty();
        let revision = if changed || first_set {
            Some(now_rfc3339())
        } else {
            base_login.and_then(|login| login.password_revision_date.clone())
        };
        (encrypt_opt(login.password, key)?, revision)
    };

    let mut extra = item.carry(base_login.map(|login| &login.extra))?;
    extra.remove(LEGACY_LOGIN_URI);
    Ok(Login {
        username: encrypt_opt(login.username, key)?,
        password,
        password_revision_date: revision,
        totp: encrypt_opt(login.totp, key)?,
        uris: Some(login_uris(login.uris, base, item)?),
        extra,
    })
}

/// Fails for a login with a URI that does not verify under the item key `key`.
pub(crate) fn refuse_unverified_uris(request: &CipherRequest, key: &SymmetricKey) -> Result<()> {
    let uris = request
        .login
        .as_ref()
        .and_then(|login| login.uris.as_deref());
    if !has_unverified_uri(uris, key)? {
        return Ok(());
    }
    let name = decrypt_text(request.name.as_deref(), key)?;
    Err(Error::UnverifiedAddress(LoginName(name.to_string())))
}

/// Blank URIs are dropped after pairing, so URI `i` keeps the extras of stored URI `i` even when
/// an earlier one was cleared. Each gets a fresh checksum, as the official
/// clients write one on every save.
///
/// A stored URI that fails its checksum reads as blank, so a blank row over one is not the user
/// clearing it: it goes back exactly as stored, neither lost nor given a valid checksum. A clone
/// leaves it out: under the clone's own item key it would have to be sealed anew.
fn login_uris(uris: &[ItemUri], base: Option<&Cipher>, item: &ItemKeys) -> Result<Vec<LoginUri>> {
    let base_uris = base
        .and_then(|base| base.login.as_ref())
        .and_then(|login| login.uris.as_deref())
        .unwrap_or_default();
    let keyed = base.is_some_and(is_keyed);
    let mut saved = Vec::with_capacity(uris.len().max(base_uris.len()));
    for index in 0..uris.len().max(base_uris.len()) {
        let known = base_uris.get(index);
        let edited = uris.get(index);
        let uri = edited.map_or("", |edited| edited.uri.trim());
        if !uri.is_empty() {
            saved.push(LoginUri {
                uri: Some(encrypt_text(uri, &item.key)?),
                r#match: edited.and_then(|edited| edited.match_rule),
                uri_checksum: Some(uri_checksum(uri, &item.key)?),
                extra: item.carry(known.map(|known| &known.extra))?,
            });
        } else if let Some(known) = known
            && keyed
            && !item.rekeyed
            && has_unverified_uri(Some(std::slice::from_ref(known)), &item.key)?
        {
            saved.push(known.clone());
        }
    }
    Ok(saved)
}

fn old_password(base: Option<&Cipher>, item: &ItemKeys) -> Result<Option<Zeroizing<String>>> {
    let (Some(login), Some(old_key)) = (base.and_then(|base| base.login.as_ref()), &item.old)
    else {
        return Ok(None);
    };
    decrypt_text(login.password.as_deref(), old_key).map(Some)
}

/// [`kept_history`] plus the replaced password.
fn password_history(
    new_password: &str,
    base: Option<&Cipher>,
    item: &ItemKeys,
) -> Result<Option<Vec<PasswordHistory>>> {
    let mut history = kept_history(new_password, base, item)?;
    if base.is_some_and(|base| base.view_password)
        && let Some(old) = old_password(base, item)?
        && !old.is_empty()
        && *old != new_password
    {
        history.insert(
            0,
            PasswordHistory {
                password: encrypt_text(&old, &item.key)?,
                last_used_date: now_rfc3339(),
                extra: Extra::new(),
            },
        );
        history.truncate(PASSWORD_HISTORY_LIMIT);
    }
    Ok((!history.is_empty()).then_some(history))
}

/// The stored history, re-encrypted when the item key changed. A password that becomes current
/// again (a restore from history) leaves it.
fn kept_history(
    new_password: &str,
    base: Option<&Cipher>,
    item: &ItemKeys,
) -> Result<Vec<PasswordHistory>> {
    let mut history = carried_history(base, item)?.unwrap_or_default();
    if !new_password.is_empty() {
        // An entry that does not decrypt cannot equal the new password; keep it as it is.
        history.retain(|entry| {
            decrypt_text(Some(&entry.password), &item.key)
                .map_or(true, |plain| *plain != new_password)
        });
    }
    Ok(history)
}

fn carried_history(base: Option<&Cipher>, item: &ItemKeys) -> Result<Option<Vec<PasswordHistory>>> {
    let Some(stored) = base.and_then(|base| base.password_history.as_ref()) else {
        return Ok(None);
    };
    let Some(rekey) = item.rekey() else {
        return Ok(Some(stored.clone()));
    };
    stored
        .iter()
        .map(|entry| {
            let plain = decrypt_text(Some(&entry.password), rekey.old)?;
            Ok(PasswordHistory {
                password: encrypt_text(&plain, rekey.new)?,
                last_used_date: entry.last_used_date.clone(),
                extra: carry(Some(&entry.extra), Some(rekey))?,
            })
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

fn fields(
    fields: &[CustomField],
    base: Option<&Cipher>,
    item: &ItemKeys,
) -> Result<Option<Vec<Field>>> {
    let key = &item.key;
    let base_fields = base
        .and_then(|base| base.fields.as_deref())
        .unwrap_or_default();
    let masked = base.is_some_and(|base| !base.view_password);
    if fields.is_empty() {
        return Ok(None);
    }
    fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            let known = field.source_index.and_then(|index| base_fields.get(index));
            if masked
                && field.hidden
                && field.value.is_empty()
                && let Some(stored) = stored_hidden_field(
                    field,
                    field.source_index.unwrap_or(index),
                    base_fields,
                    item,
                )?
            {
                return Ok(Field {
                    name: encrypt_opt(&field.name, key)?,
                    extra: item.carry(Some(&stored.extra))?,
                    ..stored.clone()
                });
            }
            if masked && field.hidden {
                return Err(Error::ReadOnly);
            }
            if masked
                && field.value.is_empty()
                && known.is_some_and(|known| known.r#type == FIELD_HIDDEN)
            {
                // A renamed or un-hidden field whose value the user may not see: saving the blank
                // draft would erase it. Upstream disables these fields for such members.
                return Err(Error::ReadOnly);
            }
            let r#type = if field.hidden {
                FIELD_HIDDEN
            } else {
                field.field_type
            };
            Ok(Field {
                r#type,
                name: encrypt_opt(&field.name, key)?,
                value: encrypt_opt(&field.value, key)?,
                linked_id: field.linked_id.filter(|_| r#type == LINKED_FIELD),
                extra: item.carry(known.map(|known| &known.extra))?,
            })
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

/// The draft of a cipher with `viewPassword: false` carries hidden fields without their value
/// (the user may not see it), so the stored ciphertext is kept. Matched by name rather than only by
/// position, so deleting an earlier field cannot hand one secret to another field.
fn stored_hidden_field<'a>(
    field: &CustomField,
    index: usize,
    base_fields: &'a [Field],
    item: &ItemKeys,
) -> Result<Option<&'a Field>> {
    let same = |known: &Field| -> Result<bool> {
        Ok(known.r#type == FIELD_HIDDEN
            && *decrypt_text(known.name.as_deref(), &item.key)? == *field.name)
    };
    if let Some(known) = base_fields.get(index)
        && same(known)?
    {
        return Ok(Some(known));
    }
    for known in base_fields {
        if same(known)? {
            return Ok(Some(known));
        }
    }
    Ok(None)
}

fn identity_request(identity: &IdentityData, key: &SymmetricKey, extra: Extra) -> Result<Identity> {
    let enc = |plain: &str| encrypt_opt(plain, key);
    Ok(Identity {
        title: enc(&identity.title)?,
        first_name: enc(&identity.first_name)?,
        middle_name: enc(&identity.middle_name)?,
        last_name: enc(&identity.last_name)?,
        address1: enc(&identity.address1)?,
        address2: enc(&identity.address2)?,
        address3: enc(&identity.address3)?,
        city: enc(&identity.city)?,
        state: enc(&identity.state)?,
        postal_code: enc(&identity.postal_code)?,
        country: enc(&identity.country)?,
        company: enc(&identity.company)?,
        email: enc(&identity.email)?,
        phone: enc(&identity.phone)?,
        ssn: enc(&identity.ssn)?,
        username: enc(&identity.username)?,
        passport_number: enc(&identity.passport_number)?,
        license_number: enc(&identity.license_number)?,
        extra,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vk_api::models::Cipher;

    use super::*;
    use crate::{
        reveal,
        testutil::{self, attachment, legacy_login, login, ring},
    };

    /// What the server would answer: the request's fields on the base cipher.
    pub(super) fn stored(request: &CipherRequest, id: &str) -> Cipher {
        Cipher {
            id: id.into(),
            organization_id: request.organization_id.clone(),
            folder_id: request.folder_id.clone(),
            r#type: request.r#type,
            name: request.name.clone(),
            notes: request.notes.clone(),
            favorite: request.favorite,
            edit: true,
            view_password: true,
            reprompt: request.reprompt,
            key: request.key.clone(),
            login: request.login.clone(),
            card: request.card.clone(),
            identity: request.identity.clone(),
            secure_note: request.secure_note.clone(),
            ssh_key: request.ssh_key.clone(),
            bank_account: request.bank_account.clone(),
            drivers_license: request.drivers_license.clone(),
            passport: request.passport.clone(),
            fields: request.fields.clone(),
            password_history: request.password_history.clone(),
            revision_date: "2026-11-08T18:00:00.000Z".into(),
            ..Cipher::default()
        }
    }

    fn sample_draft() -> ItemDraft {
        ItemDraft {
            name: "New login".into(),
            notes: Zeroizing::new("n".into()),
            folder_id: Some(Arc::from("f1")),
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: true,
            reprompt: true,
            fields: vec![CustomField {
                name: "pin".into(),
                value: Zeroizing::new("1".into()),
                hidden: true,
                field_type: 1,
                source_index: None,
                withheld: false,
                linked_id: None,
            }],
            data: ItemData::Login {
                username: "me".into(),
                password: Zeroizing::new("first".into()),
                totp: Zeroizing::default(),
                uris: vec!["https://a.example".into(), "  ".into()],
            },
            revision_date: None,
            passkey: None,
        }
    }

    fn set_password(draft: &mut ItemDraft, value: &str) {
        if let ItemData::Login { password, .. } = &mut draft.data {
            *password = Zeroizing::new(value.into());
        }
    }

    #[test]
    fn new_items_get_their_own_key_and_round_trip() {
        let keys = ring();
        let draft = sample_draft();
        let prepared = prepare(&draft, None, &keys).unwrap();
        let request = &prepared.request;
        assert_eq!(request.r#type, 1);
        assert_eq!(request.reprompt, 1);
        assert!(request.last_known_revision_date.is_none());
        let wrapped = request.key.as_deref().unwrap();
        let item = SymmetricKey::from_bytes(
            &crate::keys::parse(wrapped)
                .unwrap()
                .decrypt(&keys.user())
                .unwrap(),
        )
        .unwrap();
        assert_ne!(item.to_bytes(), keys.user().to_bytes());
        // Fields are under the item key, not the user key.
        assert!(decrypt_text(request.name.as_deref(), &keys.user()).is_err());
        assert_eq!(
            &*decrypt_text(request.name.as_deref(), &item).unwrap(),
            "New login"
        );
        let login = request.login.as_ref().unwrap();
        assert!(login.totp.is_none(), "empty fields stay unset");
        assert_eq!(
            login.uris.as_ref().unwrap().len(),
            1,
            "blank URIs are dropped"
        );
        // printf 'https://a.example' | openssl dgst -sha256 -binary | base64
        assert_eq!(
            &*decrypt_text(
                login.uris.as_ref().unwrap()[0].uri_checksum.as_deref(),
                &item
            )
            .unwrap(),
            "OGEsllqcTDXXE0OZGYBK2WDrVNCtQbQ2L/2FND1Lu08="
        );
        assert!(request.extra.is_empty() && login.extra.is_empty());

        let back = reveal::draft(&stored(request, "id1"), &keys).unwrap();
        let mut expected = draft;
        if let ItemData::Login { uris, .. } = &mut expected.data {
            uris.truncate(1);
        }
        for (index, field) in expected.fields.iter_mut().enumerate() {
            field.source_index = Some(index);
        }
        expected.revision_date = Some(Arc::from("2026-11-08T18:00:00.000Z"));
        assert!(back == expected);
    }

    #[test]
    fn custom_field_types_and_positions_survive_removal() {
        let keys = ring();
        let base = login("l1", "GitHub", "octocat", "secret", &keys);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        draft.fields.remove(0);
        draft.fields.push(CustomField {
            name: "note".into(),
            value: Zeroizing::new("line one\nline two".into()),
            hidden: false,
            field_type: 0,
            source_index: None,
            withheld: false,
            linked_id: None,
        });
        draft.fields.push(CustomField {
            name: "secret".into(),
            value: Zeroizing::new("hidden\nvalue".into()),
            hidden: true,
            field_type: 1,
            source_index: None,
            withheld: false,
            linked_id: None,
        });
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let fields = request.fields.as_ref().unwrap();
        assert_eq!(
            fields.iter().map(|field| field.r#type).collect::<Vec<_>>(),
            [2, 0, 1]
        );
        let reread = reveal::draft(&stored(&request, "l1"), &keys).unwrap();
        assert_eq!(reread.fields[0].value.as_str(), "true");
        assert_eq!(reread.fields[1].value.as_str(), "line one\nline two");
        assert_eq!(reread.fields[2].value.as_str(), "hidden\nvalue");
    }

    #[test]
    fn linked_fields_store_what_the_draft_points_them_at() {
        let keys = ring();
        let linked = |name: &str, field_type: u8, linked_id: u32| CustomField {
            name: name.into(),
            value: Zeroizing::default(),
            hidden: false,
            field_type,
            source_index: None,
            withheld: false,
            linked_id: Some(linked_id),
        };
        let mut draft = sample_draft();
        draft.fields = vec![
            linked("kept", 3, 100),
            linked("moved", 3, 100),
            linked("text", 0, 100),
        ];
        let created = prepare(&draft, None, &keys).unwrap().request;
        let base = stored(&created, "l1");
        let links = |cipher: &Cipher| -> Vec<(u8, Option<u32>)> {
            let fields = cipher.fields.as_deref().unwrap();
            fields
                .iter()
                .map(|field| (field.r#type, field.linked_id))
                .collect()
        };
        assert_eq!(links(&base), [(3, Some(100)), (3, Some(100)), (0, None)]);

        let mut edited = reveal::draft(&base, &keys).unwrap();
        edited.fields[1].linked_id = Some(101);
        let updated = prepare(&edited, Some(&base), &keys).unwrap().request;
        assert_eq!(
            links(&stored(&updated, "l1")),
            [(3, Some(100)), (3, Some(101)), (0, None)]
        );
    }

    #[test]
    fn updates_keep_the_item_key_and_record_the_replaced_password() {
        let keys = ring();
        let base = login("l1", "GitHub", "octocat", "old-pass", &keys);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "new-pass");
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert_eq!(request.key, base.key);
        assert_eq!(
            request.last_known_revision_date.as_deref(),
            Some(base.revision_date.as_str())
        );
        let item = keys.cipher_key(&base).unwrap();
        let history = request.password_history.as_deref().unwrap();
        let olds: Vec<_> = history
            .iter()
            .map(|entry| {
                decrypt_text(Some(&entry.password), &item)
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(olds, ["old-pass", "older"]);
        let login = request.login.as_ref().unwrap();
        assert!(login.password_revision_date.is_some());
        // The custom field kept its boolean type and the first URI its match rule.
        assert_eq!(request.fields.as_ref().unwrap()[1].r#type, FIELD_BOOLEAN);
        assert_eq!(login.uris.as_ref().unwrap()[0].r#match, Some(3));

        let unchanged = prepare(&reveal::draft(&base, &keys).unwrap(), Some(&base), &keys).unwrap();
        assert_eq!(
            unchanged.request.password_history.as_ref().unwrap().len(),
            1
        );
        assert!(
            unchanged
                .request
                .login
                .unwrap()
                .password_revision_date
                .is_none()
        );
    }

    #[test]
    fn a_match_rule_is_set_changed_and_cleared_by_the_draft() {
        let keys = ring();
        let base = login("l1", "GitHub", "octocat", "pass", &keys);
        let draft = reveal::draft(&base, &keys).unwrap();
        let rules = |picked: [Option<u8>; 2]| {
            let mut draft = draft.clone();
            if let ItemData::Login { uris, .. } = &mut draft.data {
                for (saved, rule) in uris.iter_mut().zip(picked) {
                    saved.match_rule = rule;
                }
            }
            let request = prepare(&draft, Some(&base), &keys).unwrap().request;
            let saved = request.login.unwrap().uris.unwrap();
            [saved[0].r#match, saved[1].r#match]
        };
        assert_eq!(rules([Some(3), None]), [Some(3), None], "as stored");
        assert_eq!(rules([None, Some(5)]), [None, Some(5)]);
        assert_eq!(rules([Some(0), Some(1)]), [Some(0), Some(1)]);
    }

    #[test]
    fn a_first_password_on_a_saved_login_is_dated_and_a_new_item_is_not() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "octocat", "unused", &keys);
        base.login = base.login.map(|login| Login {
            password: None,
            password_revision_date: None,
            ..login
        });
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "first-pass");
        let first = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert!(first.login.unwrap().password_revision_date.is_some());

        let still_empty = prepare(&reveal::draft(&base, &keys).unwrap(), Some(&base), &keys)
            .unwrap()
            .request;
        assert!(still_empty.login.unwrap().password_revision_date.is_none());

        let created = prepare(&draft, None, &keys).unwrap().request;
        assert!(
            created.login.unwrap().password_revision_date.is_none(),
            "a new item is dated by its creation"
        );
    }

    fn history_of(cipher: &Cipher, keys: &KeyRing) -> Vec<String> {
        let item = keys.cipher_key(cipher).unwrap();
        cipher
            .password_history
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|entry| {
                decrypt_text(Some(&entry.password), &item)
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn restoring_a_password_from_history_swaps_it_with_the_current_one() {
        let keys = ring();
        let base = login("l1", "GitHub", "octocat", "current", &keys);
        assert_eq!(history_of(&base, &keys), ["older"]);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "older");
        let restored = stored(&prepare(&draft, Some(&base), &keys).unwrap().request, "l1");
        assert_eq!(history_of(&restored, &keys), ["current"]);
        let ItemData::Login { password, .. } = reveal::draft(&restored, &keys).unwrap().data else {
            panic!("login");
        };
        assert_eq!(password.as_str(), "older");
    }

    #[test]
    fn restoring_from_a_full_history_keeps_five_without_duplicates() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "u", "p0", &keys);
        for round in 1..=6 {
            let mut draft = reveal::draft(&base, &keys).unwrap();
            set_password(&mut draft, &format!("p{round}"));
            base = stored(&prepare(&draft, Some(&base), &keys).unwrap().request, "l1");
        }
        assert_eq!(history_of(&base, &keys), ["p5", "p4", "p3", "p2", "p1"]);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "p3");
        let restored = stored(&prepare(&draft, Some(&base), &keys).unwrap().request, "l1");
        assert_eq!(history_of(&restored, &keys), ["p6", "p5", "p4", "p2", "p1"]);
    }

    #[test]
    fn an_entry_that_does_not_decrypt_stays_in_history() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "octocat", "current", &keys);
        let foreign = testutil::enc("older", &keys.user()).unwrap();
        base.password_history = Some(vec![PasswordHistory {
            password: foreign.clone(),
            last_used_date: "2026-01-01T00:00:00.000Z".into(),
            ..PasswordHistory::default()
        }]);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "older");
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let history = request.password_history.as_deref().unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].password, foreign);
    }

    #[test]
    fn clearing_the_password_keeps_the_whole_history() {
        let keys = ring();
        let base = login("l1", "GitHub", "octocat", "current", &keys);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        set_password(&mut draft, "");
        let cleared = stored(&prepare(&draft, Some(&base), &keys).unwrap().request, "l1");
        assert_eq!(history_of(&cleared, &keys), ["current", "older"]);
    }

    #[test]
    fn history_is_capped_at_five() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "u", "p0", &keys);
        for round in 1..=7 {
            let mut draft = reveal::draft(&base, &keys).unwrap();
            set_password(&mut draft, &format!("p{round}"));
            let request = prepare(&draft, Some(&base), &keys).unwrap().request;
            base = stored(&request, "l1");
        }
        let item = keys.cipher_key(&base).unwrap();
        let history: Vec<_> = base
            .password_history
            .as_deref()
            .unwrap()
            .iter()
            .map(|entry| {
                decrypt_text(Some(&entry.password), &item)
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(history, ["p6", "p5", "p4", "p3", "p2"]);
    }

    #[test]
    fn legacy_items_are_upgraded_unless_attachments_depend_on_the_old_key() {
        let keys = ring();
        let mut base = legacy_login("l1", "Old", "pw", &keys);
        base.password_history = Some(vec![PasswordHistory {
            password: testutil::enc("ancient", &keys.user()).unwrap(),
            last_used_date: "2025-01-01T00:00:00.000Z".into(),
            ..PasswordHistory::default()
        }]);
        let draft = reveal::draft(&base, &keys).unwrap();
        let upgraded = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert!(upgraded.key.is_some());
        let after = stored(&upgraded, "l1");
        let expected = ItemDraft {
            revision_date: Some(Arc::from(after.revision_date.as_str())),
            ..draft.clone()
        };
        assert!(reveal::draft(&after, &keys).unwrap() == expected);
        let item = keys.cipher_key(&after).unwrap();
        let history = upgraded.password_history.as_deref().unwrap();
        assert_eq!(
            &*decrypt_text(Some(&history[0].password), &item).unwrap(),
            "ancient"
        );

        base.attachments = Some(vec![attachment("a1", "file.txt", &keys.user())]);
        let kept = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert!(
            kept.key.is_none(),
            "attachment keys are wrapped by the user key"
        );
        assert_eq!(
            &*decrypt_text(kept.name.as_deref(), &keys.user()).unwrap(),
            "Old"
        );
    }

    #[test]
    fn hidden_custom_fields_of_masked_items_keep_the_stored_value() {
        let keys = ring();
        let mut base = legacy_login("l1", "Shared", "secret", &keys);
        base.view_password = false;
        base.fields = Some(vec![
            Field {
                r#type: FIELD_HIDDEN,
                name: crate::testutil::enc("first", &keys.user()),
                value: crate::testutil::enc("first secret", &keys.user()),
                ..Field::default()
            },
            Field {
                r#type: FIELD_HIDDEN,
                name: crate::testutil::enc("second", &keys.user()),
                value: crate::testutil::enc("second secret", &keys.user()),
                ..Field::default()
            },
        ]);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        assert!(draft.fields.iter().all(|field| field.value.is_empty()));
        draft.fields.remove(0);
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let saved = request.fields.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].r#type, FIELD_HIDDEN);
        assert_eq!(
            &*decrypt_text(saved[0].value.as_deref(), &keys.user()).unwrap(),
            "second secret"
        );

        let renamed = {
            let mut draft = reveal::draft(&base, &keys).unwrap();
            draft.fields[0].name = "renamed".into();
            draft
        };
        assert!(matches!(
            prepare(&renamed, Some(&base), &keys),
            Err(Error::ReadOnly)
        ));
        let unhidden = {
            let mut draft = reveal::draft(&base, &keys).unwrap();
            draft.fields[1].hidden = false;
            draft
        };
        assert!(matches!(
            prepare(&unhidden, Some(&base), &keys),
            Err(Error::ReadOnly)
        ));
    }

    #[test]
    fn hidden_passwords_are_kept_as_stored() {
        let keys = ring();
        let mut base = legacy_login("l1", "Shared", "secret", &keys);
        base.view_password = false;
        let draft = reveal::draft(&base, &keys).unwrap();
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        assert!(request.key.is_none());
        assert_eq!(
            request.login.unwrap().password,
            base.login.unwrap().password
        );
    }

    #[test]
    fn a_cleared_uri_does_not_hand_its_match_rule_to_the_next_one() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "u", "p", &keys);
        let stored_uris = base.login.as_mut().unwrap().uris.as_mut().unwrap();
        stored_uris[0]
            .extra
            .insert("futureUri".into(), serde_json::json!("first only"));
        stored_uris[1].r#match = Some(1);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        if let ItemData::Login { uris, .. } = &mut draft.data {
            uris[0] = ItemUri::default();
        }
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let saved = request.login.unwrap().uris.unwrap();
        assert_eq!(saved.len(), 1);
        let item = keys.cipher_key(&base).unwrap();
        assert_eq!(
            &*decrypt_text(saved[0].uri.as_deref(), &item).unwrap(),
            "https://second.example.org"
        );
        assert_eq!(saved[0].r#match, Some(1), "the second URI's own rule");
        assert!(saved[0].extra.is_empty(), "{:?}", saved[0].extra);
    }

    #[test]
    fn an_unverified_uri_reads_blank_and_survives_a_save_unverified() {
        let keys = ring();
        let mut base = login("l1", "GitHub", "u", "p", &keys);
        let login = base.login.as_mut().unwrap();
        // What the sync server can do: move the password's ciphertext into the URI.
        let moved = login.password.clone();
        let stored = &mut login.uris.as_mut().unwrap()[0];
        stored.uri = moved;
        let stored = stored.clone();
        let mut draft = reveal::draft(&base, &keys).unwrap();
        let ItemData::Login { uris, .. } = &mut draft.data else {
            panic!("login expected");
        };
        assert_eq!(uris[0].uri, "");
        assert!(matches!(
            reveal::reveal(&base, &keys, crate::model::CopyField::Uri, 0),
            Err(Error::NoSuchField)
        ));

        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let saved = &request.login.unwrap().uris.unwrap()[0];
        assert_eq!(saved.uri, stored.uri);
        assert_eq!(saved.uri_checksum, stored.uri_checksum);

        if let ItemData::Login { uris, .. } = &mut draft.data {
            uris[0] = "https://github.com".into();
        }
        let request = prepare(&draft, Some(&base), &keys).unwrap().request;
        let item = keys.cipher_key(&base).unwrap();
        let uris = request.login.unwrap().uris.unwrap();
        assert!(!has_unverified_uri(Some(&uris), &item).unwrap());
    }

    #[test]
    fn an_update_from_a_draft_of_another_revision_is_a_conflict() {
        let keys = ring();
        let base = login("l1", "GitHub", "u", "p", &keys);
        let draft = reveal::draft(&base, &keys).unwrap();
        let moved = Cipher {
            revision_date: "2026-11-09T09:00:00.000Z".into(),
            ..base.clone()
        };
        assert!(matches!(
            prepare(&draft, Some(&moved), &keys),
            Err(Error::Conflict)
        ));
        let unknown = ItemDraft {
            revision_date: None,
            ..draft
        };
        assert!(matches!(
            prepare(&unknown, Some(&base), &keys),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn refused_updates() {
        let keys = ring();
        let base = login("l1", "GitHub", "u", "p", &keys);
        let draft = reveal::draft(&base, &keys).unwrap();

        let read_only = Cipher {
            edit: false,
            ..base.clone()
        };
        assert!(matches!(
            prepare(&draft, Some(&read_only), &keys),
            Err(Error::ReadOnly)
        ));

        let mut to_org = draft.clone();
        to_org.organization_id = Some(Arc::from("o1"));
        assert!(matches!(
            prepare(&to_org, Some(&base), &keys),
            Err(Error::Api(_))
        ));

        let mut retyped = draft;
        retyped.data = ItemData::SecureNote;
        assert!(matches!(
            prepare(&retyped, Some(&base), &keys),
            Err(Error::Api(_))
        ));

        let mut unknown_org = sample_draft();
        unknown_org.organization_id = Some(Arc::from("o1"));
        assert!(matches!(
            prepare(&unknown_org, None, &keys),
            Err(Error::Crypto(_))
        ));
    }

    #[test]
    fn sharing_drops_the_cli_marker_and_refuses_an_unverified_uri() {
        let keys = ring().with_org("org", SymmetricKey::generate());
        let mut base = login("l1", "GitHub", "u", "p", &keys);
        let mut draft = reveal::draft(&base, &keys).unwrap();
        draft.set_allow_cli_access(true);
        assert!(draft.allows_cli_access());
        let request = prepare_share(&draft, &base, "org", &keys).unwrap();
        let item = keys.cipher_key(&base).unwrap();
        for field in request.fields.unwrap_or_default() {
            let name = decrypt_text(field.name.as_deref(), &item).unwrap();
            assert_ne!(*name, CLI_ACCESS_FIELD);
        }
        drop(item);

        base.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri_checksum = None;
        let draft = reveal::draft(&base, &keys).unwrap();
        let refused = prepare_share(&draft, &base, "org", &keys).unwrap_err();
        assert!(matches!(&refused, Error::UnverifiedAddress(name) if name.0 == "GitHub"));
        assert!(
            !format!("{refused:?} {refused}").contains("GitHub"),
            "logged"
        );
    }
}
