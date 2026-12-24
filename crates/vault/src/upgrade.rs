//! Upgrading a V1 account to V2 encryption: the body of `rotate-user-keys` that upstream's
//! `rotate_user_keys` with `UserKeyUpgrade::UpgradeToV2` and `UpgradeTokenAction::CreateIfNeeded`
//! sends (sdk-internal `key_rotation`), built from a fresh sync.
//!
//! A new XAES-256-GCM user key replaces the V1 key. The RSA key pair stays and is rewrapped; a
//! new ML-DSA-44 signing key signs the public key and the initial security state. Every personal
//! item becomes a sealed blob with its own item key, folders and Send keys are re-encrypted,
//! trusted devices and passkey logins get the new key under their public keys. Organization data
//! stays under the organization keys. The accounts upstream skips are refused before anything is
//! built ([`UpgradeBlocker`]).
//!
//! Vaultwarden saves the rotated rows one by one, so a request that failed part-way can leave
//! some of them under the new key while the account stays on the V1 key. A retry therefore
//! reuses the new key of the earlier attempt (`pending`) and accepts rows under either key; an
//! item that had no item key gets one derived from the new key, so the retry finds the key an
//! interrupted attempt already moved its attachments under.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use vk_api::{
    key_rotation::{
        AccountData, CommonUnlockData, DeviceKeyUnlock, KeyRotationData, MasterPasswordUnlockData,
        PasskeyUnlock, RotateUserKeys, RotateableKeyset, RotatedAttachment, RotatedCipher,
        RotatedFolder, UNLOCK_METHOD_MASTER_PASSWORD, UnlockMethodData, V2UpgradeToken,
        WrappedAccountState,
    },
    models::{
        AccountKeys, AccountSecurityState, Cipher, CipherRequest, Folder,
        PublicKeyEncryptionKeyPair, SendItem, SignatureKeyPair, SyncResponse, UserDecryption,
    },
};
use vk_crypto::{
    ContentFormat, EncString, Kdf, MasterKey, PrivateKey, PublicKey, SymmetricKey,
    signing::{SecurityState, SignedPublicKey, SigningKey},
};
use zeroize::Zeroizing;

use crate::{
    Error, Result, UnsupportedEncryption, UpgradeBlocker,
    account_state::verify_account_state,
    blob::{self, seal_request, seal_request_from},
    encrypt::REQUEST_OWNED,
    keys::{copy_key, encrypt_text, parse},
    passthrough::{Rekey, carry},
    store::KnownState,
};

/// What upstream names the ML-DSA-44 signature algorithm in `signatureKeyPair`.
const SIGNATURE_ALGORITHM: &str = "mldsa44";

/// The request and what this device keeps once the server accepted it.
pub(crate) struct Upgrade {
    pub body: RotateUserKeys,
    pub switch: Switch,
}

/// The account's new key material, for the local record and key ring.
pub(crate) struct Switch {
    pub user_key: SymmetricKey,
    /// The new user key under the stretched master key (the record's `key`).
    pub master_key_wrapped: String,
    pub private_key: String,
    pub account_keys: AccountKeys,
    pub verified: KnownState,
    pub token: V2UpgradeToken,
}

/// Refuses the accounts upstream does not upgrade (`V2KeyRotationMigration.needsMigration` and
/// `check_for_old_attachments`). Needs no password, so it runs before the KDF.
pub(crate) fn check(sync: &SyncResponse, rotation: &KeyRotationData) -> Result<(), UpgradeBlocker> {
    if !rotation.organization_password_reset_key_data.is_empty() {
        return Err(UpgradeBlocker::AccountRecovery);
    }
    if !rotation.emergency_access_key_data.is_empty() {
        return Err(UpgradeBlocker::EmergencyAccess);
    }
    if master_password_unlock(sync).is_err() {
        return Err(UpgradeBlocker::NoMasterPassword);
    }
    let old_attachment = personal(sync).any(|cipher| {
        cipher
            .attachments
            .iter()
            .flatten()
            .any(|attachment| attachment.key.as_deref().is_none_or(str::is_empty))
    });
    if old_attachment {
        return Err(UpgradeBlocker::OldAttachments);
    }
    Ok(())
}

/// Vaultwarden refuses an item whose `data` is longer (`MAX_CIPHER_DATA_LENGTH`), in a rotation
/// as in a save.
const MAX_SEALED_DATA_LEN: usize = 500_000;

/// Whether the server holds a row under `pending`, the new key of an earlier attempt: a folder, a
/// Send key, an item key, the attachment keys of a keyless item (under its derived key), or a
/// trusted device's or passkey's public key. Vaultwarden writes all of them before the user row,
/// and the emergency-access and account-recovery rows it writes between them are refused by
/// [`check`], so none of them means the attempt changed nothing.
pub(crate) fn holds_rows_under(
    pending: &SymmetricKey,
    sync: &SyncResponse,
    rotation: &KeyRotationData,
) -> bool {
    let opens = |text: &str| parse(text).is_ok_and(|encrypted| encrypted.decrypt(pending).is_ok());
    let folder = sync
        .folders
        .iter()
        .any(|folder| parse(&folder.name).is_ok_and(|name| name.decrypt_string(pending).is_ok()));
    let send = sync.sends.iter().any(|send| opens(&send.key));
    let item = personal(sync).any(|cipher| {
        if let Some(wrapped) = cipher.key.as_deref().filter(|key| !key.is_empty()) {
            return parse(wrapped).is_ok_and(|key| key.unwrap_key(pending).is_ok());
        }
        let item_key = pending.derive_item_key(cipher.id.as_bytes());
        cipher
            .attachments
            .iter()
            .flatten()
            .filter_map(|attachment| attachment.key.as_deref())
            .any(|key| parse(key).is_ok_and(|key| key.decrypt(&item_key).is_ok()))
    });
    let keyset = rotation
        .trusted_device_key_data
        .iter()
        .chain(&rotation.passkey_key_data)
        .filter_map(|keyset| keyset.encrypted_public_key.as_deref())
        .any(opens);
    folder || send || item || keyset
}

/// Builds the upgrade for the account in `sync`, unlocked with `old_key`; `pending` is the new key
/// of this device's earlier attempt, if one may have been applied in part. The master key is
/// derived with the server's salt and KDF, and must open the server's copy of `old_key`.
pub(crate) fn build(
    old_key: &SymmetricKey,
    pending: Option<&SymmetricKey>,
    password: &Zeroizing<String>,
    sync: &SyncResponse,
    rotation: &KeyRotationData,
) -> Result<Upgrade> {
    if old_key.is_cose() {
        return Err(Error::protocol(
            "the account already uses the new encryption",
        ));
    }
    check(sync, rotation).map_err(blocked)?;
    let unlock = master_password_unlock(sync).map_err(blocked)?;
    let master_key = master_key(password, unlock, old_key)?;

    let new_key = match pending {
        Some(pending) if pending.is_cose() => copy_key(pending)?,
        Some(_) => return Err(Error::protocol("an upgrade's new key is not a V2 key")),
        None => SymmetricKey::generate_xaes_256_gcm(),
    };
    let sources = Sources {
        old: old_key,
        pending,
    };
    let new_key_id = new_key
        .key_id()
        .map(ToString::to_string)
        .ok_or_else(|| Error::protocol("a new user key has no key id"))?;
    let state = account_state(sync, sources, &new_key)?;
    let account_data = account_data(sync, sources, &new_key)?;
    let token = V2UpgradeToken {
        wrapped_user_key1: EncString::wrap_key(old_key, &new_key)?.to_string(),
        wrapped_user_key2: EncString::wrap_key(&new_key, old_key)?.to_string(),
    };
    let master_key_wrapped = EncString::wrap_key(&new_key, &master_key.stretch())?.to_string();
    let unlock_data = CommonUnlockData {
        emergency_access_unlock_data: Vec::new(),
        organization_account_recovery_unlock_data: Vec::new(),
        passkey_unlock_data: rotation
            .passkey_key_data
            .iter()
            .filter_map(|keyset| rotate_keyset(keyset, sources, &new_key).transpose())
            .map(|rotated| {
                rotated.map(
                    |(id, encrypted_user_key, encrypted_public_key)| PasskeyUnlock {
                        id,
                        encrypted_user_key,
                        encrypted_public_key,
                    },
                )
            })
            .collect::<Result<_>>()?,
        device_key_unlock_data: rotation
            .trusted_device_key_data
            .iter()
            .filter_map(|keyset| rotate_keyset(keyset, sources, &new_key).transpose())
            .map(|rotated| {
                rotated.map(|(device_id, encrypted_user_key, encrypted_public_key)| {
                    DeviceKeyUnlock {
                        device_id,
                        encrypted_user_key,
                        encrypted_public_key,
                    }
                })
            })
            .collect::<Result<_>>()?,
        v2_upgrade_token: Some(token.clone()),
    };
    let body = RotateUserKeys {
        wrapped_account_cryptographic_state: state.wrapped,
        unlock_data,
        account_data,
        unlock_method_data: UnlockMethodData {
            unlock_method: UNLOCK_METHOD_MASTER_PASSWORD,
            master_password_unlock_data: MasterPasswordUnlockData {
                salt: unlock.salt.clone(),
                kdf: unlock.kdf,
                master_key_wrapped_user_key: master_key_wrapped.clone(),
                contained_key_id: Some(new_key_id.clone()),
            },
            key_connector_key_wrapped_user_key: None,
        },
        old_user_key_id: sync
            .user_decryption
            .as_ref()
            .and_then(|decryption| decryption.user_key_id.clone()),
        new_user_key_id: Some(new_key_id),
    };
    Ok(Upgrade {
        body,
        switch: Switch {
            user_key: new_key,
            master_key_wrapped,
            private_key: state.private_key,
            account_keys: state.account_keys,
            verified: state.verified,
            token,
        },
    })
}

/// The keys a row of the account may be under: the V1 key, and on a retry the new key of the
/// earlier attempt.
#[derive(Clone, Copy)]
struct Sources<'a> {
    old: &'a SymmetricKey,
    pending: Option<&'a SymmetricKey>,
}

impl<'a> Sources<'a> {
    fn keys(self) -> impl Iterator<Item = &'a SymmetricKey> {
        std::iter::once(self.old).chain(self.pending)
    }

    fn decrypt(self, text: &str) -> Result<Zeroizing<Vec<u8>>> {
        let encrypted = parse(text)?;
        first_ok(self.keys().map(|key| encrypted.decrypt(key)))
    }

    /// Unset or empty is the empty text, as [`crate::keys::decrypt_text`] reads it.
    fn decrypt_text(self, text: &str) -> Result<Zeroizing<String>> {
        if text.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        let encrypted = parse(text)?;
        first_ok(self.keys().map(|key| encrypted.decrypt_string(key)))
    }
}

fn first_ok<T>(attempts: impl Iterator<Item = vk_crypto::Result<T>>) -> Result<T> {
    let mut last = None;
    for attempt in attempts {
        match attempt {
            Ok(value) => return Ok(value),
            Err(error) => last = Some(error),
        }
    }
    Err(last.map_or_else(|| Error::protocol("no key to try"), Into::into))
}

fn blocked(blocker: UpgradeBlocker) -> Error {
    UnsupportedEncryption::UpgradeBlocked(blocker).into()
}

fn personal(sync: &SyncResponse) -> impl Iterator<Item = &Cipher> {
    sync.ciphers
        .iter()
        .filter(|cipher| cipher.organization_id.is_none())
}

fn master_password_unlock(
    sync: &SyncResponse,
) -> Result<&vk_api::models::MasterPasswordUnlock, UpgradeBlocker> {
    sync.user_decryption
        .as_ref()
        .and_then(|decryption: &UserDecryption| decryption.master_password_unlock.as_ref())
        .ok_or(UpgradeBlocker::NoMasterPassword)
}

/// The master key from the server's salt and KDF, which the server checks the new unlock data
/// against. It has to open the server's wrapped user key to the key this session holds.
fn master_key(
    password: &Zeroizing<String>,
    unlock: &vk_api::models::MasterPasswordUnlock,
    old_key: &SymmetricKey,
) -> Result<MasterKey> {
    let kdf = Kdf::from_wire(
        unlock.kdf.kdf_type,
        unlock.kdf.iterations,
        unlock.kdf.memory,
        unlock.kdf.parallelism,
    )?;
    let master_key =
        MasterKey::derive_with_salt(password.as_bytes(), unlock.salt.as_bytes(), &kdf)?;
    let wrapped = unlock.wrapped_user_key().ok_or(Error::InvalidPassword)?;
    let opened = master_key
        .decrypt_user_key(&parse(wrapped)?)
        .map_err(|_| Error::InvalidPassword)?;
    if opened.to_bytes() != old_key.to_bytes() {
        return Err(Error::InvalidPassword);
    }
    Ok(master_key)
}

struct AccountState {
    wrapped: WrappedAccountState,
    private_key: String,
    account_keys: AccountKeys,
    verified: KnownState,
}

/// The RSA key pair rewrapped, a new signing key, and both signatures; verified like any V2
/// state from the server before it is sent.
fn account_state(
    sync: &SyncResponse,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<AccountState> {
    let private_der = sync
        .profile
        .private_key
        .as_deref()
        .ok_or_else(|| blocked(UpgradeBlocker::PrivateKeyUnreadable))
        .and_then(|wrapped| {
            sources
                .decrypt(wrapped)
                .map_err(|_| blocked(UpgradeBlocker::PrivateKeyUnreadable))
        })?;
    let private = PrivateKey::from_pkcs8_der(&private_der)
        .map_err(|_| blocked(UpgradeBlocker::PrivateKeyUnreadable))?;
    let public = private.public_key();
    let signing = SigningKey::generate();
    let private_key =
        EncString::encrypt_as(&private_der, new_key, ContentFormat::Pkcs8)?.to_string();
    let key_pair = PublicKeyEncryptionKeyPair {
        wrapped_private_key: Some(private_key.clone()),
        public_key: Some(STANDARD.encode(public.to_spki_der()?)),
        signed_public_key: Some(SignedPublicKey::sign(&public, &signing)?),
    };
    let signature_pair = SignatureKeyPair {
        wrapped_signing_key: Some(signing.wrap(new_key)?.to_string()),
        verifying_key: Some(STANDARD.encode(signing.verifying_key().to_cose()?)),
        signature_algorithm: Some(SIGNATURE_ALGORITHM.to_owned()),
    };
    let security_state = AccountSecurityState {
        security_state: Some(SecurityState::sign_initial(&signing)?),
        security_version: Some(SecurityState::INITIAL_VERSION),
    };
    let account_keys = AccountKeys {
        public_key_encryption_key_pair: Some(key_pair.clone()),
        signature_key_pair: Some(signature_pair.clone()),
        security_state: Some(security_state.clone()),
    };
    let verified = verify_account_state(
        new_key,
        Some(&private_key),
        Some(&account_keys),
        KnownState::default(),
    )?;
    Ok(AccountState {
        wrapped: WrappedAccountState {
            public_key_encryption_key_pair: key_pair,
            signature_key_pair: signature_pair,
            security_state,
        },
        private_key,
        account_keys,
        verified,
    })
}

fn account_data(
    sync: &SyncResponse,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<AccountData> {
    let ciphers = personal(sync)
        .map(|cipher| {
            rotate_cipher(cipher, sources, new_key).map_err(|error| {
                tracing::warn!(item = %cipher.id, %error, "an item can't be upgraded");
                blocked(item_blocker(&error))
            })
        })
        .collect::<Result<_>>()?;
    let folders = sync
        .folders
        .iter()
        .map(|folder| rotate_folder(folder, sources, new_key))
        .collect::<Result<_>>()
        .map_err(|_| blocked(UpgradeBlocker::ItemsUnreadable))?;
    let sends = sync
        .sends
        .iter()
        .map(|send| rotate_send(send, sources, new_key))
        .collect::<Result<_>>()
        .map_err(|_| blocked(UpgradeBlocker::ItemsUnreadable))?;
    Ok(AccountData {
        ciphers,
        folders,
        sends,
    })
}

const fn item_blocker(error: &Error) -> UpgradeBlocker {
    match error {
        Error::Crypto(_) => UpgradeBlocker::ItemsUnreadable,
        _ => UpgradeBlocker::ItemNotConvertible,
    }
}

/// A personal item as a sealed blob under its item key, the item key under the new user key.
/// An item without an item key gets one; its attachment keys and names, under the old user key
/// until now, move under the new item key (`attachments2`).
fn rotate_cipher(
    cipher: &Cipher,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<RotatedCipher> {
    if blob::is_blob(cipher) {
        return resend_sealed(cipher, sources, new_key);
    }
    let mut request = request_of(cipher)?;
    let wrapped_item_key = cipher.key.as_deref().filter(|key| !key.is_empty());
    let (item_key, attachments2) = if let Some(wrapped) = wrapped_item_key {
        let item_key = parse(wrapped)?.unwrap_key(sources.old)?;
        // Do not carry a URI whose checksum does not verify into the sealed blob. The upgrade
        // seals the login as the server served it, which would otherwise mint a fresh, valid
        // checksum over a secret the server moved into the URI field and defeat the read checks.
        if let Some(login) = request.login.as_mut()
            && let Some(uris) = login.uris.as_mut()
        {
            uris.retain(|uri| {
                crate::keys::decrypt_text(uri.uri.as_deref(), &item_key).is_ok_and(|text| {
                    !text.is_empty()
                        && crate::passthrough::uri_checksum_matches(
                            &text,
                            uri.uri_checksum.as_deref(),
                            &item_key,
                        )
                })
            });
        }
        seal_request(&mut request, &item_key)?;
        (item_key, None)
    } else {
        let item_key = new_key.derive_item_key(cipher.id.as_bytes());
        request.extra = carry(
            Some(&request.extra),
            Some(Rekey {
                old: sources.old,
                new: &item_key,
            }),
        )?;
        seal_request_from(&mut request, sources.old, &item_key)?;
        let attachments = rotate_attachments(cipher, sources.old, &item_key)?;
        (item_key, attachments)
    };
    request.key = Some(EncString::wrap_key(&item_key, new_key)?.to_string());
    if request
        .data
        .as_ref()
        .is_some_and(|data| data.len() > MAX_SEALED_DATA_LEN)
    {
        return Err(blocked(UpgradeBlocker::ItemNotConvertible));
    }
    Ok(RotatedCipher {
        id: cipher.id.clone(),
        request,
        attachments2,
    })
}

/// An item an interrupted attempt already sealed, sent again as the server holds it. Only one
/// whose item key is under the new key: a V1 account holds no other sealed item.
fn resend_sealed(
    cipher: &Cipher,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<RotatedCipher> {
    let wrapped = cipher
        .key
        .as_deref()
        .filter(|_| sources.pending.is_some())
        .ok_or_else(|| Error::protocol("a V1 account holds an item of the new format"))?;
    parse(wrapped)?.unwrap_key(new_key)?;
    let mut request = request_of(cipher)?;
    request.data = cipher
        .extra
        .get(blob::DATA)
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(RotatedCipher {
        id: cipher.id.clone(),
        request,
        attachments2: None,
    })
}

/// The stored item as an update body: folder, favorite, reprompt and archive date kept, and
/// whatever this client doesn't model carried, as [`crate::encrypt`] does for an edit.
fn request_of(cipher: &Cipher) -> Result<CipherRequest> {
    let mut extra = carry(Some(&cipher.extra), None)?;
    for name in REQUEST_OWNED {
        extra.remove(name);
    }
    Ok(CipherRequest {
        r#type: cipher.r#type,
        organization_id: None,
        folder_id: cipher.folder_id.clone(),
        name: cipher.name.clone(),
        notes: cipher.notes.clone(),
        favorite: cipher.favorite,
        reprompt: cipher.reprompt,
        key: cipher.key.clone(),
        login: cipher.login.clone(),
        card: cipher.card.clone(),
        identity: cipher.identity.clone(),
        secure_note: cipher.secure_note.clone(),
        ssh_key: cipher.ssh_key.clone(),
        bank_account: cipher.bank_account.clone(),
        drivers_license: cipher.drivers_license.clone(),
        passport: cipher.passport.clone(),
        fields: cipher.fields.clone(),
        password_history: cipher.password_history.clone(),
        last_known_revision_date: None,
        archived_date: cipher.archived_date.clone(),
        data: None,
        extra,
    })
}

/// An interrupted attempt may have moved some of them under `item_key` already.
fn rotate_attachments(
    cipher: &Cipher,
    old_key: &SymmetricKey,
    item_key: &SymmetricKey,
) -> Result<Option<BTreeMap<String, RotatedAttachment>>> {
    let sources = Sources {
        old: old_key,
        pending: Some(item_key),
    };
    let Some(attachments) = cipher.attachments.as_ref().filter(|list| !list.is_empty()) else {
        return Ok(None);
    };
    attachments
        .iter()
        .map(|attachment| {
            let key = attachment
                .key
                .as_deref()
                .ok_or_else(|| blocked(UpgradeBlocker::OldAttachments))?;
            let file_key = sources.decrypt(key)?;
            let file_name = sources.decrypt_text(attachment.file_name.as_deref().unwrap_or(""))?;
            Ok((
                attachment.id.clone(),
                RotatedAttachment {
                    file_name: encrypt_text(&file_name, item_key)?,
                    key: EncString::encrypt(&file_key, item_key)?.to_string(),
                },
            ))
        })
        .collect::<Result<_>>()
        .map(Some)
}

fn rotate_folder(
    folder: &Folder,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<RotatedFolder> {
    let name = sources.decrypt_text(&folder.name)?;
    Ok(RotatedFolder {
        id: folder.id.clone(),
        name: encrypt_text(&name, new_key)?,
    })
}

/// The Send as the server returned it with its seed under the new key; the server takes only
/// the key from a rotation, but reads the whole Send body.
fn rotate_send(send: &SendItem, sources: Sources<'_>, new_key: &SymmetricKey) -> Result<Value> {
    let key_seed = sources.decrypt(&send.key)?;
    let mut body = serde_json::to_value(send)?;
    body["key"] = Value::String(EncString::encrypt_octets(&key_seed, new_key)?.to_string());
    Ok(body)
}

/// A trusted device or passkey login: its public key, stored under the old user key, now under
/// the new one, and the new user key under that public key (upstream
/// `PartialRotateableKeyset::rotate_userkey`). One without both parts is not rotateable and is
/// left out, as upstream filters it.
fn rotate_keyset(
    keyset: &RotateableKeyset,
    sources: Sources<'_>,
    new_key: &SymmetricKey,
) -> Result<Option<(String, String, String)>> {
    let (Some(public_key), Some(_)) = (
        keyset.encrypted_public_key.as_deref(),
        keyset.encrypted_user_key.as_deref(),
    ) else {
        return Ok(None);
    };
    let der = sources.decrypt(public_key)?;
    let public = PublicKey::from_spki_der(&der)?;
    let encrypted_user_key = public.encrypt(&new_key.to_bytes())?.to_string();
    let encrypted_public_key =
        EncString::encrypt_as(&der, new_key, ContentFormat::SpkiPublicKey)?.to_string();
    Ok(Some((
        keyset.id.clone(),
        encrypted_user_key,
        encrypted_public_key,
    )))
}

#[cfg(test)]
mod tests;
