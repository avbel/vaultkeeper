//! Keys held while unlocked: the user key and every organization key. All of them zeroize on drop.
//!
//! On Linux they rest encrypted in a `secure_memory` store whose own key lives in `memfd_secret`
//! memory (keyctl or mlock when that is missing), so a memory dump or a same-user `/proc/<pid>/mem`
//! read of the heap finds only ciphertext; each use decrypts a short-lived copy (linux-plan.md,
//! "vault key in memory"). macOS and Windows keep them as plain zeroizing values, as before.

use std::{ops::Deref, str::FromStr};

use vk_api::models::{Cipher, ProfileOrganization};
use vk_crypto::{ContentFormat, EncString, PrivateKey, SymmetricKey};
use zeroize::Zeroizing;

use crate::{Error, Result, UnsupportedEncryption, store::KnownState};

pub(crate) struct KeyRing {
    slots: Slots,
    /// The user key is a V2 (COSE) key.
    cose_user_key: bool,
    /// The account state verified for this ring, merged with what the device knew before.
    state: KnownState,
}

/// How personal items (no organization) may be written with this ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteMode {
    /// Field-level type-2 encryption, as V1 accounts store items.
    Legacy,
    /// Sealed blobs ([`crate::blob::seal_request`]), as official clients write personal items of
    /// a V2 account at security version 2.
    Blob,
    /// Not at all, for this reason.
    Refused(UnsupportedEncryption),
}

/// The highest security version this client understands.
const SUPPORTED_SECURITY_VERSION: u64 = 2;
/// From this security version on, personal items are sealed blobs (upstream
/// `BLOB_SECURITY_VERSION`).
const BLOB_SECURITY_VERSION: u64 = 2;

const USER_SLOT: &str = "user";
/// The V1 user key this device upgraded the account from, while the vault in memory is still the
/// one from before the switch. A rebuilt ring (the next sync) drops it: kept longer, it would
/// read V1 rows a server sends back after the upgrade (a restored database) without a warning.
const RETIRED_SLOT: &str = "retired-user";

fn org_slot(id: &str) -> String {
    format!("org:{id}")
}

#[cfg(not(target_os = "linux"))]
#[derive(Default)]
struct Slots(std::collections::HashMap<String, SymmetricKey>);

#[cfg(not(target_os = "linux"))]
impl Slots {
    fn put(&mut self, id: String, key: SymmetricKey) {
        self.0.insert(id, key);
    }

    fn get(&self, id: &str) -> Option<CipherKey<'_>> {
        self.0.get(id).map(CipherKey::Shared)
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct Slots(std::sync::Mutex<secure_memory::EncryptedMemoryStore<String>>);

#[cfg(target_os = "linux")]
impl Slots {
    fn put(&mut self, id: String, key: SymmetricKey) {
        use secure_memory::SecureMemoryStore as _;
        let bytes = key.to_bytes();
        // The plain key zeroizes here; only the store's ciphertext stays.
        drop(key);
        self.0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(id, &bytes);
    }

    fn get(&self, id: &str) -> Option<CipherKey<'_>> {
        use secure_memory::SecureMemoryStore as _;
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id.to_owned())
            .unwrap_or_else(|error| fail_closed(&format!("tampered: {error:?}")))
            .map(Zeroizing::new)?;
        let key = SymmetricKey::from_bytes(&bytes)
            .unwrap_or_else(|error| fail_closed(&format!("a stored key does not parse: {error}")));
        Some(CipherKey::Own(key))
    }
}

/// A key ring that cannot hand out its keys must not carry on: without them the vault would look
/// logged out or empty, and a tampered store may be an attack in progress.
fn fail_closed(why: &str) -> ! {
    tracing::error!(why, "the in-memory key ring is unusable; stopping");
    std::process::abort()
}

/// The key a cipher's fields are encrypted with: its own per-item key, or the user/org key for
/// legacy items without one.
pub(crate) enum CipherKey<'a> {
    // Linux hands out decrypted copies only (see `Slots`).
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Shared(&'a SymmetricKey),
    Own(SymmetricKey),
}

impl Deref for CipherKey<'_> {
    type Target = SymmetricKey;

    fn deref(&self) -> &SymmetricKey {
        match self {
            Self::Shared(key) => key,
            Self::Own(key) => key,
        }
    }
}

impl KeyRing {
    /// Decrypts the RSA private key (if any) with the user key and unwraps each org key with it.
    /// Org keys already present in `previous` are copied instead of paying for RSA again.
    pub(crate) fn build(
        user: SymmetricKey,
        private_key: Option<&str>,
        orgs: &[ProfileOrganization],
        previous: Option<&Self>,
    ) -> Result<Self> {
        let mut ring = Self {
            slots: Slots::default(),
            cose_user_key: user.is_cose(),
            state: previous.map(|old| old.state).unwrap_or_default(),
        };
        ring.slots.put(USER_SLOT.to_owned(), user);
        let mut rsa: Option<PrivateKey> = None;
        for org in orgs {
            if let Some(key) = previous.and_then(|old| old.org(&org.id)) {
                ring.slots.put(org_slot(&org.id), copy_key(&key)?);
                continue;
            }
            let Some(wrapped) = org.key.as_deref() else {
                continue;
            };
            if rsa.is_none() {
                let Some(private_key) = private_key else {
                    tracing::warn!("organization key present but the account has no private key");
                    break;
                };
                rsa = Some(decrypt_private_key(private_key, &ring.user())?);
            }
            if let Some(rsa) = &rsa {
                match unwrap_org_key(wrapped, rsa) {
                    Ok(key) => ring.slots.put(org_slot(&org.id), key),
                    Err(error) => tracing::warn!(%error, "could not decrypt an organization key"),
                }
            }
        }
        Ok(ring)
    }

    #[cfg(test)]
    pub(crate) fn with_org(mut self, id: &str, key: SymmetricKey) -> Self {
        self.slots.put(org_slot(id), key);
        self
    }

    /// Always present: `build` stores it first.
    pub(crate) fn user(&self) -> CipherKey<'_> {
        self.slots
            .get(USER_SLOT)
            .unwrap_or_else(|| fail_closed("the user key is missing"))
    }

    /// Keeps `retired` to read personal data still under it; ignored unless this is a V2 ring.
    #[must_use]
    pub(crate) fn with_retired(mut self, retired: Option<SymmetricKey>) -> Self {
        if let Some(retired) = retired.filter(|key| self.cose_user_key && !key.is_cose()) {
            self.slots.put(RETIRED_SLOT.to_owned(), retired);
        }
        self
    }

    fn retired(&self) -> Option<CipherKey<'_>> {
        self.slots.get(RETIRED_SLOT)
    }

    /// The vault this ring reads is from before this device's upgrade: nothing may be written
    /// from it (a Send's seed or an attachment would go out under the old key).
    pub(crate) fn holds_retired(&self) -> bool {
        self.retired().is_some()
    }

    /// Opens personal data with the user key, or with the retired V1 key for data saved before
    /// this device upgraded the account and not synced since.
    pub(crate) fn open_personal<T>(&self, open: impl Fn(&SymmetricKey) -> Result<T>) -> Result<T> {
        open(&self.user()).or_else(|error| match self.retired() {
            Some(retired) => open(&retired),
            None => Err(error),
        })
    }

    pub(crate) fn org(&self, id: &str) -> Option<CipherKey<'_>> {
        self.slots.get(&org_slot(id))
    }

    /// The user key for personal items, the org key for org items.
    pub(crate) fn base_key(&self, organization_id: Option<&str>) -> Result<CipherKey<'_>> {
        match organization_id {
            None => Ok(self.user()),
            Some(id) => self.org(id).ok_or(Error::Crypto(vk_crypto::Error::Decrypt)),
        }
    }

    /// Records the account state verified for this ring.
    #[must_use]
    pub(crate) fn with_state(mut self, state: KnownState) -> Self {
        self.state = self.state.merged(state);
        self
    }

    pub(crate) const fn state(&self) -> KnownState {
        self.state
    }

    /// How personal items are written: field by field for a V1 account, as sealed blobs for a V2
    /// account from security version 2 (upstream `should_use_blob_encryption`), and not at all
    /// above the newest security version this client knows, or when the V2 state is unverified.
    pub(crate) fn personal_writes(&self) -> WriteMode {
        if !self.cose_user_key {
            return WriteMode::Legacy;
        }
        match self.state.security_version {
            Some(version) if version > SUPPORTED_SECURITY_VERSION => {
                WriteMode::Refused(UnsupportedEncryption::SecurityVersionNewer(version))
            }
            Some(version) if version >= BLOB_SECURITY_VERSION => WriteMode::Blob,
            Some(_) => WriteMode::Legacy,
            // Unreachable once the account state verified; never write unverified.
            None => WriteMode::Refused(UnsupportedEncryption::KeysTampered),
        }
    }

    /// Fails unless an item in `organization_id` (none: the personal vault) may be written.
    pub(crate) fn check_writes(&self, organization_id: Option<&str>) -> Result<()> {
        match (organization_id, self.personal_writes()) {
            (None, WriteMode::Refused(reason)) => Err(reason.into()),
            _ => Ok(()),
        }
    }

    /// The item key: wrapped by the user or org key (type 2, or type 7 under a V2 user key),
    /// or the user or org key itself for legacy items without one.
    pub(crate) fn cipher_key(&self, cipher: &Cipher) -> Result<CipherKey<'_>> {
        let personal = cipher.organization_id.is_none();
        let base = self.base_key(cipher.organization_id.as_deref())?;
        match cipher.key.as_deref() {
            Some(wrapped) if !wrapped.is_empty() => {
                let wrapped = parse(wrapped)?;
                if personal {
                    return Ok(CipherKey::Own(
                        self.open_personal(|key| Ok(wrapped.unwrap_key(key)?))?,
                    ));
                }
                Ok(CipherKey::Own(wrapped.unwrap_key(&base)?))
            }
            // The upgrade gives every personal item a key, so one without is from before it.
            _ if personal => Ok(self.retired().unwrap_or(base)),
            _ => Ok(base),
        }
    }

    pub(crate) fn user_key_copy(&self) -> Result<SymmetricKey> {
        copy_key(&self.user())
    }
}

pub(crate) fn copy_key(key: &SymmetricKey) -> Result<SymmetricKey> {
    Ok(SymmetricKey::from_bytes(&key.to_bytes())?)
}

/// The RSA private key: type 2 under a V1 user key, type 7 with content type pkcs8 under a V2 one.
pub(crate) fn decrypt_private_key(protected: &str, user: &SymmetricKey) -> Result<PrivateKey> {
    let protected = parse(protected)?;
    let der = match protected {
        EncString::CoseEncrypt0 { .. } => protected.decrypt_as(user, ContentFormat::Pkcs8)?,
        _ => protected.decrypt(user)?,
    };
    Ok(PrivateKey::from_pkcs8_der(&der)?)
}

fn unwrap_org_key(wrapped: &str, rsa: &PrivateKey) -> Result<SymmetricKey> {
    let bytes = parse(wrapped)?.decrypt_with_private_key(rsa)?;
    Ok(SymmetricKey::from_bytes(&bytes)?)
}

pub(crate) fn parse(text: &str) -> Result<EncString> {
    Ok(EncString::from_str(text)?)
}

/// Decrypts an optional EncString field; a missing or empty field is the empty string.
pub(crate) fn decrypt_text(field: Option<&str>, key: &SymmetricKey) -> Result<Zeroizing<String>> {
    match field {
        Some(text) if !text.is_empty() => Ok(parse(text)?.decrypt_string(key)?),
        _ => Ok(Zeroizing::new(String::new())),
    }
}

/// Encrypts a field, leaving empty values unset like the official clients do.
pub(crate) fn encrypt_opt(plain: &str, key: &SymmetricKey) -> Result<Option<String>> {
    if plain.is_empty() {
        return Ok(None);
    }
    encrypt_text(plain, key).map(Some)
}

/// Type 2 under an AES-CBC key; type 7 (padded UTF-8) under a V2 user key, as folder names are.
pub(crate) fn encrypt_text(plain: &str, key: &SymmetricKey) -> Result<String> {
    Ok(EncString::encrypt_text(plain, key)?.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const RSA_PRIVATE_DER: &[u8] = include_bytes!("../tests/fixtures/rsa_private.der");
    pub(crate) const ORG_KEY: &[u8] = include_bytes!("../tests/fixtures/org_key.bin");
    /// `ORG_KEY` wrapped with OpenSSL (`pkeyutl -encrypt`, OAEP, SHA-1) under the fixture key.
    pub(crate) const ORG_KEY_RSA: &str = include_str!("../tests/fixtures/org_key_rsa.txt");

    /// After this device's upgrade, until a sync brings the V2 vault, memory and `vault.json`
    /// hold the V1 rows: they open with the retired key, and nothing else does.
    #[test]
    fn a_v2_ring_opens_rows_still_under_the_retired_v1_key() {
        let v1 = crate::testutil::ring();
        let (keyed, _) = crate::testutil::keyed("keyed", 2, "Keyed", &v1);
        let keyless = crate::testutil::legacy_login("legacy", "Legacy", "pw", &v1);
        let folder = crate::testutil::folder("folder-1", "Work", &v1);
        let new_key = SymmetricKey::generate_xaes_256_gcm();
        let without = KeyRing::build(copy_key(&new_key).unwrap(), None, &[], None).unwrap();
        let with = KeyRing::build(copy_key(&new_key).unwrap(), None, &[], None)
            .unwrap()
            .with_retired(Some(v1.user_key_copy().unwrap()));

        let name = |ring: &KeyRing, cipher: &Cipher| -> Result<Zeroizing<String>> {
            let key = ring.cipher_key(cipher)?;
            decrypt_text(cipher.name.as_deref(), &key)
        };
        assert_eq!(name(&with, &keyed).unwrap().as_str(), "Keyed");
        assert_eq!(name(&with, &keyless).unwrap().as_str(), "Legacy");
        assert_eq!(
            with.open_personal(|key| decrypt_text(Some(&folder.name), key))
                .unwrap()
                .as_str(),
            "Work"
        );
        assert!(name(&without, &keyed).is_err());
        assert!(name(&without, &keyless).is_err());

        assert!(with.holds_retired() && !without.holds_retired());
        let rebuilt = KeyRing::build(copy_key(&new_key).unwrap(), None, &[], Some(&with)).unwrap();
        assert!(!rebuilt.holds_retired(), "the next sync drops it");
        assert!(name(&rebuilt, &keyed).is_err());
        let v1_ring = crate::testutil::ring().with_retired(Some(SymmetricKey::generate()));
        assert!(
            v1_ring.retired().is_none(),
            "a V1 ring has nothing to retire"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hands_out_decrypted_copies_of_the_stored_key() {
        let ring = crate::testutil::ring();
        let first = ring.user();
        assert!(
            matches!(first, CipherKey::Own(_)),
            "no plain key stays resident"
        );
        assert_eq!(first.to_bytes(), ring.user().to_bytes());
        assert_eq!(ring.user_key_copy().unwrap().to_bytes(), first.to_bytes());
    }

    fn org(id: &str, key: Option<&str>) -> ProfileOrganization {
        ProfileOrganization {
            id: id.into(),
            name: "Org".into(),
            key: key.map(str::to_owned),
        }
    }

    #[test]
    fn org_keys_are_unwrapped_with_the_rsa_key_produced_by_openssl() {
        let user = SymmetricKey::generate();
        let private_key = EncString::encrypt(RSA_PRIVATE_DER, &user)
            .unwrap()
            .to_string();
        let ring = KeyRing::build(
            user,
            Some(&private_key),
            &[org("o1", Some(ORG_KEY_RSA.trim())), org("o2", None)],
            None,
        )
        .unwrap();
        assert_eq!(&*ring.org("o1").unwrap().to_bytes(), ORG_KEY);
        assert!(ring.org("o2").is_none());
        assert!(ring.base_key(Some("o2")).is_err());

        let rebuilt = KeyRing::build(
            ring.user_key_copy().unwrap(),
            None,
            &[org("o1", Some(ORG_KEY_RSA.trim()))],
            Some(&ring),
        )
        .unwrap();
        assert_eq!(&*rebuilt.org("o1").unwrap().to_bytes(), ORG_KEY);
    }

    #[test]
    fn private_key_under_another_user_key_fails_the_mac() {
        let private_key = EncString::encrypt(RSA_PRIVATE_DER, &SymmetricKey::generate())
            .unwrap()
            .to_string();
        let error = KeyRing::build(
            SymmetricKey::generate(),
            Some(&private_key),
            &[org("o1", Some(ORG_KEY_RSA.trim()))],
            None,
        )
        .err();
        assert!(matches!(
            error,
            Some(Error::Crypto(vk_crypto::Error::MacMismatch))
        ));
    }

    #[test]
    fn cipher_key_prefers_the_item_key() {
        let ring = KeyRing::build(SymmetricKey::generate(), None, &[], None).unwrap();
        let item = SymmetricKey::generate();
        let wrapped = EncString::encrypt(&item.to_bytes(), &ring.user())
            .unwrap()
            .to_string();
        let with_key = Cipher {
            key: Some(wrapped),
            ..Cipher::default()
        };
        assert_eq!(
            ring.cipher_key(&with_key).unwrap().to_bytes(),
            item.to_bytes()
        );

        let legacy = Cipher::default();
        assert_eq!(
            ring.cipher_key(&legacy).unwrap().to_bytes(),
            ring.user().to_bytes()
        );
    }

    #[test]
    fn optional_fields_round_trip_and_empty_means_unset() {
        let key = SymmetricKey::generate();
        assert_eq!(encrypt_opt("", &key).unwrap(), None);
        let enc = encrypt_opt("hunter2", &key).unwrap();
        assert_eq!(&*decrypt_text(enc.as_deref(), &key).unwrap(), "hunter2");
        assert_eq!(&*decrypt_text(None, &key).unwrap(), "");
        assert_eq!(&*decrypt_text(Some(""), &key).unwrap(), "");
        assert!(decrypt_text(Some("garbage"), &key).is_err());
    }

    #[test]
    fn personal_writes_are_blobs_for_v2_accounts_up_to_security_version_2() {
        let legacy = crate::testutil::ring();
        assert!(matches!(legacy.personal_writes(), WriteMode::Legacy));
        assert!(legacy.check_writes(None).is_ok());

        let user = crate::testutil::vectors::v2_user();
        let v2 = crate::testutil::vectors::v2_ring(&user);
        assert_eq!(v2.personal_writes(), WriteMode::Blob);
        assert!(v2.check_writes(None).is_ok());
        assert!(v2.check_writes(Some("org")).is_ok());
        let newer = v2.with_state(KnownState {
            v2: true,
            security_version: Some(3),
        });
        assert!(matches!(
            newer.check_writes(None),
            Err(Error::UnsupportedEncryption(
                UnsupportedEncryption::SecurityVersionNewer(3)
            ))
        ));
        // Folder names and other user-key text are type 7 under a V2 user key.
        let name = encrypt_text("Work", &newer.user()).unwrap();
        assert!(name.starts_with("7."), "{name}");
        assert_eq!(&*decrypt_text(Some(&name), &newer.user()).unwrap(), "Work");
    }
}
