use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use rand::rngs::SysRng;
use rsa::Oaep;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Kdf, Result,
    cose::{self, SymmetricCoseKey},
    padding,
    primitives::fill_random,
};

const KEY_LEN: usize = 32;
const SERVER_HASH_ITERATIONS: u32 = 1;
const DERIVED_ITEM_KEY_SALT: &[u8] = b"vaultkeeper-derived-item-key";

/// 32-byte key derived from the master password; never leaves the client.
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    /// PBKDF2-SHA256(password, salt) or Argon2id(password, SHA-256(salt)).
    /// The salt is `email.trim().to_lowercase()`. Calls [`Kdf::validate`] first.
    pub fn derive(password: &[u8], email: &str, kdf: &Kdf) -> Result<Self> {
        let salt = email.trim().to_lowercase();
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        kdf.derive_into(password, salt.as_bytes(), &mut key)?;
        Ok(Self(key))
    }

    /// The KDF over `salt` exactly as given, which is how Bitwarden derives the key of a
    /// password-protected export (the salt is the export's base64 text). Unlike
    /// [`MasterKey::derive`] nothing is trimmed or lowercased, and stretching it gives the export key.
    pub fn derive_with_salt(password: &[u8], salt: &[u8], kdf: &Kdf) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        kdf.derive_into(password, salt, &mut key)?;
        Ok(Self(key))
    }

    /// Base64 of PBKDF2-SHA256(password = master key, salt = master password, 1 iteration);
    /// sent to the server as the login password.
    #[must_use]
    pub fn server_hash(&self, password: &[u8]) -> String {
        let mut hash = Zeroizing::new([0u8; KEY_LEN]);
        pbkdf2::pbkdf2_hmac::<Sha256>(&*self.0, password, SERVER_HASH_ITERATIONS, &mut *hash);
        STANDARD.encode(*hash)
    }

    /// HKDF-Expand(SHA-256) with info "enc" and "mac" (no extract step) into a 64-byte key.
    #[must_use]
    pub fn stretch(&self) -> SymmetricKey {
        let hkdf = Hkdf::<Sha256>::from_prk(&*self.0)
            .expect("a 32-byte PRK is long enough for HKDF-SHA256");
        let mut enc = Zeroizing::new([0u8; KEY_LEN]);
        let mut mac = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand(b"enc", &mut *enc)
            .expect("32 bytes is within the HKDF-SHA256 output limit");
        hkdf.expand(b"mac", &mut *mac)
            .expect("32 bytes is within the HKDF-SHA256 output limit");
        SymmetricKey(Inner::AesCbcHmac {
            enc,
            mac: Some(mac),
        })
    }

    /// Unwraps the account's protected user key (`Key` in the token response / profile).
    ///
    /// Type 2 is wrapped by the stretched key. Accounts created before key stretching still carry
    /// a type-0 user key wrapped by the raw master key, which [`MasterKey::stretch`] can't open.
    /// A V2 user key is a padded XAES-256-GCM COSE key inside a type-2 EncString; the master key
    /// never wraps with type 7, so that fails with [`Error::UnsupportedEncType`].
    pub fn decrypt_user_key(&self, protected: &EncString) -> Result<SymmetricKey> {
        let wrapping_key = match protected {
            EncString::AesCbc256 { .. } => SymmetricKey(Inner::AesCbcHmac {
                enc: self.0.clone(),
                mac: None,
            }),
            EncString::AesCbc256HmacSha256 { .. } | EncString::Rsa2048OaepSha1 { .. } => {
                self.stretch()
            }
            EncString::CoseEncrypt0 { .. } => return Err(Error::UnsupportedEncType(7)),
        };
        SymmetricKey::from_bytes(&protected.decrypt(&wrapping_key)?)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

/// The 16-byte id of a COSE key. Displays as lowercase hex, the form the server uses (for
/// example `userKeyId` and `containedKeyId`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KEY_ID_LEN]);

const KEY_ID_LEN: usize = 16;

impl KeyId {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        &self.0
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub(crate) fn generate() -> Self {
        let mut id = [0u8; KEY_ID_LEN];
        fill_random(&mut id);
        Self(id)
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// The algorithm of a [`SymmetricKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// AES-256-CBC with HMAC-SHA256 (64 bytes), or without a MAC key (32-byte legacy keys).
    AesCbcHmac,
    /// XAES-256-GCM in a COSE key: the user key of a V2 account.
    XAes256Gcm,
}

/// A symmetric key: the AES-CBC keys of V1 accounts, items and attachments, or the XAES-256-GCM
/// COSE key of a V2 account.
pub struct SymmetricKey(Inner);

enum Inner {
    /// 64 bytes = enc || mac; 32 bytes = legacy enc only.
    AesCbcHmac {
        enc: Zeroizing<[u8; KEY_LEN]>,
        mac: Option<Zeroizing<[u8; KEY_LEN]>>,
    },
    XAes256Gcm(CoseKey),
}

struct CoseKey {
    key: SymmetricCoseKey,
    /// The canonical unpadded COSE encoding, the plaintext when a COSE key wraps this one.
    encoded: Zeroizing<Vec<u8>>,
}

/// Byte-form COSE keys are padded to at least this length, so they never look like a 32- or
/// 64-byte AES-CBC key (sdk-internal `symmetric_crypto_key.rs` `to_encoded`).
const PADDED_COSE_KEY_MIN_LEN: usize = 2 * KEY_LEN + 1;

impl SymmetricKey {
    /// Fresh random 64-byte AES-CBC-HMAC key (for per-cipher keys).
    #[must_use]
    pub fn generate() -> Self {
        let mut enc = Zeroizing::new([0u8; KEY_LEN]);
        let mut mac = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(&mut *enc);
        fill_random(&mut *mac);
        Self(Inner::AesCbcHmac {
            enc,
            mac: Some(mac),
        })
    }

    /// A 64-byte AES-CBC-HMAC key derived from this key and `info` with HKDF-SHA256: the same
    /// inputs give the same key, so a retried operation can find a key it handed out before.
    #[must_use]
    pub fn derive_item_key(&self, info: &[u8]) -> Self {
        let secret = self.to_bytes();
        let hkdf = Hkdf::<Sha256>::new(Some(DERIVED_ITEM_KEY_SALT), &secret);
        let mut enc = Zeroizing::new([0u8; KEY_LEN]);
        let mut mac = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand_multi_info(&[info, b"enc"], &mut *enc)
            .expect("32 bytes is within the HKDF-SHA256 output limit");
        hkdf.expand_multi_info(&[info, b"mac"], &mut *mac)
            .expect("32 bytes is within the HKDF-SHA256 output limit");
        Self(Inner::AesCbcHmac {
            enc,
            mac: Some(mac),
        })
    }

    /// Fresh random XAES-256-GCM COSE key with a new key id, as a V2 user key is made upstream.
    #[must_use]
    pub fn generate_xaes_256_gcm() -> Self {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(&mut *k);
        Self::from_cose_key(SymmetricCoseKey {
            alg: cose::ALG_XAES_256_GCM,
            id: KeyId::generate(),
            ops: vec![
                cose::OP_DECRYPT,
                cose::OP_ENCRYPT,
                cose::OP_WRAP_KEY,
                cose::OP_UNWRAP_KEY,
            ],
            k,
        })
    }

    /// Accepts Bitwarden's byte form of a key: 64 bytes (enc || mac), 32 bytes (legacy, no MAC),
    /// or more than 64 bytes for a padded COSE key. COSE keys must be XAES-256-GCM; any other
    /// algorithm fails with [`Error::UnsupportedKeyAlgorithm`], so a content-encryption key can't
    /// pose as a user key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            len if len == 2 * KEY_LEN => {
                let (enc, mac) = bytes.split_at(KEY_LEN);
                Ok(Self(Inner::AesCbcHmac {
                    enc: copy_key(enc),
                    mac: Some(copy_key(mac)),
                }))
            }
            KEY_LEN => Ok(Self(Inner::AesCbcHmac {
                enc: copy_key(bytes),
                mac: None,
            })),
            len if len > 2 * KEY_LEN => Self::from_cose(padding::unpad(bytes)?),
            len => Err(Error::InvalidKeyLength(len)),
        }
    }

    /// An unpadded COSE_Key, the plaintext of a type-7 EncString with content type cose-key.
    pub(crate) fn from_cose(bytes: &[u8]) -> Result<Self> {
        let key = SymmetricCoseKey::decode(bytes)?;
        match key.alg {
            cose::ALG_XAES_256_GCM => Ok(Self::from_cose_key(key)),
            other => Err(Error::UnsupportedKeyAlgorithm(other)),
        }
    }

    fn from_cose_key(key: SymmetricCoseKey) -> Self {
        let encoded = key.encode();
        Self(Inner::XAes256Gcm(CoseKey { key, encoded }))
    }

    /// Bitwarden's byte form: the 64 (or 32) AES-CBC bytes, or the padded COSE encoding. COSE
    /// keys are re-encoded canonically when read, so the bytes are the same whichever way the key
    /// arrived (wrapped by the master key, by RSA, or unpadded inside a type-7 EncString).
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.0 {
            Inner::AesCbcHmac { enc, mac } => {
                // Full capacity up front: a reallocation would leave an unzeroized copy on the heap.
                let mut bytes = Zeroizing::new(Vec::with_capacity(2 * KEY_LEN));
                bytes.extend_from_slice(&**enc);
                if let Some(mac) = mac {
                    bytes.extend_from_slice(&**mac);
                }
                bytes
            }
            Inner::XAes256Gcm(key) => padding::pad(&key.encoded, PADDED_COSE_KEY_MIN_LEN),
        }
    }

    #[must_use]
    pub const fn algorithm(&self) -> KeyAlgorithm {
        match &self.0 {
            Inner::AesCbcHmac { .. } => KeyAlgorithm::AesCbcHmac,
            Inner::XAes256Gcm(_) => KeyAlgorithm::XAes256Gcm,
        }
    }

    /// The id of a COSE key; AES-CBC keys have none.
    #[must_use]
    pub const fn key_id(&self) -> Option<&KeyId> {
        match &self.0 {
            Inner::AesCbcHmac { .. } => None,
            Inner::XAes256Gcm(key) => Some(&key.key.id),
        }
    }

    #[must_use]
    pub const fn is_cose(&self) -> bool {
        matches!(self.0, Inner::XAes256Gcm(_))
    }

    /// The AES-CBC key and, unless it is a 32-byte legacy key, its MAC key. A COSE key fails
    /// with [`Error::WrongKeyType`].
    pub(crate) fn cbc_keys(&self) -> Result<(&[u8; KEY_LEN], Option<&[u8; KEY_LEN]>)> {
        match &self.0 {
            Inner::AesCbcHmac { enc, mac } => Ok((&**enc, mac.as_deref())),
            Inner::XAes256Gcm(_) => Err(Error::WrongKeyType),
        }
    }

    /// Like [`SymmetricKey::cbc_keys`], but a key without a MAC key fails with
    /// [`Error::MissingMacKey`].
    pub(crate) fn cbc_hmac_keys(&self) -> Result<(&[u8; KEY_LEN], &[u8; KEY_LEN])> {
        let (enc, mac) = self.cbc_keys()?;
        Ok((enc, mac.ok_or(Error::MissingMacKey)?))
    }

    /// The XAES-256-GCM key material, its id and its unpadded COSE encoding.
    pub(crate) fn cose(&self) -> Option<(&[u8; KEY_LEN], &KeyId, &[u8])> {
        match &self.0 {
            Inner::AesCbcHmac { .. } => None,
            Inner::XAes256Gcm(key) => Some((&key.key.k, &key.key.id, &key.encoded)),
        }
    }

    #[cfg(test)]
    pub(crate) fn enc_key(&self) -> &[u8; KEY_LEN] {
        self.cbc_keys().expect("an AES-CBC key").0
    }

    #[cfg(test)]
    pub(crate) fn mac_key(&self) -> Option<&[u8; KEY_LEN]> {
        self.cbc_keys().expect("an AES-CBC key").1
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Inner::AesCbcHmac { mac, .. } => f
                .debug_struct("SymmetricKey")
                .field("has_mac", &mac.is_some())
                .finish_non_exhaustive(),
            Inner::XAes256Gcm(key) => f
                .debug_struct("SymmetricKey")
                .field("algorithm", &KeyAlgorithm::XAes256Gcm)
                .field("key_id", &key.key.id)
                .finish_non_exhaustive(),
        }
    }
}

fn copy_key(bytes: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(bytes);
    key
}

/// RSA-2048 private key (PKCS#8 DER plaintext of the profile's `privateKey` EncString).
pub struct PrivateKey(rsa::PrivateKey);

/// Bitwarden's RSA keys, including the throwaway pair of a login with device request.
const RSA_BITS: usize = 2048;

impl PrivateKey {
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(der)
            .map(Self)
            .map_err(|_| Error::InvalidPrivateKey)
    }

    /// A fresh RSA-2048 key pair from the OS random number generator.
    pub fn generate() -> Result<Self> {
        rsa::PrivateKey::new(&mut SysRng, RSA_BITS)
            .map(Self)
            .map_err(|_| Error::Rsa)
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.to_public_key())
    }

    pub(crate) fn inner(&self) -> &rsa::PrivateKey {
        &self.0
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// RSA public key as Bitwarden sends it: SubjectPublicKeyInfo DER.
#[derive(Debug, Clone)]
pub struct PublicKey(rsa::PublicKey);

/// Same modulus and exponent, whatever the DER encoding they came in.
impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        use rsa::traits::PublicKeyParts;
        self.0.n() == other.0.n() && self.0.e() == other.0.e()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        <rsa::PublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(der)
            .map(Self)
            .map_err(|_| Error::InvalidPublicKey)
    }

    pub fn to_spki_der(&self) -> Result<Vec<u8>> {
        <rsa::PublicKey as rsa::pkcs8::EncodePublicKey>::to_public_key_der(&self.0)
            .map(|document| document.as_bytes().to_vec())
            .map_err(|_| Error::InvalidPublicKey)
    }

    /// Type 4 EncString (RSA-OAEP-SHA1), the form [`EncString::decrypt_with_private_key`] reads.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncString> {
        self.0
            .encrypt(&mut SysRng, Oaep::<Sha1>::new(), plaintext)
            .map(|data| EncString::Rsa2048OaepSha1 { data })
            .map_err(|_| Error::Rsa)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn nz(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).expect("test values are non-zero")
    }

    fn b64(text: &str) -> Vec<u8> {
        STANDARD.decode(text).expect("test vector is valid base64")
    }

    fn argon2(iterations: u32, memory_mib: u32, parallelism: u32) -> Kdf {
        Kdf::Argon2id {
            iterations: nz(iterations),
            memory_mib: nz(memory_mib),
            parallelism: nz(parallelism),
        }
    }

    // sdk-internal keys/kdf.rs `test_master_key_derive_pbkdf2`.
    const PBKDF2_MASTER_KEY: [u8; 32] = [
        31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167,
        254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
    ];

    #[test]
    fn derives_pbkdf2_master_key() {
        let kdf = Kdf::Pbkdf2 {
            iterations: nz(10_000),
        };
        let key = MasterKey::derive(b"67t9b5g67$%Dh89n", "test_key", &kdf).expect("valid KDF");
        assert_eq!(*key.0, PBKDF2_MASTER_KEY);
    }

    #[test]
    fn export_salt_is_used_verbatim() {
        let kdf = Kdf::Pbkdf2 {
            iterations: nz(10_000),
        };
        let given =
            MasterKey::derive_with_salt(b"67t9b5g67$%Dh89n", b"test_key", &kdf).expect("valid KDF");
        assert_eq!(*given.0, PBKDF2_MASTER_KEY);
        let mixed =
            MasterKey::derive_with_salt(b"67t9b5g67$%Dh89n", b"Test_Key", &kdf).expect("valid KDF");
        assert_ne!(*mixed.0, PBKDF2_MASTER_KEY);
        let argon =
            MasterKey::derive_with_salt(b"67t9b5g67$%Dh89n", b"test_key", &argon2(4, 32, 2))
                .expect("valid KDF");
        let normalized = MasterKey::derive(b"67t9b5g67$%Dh89n", "test_key", &argon2(4, 32, 2))
            .expect("valid KDF");
        assert_eq!(*argon.0, *normalized.0);
    }

    // sdk-internal keys/kdf.rs `test_master_key_derive_argon2`.
    #[test]
    fn derives_argon2id_master_key() {
        let key = MasterKey::derive(b"67t9b5g67$%Dh89n", "test_key", &argon2(4, 32, 2))
            .expect("valid KDF");
        assert_eq!(
            *key.0,
            [
                207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147,
                237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242
            ]
        );
    }

    // sdk-internal keys/master_key.rs `test_password_hash_pbkdf2`: the salt is trimmed and
    // lowercased, so all three spellings give the same hash.
    #[test]
    fn server_hash_pbkdf2_normalizes_email() {
        let kdf = Kdf::Pbkdf2 {
            iterations: nz(100_000),
        };
        for email in [
            "test@bitwarden.com",
            "TEST@bitwarden.com",
            " test@bitwarden.com",
        ] {
            let key = MasterKey::derive(b"asdfasdf", email, &kdf).expect("valid KDF");
            assert_eq!(
                key.server_hash(b"asdfasdf"),
                "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=",
                "email {email:?}"
            );
        }
    }

    // sdk-internal keys/master_key.rs `test_password_hash_argon2id`.
    #[test]
    fn server_hash_argon2id() {
        let key =
            MasterKey::derive(b"asdfasdf", "test_salt", &argon2(4, 32, 2)).expect("valid KDF");
        assert_eq!(
            key.server_hash(b"asdfasdf"),
            "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ="
        );
    }

    #[test]
    fn derive_rejects_kdf_below_minimum() {
        for kdf in [
            Kdf::Pbkdf2 {
                iterations: nz(4_999),
            },
            argon2(1, 16, 1),
            argon2(2, 15, 1),
        ] {
            let result = MasterKey::derive(b"password", "user@example.com", &kdf);
            assert!(
                matches!(result, Err(Error::KdfTooWeak(_))),
                "{kdf:?} accepted"
            );
        }
    }

    #[test]
    fn derive_rejects_kdf_above_maximum() {
        for kdf in [
            Kdf::Pbkdf2 {
                iterations: nz(2_000_001),
            },
            argon2(11, 16, 1),
            argon2(2, 1025, 1),
            argon2(2, 16, 17),
        ] {
            let result = MasterKey::derive(b"password", "user@example.com", &kdf);
            assert!(
                matches!(result, Err(Error::KdfOutOfRange(_))),
                "{kdf:?} accepted"
            );
        }
    }

    #[test]
    fn a_derived_item_key_depends_on_the_key_and_the_info_only() {
        let user_key = SymmetricKey::generate_xaes_256_gcm();
        let first = user_key.derive_item_key(b"item-1");
        assert_eq!(
            *first.to_bytes(),
            *user_key.derive_item_key(b"item-1").to_bytes()
        );
        assert_ne!(
            *first.to_bytes(),
            *user_key.derive_item_key(b"item-2").to_bytes()
        );
        let other = SymmetricKey::generate_xaes_256_gcm().derive_item_key(b"item-1");
        assert_ne!(*first.to_bytes(), *other.to_bytes());
        assert_eq!(first.to_bytes().len(), 2 * KEY_LEN);
        assert_ne!(first.enc_key(), first.mac_key().expect("a CBC-HMAC key"));
    }

    // sdk-internal keys/utils.rs `test_stretch_kdf_key`.
    #[test]
    fn stretches_master_key_with_hkdf_expand() {
        let stretched = MasterKey(Zeroizing::new(PBKDF2_MASTER_KEY)).stretch();
        assert_eq!(
            *stretched.enc_key(),
            [
                111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142,
                134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96
            ]
        );
        assert_eq!(
            stretched.mac_key(),
            Some(&[
                221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127,
                166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155
            ])
        );
    }

    // sdk-internal keys/master_key.rs `test_decrypt_cbc256`: legacy type-0 user key wrapped by
    // the raw (unstretched) master key.
    #[test]
    fn decrypts_legacy_type0_user_key_with_raw_master_key() {
        let raw: [u8; 32] = b64("hvBMMb1t79YssFZkpetYsM3deyVuQv4r88Uj9gvYe08=")
            .try_into()
            .expect("32-byte key");
        let protected: EncString = "0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s="
            .parse()
            .expect("valid EncString");

        let user_key = MasterKey(Zeroizing::new(raw))
            .decrypt_user_key(&protected)
            .expect("decrypts");

        assert_eq!(
            *user_key.enc_key(),
            [
                116, 170, 187, 43, 80, 212, 193, 202, 234, 181, 57, 66, 151, 249, 59, 47, 70, 16,
                57, 4, 170, 78, 85, 241, 152, 232, 91, 57, 9, 87, 209, 245,
            ]
        );
        assert_eq!(
            user_key.mac_key(),
            Some(&[
                40, 245, 106, 140, 2, 225, 138, 213, 98, 223, 92, 168, 135, 208, 22, 194, 31, 21,
                178, 252, 203, 198, 35, 174, 53, 218, 254, 151, 235, 57, 7, 98,
            ])
        );
    }

    #[test]
    fn decrypts_type2_user_key_with_stretched_master_key() {
        let master_key = MasterKey(Zeroizing::new(PBKDF2_MASTER_KEY));
        let user_key = SymmetricKey::generate();
        let protected =
            EncString::encrypt(&user_key.to_bytes(), &master_key.stretch()).expect("encrypts");

        let decrypted = master_key.decrypt_user_key(&protected).expect("decrypts");

        assert_eq!(decrypted.to_bytes(), user_key.to_bytes());
    }

    #[test]
    fn decrypt_user_key_rejects_type2_wrapped_by_raw_key() {
        let master_key = MasterKey(Zeroizing::new(PBKDF2_MASTER_KEY));
        let mut raw_as_key = PBKDF2_MASTER_KEY.to_vec();
        raw_as_key.extend_from_slice(&PBKDF2_MASTER_KEY);
        let wrong_wrapping = SymmetricKey::from_bytes(&raw_as_key).expect("64-byte key");
        let protected = EncString::encrypt(&SymmetricKey::generate().to_bytes(), &wrong_wrapping)
            .expect("encrypts");

        let result = master_key.decrypt_user_key(&protected);

        assert!(matches!(result, Err(Error::MacMismatch)));
    }

    #[test]
    fn generate_makes_distinct_64_byte_keys() {
        let first = SymmetricKey::generate();
        let second = SymmetricKey::generate();
        assert_eq!(first.to_bytes().len(), 64);
        assert!(first.mac_key().is_some());
        assert_ne!(first.to_bytes(), second.to_bytes());
    }

    #[test]
    fn from_bytes_splits_enc_and_mac() {
        let bytes: Vec<u8> = (0..64).collect();
        let key = SymmetricKey::from_bytes(&bytes).expect("64-byte key");
        assert_eq!(key.enc_key()[..], bytes[..32]);
        assert_eq!(key.mac_key().map(|mac| &mac[..]), Some(&bytes[32..]));
        assert_eq!(key.to_bytes().as_slice(), bytes.as_slice());
    }

    #[test]
    fn from_bytes_accepts_legacy_32_byte_key() {
        let bytes = [5u8; 32];
        let key = SymmetricKey::from_bytes(&bytes).expect("32-byte key");
        assert_eq!(*key.enc_key(), bytes);
        assert_eq!(key.mac_key(), None);
        assert_eq!(key.to_bytes().as_slice(), bytes.as_slice());
    }

    #[test]
    fn from_bytes_rejects_other_lengths() {
        for len in [0, 16, 31, 33, 48, 63] {
            let result = SymmetricKey::from_bytes(&vec![0u8; len]);
            assert!(
                matches!(result, Err(Error::InvalidKeyLength(got)) if got == len),
                "length {len} gave {result:?}"
            );
        }
        // Past 64 bytes it is a padded COSE key: zeros are not padding.
        for len in [65, 128] {
            let result = SymmetricKey::from_bytes(&vec![0u8; len]);
            assert!(
                matches!(result, Err(Error::InvalidPadding)),
                "length {len} gave {result:?}"
            );
        }
    }

    #[test]
    fn generated_xaes_keys_round_trip_through_their_byte_form() {
        let key = SymmetricKey::generate_xaes_256_gcm();
        assert_eq!(key.algorithm(), KeyAlgorithm::XAes256Gcm);
        let bytes = key.to_bytes();
        assert!(bytes.len() > 64);
        let back = SymmetricKey::from_bytes(&bytes).expect("own byte form");
        assert_eq!(back.to_bytes(), bytes);
        assert_eq!(back.key_id(), key.key_id());
        assert!(matches!(back.cbc_keys(), Err(Error::WrongKeyType)));
        assert_eq!(
            format!("{key:?}"),
            format!(
                "SymmetricKey {{ algorithm: XAes256Gcm, key_id: KeyId({}), .. }}",
                key.key_id().expect("COSE key id")
            )
        );
    }

    #[test]
    fn private_key_rejects_invalid_der() {
        for der in [&b""[..], b"not a key", &[0x30, 0x03, 0x02, 0x01, 0x00]] {
            assert!(matches!(
                PrivateKey::from_pkcs8_der(der),
                Err(Error::InvalidPrivateKey)
            ));
        }
    }

    #[test]
    fn debug_output_hides_key_material() {
        let key = SymmetricKey::from_bytes(&[0xAB; 64]).expect("64-byte key");
        let master_key = MasterKey(Zeroizing::new([0xAB; 32]));
        assert_eq!(format!("{key:?}"), "SymmetricKey { has_mac: true, .. }");
        assert_eq!(format!("{master_key:?}"), "MasterKey(..)");
    }

    #[test]
    fn private_key_debug_output_is_redacted() {
        let key = PrivateKey::generate().expect("generates");
        assert_eq!(format!("{key:?}"), "PrivateKey(..)");
    }

    #[test]
    fn a_generated_key_pair_round_trips_a_type_4_enc_string() {
        let private = PrivateKey::generate().expect("key generation");
        let der = private.public_key().to_spki_der().expect("SPKI");
        let public = PublicKey::from_spki_der(&der).expect("parse SPKI");
        let sealed = public.encrypt(b"user key bytes").expect("encrypt");
        let parsed: EncString = sealed.to_string().parse().expect("type 4 wire form");
        assert!(sealed.to_string().starts_with("4."));
        assert_eq!(
            parsed
                .decrypt_with_private_key(&private)
                .expect("decrypt")
                .as_slice(),
            b"user key bytes"
        );
    }

    #[test]
    fn garbage_is_not_a_public_key() {
        assert!(matches!(
            PublicKey::from_spki_der(b"not der"),
            Err(Error::InvalidPublicKey)
        ));
    }
}
