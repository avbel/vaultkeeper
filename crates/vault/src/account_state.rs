//! Verifies the account's cryptographic state before any key ring is built from it: at login (by
//! password or by another device), at every unlock (password, PIN, biometric, offline too, from
//! the cached record) and at every sync (sdk-internal `account_cryptographic_state.rs`).
//!
//! A V1 account has an AES-CBC user key and a type-2 private key, and nothing signed. A V2 account
//! has an XAES-256-GCM user key, a type-7 private key, and an ML-DSA-44 signing key that signs the
//! RSA public key and the security state; all three are required. The server's `verifyingKey` and
//! `securityVersion` are never used: the verifying key is derived from the decrypted signing key.
//!
//! Account state only moves forward. Once this device verified a V2 state, V1 state or a lower
//! security version is a downgrade by the server and refused, until the user logs out.

use vk_api::models::AccountKeys;
use vk_crypto::{
    ContentFormat, EncString, PrivateKey, SymmetricKey,
    signing::{SecurityState, SignedPublicKey, SigningKey},
};

use crate::{Error, Result, UnsupportedEncryption, keys::parse, store::KnownState};

/// Checks that `user_key` opens the account state the server sent, and that a V2 state is signed
/// by the account's own signing key. Returns the verified state.
///
/// Fails with `KeysChanged` when the user key no longer opens the private key (a rotation or a
/// V1 to V2 upgrade elsewhere), and with `KeysTampered` when the state is inconsistent, its
/// signatures don't verify, or it is older than `known`.
pub(crate) fn verify_account_state(
    user_key: &SymmetricKey,
    private_key: Option<&str>,
    account_keys: Option<&AccountKeys>,
    known: KnownState,
) -> Result<KnownState> {
    let parts = V2Parts::of(account_keys);
    let listed = account_keys
        .and_then(|keys| keys.public_key_encryption_key_pair.as_ref())
        .and_then(|pair| pair.wrapped_private_key.as_deref());
    if let (Some(private_key), Some(listed)) = (private_key, listed)
        && private_key != listed
    {
        return Err(tampered());
    }
    let Some(private_key) = private_key else {
        // Accounts from before key pairs: never V2, which always has one.
        if known.v2 || user_key.is_cose() || parts.any() {
            return Err(tampered());
        }
        return Ok(KnownState::default());
    };
    let protected = parse(private_key)?;
    if !matches!(protected, EncString::CoseEncrypt0 { .. }) {
        if known.v2 || parts.any() || user_key.is_cose() {
            return Err(tampered());
        }
        protected.decrypt(user_key).map_err(key_changed)?;
        return Ok(KnownState::default());
    }
    if !user_key.is_cose() {
        return Err(UnsupportedEncryption::KeysChanged.into());
    }
    let (Some(wrapped_signing_key), Some(signed_public_key), Some(security_state)) = (
        parts.signing_key,
        parts.signed_public_key,
        parts.security_state,
    ) else {
        return Err(tampered());
    };
    let der = protected
        .decrypt_as(user_key, ContentFormat::Pkcs8)
        .map_err(key_changed)?;
    let private = PrivateKey::from_pkcs8_der(&der).map_err(|_| tampered())?;
    let signing_key = parse(wrapped_signing_key)
        .and_then(|wrapped| Ok(SigningKey::unwrap(&wrapped, user_key)?))
        .map_err(|_| tampered())?;
    let verifying_key = signing_key.verifying_key();
    drop(signing_key);
    let public =
        SignedPublicKey::verify(signed_public_key, &verifying_key).map_err(|_| tampered())?;
    if public != private.public_key() {
        return Err(tampered());
    }
    let version = SecurityState::verify(security_state, &verifying_key)
        .map_err(|_| tampered())?
        .version();
    if known.security_version.is_some_and(|seen| version < seen) {
        return Err(tampered());
    }
    Ok(KnownState {
        v2: true,
        security_version: Some(version),
    })
}

fn tampered() -> Error {
    UnsupportedEncryption::KeysTampered.into()
}

/// A user key that no longer opens the private key: a MAC or AEAD failure, or a key of the other
/// kind or with another id.
fn key_changed(error: vk_crypto::Error) -> Error {
    match error {
        vk_crypto::Error::MacMismatch
        | vk_crypto::Error::Decrypt
        | vk_crypto::Error::WrongKeyType
        | vk_crypto::Error::WrongKeyId
        | vk_crypto::Error::UnsupportedCoseAlgorithm(_) => {
            UnsupportedEncryption::KeysChanged.into()
        }
        vk_crypto::Error::UnsupportedContentType | vk_crypto::Error::ContentFormatRequired => {
            tampered()
        }
        other => Error::Crypto(other),
    }
}

/// The parts only a V2 account has; a V1 state carrying any of them is inconsistent.
struct V2Parts<'a> {
    signing_key: Option<&'a str>,
    signed_public_key: Option<&'a str>,
    security_state: Option<&'a str>,
}

impl<'a> V2Parts<'a> {
    fn of(keys: Option<&'a AccountKeys>) -> Self {
        let present = |text: Option<&'a String>| text.map(String::as_str).filter(|s| !s.is_empty());
        Self {
            signing_key: present(
                keys.and_then(|keys| keys.signature_key_pair.as_ref())
                    .and_then(|pair| pair.wrapped_signing_key.as_ref()),
            ),
            signed_public_key: present(
                keys.and_then(|keys| keys.public_key_encryption_key_pair.as_ref())
                    .and_then(|pair| pair.signed_public_key.as_ref()),
            ),
            security_state: present(
                keys.and_then(|keys| keys.security_state.as_ref())
                    .and_then(|state| state.security_state.as_ref()),
            ),
        }
    }

    const fn any(&self) -> bool {
        self.signing_key.is_some()
            || self.signed_public_key.is_some()
            || self.security_state.is_some()
    }
}

#[cfg(test)]
mod tests {
    use vk_api::models::AccountKeys;
    use vk_crypto::SymmetricKey;

    use super::*;
    use crate::testutil::vectors::{account_keys, private_key, user_key, v2_user};

    fn verify(
        key: &SymmetricKey,
        private: Option<&str>,
        keys: Option<&AccountKeys>,
        known: KnownState,
    ) -> std::result::Result<KnownState, UnsupportedEncryption> {
        verify_account_state(key, private, keys, known).map_err(|error| match error {
            Error::UnsupportedEncryption(reason) => reason,
            other => panic!("not a refusal: {other:?}"),
        })
    }

    const V2_KNOWN: KnownState = KnownState {
        v2: true,
        security_version: Some(2),
    };

    #[test]
    fn the_vector_account_verifies_as_v2() {
        let user = v2_user();
        let keys = account_keys(&user);
        let state = verify(
            &user_key(&user),
            Some(private_key(&user)),
            Some(&keys),
            KnownState::default(),
        )
        .unwrap();
        assert_eq!(state, V2_KNOWN);
        // Seen again: nothing new.
        let again = verify(
            &user_key(&user),
            Some(private_key(&user)),
            Some(&keys),
            state,
        );
        assert_eq!(again, Ok(V2_KNOWN));
    }

    #[test]
    fn a_v1_account_has_nothing_to_verify() {
        let key = SymmetricKey::generate();
        assert_eq!(
            verify(&key, None, None, KnownState::default()),
            Ok(KnownState::default())
        );
        assert_eq!(
            verify(
                &key,
                None,
                Some(&AccountKeys::default()),
                KnownState::default()
            ),
            Ok(KnownState::default())
        );
    }

    #[test]
    fn missing_or_swapped_signatures_are_tampering() {
        let user = v2_user();
        let key = user_key(&user);
        let private = Some(private_key(&user));
        let mut unsigned = account_keys(&user);
        unsigned.signature_key_pair = None;
        let mut no_state = account_keys(&user);
        no_state.security_state = None;
        let mut swapped = account_keys(&user);
        let pair = swapped.public_key_encryption_key_pair.as_mut().unwrap();
        pair.signed_public_key = swapped
            .security_state
            .as_ref()
            .unwrap()
            .security_state
            .clone();
        let mut other_private = account_keys(&user);
        other_private
            .public_key_encryption_key_pair
            .as_mut()
            .unwrap()
            .wrapped_private_key = Some("7.AAAA".to_owned());
        for keys in [unsigned, no_state, swapped, other_private] {
            assert_eq!(
                verify(&key, private, Some(&keys), KnownState::default()),
                Err(UnsupportedEncryption::KeysTampered)
            );
        }
        assert_eq!(
            verify(&key, private, None, KnownState::default()),
            Err(UnsupportedEncryption::KeysTampered)
        );
    }

    #[test]
    fn a_downgrade_after_v2_was_seen_is_tampering() {
        let user = v2_user();
        let keys = account_keys(&user);
        let newer = KnownState {
            v2: true,
            security_version: Some(3),
        };
        assert_eq!(
            verify(
                &user_key(&user),
                Some(private_key(&user)),
                Some(&keys),
                newer
            ),
            Err(UnsupportedEncryption::KeysTampered)
        );
        // A server that drops the V2 keys of an account once seen as V2.
        let legacy = SymmetricKey::generate();
        assert_eq!(
            verify(&legacy, None, None, V2_KNOWN),
            Err(UnsupportedEncryption::KeysTampered)
        );
        let private = vk_crypto::EncString::encrypt(b"not a key", &legacy)
            .unwrap()
            .to_string();
        assert_eq!(
            verify(&legacy, Some(&private), None, V2_KNOWN),
            Err(UnsupportedEncryption::KeysTampered)
        );
    }

    #[test]
    fn another_user_key_means_the_keys_changed() {
        let user = v2_user();
        let keys = account_keys(&user);
        let private = Some(private_key(&user));
        for key in [
            SymmetricKey::generate_xaes_256_gcm(),
            SymmetricKey::generate(),
        ] {
            assert_eq!(
                verify(&key, private, Some(&keys), V2_KNOWN),
                Err(UnsupportedEncryption::KeysChanged)
            );
        }
    }
}
