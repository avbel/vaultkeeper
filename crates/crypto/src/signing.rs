//! Signatures of V2 accounts (sdk-internal `signing/`): the account's ML-DSA-44 signing key,
//! read from its COSE_Key, and verification of COSE_Sign1 objects in a signing namespace. V2
//! accounts sign their RSA public key ([`SignedPublicKey`]) and their [`SecurityState`].
//!
//! Only ML-DSA-44 is supported, as upstream makes at the pinned commit; Ed25519 keys and
//! signatures fail with [`Error::UnsupportedSignatureAlgorithm`].

use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ciborium::Value;
use coset::{
    AsCborValue, CborSerializable, CoseKeyBuilder, CoseSign1, CoseSign1Builder, HeaderBuilder,
    MlDsaVariant, RegisteredLabel,
    iana::{Algorithm, CoapContentFormat, KeyOperation},
};
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa44, Seed, Signature, Verifier};
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    EncString, Error, KeyId, PublicKey, Result, SymmetricKey,
    cose::{self, ContentFormat, KeyMap},
    details,
    primitives::fill_random,
};

const SEED_LEN: usize = 32;

/// The namespace a signature was made for; a signature only verifies in its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningNamespace {
    SignedPublicKey = 1,
    SecurityState = 2,
}

/// The account's ML-DSA-44 signing key: its 32-byte seed and key id.
pub struct SigningKey {
    id: KeyId,
    seed: Zeroizing<[u8; SEED_LEN]>,
}

impl SigningKey {
    /// Parses the COSE_Key of an ML-DSA-44 signing key: key type AKP, algorithm ML-DSA-44, a
    /// 16-byte key id and the seed as the private key. Any other key type or algorithm fails with
    /// [`Error::UnsupportedSignatureAlgorithm`]. The public key in it is ignored and re-derived.
    pub fn from_cose(bytes: &[u8]) -> Result<Self> {
        let map = KeyMap::decode(bytes)?;
        let kty = map.int(cose::LABEL_KTY, details::COSE_KEY_TYPE)?;
        let alg = map.int(cose::LABEL_ALG, details::COSE_KEY_ALG);
        if kty != cose::KTY_AKP || alg.ok() != Some(cose::ALG_ML_DSA_44) {
            return Err(Error::UnsupportedSignatureAlgorithm);
        }
        let id = map.key_id()?;
        let material = map.bytes(cose::LABEL_AKP_PRIV, details::COSE_KEY_BYTES)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        if material.len() != SEED_LEN {
            return Err(Error::MalformedCose(details::COSE_KEY_BYTES));
        }
        seed.copy_from_slice(material);
        Ok(Self { id, seed })
    }

    /// A fresh ML-DSA-44 signing key with a new key id, as upstream makes one when an account is
    /// created or upgraded to V2.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        fill_random(&mut *seed);
        Self {
            id: KeyId::generate(),
            seed,
        }
    }

    /// Decrypts the account's wrapped signing key (`signatureKeyPair.wrappedSigningKey`), a
    /// type-7 EncString with content type cose-key under the user key.
    pub fn unwrap(wrapped: &EncString, user_key: &SymmetricKey) -> Result<Self> {
        Self::from_cose(&wrapped.decrypt_as(user_key, ContentFormat::CoseKey)?)
    }

    /// Encrypts the key under the user key as `signatureKeyPair.wrappedSigningKey`: type 7 with
    /// content type cose-key.
    pub fn wrap(&self, user_key: &SymmetricKey) -> Result<EncString> {
        EncString::encrypt_as(&self.to_cose()?, user_key, ContentFormat::CoseKey)
    }

    /// The COSE_Key upstream writes (`signing_key.rs` `to_cose`): the public key, the key id, the
    /// seed as the private key and the sign operation.
    fn to_cose(&self) -> Result<Zeroizing<Vec<u8>>> {
        let expanded = self.expanded();
        CoseKeyBuilder::new_mldsa_pub_key(
            MlDsaVariant::MlDsa44,
            expanded.verifying_key().encode().to_vec(),
        )
        .key_id(self.id.as_bytes().to_vec())
        .param(cose::LABEL_AKP_PRIV, Value::Bytes(self.seed.to_vec()))
        .add_key_op(KeyOperation::Sign)
        .build()
        .to_vec()
        .map(Zeroizing::new)
        .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))
    }

    fn expanded(&self) -> ml_dsa::SigningKey<MlDsa44> {
        let mut seed = Zeroizing::new(Seed::default());
        seed.copy_from_slice(&*self.seed);
        ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed)
    }

    /// Signs `message` as upstream does (`signed_object.rs` `sign_bytes`): a COSE_Sign1 whose
    /// protected header holds ML-DSA-44, the key id, content type CBOR and `namespace`, over the
    /// CBOR encoding of `message`, with a hedged (randomized) signature and an empty context, as
    /// upstream's `ml_dsa_44.rs`. Returned in base64, as the server stores it.
    fn sign<T: Serialize>(&self, message: &T, namespace: SigningNamespace) -> Result<String> {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(message, &mut payload)
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))?;
        let expanded = self.expanded();
        let mut failed = false;
        let signed = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(Algorithm::ML_DSA_44)
                    .key_id(self.id.as_bytes().to_vec())
                    .content_format(CoapContentFormat::Cbor)
                    .value(
                        cose::LABEL_SIGNING_NAMESPACE,
                        Value::Integer((namespace as i64).into()),
                    )
                    .build(),
            )
            .payload(payload)
            .create_signature(&[], |data| {
                let signed = expanded
                    .expanded_key()
                    .sign_randomized(data, &[], &mut SysRng);
                if let Ok(signature) = signed {
                    signature.encode().to_vec()
                } else {
                    failed = true;
                    Vec::new()
                }
            })
            .build();
        if failed {
            return Err(Error::InvalidSignature);
        }
        let bytes = signed
            .to_vec()
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))?;
        Ok(STANDARD.encode(bytes))
    }

    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.id
    }

    /// The matching verifying key. The expanded signing key exists only during this call.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            id: self.id,
            key: Box::new(self.expanded().verifying_key()),
        }
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// An ML-DSA-44 verifying key, derived from the account's own signing key (the server-sent
/// `verifyingKey` is never trusted).
pub struct VerifyingKey {
    id: KeyId,
    key: Box<ml_dsa::VerifyingKey<MlDsa44>>,
}

impl VerifyingKey {
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.id
    }

    /// The COSE_Key encoding upstream writes: key type AKP, key id, ML-DSA-44, the verify
    /// operation and the public key.
    pub fn to_cose(&self) -> Result<Vec<u8>> {
        CoseKeyBuilder::new_mldsa_pub_key(MlDsaVariant::MlDsa44, self.key.encode().to_vec())
            .key_id(self.id.as_bytes().to_vec())
            .add_key_op(KeyOperation::Verify)
            .build()
            .to_vec()
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))
    }

    /// Parses an ML-DSA-44 public key from its COSE_Key; only for comparing with the derived one.
    pub fn from_cose(bytes: &[u8]) -> Result<Self> {
        let map = KeyMap::decode(bytes)?;
        let kty = map.int(cose::LABEL_KTY, details::COSE_KEY_TYPE)?;
        let alg = map.int(cose::LABEL_ALG, details::COSE_KEY_ALG);
        if kty != cose::KTY_AKP || alg.ok() != Some(cose::ALG_ML_DSA_44) {
            return Err(Error::UnsupportedSignatureAlgorithm);
        }
        let id = map.key_id()?;
        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(
            map.bytes(cose::LABEL_K, details::COSE_KEY_BYTES)?,
        )
        .map_err(|_| Error::MalformedCose(details::COSE_KEY_BYTES))?;
        Ok(Self {
            id,
            key: Box::new(ml_dsa::VerifyingKey::decode(&encoded)),
        })
    }

    fn verify_raw(&self, signature: &[u8], data: &[u8]) -> Result<()> {
        let signature =
            Signature::<MlDsa44>::try_from(signature).map_err(|_| Error::InvalidSignature)?;
        self.key
            .verify(data, &signature)
            .map_err(|_| Error::InvalidSignature)
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.key.encode() == other.key.encode()
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Verifies a serialized COSE_Sign1 as upstream does (`signed_object.rs`
/// `verify_and_unwrap`) and decodes its CBOR payload: the algorithm must be ML-DSA-44, the
/// namespace `namespace`, the content type CBOR, and the signature valid over
/// `Sig_structure("Signature1", protected, h'', payload)`.
pub fn verify_signed<T: DeserializeOwned>(
    signed: &[u8],
    key: &VerifyingKey,
    namespace: SigningNamespace,
) -> Result<T> {
    let value: Value = cose::decode_public(signed)?;
    let message =
        CoseSign1::from_cbor_value(value).map_err(|_| Error::MalformedCose(details::COSE_SIGN1))?;
    let header = &message.protected.header;
    match cose::header_alg(header) {
        Ok(cose::ALG_ML_DSA_44) => {}
        Ok(_) => return Err(Error::UnsupportedSignatureAlgorithm),
        Err(_) => return Err(Error::InvalidSignature),
    }
    let found = cose::header_int(
        header,
        cose::LABEL_SIGNING_NAMESPACE,
        Error::SignatureNamespace,
    )?;
    if found != Some(namespace as i64) {
        return Err(Error::SignatureNamespace);
    }
    if header.content_type != Some(RegisteredLabel::Assigned(CoapContentFormat::Cbor)) {
        return Err(Error::UnsupportedContentType);
    }
    let payload = message.payload.as_deref().ok_or(Error::InvalidSignature)?;
    message.verify_signature(&[], |signature, data| key.verify_raw(signature, data))?;
    cose::decode_public(payload)
}

fn decode_b64(text: &str) -> Result<Vec<u8>> {
    if text.len() > cose::MAX_COSE_LEN {
        return Err(Error::MalformedCose(details::COSE_TOO_LONG));
    }
    STANDARD
        .decode(text)
        .map_err(|_| Error::MalformedCose(details::INVALID_BASE64))
}

/// The account's RSA public key, signed by its signing key
/// (`publicKeyEncryptionKeyPair.signedPublicKey`, sdk-internal `signed_public_key.rs`).
pub struct SignedPublicKey;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedPublicKeyMessage {
    algorithm: u8,
    content_format: u8,
    public_key: ByteString,
}

/// RsaOaepSha1, the only public-key encryption algorithm.
const PUBLIC_KEY_ALGORITHM_RSA_OAEP_SHA1: u8 = 0;
/// SubjectPublicKeyInfo DER, the only public-key format.
const PUBLIC_KEY_FORMAT_SPKI: u8 = 0;

impl SignedPublicKey {
    /// Verifies the base64 COSE_Sign1 in namespace 1 and returns the signed public key, which the
    /// caller compares with the public key of the decrypted private key.
    pub fn verify(signed_b64: &str, key: &VerifyingKey) -> Result<PublicKey> {
        let message: SignedPublicKeyMessage = verify_signed(
            &decode_b64(signed_b64)?,
            key,
            SigningNamespace::SignedPublicKey,
        )?;
        if message.algorithm != PUBLIC_KEY_ALGORITHM_RSA_OAEP_SHA1
            || message.content_format != PUBLIC_KEY_FORMAT_SPKI
        {
            return Err(Error::InvalidPublicKey);
        }
        PublicKey::from_spki_der(&message.public_key.0)
    }

    /// Signs `public_key` (SPKI DER, RSA-OAEP-SHA1) in namespace 1, as upstream's
    /// `make_signed_public_key`.
    pub fn sign(public_key: &PublicKey, key: &SigningKey) -> Result<String> {
        let message = SignedPublicKeyMessage {
            algorithm: PUBLIC_KEY_ALGORITHM_RSA_OAEP_SHA1,
            content_format: PUBLIC_KEY_FORMAT_SPKI,
            public_key: ByteString(public_key.to_spki_der()?),
        };
        key.sign(&message, SigningNamespace::SignedPublicKey)
    }
}

/// The signed security state of a V2 account (`accountKeys.securityState.securityState`,
/// sdk-internal `key_management/security_state.rs`). Its version only ever grows; version 2
/// turns on blob items and URI checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityState {
    version: u64,
}

impl SecurityState {
    /// The version upstream's `SecurityState::new` starts a V2 account at.
    pub const INITIAL_VERSION: u64 = 2;

    /// Signs the initial state of a new or upgraded V2 account in namespace 2.
    pub fn sign_initial(key: &SigningKey) -> Result<String> {
        let state = Self {
            version: Self::INITIAL_VERSION,
        };
        key.sign(&state, SigningNamespace::SecurityState)
    }

    /// Verifies the base64 COSE_Sign1 in namespace 2 and returns the state.
    pub fn verify(signed_b64: &str, key: &VerifyingKey) -> Result<Self> {
        verify_signed(
            &decode_b64(signed_b64)?,
            key,
            SigningNamespace::SecurityState,
        )
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }
}

/// A CBOR byte string.
struct ByteString(Vec<u8>);

impl Serialize for ByteString {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ByteString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = ByteString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                bytes: &[u8],
            ) -> std::result::Result<ByteString, E> {
                Ok(ByteString(bytes.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                bytes: Vec<u8>,
            ) -> std::result::Result<ByteString, E> {
                Ok(ByteString(bytes))
            }
        }

        deserializer.deserialize_bytes(Visitor)
    }
}
