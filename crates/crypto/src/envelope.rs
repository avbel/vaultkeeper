//! DataEnvelope: a whole serde struct sealed as CBOR in one COSE_Encrypt0 under a single-use
//! AES-256-GCM content-encryption key (sdk-internal `safe/data_envelope.rs`). Personal items of
//! V2 accounts with security version 2 are stored this way ("blob" ciphers).

use std::{fmt, io, str::FromStr};

use base64::{Engine as _, display::Base64Display, engine::general_purpose::STANDARD};
use coset::{ContentType, Header, HeaderBuilder, Label};
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    EncString, Error, KeyId, Result, SymmetricKey,
    cose::{self, Aead, ContentFormat, SymmetricCoseKey},
    details, padding,
    primitives::fill_random,
};

/// Plaintext CBOR is padded to at least this many bytes (always by at least one byte).
const PADDING_MIN_LEN: usize = 64;
/// The object namespace of DataEnvelopes among Bitwarden's "safe" objects.
const OBJECT_NAMESPACE_DATA_ENVELOPE: i64 = 2;
/// Content keys in byte form are padded like user keys, past the 64-byte AES-CBC form.
const PADDED_KEY_MIN_LEN: usize = 65;

/// What a DataEnvelope holds; an envelope opens only in its own namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataEnvelopeNamespace {
    /// A vault item ("cipher").
    VaultItem = 1,
}

/// The single-use AES-256-GCM key (CEK) of one DataEnvelope. Deliberately not a
/// [`SymmetricKey`], so it can never be used, or pass, as a user key.
pub struct ContentKey(SymmetricCoseKey);

impl ContentKey {
    /// A fresh key with a new id. As upstream does once it has sealed, it is marked decrypt-only.
    #[must_use]
    pub fn generate() -> Self {
        let mut k = Zeroizing::new([0u8; cose::KEY_LEN]);
        fill_random(&mut *k);
        Self(SymmetricCoseKey {
            alg: cose::ALG_A256GCM,
            id: KeyId::generate(),
            ops: vec![cose::OP_DECRYPT],
            k,
        })
    }

    /// The padded COSE byte form, as upstream test vectors print a CEK.
    pub fn from_bytes(padded: &[u8]) -> Result<Self> {
        Self::from_cose(padding::unpad(padded)?)
    }

    fn from_cose(bytes: &[u8]) -> Result<Self> {
        let key = SymmetricCoseKey::decode(bytes)?;
        match key.alg {
            cose::ALG_A256GCM => Ok(Self(key)),
            other => Err(Error::UnsupportedKeyAlgorithm(other)),
        }
    }

    /// Unwraps a CEK: type 2 holds the padded byte form; type 7 holds the unpadded COSE key
    /// (cose-key) or the byte form (legacy-key).
    pub fn unwrap(wrapped: &EncString, wrapping: &SymmetricKey) -> Result<Self> {
        let (plaintext, format) = wrapped.decrypt_with_format(wrapping)?;
        match format {
            None | Some(ContentFormat::LegacyKey) => Self::from_bytes(&plaintext),
            Some(ContentFormat::CoseKey) => Self::from_cose(&plaintext),
            Some(_) => Err(Error::UnsupportedContentType),
        }
    }

    /// Wraps the CEK as upstream does: type 2 over the padded byte form under an AES-CBC key (the
    /// cipher key of an item), type 7 over the unpadded COSE key under a COSE key.
    pub fn wrap(&self, wrapping: &SymmetricKey) -> Result<EncString> {
        if wrapping.is_cose() {
            EncString::encrypt_as(&self.0.encode(), wrapping, ContentFormat::CoseKey)
        } else {
            EncString::encrypt(&self.to_bytes(), wrapping)
        }
    }

    /// The padded COSE byte form.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        padding::pad(&self.0.encode(), PADDED_KEY_MIN_LEN)
    }

    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.0.id
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentKey")
            .field("key_id", &self.0.id)
            .finish_non_exhaustive()
    }
}

/// A sealed struct: a serialized, untagged COSE_Encrypt0. Text form is standard base64.
#[derive(Clone, PartialEq, Eq)]
pub struct DataEnvelope(Vec<u8>);

impl DataEnvelope {
    /// Seals `data` as CBOR, padded to at least 64 bytes, under `cek`, which must not seal
    /// anything else.
    pub fn seal<T: Serialize + ?Sized>(
        data: &T,
        namespace: DataEnvelopeNamespace,
        cek: &ContentKey,
    ) -> Result<Self> {
        // Measured first, so the plaintext buffer is allocated once and never leaves copies.
        let mut counter = ByteCounter(0);
        ciborium::ser::into_writer(data, &mut counter)
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))?;
        let mut cbor = Zeroizing::new(Vec::with_capacity(counter.0));
        ciborium::ser::into_writer(data, &mut *cbor)
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))?;
        let padded = padding::pad(&cbor, PADDING_MIN_LEN);

        let mut protected = HeaderBuilder::new()
            .key_id(cek.0.id.as_bytes().to_vec())
            .build();
        protected.content_type = Some(ContentType::Text(cose::CONTENT_TYPE_PADDED_CBOR.to_owned()));
        protected.rest = vec![
            (
                Label::Int(cose::LABEL_OBJECT_NAMESPACE),
                OBJECT_NAMESPACE_DATA_ENVELOPE.into(),
            ),
            (
                Label::Int(cose::LABEL_CONTENT_NAMESPACE),
                (namespace as i64).into(),
            ),
        ];
        Aead::Aes256Gcm
            .encrypt0(&cek.0.k, protected, &padded)
            .map(Self)
    }

    /// Opens the envelope after upstream's checks (`unseal_ref`): the key id, the namespaces
    /// (a missing one is accepted, a different one is not), the content type and the algorithm.
    pub fn unseal<T: DeserializeOwned>(
        &self,
        namespace: DataEnvelopeNamespace,
        cek: &ContentKey,
    ) -> Result<T> {
        let message = cose::decode_encrypt0(&self.0)?;
        let header = &message.protected.header;
        let content_type = match &header.content_type {
            None => return Err(Error::ContentFormatRequired),
            Some(ContentType::Text(text)) => Some(text.as_str()),
            Some(_) => None,
        };
        if header.key_id.as_slice() != cek.0.id.as_bytes() {
            return Err(Error::WrongKeyId);
        }
        check_namespace(
            header,
            cose::LABEL_OBJECT_NAMESPACE,
            OBJECT_NAMESPACE_DATA_ENVELOPE,
        )?;
        check_namespace(header, cose::LABEL_CONTENT_NAMESPACE, namespace as i64)?;
        if content_type != Some(cose::CONTENT_TYPE_PADDED_CBOR) {
            return Err(Error::UnsupportedContentType);
        }
        if cose::header_alg(header)? != cose::ALG_A256GCM {
            return Err(Error::WrongKeyType);
        }
        let padded = Aead::Aes256Gcm.decrypt0(&cek.0.k, &message)?;
        cose::decode_secret(padding::unpad(&padded)?)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A missing namespace is accepted, as upstream does for envelopes sealed before namespaces.
fn check_namespace(header: &Header, label: i64, expected: i64) -> Result<()> {
    let mismatch = || Error::MalformedCose(details::COSE_NAMESPACE);
    match cose::header_int(header, label, mismatch())? {
        Some(found) if found != expected => Err(mismatch()),
        _ => Ok(()),
    }
}

impl FromStr for DataEnvelope {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.len() > cose::MAX_COSE_LEN {
            return Err(Error::MalformedCose(details::COSE_TOO_LONG));
        }
        STANDARD
            .decode(s)
            .map(Self)
            .map_err(|_| Error::MalformedCose(details::INVALID_BASE64))
    }
}

impl fmt::Display for DataEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64Display::new(&self.0, &STANDARD))
    }
}

impl fmt::Debug for DataEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DataEnvelope({} bytes)", self.0.len())
    }
}

/// Counts what a serializer writes.
struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
