//! COSE framing of V2 accounts, as Bitwarden's sdk-internal writes it at the commit pinned in
//! `docs/solutions/v2-encryption-plan.md` (`cose/mod.rs`, `cose/symmetric.rs`): bounded CBOR
//! decoding, symmetric COSE_Key parsing and canonical encoding, the content formats of type-7
//! EncStrings, and COSE_Encrypt0 with XAES-256-GCM or AES-256-GCM.

use aes_gcm::Aes256Gcm;
use ciborium::Value;
use coset::{
    AsCborValue, CborSerializable, ContentType, CoseEncrypt0, CoseEncrypt0Builder, Header,
    HeaderBuilder, RegisteredLabelWithPrivate,
    iana::{CoapContentFormat, EnumI64},
};
use serde::de::DeserializeOwned;
use xaes_256_gcm::{
    Xaes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result, details, keys::KeyId, padding, primitives::fill_random};

/// XChaCha20-Poly1305, a private-use value. Only recognised, to name it in errors.
pub(crate) const ALG_XCHACHA20_POLY1305: i64 = -70000;
/// XAES-256-GCM (C2SP), a private-use value: the algorithm of V2 user keys.
pub(crate) const ALG_XAES_256_GCM: i64 = -70010;
/// AES-256-CBC-HMAC-SHA256 as an AEAD, a private-use value. Decrypt-only upstream; not supported.
pub(crate) const ALG_AES_256_CBC_HMAC_AEAD: i64 = -70011;
/// IANA A256GCM: the content-encryption keys of DataEnvelopes.
pub(crate) const ALG_A256GCM: i64 = 3;
/// IANA ML-DSA-44.
pub(crate) const ALG_ML_DSA_44: i64 = -48;

pub(crate) const KTY_SYMMETRIC: i64 = 4;
pub(crate) const KTY_AKP: i64 = 7;
pub(crate) const LABEL_KTY: i64 = 1;
pub(crate) const LABEL_KID: i64 = 2;
pub(crate) const LABEL_ALG: i64 = 3;
pub(crate) const LABEL_KEY_OPS: i64 = 4;
/// `k` of a symmetric key and `pub` of an AKP key share the label -1.
pub(crate) const LABEL_K: i64 = -1;
pub(crate) const LABEL_AKP_PRIV: i64 = -2;

pub(crate) const OP_ENCRYPT: i64 = 3;
pub(crate) const OP_DECRYPT: i64 = 4;
pub(crate) const OP_WRAP_KEY: i64 = 5;
pub(crate) const OP_UNWRAP_KEY: i64 = 6;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const XAES_NONCE_LEN: usize = 24;
pub(crate) const GCM_NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Labels of the protected header (sdk-internal `cose/mod.rs`).
pub(crate) const LABEL_SIGNING_NAMESPACE: i64 = -80000;
pub(crate) const LABEL_CONTENT_NAMESPACE: i64 = -80001;
pub(crate) const LABEL_OBJECT_NAMESPACE: i64 = -80002;

const CONTENT_TYPE_UTF8: &str = "application/x.bitwarden.utf8-padded";
const CONTENT_TYPE_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
const CONTENT_TYPE_SPKI_PUBLIC_KEY: &str = "application/x.bitwarden.spki-public-key";
pub(crate) const CONTENT_TYPE_PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";

/// Text is padded to the next multiple of this before encryption, to hide its exact length.
const TEXT_PAD_BLOCK: usize = 32;

/// Nesting limit for CBOR read from the server.
const CBOR_RECURSION_LIMIT: usize = 32;
/// The largest COSE object accepted. The largest legitimate one, a signed object carrying an
/// ML-DSA-44 signature, is under 4 KiB; DataEnvelopes of large items are bigger but stay well
/// below this.
pub(crate) const MAX_COSE_LEN: usize = 1 << 20;
/// The largest COSE_Key accepted; an ML-DSA-44 signing key with its public key is about 1.4 KiB.
const MAX_KEY_LEN: usize = 8 * 1024;
const SCRATCH_LEN: usize = 4096;

/// What a type-7 EncString holds, from the content type of its protected header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentFormat {
    /// UTF-8 text, padded to a multiple of 32 bytes before encryption.
    Utf8,
    /// A key in Bitwarden's byte form: 32 or 64 AES-CBC bytes, or a padded COSE key.
    LegacyKey,
    /// Opaque bytes, such as the seed of a Send.
    OctetStream,
    /// A PKCS#8 DER private key.
    Pkcs8,
    /// An unpadded COSE_Key.
    CoseKey,
    /// A SubjectPublicKeyInfo DER public key, such as the one a login passkey or a trusted device
    /// keeps under the user key.
    SpkiPublicKey,
}

impl ContentFormat {
    fn to_header(self) -> ContentType {
        match self {
            Self::Utf8 => ContentType::Text(CONTENT_TYPE_UTF8.to_owned()),
            Self::LegacyKey => ContentType::Text(CONTENT_TYPE_LEGACY_KEY.to_owned()),
            Self::OctetStream => ContentType::Assigned(CoapContentFormat::OctetStream),
            Self::Pkcs8 => ContentType::Assigned(CoapContentFormat::Pkcs8),
            Self::CoseKey => ContentType::Assigned(CoapContentFormat::CoseKey),
            Self::SpkiPublicKey => ContentType::Text(CONTENT_TYPE_SPKI_PUBLIC_KEY.to_owned()),
        }
    }

    fn from_header(content_type: Option<&ContentType>) -> Result<Self> {
        match content_type {
            None => Err(Error::ContentFormatRequired),
            Some(ContentType::Text(text)) if text == CONTENT_TYPE_UTF8 => Ok(Self::Utf8),
            Some(ContentType::Text(text)) if text == CONTENT_TYPE_LEGACY_KEY => Ok(Self::LegacyKey),
            Some(ContentType::Text(text)) if text == CONTENT_TYPE_SPKI_PUBLIC_KEY => {
                Ok(Self::SpkiPublicKey)
            }
            Some(ContentType::Assigned(CoapContentFormat::OctetStream)) => Ok(Self::OctetStream),
            Some(ContentType::Assigned(CoapContentFormat::Pkcs8)) => Ok(Self::Pkcs8),
            Some(ContentType::Assigned(CoapContentFormat::CoseKey)) => Ok(Self::CoseKey),
            Some(_) => Err(Error::UnsupportedContentType),
        }
    }
}

/// CBOR that carries no secrets (COSE messages, signed payloads), nested at most 32 deep.
pub(crate) fn decode_public<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_COSE_LEN {
        return Err(Error::MalformedCose(details::COSE_TOO_LONG));
    }
    let mut reader = bytes;
    let value = ciborium::de::from_reader_with_recursion_limit(&mut reader, CBOR_RECURSION_LIMIT)
        .map_err(|_| Error::MalformedCose(details::COSE_CBOR))?;
    if !reader.is_empty() {
        return Err(Error::MalformedCose(details::COSE_TRAILING_DATA));
    }
    Ok(value)
}

/// CBOR that carries secrets (keys, sealed item data). ciborium copies every string through its
/// scratch buffer, so the buffer is ours and wiped afterwards. Only the buffer-taking entry point
/// accepts one, and it keeps ciborium's default nesting limit of 256 instead of 32.
pub(crate) fn decode_secret<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_COSE_LEN {
        return Err(Error::MalformedCose(details::COSE_TOO_LONG));
    }
    let mut scratch = Zeroizing::new([0u8; SCRATCH_LEN]);
    let mut reader = bytes;
    let value = ciborium::de::from_reader_with_buffer(&mut reader, &mut *scratch)
        .map_err(|_| Error::MalformedCose(details::COSE_CBOR))?;
    if !reader.is_empty() {
        return Err(Error::MalformedCose(details::COSE_TRAILING_DATA));
    }
    Ok(value)
}

/// Wipes every byte and text string of `value`.
fn wipe(value: &mut Value) {
    match value {
        Value::Bytes(bytes) => bytes.zeroize(),
        Value::Text(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(entries) => {
            for (label, item) in entries {
                wipe(label);
                wipe(item);
            }
        }
        Value::Tag(_, inner) => wipe(inner),
        _ => {}
    }
}

/// A COSE_Key map with integer labels, read straight from CBOR (`coset` would leave copies of
/// the key material it does not wipe). Every string in it is wiped on drop.
pub(crate) struct KeyMap(Vec<(Value, Value)>);

impl Drop for KeyMap {
    fn drop(&mut self) {
        for (label, value) in &mut self.0 {
            wipe(label);
            wipe(value);
        }
    }
}

impl KeyMap {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_KEY_LEN {
            return Err(Error::MalformedCose(details::COSE_TOO_LONG));
        }
        let mut value: Value = decode_secret(bytes)?;
        let map = match &mut value {
            Value::Map(entries) => Self(std::mem::take(entries)),
            other => {
                wipe(other);
                return Err(Error::MalformedCose(details::COSE_KEY_MAP));
            }
        };
        let mut labels = Vec::with_capacity(map.0.len());
        for (label, _) in &map.0 {
            let label = label
                .as_integer()
                .and_then(|label| i64::try_from(label).ok())
                .ok_or(Error::MalformedCose(details::COSE_KEY_MAP))?;
            if labels.contains(&label) {
                return Err(Error::MalformedCose(details::COSE_KEY_DUPLICATE));
            }
            labels.push(label);
        }
        Ok(map)
    }

    fn get(&self, label: i64) -> Option<&Value> {
        self.0.iter().find_map(|(key, value)| {
            let key = key.as_integer().and_then(|key| i64::try_from(key).ok())?;
            (key == label).then_some(value)
        })
    }

    /// The integer under `label`; `detail` names the error when it is missing or not an integer.
    pub(crate) fn int(&self, label: i64, detail: &'static str) -> Result<i64> {
        self.get(label)
            .and_then(Value::as_integer)
            .and_then(|value| i64::try_from(value).ok())
            .ok_or(Error::MalformedCose(detail))
    }

    pub(crate) fn bytes(&self, label: i64, detail: &'static str) -> Result<&[u8]> {
        self.get(label)
            .and_then(Value::as_bytes)
            .map(Vec::as_slice)
            .ok_or(Error::MalformedCose(detail))
    }

    /// The integers of the array under `label`; a missing array is empty.
    pub(crate) fn ints(&self, label: i64, detail: &'static str) -> Result<Vec<i64>> {
        let Some(value) = self.get(label) else {
            return Ok(Vec::new());
        };
        value
            .as_array()
            .ok_or(Error::MalformedCose(detail))?
            .iter()
            .map(|item| {
                item.as_integer()
                    .and_then(|item| i64::try_from(item).ok())
                    .ok_or(Error::MalformedCose(detail))
            })
            .collect()
    }

    pub(crate) fn key_id(&self) -> Result<KeyId> {
        KeyId::from_slice(self.bytes(LABEL_KID, details::COSE_KEY_ID)?)
            .ok_or(Error::MalformedCose(details::COSE_KEY_ID))
    }
}

/// A symmetric COSE_Key (sdk-internal `cose/mod.rs` `TryFrom<&CoseKey>`): a 32-byte `k`, a
/// 16-byte key id, an algorithm and encrypt/decrypt/wrap/unwrap operations.
pub(crate) struct SymmetricCoseKey {
    pub(crate) alg: i64,
    pub(crate) id: KeyId,
    pub(crate) ops: Vec<i64>,
    pub(crate) k: Zeroizing<[u8; KEY_LEN]>,
}

impl SymmetricCoseKey {
    /// Parses an unpadded COSE_Key. The algorithm is not checked; callers accept the ones they use.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let map = KeyMap::decode(bytes)?;
        if map.int(LABEL_KTY, details::COSE_KEY_TYPE)? != KTY_SYMMETRIC {
            return Err(Error::MalformedCose(details::COSE_KEY_TYPE));
        }
        let alg = map.int(LABEL_ALG, details::COSE_KEY_ALG)?;
        let id = map.key_id()?;
        let ops = map.ints(LABEL_KEY_OPS, details::COSE_KEY_OPS)?;
        if ops
            .iter()
            .any(|op| !(OP_ENCRYPT..=OP_UNWRAP_KEY).contains(op))
        {
            return Err(Error::MalformedCose(details::COSE_KEY_OPS));
        }
        let material = map.bytes(LABEL_K, details::COSE_KEY_BYTES)?;
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        if material.len() != KEY_LEN {
            return Err(Error::MalformedCose(details::COSE_KEY_BYTES));
        }
        k.copy_from_slice(material);
        Ok(Self { alg, id, ops, k })
    }

    /// The unpadded canonical encoding, laid out as `coset` writes it upstream: kty, kid, alg,
    /// key_ops (left out when empty), k. Re-encoding instead of keeping the received bytes makes
    /// the key's byte form the same whichever path delivered it.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        // Room for the largest encoding, so the buffer never reallocates and leaves a copy of k.
        let mut out = Zeroizing::new(Vec::with_capacity(96 + 9 * self.ops.len()));
        cbor_head(&mut out, MAJOR_MAP, if self.ops.is_empty() { 4 } else { 5 });
        cbor_int(&mut out, LABEL_KTY);
        cbor_int(&mut out, KTY_SYMMETRIC);
        cbor_int(&mut out, LABEL_KID);
        cbor_bytes(&mut out, self.id.as_bytes());
        cbor_int(&mut out, LABEL_ALG);
        cbor_int(&mut out, self.alg);
        if !self.ops.is_empty() {
            cbor_int(&mut out, LABEL_KEY_OPS);
            cbor_head(&mut out, MAJOR_ARRAY, len_u64(self.ops.len()));
            for &op in &self.ops {
                cbor_int(&mut out, op);
            }
        }
        cbor_int(&mut out, LABEL_K);
        cbor_bytes(&mut out, &*self.k);
        out
    }
}

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if let Ok(small) = u8::try_from(value) {
        if small < 24 {
            out.push(major | small);
        } else {
            out.extend_from_slice(&[major | 0x18, small]);
        }
    } else if let Ok(value) = u16::try_from(value) {
        out.push(major | 0x19);
        out.extend_from_slice(&value.to_be_bytes());
    } else if let Ok(value) = u32::try_from(value) {
        out.push(major | 0x1a);
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.push(major | 0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn cbor_int(out: &mut Vec<u8>, value: i64) {
    match u64::try_from(value) {
        Ok(value) => cbor_head(out, MAJOR_UNSIGNED, value),
        // CBOR stores -1 - n for a negative n.
        Err(_) => cbor_head(out, MAJOR_NEGATIVE, value.unsigned_abs() - 1),
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, MAJOR_BYTES, len_u64(bytes.len()));
    out.extend_from_slice(bytes);
}

/// The algorithm of a protected header as an integer.
pub(crate) fn header_alg(header: &Header) -> Result<i64> {
    match &header.alg {
        None => Err(Error::MalformedCose(details::COSE_MISSING_ALG)),
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => Ok(alg.to_i64()),
        Some(RegisteredLabelWithPrivate::PrivateUse(alg)) => Ok(*alg),
        Some(RegisteredLabelWithPrivate::Text(_)) => {
            Err(Error::MalformedCose(details::COSE_MISSING_ALG))
        }
    }
}

/// The integer under a private-use label of a header's `rest`, if present. A value that is not
/// an integer fails with `invalid`.
pub(crate) fn header_int(header: &Header, label: i64, invalid: Error) -> Result<Option<i64>> {
    let Some((_, value)) = header
        .rest
        .iter()
        .find(|(key, _)| matches!(key, coset::Label::Int(key) if *key == label))
    else {
        return Ok(None);
    };
    match value
        .as_integer()
        .and_then(|value| i64::try_from(value).ok())
    {
        Some(value) => Ok(Some(value)),
        None => Err(invalid),
    }
}

pub(crate) fn decode_encrypt0(bytes: &[u8]) -> Result<CoseEncrypt0> {
    let value: Value = decode_public(bytes)?;
    CoseEncrypt0::from_cbor_value(value).map_err(|_| Error::MalformedCose(details::COSE_ENCRYPT0))
}

/// The AEAD under a COSE_Encrypt0: XAES-256-GCM (type-7 EncStrings) or AES-256-GCM (envelopes).
#[derive(Clone, Copy)]
pub(crate) enum Aead {
    XAes256Gcm,
    Aes256Gcm,
}

impl Aead {
    const fn nonce_len(self) -> usize {
        match self {
            Self::XAes256Gcm => XAES_NONCE_LEN,
            Self::Aes256Gcm => GCM_NONCE_LEN,
        }
    }

    /// `ciphertext || tag`, encrypted in a buffer sized for the tag so the plaintext copy is
    /// overwritten in place and never reallocated.
    fn seal(
        self,
        key: &[u8; KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
        buffer.extend_from_slice(plaintext);
        let sealed = match self {
            Self::XAes256Gcm => Xaes256Gcm::new(key.into()).encrypt_in_place(
                nonce
                    .try_into()
                    .map_err(|_| Error::MalformedCose(details::COSE_NONCE_LEN))?,
                aad,
                &mut *buffer,
            ),
            Self::Aes256Gcm => Aes256Gcm::new(key.into()).encrypt_in_place(
                nonce
                    .try_into()
                    .map_err(|_| Error::MalformedCose(details::COSE_NONCE_LEN))?,
                aad,
                &mut *buffer,
            ),
        };
        // Only inputs beyond the AEAD's length limit (gigabytes) fail.
        sealed.map_err(|_| Error::MalformedCose(details::COSE_ENCODE))?;
        Ok(std::mem::take(&mut *buffer))
    }

    fn open(
        self,
        key: &[u8; KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let opened = match self {
            Self::XAes256Gcm => Xaes256Gcm::new(key.into()).decrypt_in_place(
                nonce
                    .try_into()
                    .map_err(|_| Error::MalformedCose(details::COSE_NONCE_LEN))?,
                aad,
                &mut *buffer,
            ),
            Self::Aes256Gcm => Aes256Gcm::new(key.into()).decrypt_in_place(
                nonce
                    .try_into()
                    .map_err(|_| Error::MalformedCose(details::COSE_NONCE_LEN))?,
                aad,
                &mut *buffer,
            ),
        };
        opened.map_err(|_| Error::Decrypt)?;
        Ok(std::mem::take(&mut *buffer))
    }

    /// Encrypts into a serialized COSE_Encrypt0 whose protected header is `protected` plus this
    /// algorithm, with a fresh random nonce in the unprotected header.
    pub(crate) fn encrypt0(
        self,
        key: &[u8; KEY_LEN],
        mut protected: Header,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        protected.alg = Some(match self {
            Self::XAes256Gcm => RegisteredLabelWithPrivate::PrivateUse(ALG_XAES_256_GCM),
            Self::Aes256Gcm => {
                RegisteredLabelWithPrivate::Assigned(coset::iana::Algorithm::A256GCM)
            }
        });
        let mut nonce = vec![0u8; self.nonce_len()];
        fill_random(&mut nonce);
        let mut sealed = Ok(());
        let message = CoseEncrypt0Builder::new()
            .protected(protected)
            .unprotected(HeaderBuilder::new().iv(nonce.clone()).build())
            .create_ciphertext(plaintext, &[], |plaintext, aad| {
                self.seal(key, &nonce, aad, plaintext)
                    .unwrap_or_else(|error| {
                        sealed = Err(error);
                        Vec::new()
                    })
            })
            .build();
        sealed?;
        message
            .to_vec()
            .map_err(|_| Error::MalformedCose(details::COSE_ENCODE))
    }

    /// Authenticates and decrypts `message` once its headers have been checked. The nonce must
    /// be the algorithm's length.
    pub(crate) fn decrypt0(
        self,
        key: &[u8; KEY_LEN],
        message: &CoseEncrypt0,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let nonce = message.unprotected.iv.as_slice();
        if nonce.len() != self.nonce_len() {
            return Err(Error::MalformedCose(details::COSE_NONCE_LEN));
        }
        message
            .decrypt_ciphertext(
                &[],
                || Error::MalformedCose(details::COSE_MISSING_CIPHERTEXT),
                |ciphertext, aad| self.open(key, nonce, aad, ciphertext),
            )
            .map(Zeroizing::new)
    }
}

/// A type-7 EncString body: `plaintext` under an XAES-256-GCM key, with its content type and
/// key id in the protected header. Text is padded to blocks of 32 bytes first.
pub(crate) fn encrypt_type7(
    key: &[u8; KEY_LEN],
    key_id: &KeyId,
    format: ContentFormat,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let protected = HeaderBuilder::new()
        .key_id(key_id.as_bytes().to_vec())
        .build();
    let protected = Header {
        content_type: Some(format.to_header()),
        ..protected
    };
    if format == ContentFormat::Utf8 {
        let min_len = TEXT_PAD_BLOCK * (1 + plaintext.len() / TEXT_PAD_BLOCK);
        let padded = padding::pad(plaintext, min_len);
        Aead::XAes256Gcm.encrypt0(key, protected, &padded)
    } else {
        Aead::XAes256Gcm.encrypt0(key, protected, plaintext)
    }
}

/// Decrypts a type-7 EncString body with an XAES-256-GCM key, after the checks upstream makes
/// (`cose/symmetric.rs` `decrypt_xaes256_gcm`): the algorithm, a known content type, the key id
/// and the nonce length. Text comes back unpadded.
pub(crate) fn decrypt_type7(
    key: &[u8; KEY_LEN],
    key_id: &KeyId,
    data: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, ContentFormat)> {
    let message = decode_encrypt0(data)?;
    let header = &message.protected.header;
    match header_alg(header)? {
        ALG_XAES_256_GCM => {}
        ALG_XCHACHA20_POLY1305 | ALG_AES_256_CBC_HMAC_AEAD | ALG_A256GCM => {
            return Err(Error::WrongKeyType);
        }
        other => return Err(Error::UnsupportedCoseAlgorithm(other)),
    }
    let format = ContentFormat::from_header(header.content_type.as_ref())?;
    if header.key_id.as_slice() != key_id.as_bytes() {
        return Err(Error::WrongKeyId);
    }
    let mut plaintext = Aead::XAes256Gcm.decrypt0(key, &message)?;
    if format == ContentFormat::Utf8 {
        let len = padding::unpad(&plaintext)?.len();
        plaintext.truncate(len);
    }
    Ok((plaintext, format))
}

/// The algorithm a type-7 body declares, for keys that can't decrypt it.
pub(crate) fn type7_alg(data: &[u8]) -> Result<i64> {
    header_alg(&decode_encrypt0(data)?.protected.header)
}
