//! Ed25519 detached signatures for release files, in a minisign-style container (our own message
//! format, not readable by stock minisign); `scripts/sign-update-asset.sh` writes them.
//!
//! A `.minisig` file holds an untrusted comment, a base64 signature blob (algorithm, key id,
//! signature), the trusted comment, and a base64 global signature over that comment. Signatures
//! are prehashed Ed25519: the signed file is hashed with SHA-512 and the digest is signed, so a
//! large download never sits in memory. Trust is the Ed25519 key embedded below; the updater
//! checks release assets with it and the BPF helper the fs-verity digest of a release binary.

use std::{fs::File, io::Read as _, path::Path};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use sha2::{Digest as _, Sha512};

/// Prehashed Ed25519 over SHA-512, the only algorithm accepted.
pub const SIG_ALG: [u8; 2] = *b"Ed";
pub const KEY_ID_LEN: usize = 8;
pub const SIGNATURE_LEN: usize = 64;

/// The public key that signs releases, as 64 hex digits (`openssl pkey -pubout -outform DER`,
/// last 32 bytes). Empty until the project's release key is generated: the placeholder must
/// refuse every signature, never accept one. scripts/check-signing-key.sh reads this line and
/// fails a release whose UPDATE_SIGNING_KEY does not match it.
pub const RELEASE_PUBLIC_KEY_HEX: &str =
    "113bdebd67dca0d1ade3883cff86f555100f26402dbc3735f8edf868cb708a78";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("the embedded release key is still the placeholder; signatures are refused")]
    PlaceholderKey,
    #[error("the signature file is malformed: {0}")]
    Format(String),
    #[error("the signature does not match")]
    Invalid,
}

/// The release key embedded in the binary; `Err(PlaceholderKey)` until the real key exists.
pub fn public_key() -> Result<VerifyingKey, Error> {
    key_from_hex(RELEASE_PUBLIC_KEY_HEX)
}

fn key_from_hex(text: &str) -> Result<VerifyingKey, Error> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(Error::PlaceholderKey);
    }
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::PlaceholderKey)?;
    }
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(Error::PlaceholderKey);
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::PlaceholderKey)
}

/// Checks `signature_text` over the file whose SHA-512 is `prehash` and returns the signed
/// trusted comment; the caller judges what the comment says.
pub fn verify(
    prehash: &[u8; 64],
    signature_text: &str,
    key: &VerifyingKey,
) -> Result<String, Error> {
    let parsed = parse(signature_text)?;
    if parsed.sig_alg != SIG_ALG {
        return Err(Error::Format("unsupported signature algorithm".to_owned()));
    }
    if parsed.key_id != key_id_of(key) {
        return Err(Error::Invalid);
    }
    // The global signature binds the trusted comment to the primary signature.
    let mut global_message =
        Vec::with_capacity(2 + KEY_ID_LEN + SIGNATURE_LEN + parsed.trusted.len());
    global_message.extend_from_slice(&SIG_ALG);
    global_message.extend_from_slice(&parsed.key_id);
    global_message.extend_from_slice(&parsed.signature.to_bytes());
    global_message.extend_from_slice(parsed.trusted.as_bytes());
    key.verify(&global_message, &parsed.global)
        .map_err(|_| Error::Invalid)?;
    let mut message = Vec::with_capacity(2 + KEY_ID_LEN + 64);
    message.extend_from_slice(&SIG_ALG);
    message.extend_from_slice(&parsed.key_id);
    message.extend_from_slice(prehash);
    key.verify(&message, &parsed.signature)
        .map_err(|_| Error::Invalid)?;
    Ok(parsed.trusted)
}

/// As [`verify`] for a file on disk.
pub fn verify_file(path: &Path, signature_text: &str, key: &VerifyingKey) -> Result<String, Error> {
    let prehash = sha512_of_file(path).map_err(|error| Error::Format(error.to_string()))?;
    verify(&prehash, signature_text, key)
}

#[must_use]
pub fn sha512(bytes: &[u8]) -> [u8; 64] {
    Sha512::digest(bytes).into()
}

pub fn sha512_of_file(path: &Path) -> std::io::Result<[u8; 64]> {
    let mut hasher = Sha512::new();
    let mut file = File::open(path)?;
    // On the heap: a 64 KiB array trips the large-stack-arrays lint.
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

struct Parsed {
    sig_alg: [u8; 2],
    key_id: [u8; KEY_ID_LEN],
    signature: Signature,
    trusted: String,
    global: Signature,
}

fn parse(text: &str) -> Result<Parsed, Error> {
    let malformed = || Error::Format("expected a minisign signature".to_owned());
    let mut lines = text.lines().filter(|line| !line.is_empty());
    let untrusted = lines.next().ok_or_else(malformed)?;
    if !untrusted.starts_with("untrusted comment: ") {
        return Err(malformed());
    }
    let blob = BASE64
        .decode(lines.next().ok_or_else(malformed)?)
        .map_err(|error| Error::Format(error.to_string()))?;
    if blob.len() != 2 + KEY_ID_LEN + SIGNATURE_LEN {
        return Err(malformed());
    }
    let trusted = lines
        .next()
        .and_then(|line| line.strip_prefix("trusted comment: "))
        .ok_or_else(malformed)?;
    let global = BASE64
        .decode(lines.next().ok_or_else(malformed)?)
        .map_err(|error| Error::Format(error.to_string()))?;
    if global.len() != SIGNATURE_LEN || lines.next().is_some() {
        return Err(malformed());
    }
    let sig_alg: [u8; 2] = blob[..2].try_into().map_err(|_| malformed())?;
    let key_id: [u8; KEY_ID_LEN] = blob[2..2 + KEY_ID_LEN]
        .try_into()
        .map_err(|_| malformed())?;
    let signature =
        Signature::from_bytes(&blob[2 + KEY_ID_LEN..].try_into().map_err(|_| malformed())?);
    let global = Signature::from_bytes(&global.try_into().map_err(|_| malformed())?);
    Ok(Parsed {
        sig_alg,
        key_id,
        signature,
        trusted: trusted.to_owned(),
        global,
    })
}

#[must_use]
pub fn key_id_of(key: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(SIG_ALG);
    hasher.update(key.to_bytes());
    let digest = hasher.finalize();
    let mut id = [0; KEY_ID_LEN];
    id.copy_from_slice(&digest[..KEY_ID_LEN]);
    id
}

/// Writes a signature in the same format, for tests of the crates that verify.
#[doc(hidden)]
#[must_use]
pub fn sign_for_tests(secret: &[u8; 32], prehash: &[u8; 64], comment: &str) -> String {
    use ed25519_dalek::{Signer as _, SigningKey};
    let key = SigningKey::from_bytes(secret);
    let key_id = key_id_of(&key.verifying_key());
    let mut message = Vec::new();
    message.extend_from_slice(&SIG_ALG);
    message.extend_from_slice(&key_id);
    message.extend_from_slice(prehash);
    let signature = key.sign(&message);
    let mut global_message = Vec::new();
    global_message.extend_from_slice(&SIG_ALG);
    global_message.extend_from_slice(&key_id);
    global_message.extend_from_slice(&signature.to_bytes());
    global_message.extend_from_slice(comment.as_bytes());
    let global = key.sign(&global_message);
    let mut blob = Vec::new();
    blob.extend_from_slice(&SIG_ALG);
    blob.extend_from_slice(&key_id);
    blob.extend_from_slice(&signature.to_bytes());
    format!(
        "untrusted comment: test\n\n{}\n\ntrusted comment: {comment}\n{}\n",
        BASE64.encode(&blob),
        BASE64.encode(global.to_bytes())
    )
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    const SECRET: [u8; 32] = [7_u8; 32];

    fn key() -> VerifyingKey {
        SigningKey::from_bytes(&SECRET).verifying_key()
    }

    #[test]
    fn the_hex_key_parses_and_placeholders_refuse() {
        let hex = key()
            .as_bytes()
            .iter()
            .fold(String::new(), |mut out, byte| {
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                out
            });
        assert_eq!(key_from_hex(&hex), Ok(key()));
        assert_eq!(key_from_hex(""), Err(Error::PlaceholderKey));
        assert_eq!(key_from_hex(&"0".repeat(64)), Err(Error::PlaceholderKey));
        assert_eq!(key_from_hex(&"zz".repeat(32)), Err(Error::PlaceholderKey));
    }

    #[test]
    fn returns_the_trusted_comment_of_a_good_signature() {
        let text = sign_for_tests(&SECRET, &sha512(b"payload"), "vaultkeeper 1.2.3 x");
        assert_eq!(
            verify(&sha512(b"payload"), &text, &key()),
            Ok("vaultkeeper 1.2.3 x".to_owned())
        );
    }

    #[test]
    fn refuses_other_content_another_key_a_changed_comment_and_garbage() {
        let text = sign_for_tests(&SECRET, &sha512(b"payload"), "vaultkeeper 1.2.3 x");
        assert_eq!(
            verify(&sha512(b"other"), &text, &key()),
            Err(Error::Invalid)
        );
        let other = SigningKey::from_bytes(&[9_u8; 32]).verifying_key();
        assert_eq!(
            verify(&sha512(b"payload"), &text, &other),
            Err(Error::Invalid)
        );
        let changed = text.replace("1.2.3", "9.9.9");
        assert_eq!(
            verify(&sha512(b"payload"), &changed, &key()),
            Err(Error::Invalid)
        );
        assert!(matches!(
            verify(&sha512(b"payload"), "not a signature", &key()),
            Err(Error::Format(_))
        ));
    }

    #[test]
    fn the_embedded_release_key_is_a_valid_key() {
        assert!(public_key().is_ok());
    }
}
