//! The `&'static str` details carried by [`crate::Error`]. Exported as tables so a process that
//! receives an error by its text (the UI, over IPC) can map it back to the same `&'static str`.

pub(crate) const WRONG_PARTS: &str = "wrong number of parts";
pub(crate) const INVALID_TYPE_HEADER: &str = "invalid type header";
pub(crate) const INVALID_BASE64: &str = "invalid base64";
pub(crate) const EMPTY_RSA_CIPHERTEXT: &str = "RSA ciphertext is empty";
pub(crate) const IV_LEN: &str = "IV must be 16 bytes";
pub(crate) const MAC_LEN: &str = "MAC must be 32 bytes";
pub(crate) const CIPHERTEXT_LEN: &str = "ciphertext must be a non-empty multiple of 16 bytes";
pub(crate) const EMPTY_BUFFER: &str = "encrypted buffer is empty";
pub(crate) const SHORT_BUFFER: &str = "encrypted buffer is shorter than its header";
pub(crate) const TOO_LONG: &str = "EncString is longer than 1 MiB";

pub(crate) const COSE_TOO_LONG: &str = "COSE object is too long";
pub(crate) const COSE_CBOR: &str = "invalid CBOR";
pub(crate) const COSE_TRAILING_DATA: &str = "trailing data after the CBOR item";
pub(crate) const COSE_ENCRYPT0: &str = "not a COSE_Encrypt0 message";
pub(crate) const COSE_SIGN1: &str = "not a COSE_Sign1 message";
pub(crate) const COSE_ENCODE: &str = "COSE encoding failed";
pub(crate) const COSE_MISSING_ALG: &str = "algorithm header is missing or not an integer";
pub(crate) const COSE_MISSING_CIPHERTEXT: &str = "ciphertext is missing";
pub(crate) const COSE_NONCE_LEN: &str = "nonce has the wrong length";
pub(crate) const COSE_NAMESPACE: &str = "data envelope namespace does not match";
pub(crate) const COSE_KEY_MAP: &str = "COSE key is not a map with integer labels";
pub(crate) const COSE_KEY_DUPLICATE: &str = "COSE key repeats a label";
pub(crate) const COSE_KEY_TYPE: &str = "COSE key type is missing or wrong";
pub(crate) const COSE_KEY_ALG: &str = "COSE key algorithm is missing or not an integer";
pub(crate) const COSE_KEY_ID: &str = "COSE key id must be 16 bytes";
pub(crate) const COSE_KEY_OPS: &str = "COSE key operations are invalid";
pub(crate) const COSE_KEY_BYTES: &str = "COSE key material must be 32 bytes";

pub(crate) const PBKDF2_ITERATIONS_ZERO: &str = "PBKDF2 iterations are zero";
pub(crate) const ARGON2_ITERATIONS_ZERO: &str = "Argon2id iterations are zero";
pub(crate) const ARGON2_MEMORY_ZERO: &str = "Argon2id memory is missing or zero";
pub(crate) const ARGON2_PARALLELISM_ZERO: &str = "Argon2id parallelism is missing or zero";
pub(crate) const PBKDF2_ITERATIONS_BELOW: &str = "PBKDF2 needs at least 5000 iterations";
pub(crate) const PBKDF2_ITERATIONS_ABOVE: &str = "PBKDF2 allows at most 2000000 iterations";
pub(crate) const ARGON2_ITERATIONS_BELOW: &str = "Argon2id needs at least 2 iterations";
pub(crate) const ARGON2_ITERATIONS_ABOVE: &str = "Argon2id allows at most 10 iterations";
pub(crate) const ARGON2_MEMORY_BELOW: &str = "Argon2id needs at least 16 MiB of memory";
pub(crate) const ARGON2_MEMORY_ABOVE: &str = "Argon2id allows at most 1024 MiB of memory";
pub(crate) const ARGON2_PARALLELISM_BELOW: &str = "Argon2id needs a parallelism of at least 1";
pub(crate) const ARGON2_PARALLELISM_ABOVE: &str = "Argon2id allows a parallelism of at most 16";

/// Every detail of [`crate::Error::MalformedEncString`] and [`crate::Error::MalformedCose`].
pub const MALFORMED_DETAILS: &[&str] = &[
    WRONG_PARTS,
    INVALID_TYPE_HEADER,
    INVALID_BASE64,
    EMPTY_RSA_CIPHERTEXT,
    IV_LEN,
    MAC_LEN,
    CIPHERTEXT_LEN,
    EMPTY_BUFFER,
    SHORT_BUFFER,
    TOO_LONG,
    COSE_TOO_LONG,
    COSE_CBOR,
    COSE_TRAILING_DATA,
    COSE_ENCRYPT0,
    COSE_SIGN1,
    COSE_ENCODE,
    COSE_MISSING_ALG,
    COSE_MISSING_CIPHERTEXT,
    COSE_NONCE_LEN,
    COSE_NAMESPACE,
    COSE_KEY_MAP,
    COSE_KEY_DUPLICATE,
    COSE_KEY_TYPE,
    COSE_KEY_ALG,
    COSE_KEY_ID,
    COSE_KEY_OPS,
    COSE_KEY_BYTES,
];

/// Every detail of [`crate::Error::KdfTooWeak`] and [`crate::Error::KdfOutOfRange`].
pub const KDF_DETAILS: &[&str] = &[
    PBKDF2_ITERATIONS_ZERO,
    ARGON2_ITERATIONS_ZERO,
    ARGON2_MEMORY_ZERO,
    ARGON2_PARALLELISM_ZERO,
    PBKDF2_ITERATIONS_BELOW,
    PBKDF2_ITERATIONS_ABOVE,
    ARGON2_ITERATIONS_BELOW,
    ARGON2_ITERATIONS_ABOVE,
    ARGON2_MEMORY_BELOW,
    ARGON2_MEMORY_ABOVE,
    ARGON2_PARALLELISM_BELOW,
    ARGON2_PARALLELISM_ABOVE,
];
