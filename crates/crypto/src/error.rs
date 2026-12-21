use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("KDF parameters are below the safe minimum: {0}")]
    KdfTooWeak(&'static str),
    #[error("KDF parameters are above the supported maximum: {0}")]
    KdfOutOfRange(&'static str),
    #[error("key derivation failed")]
    Kdf,
    #[error("unsupported KDF type {0}")]
    UnsupportedKdf(u8),
    #[error("invalid key length {0}")]
    InvalidKeyLength(usize),
    #[error("malformed EncString: {0}")]
    MalformedEncString(&'static str),
    #[error("unsupported EncString type {0}")]
    UnsupportedEncType(u8),
    #[error("MAC verification failed")]
    MacMismatch,
    #[error("a MAC key is required for this EncString type")]
    MissingMacKey,
    #[error("unauthenticated (type 0) EncString rejected for a key that has a MAC key")]
    MacRequired,
    #[error("decryption failed")]
    Decrypt,
    #[error("decrypted data is not valid UTF-8")]
    InvalidUtf8,
    #[error("invalid RSA private key")]
    InvalidPrivateKey,
    #[error("invalid RSA public key")]
    InvalidPublicKey,
    #[error("RSA key generation or encryption failed")]
    Rsa,
    #[error("I/O error while streaming encrypted data: {0}")]
    Io(#[from] std::io::Error),
    #[error("the key's type does not match the encrypted data")]
    WrongKeyType,
    #[error("the data is encrypted under a different key id")]
    WrongKeyId,
    #[error("unsupported key algorithm {0}")]
    UnsupportedKeyAlgorithm(i64),
    #[error("unsupported COSE algorithm {0}")]
    UnsupportedCoseAlgorithm(i64),
    #[error("malformed COSE object: {0}")]
    MalformedCose(&'static str),
    #[error("invalid padding")]
    InvalidPadding,
    #[error("a content format is required for a COSE key")]
    ContentFormatRequired,
    #[error("unsupported or unexpected content type")]
    UnsupportedContentType,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("unsupported signature algorithm")]
    UnsupportedSignatureAlgorithm,
    #[error("the signature belongs to a different namespace")]
    SignatureNamespace,
}
