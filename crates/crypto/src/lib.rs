//! Bitwarden-compatible client-side crypto: master key derivation, key stretching,
//! `EncString` (types 0, 2, 4 and 7), the RSA private key used for organization keys, the binary
//! attachment format in [`enc_buffer`] and the keys of Sends in [`send`].
//!
//! V2 accounts add COSE: an XAES-256-GCM user key ([`SymmetricKey`]), type-7 EncStrings, items
//! sealed in a [`DataEnvelope`], and an ML-DSA-44 key in [`signing`] that signs the account's
//! public key and security state.
//!
//! Every type holding key material zeroizes it on drop.

mod cose;
pub mod details;
pub mod enc_buffer;
mod enc_string;
mod envelope;
mod error;
mod kdf;
mod keys;
mod padding;
mod primitives;
pub mod send;
pub mod signing;

pub use cose::ContentFormat;
pub use enc_string::EncString;
pub use envelope::{ContentKey, DataEnvelope, DataEnvelopeNamespace};
pub use error::{Error, Result};
pub use kdf::Kdf;
pub use keys::{KeyAlgorithm, KeyId, MasterKey, PrivateKey, PublicKey, SymmetricKey};
pub use send::SendKey;
