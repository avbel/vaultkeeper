//! TOTP code generation and password/passphrase generators.

mod error;
mod fingerprint;
pub mod generator;
pub mod totp;

pub use error::{Error, Result};
pub use fingerprint::fingerprint_phrase;
