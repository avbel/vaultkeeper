//! Bitwarden's fingerprint phrase: five EFF words that let a person compare a public key on two
//! screens. Login with device shows it on the requesting and on the approving device.
//!
//! `HKDF-Expand-SHA256(prk = SHA-256(public key), info = material, 32 bytes)`, read as one
//! big-endian number and written in base 7776, least significant digit first.

use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};

use crate::generator::eff_word;

const WORDS: usize = 5;
const WORD_LIST_LEN: u32 = 7776;

/// `material` is the account email in lower case for login with device; `public_key` is the
/// SubjectPublicKeyInfo DER of the requesting device's key.
#[must_use]
pub fn fingerprint_phrase(material: &str, public_key: &[u8]) -> String {
    let key_hash = Sha256::digest(public_key);
    let mut number = [0_u8; 32];
    Hkdf::<Sha256>::from_prk(&key_hash)
        .expect("a SHA-256 digest is a valid PRK length")
        .expand(material.as_bytes(), &mut number)
        .expect("32 bytes is within the HKDF-SHA256 output limit");
    let words: Vec<&str> = (0..WORDS)
        .map(|_| eff_word(divide_in_place(&mut number, WORD_LIST_LEN)))
        .collect();
    words.join("-")
}

/// Divides the big-endian number by `divisor` and returns the remainder.
fn divide_in_place(number: &mut [u8], divisor: u32) -> usize {
    let mut remainder = 0_u32;
    for byte in number.iter_mut() {
        let value = (remainder << 8) + u32::from(*byte);
        *byte = u8::try_from(value / divisor).expect("the quotient digit fits a byte");
        remainder = value % divisor;
    }
    usize::try_from(remainder).expect("the remainder is below 7776")
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::*;

    /// sdk-internal `bitwarden-crypto/src/fingerprint.rs` `test_fingerprint`.
    #[test]
    fn matches_the_bitwarden_sdk_vector() {
        let key = STANDARD
            .decode("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuyYs8W7NWf0Zv35Ueco93730dtRKi4Jhc6Snar+86drE+ruSfaCWMcbgsAoAj2Pm6KAzaJrTIVCqBERQ23OncpzjfcGAeyf+v3w/gSw/EjihMJ4AG5ICY4hLFYcGdgwa+7is+TVO0i6PEWjKQa3l2+mQo2XY7pg2ngHDMssV4gxSqq+qoBX3+FBhewCYdOV+3cebwsAzz7HwoFTxKViwNW8crbHonhZPhZgfIAzEkzo5MvzQg5azhLKW6vuPfaOQFC5HqPykVnh8OPzO0uzUi3+97CguAu4N2CgwVYXltZuw2fGamdVw3kjbxQPbOE1tL0j7gyTwYKkfUl2m8gMh1QIDAQAB")
            .expect("valid base64");
        assert_eq!(
            fingerprint_phrase("a09726a0-9590-49d1-a5f5-afe300b6a515", &key),
            "turban-deftly-anime-chatroom-unselfish"
        );
    }

    #[test]
    fn long_division_keeps_the_remainder() {
        let mut number = [0x01, 0x00];
        assert_eq!(divide_in_place(&mut number, 7), 4);
        assert_eq!(number, [0, 36]);
    }
}
