//! Bitwarden's password-protected export: the plain JSON export encrypted under a key derived
//! from a password, as sdk-internal `bitwarden-exporters/src/encrypted_json.rs` writes it and the
//! clients' `BitwardenPasswordProtectedImporter` reads it.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use vk_crypto::{EncString, Kdf, MasterKey, SymmetricKey};
use zeroize::Zeroizing;

use crate::{Error, Result, keys::parse};

const SALT_LEN: usize = 16;
const KDF_TYPE_PBKDF2: u8 = 0;
const KDF_TYPE_ARGON2ID: u8 = 1;
/// Bitwarden's default for new accounts. A file that may sit in a cloud folder for years gets at
/// least that, even when the account itself still uses a lower count.
const PBKDF2_FLOOR: u32 = 600_000;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    encrypted: bool,
    password_protected: bool,
    salt: String,
    kdf_type: u8,
    kdf_iterations: u32,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    enc_key_validation: String,
    data: String,
}

/// The KDF a backup file is sealed with: the account's, with PBKDF2 raised to [`PBKDF2_FLOOR`].
pub(crate) fn file_kdf(account: Kdf) -> Kdf {
    match account {
        Kdf::Pbkdf2 { iterations } if iterations.get() < PBKDF2_FLOOR => Kdf::Pbkdf2 {
            iterations: std::num::NonZeroU32::new(PBKDF2_FLOOR).unwrap_or(iterations),
        },
        other => other,
    }
}

/// Encrypts the plain export `plain` under `password`; returns the file's pretty-printed JSON.
pub(crate) fn seal(plain: &str, password: &str, kdf: Kdf) -> Result<String> {
    let mut salt_bytes = [0u8; SALT_LEN];
    SysRng
        .try_fill_bytes(&mut salt_bytes)
        .map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
    // The export key uses the base64 text as the salt, not the bytes it decodes to.
    let salt = STANDARD.encode(salt_bytes);
    let key = export_key(password, &salt, &kdf)?;
    let (kdf_type, kdf_iterations, kdf_memory, kdf_parallelism) = match kdf {
        Kdf::Pbkdf2 { iterations } => (KDF_TYPE_PBKDF2, iterations.get(), None, None),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => (
            KDF_TYPE_ARGON2ID,
            iterations.get(),
            Some(memory_mib.get()),
            Some(parallelism.get()),
        ),
    };
    let validation = uuid::Uuid::new_v4().hyphenated().to_string();
    let envelope = Envelope {
        encrypted: true,
        password_protected: true,
        salt,
        kdf_type,
        kdf_iterations,
        kdf_memory,
        kdf_parallelism,
        enc_key_validation: EncString::encrypt(validation.as_bytes(), &key)?.to_string(),
        data: EncString::encrypt(plain.as_bytes(), &key)?.to_string(),
    };
    Ok(serde_json::to_string_pretty(&envelope)?)
}

/// Decrypts a file written by [`seal`] (or by a Bitwarden client); a wrong password is
/// [`Error::InvalidPassword`].
pub(crate) fn open(file: &str, password: &str) -> Result<Zeroizing<String>> {
    let envelope: Envelope = serde_json::from_str(file)?;
    if !envelope.encrypted || !envelope.password_protected {
        return Err(Error::Backup(
            "This is not a password-protected export".to_owned(),
        ));
    }
    let kdf = Kdf::from_wire(
        envelope.kdf_type,
        envelope.kdf_iterations,
        envelope.kdf_memory,
        envelope.kdf_parallelism,
    )?;
    let key = export_key(password, &envelope.salt, &kdf)?;
    parse(&envelope.enc_key_validation)?
        .decrypt(&key)
        .map_err(crate::error::wrong_key_as_invalid_password)?;
    Ok(parse(&envelope.data)?.decrypt_string(&key)?)
}

fn export_key(password: &str, salt: &str, kdf: &Kdf) -> Result<SymmetricKey> {
    Ok(MasterKey::derive_with_salt(password.as_bytes(), salt.as_bytes(), kdf)?.stretch())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use hkdf::Hkdf;
    use sha2::Sha256;

    use super::*;

    fn pbkdf2(iterations: u32) -> Kdf {
        Kdf::Pbkdf2 {
            iterations: NonZeroU32::new(iterations).expect("non-zero"),
        }
    }

    /// The derivation spelled out from Bitwarden's `deriveVaultExportKey`: PBKDF2-SHA256 over the
    /// salt text, then HKDF-Expand with "enc" and "mac".
    fn bitwarden_export_key(password: &str, salt: &str, iterations: u32) -> SymmetricKey {
        let mut prk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut prk);
        let hkdf = Hkdf::<Sha256>::from_prk(&prk).expect("32-byte PRK");
        let mut both = [0u8; 64];
        hkdf.expand(b"enc", &mut both[..32]).expect("32 bytes");
        hkdf.expand(b"mac", &mut both[32..]).expect("32 bytes");
        SymmetricKey::from_bytes(&both).expect("64-byte key")
    }

    #[test]
    fn the_file_has_bitwardens_fields_and_opens_with_the_spelled_out_key() {
        let file = seal("{\"encrypted\":false}", "correct horse", pbkdf2(5000)).expect("sealed");
        let positions: Vec<usize> = [
            "encrypted",
            "passwordProtected",
            "salt",
            "kdfType",
            "kdfIterations",
            "kdfMemory",
            "kdfParallelism",
            "encKeyValidation_DO_NOT_EDIT",
            "data",
        ]
        .iter()
        .map(|key| file.find(&format!("\"{key}\":")).expect(key))
        .collect();
        assert!(positions.is_sorted(), "{file}");
        let value: serde_json::Value = serde_json::from_str(&file).expect("json");
        assert_eq!(value.as_object().expect("object").len(), positions.len());
        assert_eq!(value["kdfType"], 0);
        assert_eq!(value["kdfIterations"], 5000);
        assert!(value["kdfMemory"].is_null());
        let salt = value["salt"].as_str().expect("salt");
        assert_eq!(STANDARD.decode(salt).expect("base64").len(), SALT_LEN);

        let key = bitwarden_export_key("correct horse", salt, 5000);
        let validation = parse(
            value["encKeyValidation_DO_NOT_EDIT"]
                .as_str()
                .expect("text"),
        )
        .expect("enc string")
        .decrypt_string(&key)
        .expect("validation decrypts");
        assert_eq!(
            uuid::Uuid::parse_str(&validation)
                .expect("uuid")
                .get_version_num(),
            4
        );
        let data = parse(value["data"].as_str().expect("text"))
            .expect("enc string")
            .decrypt_string(&key)
            .expect("data decrypts");
        assert_eq!(data.as_str(), "{\"encrypted\":false}");
    }

    #[test]
    fn open_reads_back_and_rejects_a_wrong_password() {
        let file = seal("plain", "pw", pbkdf2(5000)).expect("sealed");
        assert_eq!(open(&file, "pw").expect("opens").as_str(), "plain");
        assert!(matches!(open(&file, "other"), Err(Error::InvalidPassword)));
    }

    #[test]
    fn argon2_settings_are_written_out() {
        let kdf = Kdf::Argon2id {
            iterations: NonZeroU32::new(3).expect("non-zero"),
            memory_mib: NonZeroU32::new(16).expect("non-zero"),
            parallelism: NonZeroU32::new(1).expect("non-zero"),
        };
        let file = seal("plain", "pw", kdf).expect("sealed");
        let value: serde_json::Value = serde_json::from_str(&file).expect("json");
        assert_eq!(value["kdfType"], 1);
        assert_eq!(value["kdfIterations"], 3);
        assert_eq!(value["kdfMemory"], 16);
        assert_eq!(value["kdfParallelism"], 1);
        assert_eq!(open(&file, "pw").expect("opens").as_str(), "plain");
    }

    #[test]
    fn a_weak_account_kdf_is_raised_for_the_file() {
        assert_eq!(file_kdf(pbkdf2(100_000)), pbkdf2(PBKDF2_FLOOR));
        assert_eq!(file_kdf(pbkdf2(800_000)), pbkdf2(800_000));
    }
}
