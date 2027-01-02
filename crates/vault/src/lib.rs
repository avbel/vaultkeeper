//! Vault session: login, lock/unlock, encrypted on-disk cache, decrypt-on-demand views and CRUD.
//!
//! The UI talks only to [`VaultService`]. Unlocking decrypts just what the list and search need
//! (names, subtitles, URIs, folder names); secrets are decrypted per request and returned as
//! `Zeroizing` values the caller drops right after use.
//!
//! [`Vault`] is the real implementation. It is platform-agnostic: tokens go through the injected
//! [`SecretStore`], files under [`VaultConfig::data_dir`], and the host reports sleep, wake and
//! network changes through [`Vault::on_sleep`], [`Vault::on_wake`] and
//! [`Vault::on_network_change`].

mod account_state;
mod backup;
mod blob;
mod config;
mod emergency;
mod encrypt;
mod error;
mod index;
mod keys;
pub mod model;
mod passthrough;
mod problem;
mod record;
mod report;
mod reveal;
mod sealed_store;
mod secrets;
mod sends;
mod service;
mod site_breaches;
mod store;
#[cfg(test)]
mod testutil;
mod upgrade;
pub mod uri_match;
mod util;
mod vault;

pub use config::{Timings, VaultConfig};
pub use error::{
    CONFLICT_MESSAGE, Error, KDF_DOWNGRADE_MESSAGE, LogoutErrors, OFFLINE_MESSAGE, Result,
    UnsupportedEncryption, UpgradeBlocker,
};
pub use index::NEWER_FORMAT_NAME;
pub use problem::{BackupProblem, DeviceLoginProblem, EmergencyProblem, LoginName, RestoreStop};
pub use sealed_store::{BlobWrapper, SealedFileStore};
pub use secrets::{MemorySecretStore, SecretStore, SecretStoreError, SecretStoreErrorKind};
pub use sends::MAX_SEND_FILE_BYTES;
pub use service::VaultService;
pub use vault::{
    BackgroundStatus, BrowserCard, BrowserCardFields, BrowserCredentials, BrowserFields,
    BrowserSnapshot, LastUnlock, LoginMatch, NewPasskey, PasskeyMatch, PasskeySecret,
    PasskeyTarget, Vault, credential_id_text,
};
pub use vk_api::{DeviceInfo, DuoPrompt, TwoFactorProvider};
pub use vk_gen::totp::TotpCode;
