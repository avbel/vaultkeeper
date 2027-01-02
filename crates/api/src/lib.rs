//! HTTP client and wire models for the Bitwarden-compatible API served by Vaultwarden.
//!
//! Vaultwarden mixes PascalCase (`Key`, `Kdf`), snake_case (`access_token`) and camelCase keys
//! across endpoints and versions. Responses are therefore parsed into `serde_json::Value`, keys are
//! normalized (first letter lowercased, recursively) and only then deserialized into the camelCase
//! models below. Encrypted fields stay as `EncString` text; decryption is `vk-vault`'s job.
//!
//! [`notifications`] adds the websocket live-sync channel.

mod client;
pub mod emergency;
mod error;
mod http;
mod icons;
mod login;
pub mod models;
mod normalize;
pub mod notifications;
mod probe;
mod pwned;
mod server_url;
mod site_breaches;
mod token;

pub use client::key_rotation;
pub use client::{
    AuthRequestLogin, BULK_LIMIT, BulkChange, Client, DeviceInfo, DuoPrompt, LoginOutcome,
    MasterPasswordChange, TwoFactorProvider, TwoFactorToken,
};
pub use error::{Error, Result};
pub use http::HttpTimeouts;
pub use icons::{IconFetcher, icon_url};
pub use probe::Prober;
pub use pwned::{PREFIX_LEN, PWNED_BASE_URL, PwnedClient};
pub use server_url::{is_local_host, validate_server_url};
pub use site_breaches::{SITE_BREACHES_BASE_URL, SiteBreach, SiteBreachClient};
