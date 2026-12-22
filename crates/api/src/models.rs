//! Wire models (camelCase after key normalization). Strings documented as EncString are encrypted.
//!
//! The cipher models are lossless: every property they don't name lands in their `extra` map and is
//! written back when they are serialized. A [`Cipher`] therefore re-serializes to the server JSON it
//! was parsed from, so `vault.json` keeps it whole and an update can start from it instead of
//! dropping what this client doesn't model (passkeys in `login.fido2Credentials`,
//! fields a newer server adds).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Properties a model doesn't name, kept verbatim.
pub type Extra = Map<String, Value>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreloginResponse {
    pub kdf: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
}

/// A login with device request (`/api/auth-requests`), as the requester polls it and as the
/// approving device lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthRequest {
    pub id: String,
    /// Base64 SubjectPublicKeyInfo DER of the requesting device's throwaway RSA key.
    pub public_key: String,
    /// Device type name ("Android", "Chrome Extension", ...).
    #[serde(default)]
    pub request_device_type: String,
    #[serde(default)]
    pub request_ip_address: String,
    /// Type 4 EncString of the user key (or, from old clients, the master key) once approved.
    #[serde(default)]
    pub key: Option<String>,
    /// Set by old clients that approved with the master key instead of the user key.
    #[serde(default)]
    pub master_password_hash: Option<String>,
    #[serde(default)]
    pub creation_date: String,
    /// `Some(true)` once approved. Waiting requests are `None` on older Vaultwarden and `false` on
    /// 1.38, which answers every unanswered request with `false`; the official server answers a
    /// denied one with `false` and a [`Self::response_date`].
    #[serde(default)]
    pub request_approved: Option<bool>,
    /// Set once the request was answered either way.
    #[serde(default)]
    pub response_date: Option<String>,
}

impl AuthRequest {
    /// Not answered yet, by either server's convention (see [`Self::request_approved`]).
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.request_approved != Some(true) && self.response_date.is_none()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct AuthRequestList {
    #[serde(default)]
    pub data: Vec<AuthRequest>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: Option<String>,
    /// EncString: user key wrapped by the stretched master key. Absent on refresh.
    #[serde(default)]
    pub key: Option<String>,
    /// EncString: PKCS#8 RSA private key wrapped by the user key.
    #[serde(default, rename = "privateKey")]
    pub private_key: Option<String>,
    /// Remember-device token returned when 2FA "remember" was requested.
    #[serde(default, rename = "twoFactorToken")]
    pub two_factor_token: Option<String>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("expires_in", &self.expires_in)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_key", &self.key.is_some())
            .field("has_private_key", &self.private_key.is_some())
            .field("has_two_factor_token", &self.two_factor_token.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    pub profile: Profile,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub collections: Vec<Collection>,
    #[serde(default)]
    pub ciphers: Vec<Cipher>,
    #[serde(default)]
    pub sends: Vec<SendItem>,
    /// How the account unlocks, as the server holds it now; a key rotation must match its KDF
    /// and salt.
    /// Read leniently: only the V2 upgrade needs it, so a shape this client does not expect
    /// turns the upgrade off instead of failing every sync.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_user_decryption"
    )]
    pub user_decryption: Option<UserDecryption>,
}

/// `userDecryption` of a sync (Bitwarden's `UserDecryptionResponseModel`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDecryption {
    #[serde(default)]
    pub master_password_unlock: Option<MasterPasswordUnlock>,
    /// The id of the current user key, when the server knows it.
    #[serde(default)]
    pub user_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPasswordUnlock {
    pub kdf: KdfParams,
    /// The master password salt; Vaultwarden uses the lowercased email.
    pub salt: String,
    /// EncString: the user key under the stretched master key.
    #[serde(default)]
    pub master_key_wrapped_user_key: Option<String>,
    /// The older name of the same key. Vaultwarden 1.38 writes both, so it cannot be a serde
    /// alias (that refuses the second as a duplicate field).
    #[serde(default, skip_serializing)]
    pub master_key_encrypted_user_key: Option<String>,
}

impl MasterPasswordUnlock {
    #[must_use]
    pub fn wrapped_user_key(&self) -> Option<&str> {
        self.master_key_wrapped_user_key
            .as_deref()
            .or(self.master_key_encrypted_user_key.as_deref())
    }
}

/// A KDF as the key-management endpoints write it (`kdfType`, `iterations`, ...).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub kdf_type: u8,
    pub iterations: u32,
    #[serde(default)]
    pub memory: Option<u32>,
    #[serde(default)]
    pub parallelism: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    /// EncString: user key wrapped by the stretched master key.
    pub key: Option<String>,
    /// EncString: RSA private key wrapped by the user key.
    pub private_key: Option<String>,
    #[serde(default)]
    pub organizations: Vec<ProfileOrganization>,
    /// The account's key pairs (`accountKeys`). V1 accounts carry only the public-key pair; V2
    /// accounts add the signing key and the signed security state. Never trusted as sent: the vault
    /// verifies every signature against the decrypted signing key.
    #[serde(default)]
    pub account_keys: Option<AccountKeys>,
}

/// `accountKeys` of the profile (Bitwarden's `PrivateKeysResponseModel`). Every part may be null:
/// V1 accounts send `signatureKeyPair` and `securityState` as null, and 1.37 sent
/// `signedPublicKey: null` too.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountKeys {
    #[serde(default)]
    pub public_key_encryption_key_pair: Option<PublicKeyEncryptionKeyPair>,
    #[serde(default)]
    pub signature_key_pair: Option<SignatureKeyPair>,
    #[serde(default)]
    pub security_state: Option<AccountSecurityState>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyEncryptionKeyPair {
    /// EncString: the RSA private key under the user key (the profile's `privateKey`).
    #[serde(default)]
    pub wrapped_private_key: Option<String>,
    /// Base64 SubjectPublicKeyInfo DER.
    #[serde(default)]
    pub public_key: Option<String>,
    /// Base64 COSE_Sign1 of the public key by the signing key (V2 only).
    #[serde(default)]
    pub signed_public_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureKeyPair {
    /// Type 7 EncString of the signing key's COSE_Key under the user key.
    #[serde(default)]
    pub wrapped_signing_key: Option<String>,
    /// Base64 COSE_Key; informational only, the verifying key is derived from the signing key.
    #[serde(default)]
    pub verifying_key: Option<String>,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSecurityState {
    /// Base64 COSE_Sign1 of `{version}` by the signing key.
    #[serde(default)]
    pub security_state: Option<String>,
    /// The server's copy of the version; informational only, the signed one counts.
    #[serde(default)]
    pub security_version: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileOrganization {
    pub id: String,
    pub name: String,
    /// EncString type 4: org key wrapped by the user's RSA public key.
    pub key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    pub id: String,
    /// EncString.
    pub name: String,
    pub revision_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Collection {
    pub id: String,
    pub organization_id: String,
    /// EncString under the org key.
    pub name: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub hide_passwords: bool,
}

/// Cipher types 1..=8; anything else is kept and shown as unsupported.
pub mod cipher_type {
    pub const LOGIN: u8 = 1;
    pub const SECURE_NOTE: u8 = 2;
    pub const CARD: u8 = 3;
    pub const IDENTITY: u8 = 4;
    pub const SSH_KEY: u8 = 5;
    pub const BANK_ACCOUNT: u8 = 6;
    pub const DRIVERS_LICENSE: u8 = 7;
    pub const PASSPORT: u8 = 8;
}

/// Cipher as returned by sync. All `Option<String>` text fields except ids/dates are EncStrings,
/// encrypted with `key` (per-item key) when present, otherwise with the user or org key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cipher {
    pub id: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    pub r#type: u8,
    pub name: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default = "default_true")]
    pub edit: bool,
    #[serde(default = "default_true")]
    pub view_password: bool,
    #[serde(default)]
    pub reprompt: u8,
    /// EncString: per-item key wrapped by the user or org key.
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub login: Option<Login>,
    #[serde(default)]
    pub card: Option<Card>,
    #[serde(default)]
    pub identity: Option<Identity>,
    #[serde(default)]
    pub secure_note: Option<SecureNote>,
    #[serde(default)]
    pub ssh_key: Option<SshKey>,
    /// Bank account, driver's license and passport data are flat objects of EncStrings under
    /// camelCase keys; `vk_vault` names the keys it knows and carries the rest over as they are.
    #[serde(default)]
    pub bank_account: Option<Extra>,
    #[serde(default)]
    pub drivers_license: Option<Extra>,
    #[serde(default)]
    pub passport: Option<Extra>,
    #[serde(default)]
    pub fields: Option<Vec<Field>>,
    #[serde(default)]
    pub password_history: Option<Vec<PasswordHistory>>,
    #[serde(default)]
    pub attachments: Option<Vec<Attachment>>,
    #[serde(default)]
    pub collection_ids: Vec<String>,
    pub revision_date: String,
    #[serde(default)]
    pub creation_date: Option<String>,
    #[serde(default)]
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub archived_date: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Login {
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub password_revision_date: Option<String>,
    pub totp: Option<String>,
    #[serde(default)]
    pub uris: Option<Vec<LoginUri>>,
    /// Includes `fido2Credentials` (passkeys, every string an EncString) and `autofillOnPageLoad`.
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginUri {
    pub uri: Option<String>,
    #[serde(default)]
    pub r#match: Option<u8>,
    /// EncString of base64(SHA-256(uri)). Official clients hide a keyed cipher's URIs whose
    /// checksum is missing or wrong. Omitted when absent so a round trip adds no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_checksum: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureNote {
    #[serde(default)]
    pub r#type: u8,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    /// 0 text, 1 hidden, 2 boolean, 3 linked.
    pub r#type: u8,
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(default)]
    pub linked_id: Option<u32>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistory {
    pub password: String,
    pub last_used_date: String,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Answer to a collections update. `unavailable`: the user no longer has access to the item.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionalCipher {
    #[serde(default)]
    pub unavailable: bool,
    #[serde(default)]
    pub cipher: Option<Cipher>,
}

/// Attachment metadata. The file itself is encrypted client-side with `key`; `file_name` is an EncString.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub id: String,
    /// Absolute download URL carrying a short-lived token in its query; treat it as a secret.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    /// Vaultwarden sends the byte size as a string, other servers as a number.
    #[serde(default, deserialize_with = "string_or_number")]
    pub size: Option<String>,
    #[serde(default)]
    pub size_name: Option<String>,
}

impl std::fmt::Debug for Attachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attachment")
            .field("id", &self.id)
            .field("has_url", &self.url.is_some())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

fn lenient_user_decryption<'de, D>(deserializer: D) -> Result<Option<UserDecryption>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(value) = Option::<serde_json::Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match serde_json::from_value(value) {
        Ok(decryption) => Ok(decryption),
        Err(error) => {
            tracing::warn!(%error, "the sync's userDecryption has an unexpected shape; ignored");
            Ok(None)
        }
    }
}

fn string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    match Option::<serde_json::Value>::deserialize(deserializer)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text)),
        Some(serde_json::Value::Number(number)) => Ok(Some(number.to_string())),
        Some(other) => Err(D::Error::custom(format!(
            "expected a string or number for size, got {other}"
        ))),
    }
}

/// Answer to `POST /api/ciphers/{id}/attachment/v2`: where to upload the encrypted file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentUpload {
    pub attachment_id: String,
    /// Path relative to `{base}/api` for self-hosted servers.
    pub url: String,
    /// 0 = direct upload to the API (the only mode Vaultwarden offers).
    pub file_upload_type: u8,
}

/// Body for `POST /api/ciphers` and `PUT /api/ciphers/{id}` (same shape as [`Cipher`], camelCase).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherRequest {
    pub r#type: u8,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    /// EncString; `None` for a blob cipher, whose name is inside `data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub notes: Option<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub key: Option<String>,
    pub login: Option<Login>,
    pub card: Option<Card>,
    pub identity: Option<Identity>,
    pub secure_note: Option<SecureNote>,
    pub ssh_key: Option<SshKey>,
    pub bank_account: Option<Extra>,
    pub drivers_license: Option<Extra>,
    pub passport: Option<Extra>,
    pub fields: Option<Vec<Field>>,
    pub password_history: Option<Vec<PasswordHistory>>,
    /// Optimistic concurrency on update: the `revisionDate` we last saw.
    pub last_known_revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_date: Option<String>,
    /// The sealed blob of a V2 personal item (`{"format_version":1,...}` as a JSON string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Top-level properties carried over from the cipher being updated.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Send types. File Sends are listed but can't be made here.
pub mod send_type {
    pub const TEXT: u8 = 0;
    pub const FILE: u8 = 1;
}

/// How a Send's link is opened (`authType`); Vaultwarden 1.38 requires it on every write.
pub mod send_auth_type {
    /// Only the addresses in `emails`, each with a code sent by email.
    pub const EMAIL: u8 = 0;
    pub const PASSWORD: u8 = 1;
    pub const NONE: u8 = 2;
}

/// A Send as the server returns it (named `SendItem` so it never shadows the `Send` trait).
/// `name`, `notes`, `text.text` and `file.fileName` are EncStrings under the key derived from
/// the seed in `key`, which is itself an EncString under the user key. Lossless like [`Cipher`],
/// so the cache keeps what this client doesn't model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendItem {
    pub id: String,
    /// The link's first segment: base64url of the id, computed by the server.
    pub access_id: String,
    pub r#type: u8,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub text: Option<SendText>,
    #[serde(default)]
    pub file: Option<SendFile>,
    pub key: String,
    #[serde(default)]
    pub max_access_count: Option<u32>,
    #[serde(default)]
    pub access_count: u32,
    /// The server's own hash of the password hash; only its presence matters to a client.
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
    pub revision_date: String,
    #[serde(default)]
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendText {
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFile {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default, deserialize_with = "string_or_number")]
    pub size: Option<String>,
    #[serde(default)]
    pub size_name: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Body for creating a Send or updating a text Send. Built field by field:
/// Vaultwarden refuses any `emails`, so nothing unmodeled may ride along.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendRequest {
    pub r#type: u8,
    pub name: String,
    pub notes: Option<String>,
    /// The seed wrapped by the user key; an edit sends the stored one back unchanged.
    pub key: String,
    pub max_access_count: Option<u32>,
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<SendTextRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<SendFileRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_length: Option<u64>,
    /// The client-side password hash; `None` keeps the current password on an update.
    pub password: Option<String>,
    /// A [`send_auth_type`] value; older servers ignore it and go by `password`.
    pub auth_type: u8,
    /// The comma-separated addresses of an [`send_auth_type::EMAIL`] Send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emails: Option<String>,
    pub disabled: bool,
    pub hide_email: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTextRequest {
    pub text: String,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFileRequest {
    pub file_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendFileUpload {
    pub file_upload_type: u8,
    pub send_response: SendItem,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The sync still reads when `userDecryption` is not what this client expects; only the
    /// upgrade, which needs it, is lost.
    #[test]
    fn a_sync_with_an_unexpected_user_decryption_still_reads() {
        let mut sync: Value =
            serde_json::from_str(include_str!("../tests/fixtures/sync_full.json")).unwrap();
        sync["userDecryption"] = json!({ "masterPasswordUnlock": { "kdf": "argon2", "salt": 7 } });
        let sync: SyncResponse = serde_json::from_value(sync).unwrap();
        assert!(sync.user_decryption.is_none());
        assert!(!sync.ciphers.is_empty());
    }

    /// Vaultwarden 1.38's `userDecryption` (src/api/user_decryption.rs) names the key twice.
    #[test]
    fn a_sync_naming_the_master_password_key_twice_is_read() {
        let unlock: UserDecryption = serde_json::from_value(json!({
            "masterPasswordUnlock": {
                "kdf": { "kdfType": 0, "iterations": 600_000, "memory": null, "parallelism": null },
                "masterKeyEncryptedUserKey": ENC,
                "masterKeyWrappedUserKey": ENC,
                "salt": "user@example.com"
            }
        }))
        .unwrap();
        let unlock = unlock.master_password_unlock.unwrap();
        assert_eq!(unlock.wrapped_user_key(), Some(ENC));

        let older: MasterPasswordUnlock = serde_json::from_value(json!({
            "kdf": { "kdfType": 0, "iterations": 600_000 },
            "masterKeyEncryptedUserKey": ENC,
            "salt": "user@example.com"
        }))
        .unwrap();
        assert_eq!(older.wrapped_user_key(), Some(ENC));
    }

    const ENC: &str = "2.rJFLaQWX2PGFdsSxCzykOw==|UGfhV0b1hjQ4+5lKEy/aVU7cLrrBW6DR|JuVejUpq98hEXS/hpQg3L0y3+tUjJK9LpywQJ9DoMgk=";

    /// A login as Vaultwarden's `Cipher::to_json` writes it, plus a passkey and properties that
    /// no model names, at every level.
    fn passkey_login() -> Value {
        let passkey = json!({
            "credentialId": ENC, "keyType": ENC, "keyAlgorithm": ENC, "keyCurve": ENC,
            "keyValue": ENC, "rpId": ENC, "userHandle": ENC, "userName": ENC, "counter": ENC,
            "rpName": ENC, "userDisplayName": ENC, "discoverable": ENC,
            "creationDate": "2026-11-08T17:00:59.321Z"
        });
        json!({
            "object": "cipherDetails",
            "id": "1b2151b1-7bbd-4057-bb11-f5ae84ef21cd",
            "type": 1,
            "creationDate": "2026-11-08T17:00:59.311257Z",
            "revisionDate": "2026-11-08T17:00:59.323234Z",
            "deletedDate": null,
            "archivedDate": "2026-11-08T18:00:00.000000Z",
            "reprompt": 0,
            "organizationId": null,
            "folderId": null,
            "key": ENC,
            "attachments": null,
            "organizationUseTotp": true,
            "collectionIds": [],
            "name": ENC,
            "notes": null,
            "favorite": true,
            "edit": true,
            "viewPassword": true,
            "permissions": { "delete": true, "restore": true },
            "futureTopLevel": { "nested": [1, "two", null] },
            "fields": [{ "type": 0, "name": ENC, "value": ENC, "linkedId": null, "futureField": 7 }],
            "passwordHistory": [{ "password": ENC, "lastUsedDate": "2026-01-01T00:00:00.000Z", "futureHistory": true }],
            "login": {
                "username": ENC,
                "password": ENC,
                "passwordRevisionDate": null,
                "totp": null,
                "uri": ENC,
                "uris": [
                    { "uri": ENC, "match": null, "uriChecksum": ENC, "futureUri": "x" },
                    { "uri": ENC, "match": 3 }
                ],
                "autofillOnPageLoad": false,
                "fido2Credentials": [passkey]
            },
            "secureNote": null, "card": null, "identity": null, "sshKey": null,
            "bankAccount": null, "driversLicense": null, "passport": null
        })
    }

    #[test]
    fn a_cipher_re_serializes_to_the_server_json_it_came_from() {
        let raw = passkey_login();
        let cipher: Cipher = serde_json::from_value(raw.clone()).unwrap();
        let login = cipher.login.as_ref().unwrap();
        assert!(login.extra.contains_key("fido2Credentials"));
        assert_eq!(
            login.uris.as_ref().unwrap()[0].uri_checksum.as_deref(),
            Some(ENC)
        );
        assert_eq!(
            cipher.archived_date.as_deref(),
            raw["archivedDate"].as_str()
        );
        assert_eq!(cipher.extra["futureTopLevel"], raw["futureTopLevel"]);
        assert_eq!(serde_json::to_value(&cipher).unwrap(), raw);
    }

    #[test]
    fn a_uri_without_checksum_gains_no_checksum_key() {
        let uri: LoginUri = serde_json::from_value(json!({ "uri": ENC, "match": 3 })).unwrap();
        assert_eq!(uri.uri_checksum, None);
        assert_eq!(
            serde_json::to_value(&uri).unwrap(),
            json!({ "uri": ENC, "match": 3 })
        );
    }

    #[test]
    fn request_passthrough_sits_beside_the_typed_properties() {
        let request = CipherRequest {
            r#type: 1,
            name: Some(ENC.into()),
            last_known_revision_date: Some("2026-11-08T17:00:59.323234Z".into()),
            extra: Map::from_iter([("archivedDate".to_owned(), json!("2026-11-08T18:00:00Z"))]),
            ..CipherRequest::default()
        };
        let body = serde_json::to_value(&request).unwrap();
        assert_eq!(body["archivedDate"], "2026-11-08T18:00:00Z");
        assert_eq!(body["lastKnownRevisionDate"], "2026-11-08T17:00:59.323234Z");
        assert_eq!(body["name"], ENC);
        assert!(body.get("extra").is_none());
    }

    /// A text Send as Vaultwarden's `Send::to_json` writes it.
    fn text_send() -> Value {
        json!({
            "id": "6e1b3f6c-0f5c-4f2b-9d3e-1a2b3c4d5e6f",
            "accessId": "bjsfbA9cTyudPhorPE1ebw",
            "type": 0,
            "name": ENC,
            "notes": null,
            "text": { "text": ENC, "hidden": true },
            "file": null,
            "key": ENC,
            "maxAccessCount": 3,
            "accessCount": 1,
            "password": "c2VydmVyLWhhc2g",
            "authType": 1,
            "disabled": false,
            "hideEmail": false,
            "revisionDate": "2026-11-11T10:00:00.000000Z",
            "expirationDate": null,
            "deletionDate": "2026-11-18T10:00:00.000000Z",
            "object": "send"
        })
    }

    #[test]
    fn a_send_re_serializes_to_the_server_json_it_came_from() {
        let raw = text_send();
        let send: SendItem = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(send.access_id, "bjsfbA9cTyudPhorPE1ebw");
        assert!(send.text.as_ref().unwrap().hidden);
        assert_eq!(send.max_access_count, Some(3));
        assert_eq!(send.extra["authType"], 1);
        assert_eq!(serde_json::to_value(&send).unwrap(), raw);
    }

    #[test]
    fn a_send_request_carries_no_emails_and_keeps_null_password() {
        let request = SendRequest {
            r#type: send_type::TEXT,
            name: ENC.into(),
            notes: None,
            key: ENC.into(),
            max_access_count: None,
            expiration_date: None,
            deletion_date: "2026-11-18T10:00:00Z".into(),
            text: Some(SendTextRequest {
                text: ENC.into(),
                hidden: false,
            }),
            file: None,
            file_length: None,
            password: None,
            auth_type: send_auth_type::NONE,
            emails: None,
            disabled: false,
            hide_email: true,
        };
        let body = serde_json::to_value(&request).unwrap();
        assert!(body.get("emails").is_none());
        assert_eq!(body["authType"], 2);
        assert!(body["password"].is_null());
        assert_eq!(body["disabled"], false);
        assert_eq!(body["hideEmail"], true);
        assert_eq!(body["text"]["text"], ENC);
    }

    #[test]
    fn a_cipher_without_permission_flags_is_editable_and_shows_passwords() {
        let cipher: Cipher = serde_json::from_value(
            json!({"id": "c", "type": 1, "revisionDate": "2026-01-01T00:00:00Z"}),
        )
        .unwrap();
        assert!(cipher.edit);
        assert!(cipher.view_password);
    }

    #[test]
    fn debug_output_names_the_type_and_hides_secrets() {
        let token = TokenResponse {
            access_token: "ACCESS-SECRET".into(),
            expires_in: 7200,
            refresh_token: Some("REFRESH-SECRET".into()),
            key: Some("KEY-SECRET".into()),
            private_key: None,
            two_factor_token: None,
        };
        let shown = format!("{token:?}");
        assert!(shown.starts_with("TokenResponse"), "{shown}");
        assert!(shown.contains("has_refresh_token: true"), "{shown}");
        assert!(!shown.contains("SECRET"), "{shown}");

        let attachment = Attachment {
            id: "a1".into(),
            url: Some("https://h.example/dl?token=URL-SECRET".into()),
            ..Default::default()
        };
        let shown = format!("{attachment:?}");
        assert!(shown.starts_with("Attachment"), "{shown}");
        assert!(shown.contains("has_url: true"), "{shown}");
        assert!(!shown.contains("URL-SECRET"), "{shown}");
    }

    #[test]
    fn pending_auth_requests_by_either_server_convention() {
        let parse =
            |json: serde_json::Value| -> AuthRequest { serde_json::from_value(json).unwrap() };
        let base =
            || json!({"id": "r", "publicKey": "AA==", "creationDate": "2026-12-21T00:00:00Z"});
        let with = |extra: serde_json::Value| {
            let mut value = base();
            value
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            parse(value)
        };
        // Older Vaultwarden: null while waiting.
        assert!(parse(base()).is_pending());
        // Vaultwarden 1.38: false and no response date while waiting.
        assert!(with(json!({"requestApproved": false, "responseDate": null})).is_pending());
        // The official server's denial, and an approval.
        assert!(
            !with(json!({"requestApproved": false, "responseDate": "2026-12-21T00:01:00Z"}))
                .is_pending()
        );
        assert!(
            !with(json!({"requestApproved": true, "responseDate": "2026-12-21T00:01:00Z"}))
                .is_pending()
        );
    }
}
