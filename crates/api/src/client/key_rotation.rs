//! Rotating the user key, as official clients upgrade a V1 account to V2 encryption
//! (sdk-internal `key_rotation`, Vaultwarden 1.38 `accounts.rs` `post_rotate_user_keys`).
//!
//! The server takes every re-encrypted item of the account in one request and refuses it before
//! any write when one is missing. It then saves the rows one by one without a transaction, so a
//! database error part-way (also a 400) leaves the account half rotated.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Client;
use crate::{
    Result,
    models::{
        AccountSecurityState, CipherRequest, KdfParams, PublicKeyEncryptionKeyPair,
        SignatureKeyPair,
    },
};

/// The server feature flag that has official clients upgrade V1 accounts on unlock.
pub const FORCE_UPGRADE_V2_ENCRYPTION: &str = "force-upgrade-v2-encryption";

/// `GET /api/accounts/key-management/key-rotation-data`: what else holds the user key.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationData {
    /// Organizations this account is enrolled in account recovery with.
    #[serde(default)]
    pub organization_password_reset_key_data: Vec<OrganizationRecoveryKey>,
    /// Emergency contacts this account granted access to.
    #[serde(default)]
    pub emergency_access_key_data: Vec<EmergencyAccessKey>,
    #[serde(default)]
    pub trusted_device_key_data: Vec<RotateableKeyset>,
    /// Passkeys that log in and unlock (PRF).
    #[serde(default)]
    pub passkey_key_data: Vec<RotateableKeyset>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationRecoveryKey {
    pub organization_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyAccessKey {
    pub id: String,
}

/// A device or passkey that holds the user key under an RSA public key of its own, and that
/// public key under the user key (sdk-internal `PartialRotateableKeyset`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateableKeyset {
    pub id: String,
    /// EncString: SPKI DER of the keyset's public key under the user key.
    #[serde(default)]
    pub encrypted_public_key: Option<String>,
    /// Type 4 EncString: the user key under that public key.
    #[serde(default)]
    pub encrypted_user_key: Option<String>,
}

/// Body of `POST /api/accounts/key-management/rotate-user-keys`.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateUserKeys {
    pub wrapped_account_cryptographic_state: WrappedAccountState,
    pub unlock_data: CommonUnlockData,
    pub account_data: AccountData,
    pub unlock_method_data: UnlockMethodData,
    pub old_user_key_id: Option<String>,
    pub new_user_key_id: Option<String>,
}

/// The V2 account keys, all three parts required.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedAccountState {
    pub public_key_encryption_key_pair: PublicKeyEncryptionKeyPair,
    pub signature_key_pair: SignatureKeyPair,
    pub security_state: AccountSecurityState,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommonUnlockData {
    pub emergency_access_unlock_data: Vec<Value>,
    pub organization_account_recovery_unlock_data: Vec<Value>,
    pub passkey_unlock_data: Vec<PasskeyUnlock>,
    pub device_key_unlock_data: Vec<DeviceKeyUnlock>,
    /// Lets the account's other sessions open the new key with the old one, so they stay
    /// logged in.
    pub v2_upgrade_token: Option<V2UpgradeToken>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyUnlock {
    pub id: String,
    pub encrypted_user_key: String,
    pub encrypted_public_key: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeyUnlock {
    pub device_id: String,
    pub encrypted_user_key: String,
    pub encrypted_public_key: String,
}

/// The new (V2) user key under the old one, and the old one under the new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V2UpgradeToken {
    pub wrapped_user_key1: String,
    pub wrapped_user_key2: String,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountData {
    pub ciphers: Vec<RotatedCipher>,
    pub folders: Vec<RotatedFolder>,
    /// Sends as the server stores them, with the seed re-wrapped; only `key` changes.
    pub sends: Vec<Value>,
}

/// A personal item re-encrypted under the new key, sent with its id.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotatedCipher {
    pub id: String,
    #[serde(flatten)]
    pub request: CipherRequest,
    /// Attachments whose key and file name were re-encrypted, by attachment id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments2: Option<BTreeMap<String, RotatedAttachment>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotatedAttachment {
    pub file_name: String,
    pub key: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotatedFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockMethodData {
    /// 1: master password, the only method Vaultkeeper accounts have.
    pub unlock_method: u8,
    pub master_password_unlock_data: MasterPasswordUnlockData,
    pub key_connector_key_wrapped_user_key: Option<String>,
}

/// The master password method of [`UnlockMethodData::unlock_method`].
pub const UNLOCK_METHOD_MASTER_PASSWORD: u8 = 1;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPasswordUnlockData {
    pub salt: String,
    pub kdf: KdfParams,
    pub master_key_wrapped_user_key: String,
    pub contained_key_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigFlags {
    #[serde(default)]
    feature_states: BTreeMap<String, Value>,
}

impl Client {
    pub async fn key_rotation_data(&self, access_token: &str) -> Result<KeyRotationData> {
        let url =
            self.transport
                .endpoint(&["api", "accounts", "key-management", "key-rotation-data"])?;
        self.call(self.transport.get(url).bearer_auth(access_token))
            .await
    }

    /// The server answers 409 when the account's key changed since the last sync. It saves
    /// every item one by one, so a large vault takes as long as a sync may.
    pub async fn rotate_user_keys(&self, access_token: &str, body: &RotateUserKeys) -> Result<()> {
        let url =
            self.transport
                .endpoint(&["api", "accounts", "key-management", "rotate-user-keys"])?;
        self.call_empty(
            self.transport
                .post_transfer(url)
                .bearer_auth(access_token)
                .timeout(self.transport.timeouts.sync)
                .json(body),
        )
        .await
    }

    /// Whether `GET /api/config` turns the feature flag `name` on; an absent flag is off.
    pub async fn feature_flag(&self, name: &str) -> Result<bool> {
        let url = self.transport.endpoint(&["api", "config"])?;
        let config: ConfigFlags = self.call(self.transport.get(url)).await?;
        Ok(config
            .feature_states
            .get(name)
            .is_some_and(|value| value.as_bool() == Some(true)))
    }
}
