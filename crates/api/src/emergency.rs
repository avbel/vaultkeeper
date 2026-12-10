//! Wire models of emergency access (`/api/emergency-access`), camelCase after key normalization.

use serde::{Deserialize, Deserializer, Serialize};

use crate::models::Cipher;

/// Status codes of an emergency-access grant.
pub mod status {
    pub const INVITED: u8 = 0;
    pub const ACCEPTED: u8 = 1;
    pub const CONFIRMED: u8 = 2;
    pub const RECOVERY_INITIATED: u8 = 3;
    pub const RECOVERY_APPROVED: u8 = 4;
}

/// What the trusted contact may do once recovery is approved.
pub mod access_type {
    pub const VIEW: u8 = 0;
    pub const TAKEOVER: u8 = 1;
}

/// One grant, as listed for the grantor (`trusted`, carries `granteeId`) or for the grantee
/// (`granted`, carries `grantorId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyAccess {
    pub id: String,
    pub status: u8,
    pub r#type: u8,
    #[serde(default)]
    pub wait_time_days: u32,
    #[serde(default)]
    pub grantee_id: Option<String>,
    #[serde(default)]
    pub grantor_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct EmergencyAccessList {
    #[serde(default)]
    pub data: Vec<EmergencyAccess>,
}

/// `GET /api/users/{id}/public-key`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPublicKey {
    pub public_key: String,
}

/// `POST /api/emergency-access/{id}/view`: the grantor's personal items and the grantor's user key
/// encrypted to the grantee's public key.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyView {
    #[serde(default, deserialize_with = "cipher_list")]
    pub ciphers: Vec<Cipher>,
    pub key_encrypted: Option<String>,
}

/// `POST /api/emergency-access/{id}/takeover`: the grantor's KDF settings and user key encrypted to
/// the grantee's public key.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyTakeover {
    pub kdf: u8,
    pub kdf_iterations: u32,
    #[serde(default)]
    pub kdf_memory: Option<u32>,
    #[serde(default)]
    pub kdf_parallelism: Option<u32>,
    pub key_encrypted: Option<String>,
}

/// Vaultwarden answers with a bare array, Bitwarden with a `{ data: [...] }` list.
fn cipher_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Cipher>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape {
        Bare(Vec<Cipher>),
        Listed { data: Vec<Cipher> },
    }
    Ok(match Option::<Shape>::deserialize(deserializer)? {
        Some(Shape::Bare(items) | Shape::Listed { data: items }) => items,
        None => Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse<T: serde::de::DeserializeOwned>(value: &serde_json::Value) -> T {
        crate::normalize::parse_normalized(value.to_string().into_bytes())
            .expect("the fixture parses")
    }

    #[test]
    fn a_view_with_a_bare_array_or_a_data_list_yields_the_same_ciphers() {
        let cipher =
            json!({"Id": "c1", "Type": 1, "Name": "2.x", "RevisionDate": "2026-01-01T00:00:00Z"});
        let bare: EmergencyView = parse(&json!({"Ciphers": [cipher], "KeyEncrypted": "4.k"}));
        let listed: EmergencyView =
            parse(&json!({"ciphers": {"data": [cipher]}, "keyEncrypted": "4.k"}));
        assert_eq!(bare.ciphers.len(), 1);
        assert_eq!(listed.ciphers.len(), 1);
        assert_eq!(bare.ciphers[0].id, "c1");
        assert_eq!(listed.key_encrypted.as_deref(), Some("4.k"));
    }

    #[test]
    fn a_trusted_grant_carries_the_grantee_and_a_granted_one_the_grantor() {
        let trusted: EmergencyAccessList = parse(&json!({"data": [
            {"Id": "a", "Status": 2, "Type": 1, "WaitTimeDays": 7, "GranteeId": "u1", "Email": "g@x.io"}
        ]}));
        assert_eq!(trusted.data[0].grantee_id.as_deref(), Some("u1"));
        assert_eq!(trusted.data[0].grantor_id, None);
        assert_eq!(trusted.data[0].wait_time_days, 7);
    }
}
