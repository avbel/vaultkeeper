//! The plain Bitwarden JSON export as restore reads it: the shape [`super::super::export`] writes
//! and Bitwarden's clients write, read leniently (unknown keys ignored, nulls and missing keys
//! alike), with every value kept in zeroized memory.

use std::collections::BTreeMap;

use serde::Deserialize;
use zeroize::Zeroizing;

pub(crate) type Text = Zeroizing<String>;
/// Card, identity and passkey objects: camelCase property → value.
pub(crate) type TextMap = BTreeMap<String, Option<Text>>;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Document {
    #[serde(default)]
    pub folders: Vec<DocFolder>,
    /// Required: a JSON file without it is not an export.
    pub items: Vec<DocItem>,
}

#[derive(Deserialize)]
pub(crate) struct DocFolder {
    pub id: String,
    pub name: Text,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocItem {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub name: Option<Text>,
    #[serde(default)]
    pub notes: Option<Text>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: u8,
    #[serde(default)]
    pub login: Option<DocLogin>,
    #[serde(default)]
    pub card: Option<TextMap>,
    #[serde(default)]
    pub identity: Option<TextMap>,
    #[serde(default)]
    pub secure_note: Option<DocSecureNote>,
    #[serde(default)]
    pub ssh_key: Option<DocSshKey>,
    #[serde(default)]
    pub fields: Option<Vec<DocField>>,
    #[serde(default)]
    pub password_history: Option<Vec<DocHistory>>,
    #[serde(default)]
    pub deleted_date: Option<String>,
    #[serde(default)]
    pub archived_date: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocLogin {
    #[serde(default)]
    pub username: Option<Text>,
    #[serde(default)]
    pub password: Option<Text>,
    #[serde(default)]
    pub totp: Option<Text>,
    #[serde(default)]
    pub uris: Option<Vec<DocUri>>,
    #[serde(default)]
    pub fido2_credentials: Option<Vec<TextMap>>,
}

#[derive(Deserialize)]
pub(crate) struct DocUri {
    #[serde(default)]
    pub uri: Option<Text>,
    #[serde(default, rename = "match")]
    pub match_rule: Option<u8>,
}

#[derive(Deserialize, Default)]
pub(crate) struct DocSecureNote {
    #[serde(default, rename = "type")]
    pub kind: u8,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocSshKey {
    #[serde(default)]
    pub private_key: Option<Text>,
    #[serde(default)]
    pub public_key: Option<Text>,
    #[serde(default)]
    pub key_fingerprint: Option<Text>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocField {
    #[serde(default)]
    pub name: Option<Text>,
    #[serde(default)]
    pub value: Option<Text>,
    #[serde(default, rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub linked_id: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DocHistory {
    pub password: Text,
    #[serde(default)]
    pub last_used_date: Option<String>,
}

/// A present, non-empty value: Bitwarden writes a cleared field as null, other tools as "".
pub(crate) fn filled(value: Option<&Text>) -> Option<&str> {
    value
        .map(|text| text.as_str())
        .filter(|text| !text.is_empty())
}
