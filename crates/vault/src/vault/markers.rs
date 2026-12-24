//! The app's reserved boolean custom fields, read from the stored (encrypted) item.

use vk_api::models::Cipher;

use crate::{
    keys::{CipherKey, decrypt_text},
    model::BOOLEAN_FIELD,
};

/// Exactly one boolean field named `name`, set to exactly "true". A field name that cannot be
/// decrypted could be the marker, so it turns the marker off too.
pub(super) fn marker_on(cipher: &Cipher, key: &CipherKey<'_>, name: &str) -> bool {
    // A legacy item without its own key is encrypted under a key every legacy item of the same
    // scope shares, so a marker ciphertext copied from another item (by a hostile sync server)
    // decrypts here too. Honour a marker only on an item that has its own item key, which binds
    // the marker to that item through the MAC.
    if cipher.key.as_deref().is_none_or(str::is_empty) {
        return false;
    }
    let mut marker = None;
    for field in cipher.fields.as_deref().unwrap_or_default() {
        let Ok(field_name) = decrypt_text(field.name.as_deref(), key) else {
            return false;
        };
        if field_name.as_str() == name
            && (field.r#type != BOOLEAN_FIELD || marker.replace(field).is_some())
        {
            return false;
        }
    }
    marker
        .and_then(|field| decrypt_text(field.value.as_deref(), key).ok())
        .is_some_and(|value| value.as_str() == "true")
}
