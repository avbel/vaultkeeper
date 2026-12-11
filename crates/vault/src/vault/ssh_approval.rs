use vk_api::models::{Cipher, cipher_type};

use super::{Vault, markers::marker_on};
use crate::{
    keys::KeyRing,
    model::{SSH_SKIP_APPROVAL_FIELD, SSH_SKIP_APPROVAL_FORWARDING_FIELD},
};

impl Vault {
    /// Whether the agent may sign with SSH key `id` without asking. Read from the vault at sign
    /// time, so a marker removed here or by another client's sync counts from the next signature.
    /// `false` whenever the vault is not unlocked.
    #[must_use]
    pub fn ssh_skips_approval(&self, id: &str, forwarded: bool) -> bool {
        self.inner
            .read_unlocked(|_, unlocked| {
                Ok(unlocked
                    .data
                    .entry(id)
                    .is_some_and(|entry| skips_approval(&entry.cipher, &unlocked.keys, forwarded)))
            })
            .unwrap_or(false)
    }
}

/// Organization keys never skip: anyone who can edit a shared item could otherwise switch off
/// this user's prompt from another client.
fn skips_approval(cipher: &Cipher, keys: &KeyRing, forwarded: bool) -> bool {
    if cipher.r#type != cipher_type::SSH_KEY
        || cipher.ssh_key.is_none()
        || cipher.organization_id.is_some()
        || cipher.deleted_date.is_some()
        || cipher.archived_date.is_some()
        || !cipher.view_password
        || cipher.reprompt != 0
    {
        return false;
    }
    let Ok(key) = keys.cipher_key(cipher) else {
        return false;
    };
    marker_on(cipher, &key, SSH_SKIP_APPROVAL_FIELD)
        && (!forwarded || marker_on(cipher, &key, SSH_SKIP_APPROVAL_FORWARDING_FIELD))
}

#[cfg(test)]
mod tests {
    use vk_api::models::Field;

    use super::*;
    use crate::{
        model::BOOLEAN_FIELD,
        testutil::{enc, login, ring, ssh},
    };

    fn marker(cipher: &Cipher, keys: &KeyRing, name: &str, kind: u8, value: &str) -> Field {
        let key = keys.cipher_key(cipher).expect("item key");
        Field {
            r#type: kind,
            name: enc(name, &key),
            value: enc(value, &key),
            ..Field::default()
        }
    }

    #[test]
    fn only_an_exact_unambiguous_boolean_skips() {
        let keys = ring();
        let mut cipher = ssh("k", "Key", &keys);
        assert!(!skips_approval(&cipher, &keys, false), "no marker asks");
        let on = marker(
            &cipher,
            &keys,
            SSH_SKIP_APPROVAL_FIELD,
            BOOLEAN_FIELD,
            "true",
        );
        for (fields, skips) in [
            (vec![on.clone()], true),
            (
                vec![marker(
                    &cipher,
                    &keys,
                    SSH_SKIP_APPROVAL_FIELD,
                    BOOLEAN_FIELD,
                    "false",
                )],
                false,
            ),
            (
                vec![marker(
                    &cipher,
                    &keys,
                    SSH_SKIP_APPROVAL_FIELD,
                    BOOLEAN_FIELD,
                    "TRUE",
                )],
                false,
            ),
            (
                vec![marker(&cipher, &keys, SSH_SKIP_APPROVAL_FIELD, 0, "true")],
                false,
            ),
            (vec![on.clone(), on.clone()], false),
            (
                vec![
                    on.clone(),
                    marker(&cipher, &keys, SSH_SKIP_APPROVAL_FIELD, 0, "false"),
                ],
                false,
            ),
        ] {
            cipher.fields = Some(fields);
            assert_eq!(skips_approval(&cipher, &keys, false), skips);
        }
    }

    #[test]
    fn a_field_name_that_cannot_be_decrypted_turns_the_marker_off() {
        let keys = ring();
        let mut cipher = ssh("k", "Key", &keys);
        let unreadable = Field {
            r#type: BOOLEAN_FIELD,
            name: enc(
                SSH_SKIP_APPROVAL_FIELD,
                &vk_crypto::SymmetricKey::generate(),
            ),
            value: enc("true", &vk_crypto::SymmetricKey::generate()),
            ..Field::default()
        };
        cipher.fields = Some(vec![
            marker(
                &cipher,
                &keys,
                SSH_SKIP_APPROVAL_FIELD,
                BOOLEAN_FIELD,
                "true",
            ),
            unreadable,
        ]);
        assert!(!skips_approval(&cipher, &keys, false));
    }

    #[test]
    fn forwarded_requests_need_their_own_marker() {
        let keys = ring();
        let mut cipher = ssh("k", "Key", &keys);
        let on = marker(
            &cipher,
            &keys,
            SSH_SKIP_APPROVAL_FIELD,
            BOOLEAN_FIELD,
            "true",
        );
        let forwarding = marker(
            &cipher,
            &keys,
            SSH_SKIP_APPROVAL_FORWARDING_FIELD,
            BOOLEAN_FIELD,
            "true",
        );
        cipher.fields = Some(vec![on.clone()]);
        assert!(skips_approval(&cipher, &keys, false));
        assert!(!skips_approval(&cipher, &keys, true));
        cipher.fields = Some(vec![on, forwarding.clone()]);
        assert!(skips_approval(&cipher, &keys, true));
        cipher.fields = Some(vec![forwarding]);
        assert!(
            !skips_approval(&cipher, &keys, true),
            "forwarding alone is not enough"
        );
    }

    #[test]
    fn protected_shared_and_retired_keys_always_ask() {
        let keys = ring();
        let mut cipher = ssh("k", "Key", &keys);
        cipher.fields = Some(vec![marker(
            &cipher,
            &keys,
            SSH_SKIP_APPROVAL_FIELD,
            BOOLEAN_FIELD,
            "true",
        )]);
        assert!(skips_approval(&cipher, &keys, false));
        let refused: [fn(&mut Cipher); 5] = [
            |c| c.reprompt = 1,
            |c| c.organization_id = Some("org".into()),
            |c| c.deleted_date = Some("deleted".into()),
            |c| c.archived_date = Some("archived".into()),
            |c| c.view_password = false,
        ];
        for change in refused {
            let mut changed = cipher.clone();
            change(&mut changed);
            assert!(!skips_approval(&changed, &keys, false));
        }
        let mut other = login("l", "Login", "name", "password", &keys);
        other.fields.clone_from(&cipher.fields);
        assert!(!skips_approval(&other, &keys, false), "only SSH key items");
    }
}
