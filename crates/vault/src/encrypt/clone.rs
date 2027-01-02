//! A new item made from an existing one.

use vk_api::models::Cipher;
use vk_crypto::SymmetricKey;

use super::{
    ItemKeys, PASSKEYS, Prepared, build, check_update, collection_ids, finish, kept_history,
    type_of,
};
use crate::{
    Error, Result,
    keys::{KeyRing, copy_key},
    model::{ItemData, ItemDraft},
};

/// A new item from `draft`, which was decrypted from `source` and may have been edited since.
/// What the draft does not show (unmodelled properties, the replaced passwords) is copied from
/// `source`. Passkeys are not, as in the official clients.
pub(crate) fn prepare_clone(
    draft: &ItemDraft,
    source: &Cipher,
    keys: &KeyRing,
) -> Result<Prepared> {
    // The draft has blanks where the member may not see the value, so the copy would lose them.
    if !source.view_password {
        return Err(Error::ReadOnly);
    }
    let organization_id = draft.organization_id.as_deref();
    keys.check_writes(organization_id)?;
    check_update(draft, source, type_of(&draft.data))?;
    let base_key = keys.base_key(organization_id)?;
    let item = copied_keys(source, keys, &base_key)?;
    let source = copied_part(source);

    let mut request = build(draft, Some(&source), &item, organization_id)?;
    request.last_known_revision_date = None;
    // `build` records a password replaced in the form as an old one, but the copy never had it.
    if let ItemData::Login { password, .. } = &draft.data {
        let history = kept_history(password, Some(&source), &item)?;
        request.password_history = (!history.is_empty()).then_some(history);
    }
    if let Some(login) = &mut request.login
        && login.password.is_some()
    {
        // The breached-sites report would otherwise date an old password by the copy's creation.
        login.password_revision_date = login.password_revision_date.take().or(source.creation_date);
    }
    finish(&mut request, &item.key, keys)?;
    Ok(Prepared {
        request,
        collection_ids: collection_ids(draft),
    })
}

/// The copy gets an item key of its own.
fn copied_keys(source: &Cipher, keys: &KeyRing, base_key: &SymmetricKey) -> Result<ItemKeys> {
    Ok(ItemKeys {
        old: Some(copy_key(&*keys.cipher_key(source)?)?),
        rekeyed: true,
        ..ItemKeys::new_item(base_key)?
    })
}

fn copied_part(source: &Cipher) -> Cipher {
    let mut copied = source.clone();
    copied.archived_date = None;
    if let Some(login) = &mut copied.login {
        login.extra.remove(PASSKEYS);
    }
    copied
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vk_api::models::{CipherRequest, Field, Login, LoginUri};
    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        encrypt::tests::stored,
        keys::decrypt_text,
        model::ItemUri,
        reveal,
        testutil::{enc, legacy_login, login, ring},
    };

    const CREATED: &str = "2024-03-01T00:00:00.000Z";

    fn source(keys: &KeyRing) -> Cipher {
        let mut source = login("l1", "GitHub", "octocat", "hunter2", keys);
        source.creation_date = Some(CREATED.into());
        source.archived_date = Some("2026-05-01T00:00:00.000Z".into());
        source
    }

    fn cloned(draft: &ItemDraft, source: &Cipher, keys: &KeyRing) -> CipherRequest {
        prepare_clone(draft, source, keys).unwrap().request
    }

    fn history(cipher: &Cipher, keys: &KeyRing) -> Vec<String> {
        reveal::password_history(cipher, keys)
            .unwrap()
            .iter()
            .map(|entry| entry.password.to_string())
            .collect()
    }

    #[test]
    fn a_clone_reads_the_same_under_its_own_item_key() {
        let keys = ring();
        let source = source(&keys);
        let draft = reveal::draft(&source, &keys).unwrap();
        let request = cloned(&draft, &source, &keys);
        assert!(request.last_known_revision_date.is_none());
        assert!(request.archived_date.is_none());

        let copy = stored(&request, "copy");
        let source_key = keys.cipher_key(&source).unwrap().to_bytes();
        assert_ne!(keys.cipher_key(&copy).unwrap().to_bytes(), source_key);
        let reread = reveal::draft(&copy, &keys).unwrap();
        let expected = ItemDraft {
            revision_date: reread.revision_date.clone(),
            ..draft
        };
        assert!(reread == expected);
        assert_eq!(history(&copy, &keys), ["older"]);
    }

    #[test]
    fn linked_fields_and_unmodelled_properties_come_along_but_passkeys_do_not() {
        let keys = ring();
        let mut source = source(&keys);
        let item = copy_key(&keys.cipher_key(&source).unwrap()).unwrap();
        source.fields = Some(vec![Field {
            r#type: 3,
            name: enc("user", &item),
            linked_id: Some(100),
            ..Field::default()
        }]);
        let extra = &mut source.login.as_mut().unwrap().extra;
        extra.insert("futureSecret".into(), json!(enc("later", &item)));
        extra.insert(
            PASSKEYS.into(),
            json!([{ "credentialId": enc("passkey", &item) }]),
        );

        let draft = reveal::draft(&source, &keys).unwrap();
        let copy = stored(&cloned(&draft, &source, &keys), "copy");
        let field = &copy.fields.as_ref().unwrap()[0];
        assert_eq!((field.r#type, field.linked_id), (3, Some(100)));
        let extra = &copy.login.as_ref().unwrap().extra;
        assert!(!extra.contains_key(PASSKEYS));
        let key = keys.cipher_key(&copy).unwrap();
        let later = decrypt_text(extra["futureSecret"].as_str(), &key).unwrap();
        assert_eq!(later.as_str(), "later");
    }

    #[test]
    fn an_unchanged_password_keeps_its_date_and_a_new_one_leaves_no_trace_of_the_old() {
        let keys = ring();
        let source = source(&keys);
        let draft = reveal::draft(&source, &keys).unwrap();
        let date = |request: &CipherRequest| {
            let login = request.login.as_ref().unwrap();
            login.password_revision_date.clone()
        };
        let kept = cloned(&draft, &source, &keys);
        assert_eq!(date(&kept).as_deref(), Some(CREATED));

        let mut dated = source.clone();
        dated.login.as_mut().unwrap().password_revision_date = Some("2025-01-01T00:00:00Z".into());
        let kept = cloned(&draft, &dated, &keys);
        assert_eq!(date(&kept).as_deref(), Some("2025-01-01T00:00:00Z"));

        let mut edited = draft.clone();
        if let ItemData::Login { password, .. } = &mut edited.data {
            *password = Zeroizing::new("fresh".into());
        }
        let request = cloned(&edited, &source, &keys);
        assert!(date(&request).is_some_and(|date| date.as_str() > "2026"));
        assert_eq!(history(&stored(&request, "copy"), &keys), ["older"]);

        let mut without = source.clone();
        without.login = without.login.map(|login| Login {
            password: None,
            ..login
        });
        let draft = reveal::draft(&without, &keys).unwrap();
        assert!(date(&cloned(&draft, &without, &keys)).is_none());
    }

    #[test]
    fn an_old_password_typed_into_the_clone_is_not_listed_as_its_old_one() {
        let keys = ring();
        let source = source(&keys);
        let mut draft = reveal::draft(&source, &keys).unwrap();
        if let ItemData::Login { password, .. } = &mut draft.data {
            *password = Zeroizing::new("older".into());
        }
        let request = cloned(&draft, &source, &keys);
        assert_eq!(history(&stored(&request, "copy"), &keys), [""; 0]);
    }

    #[test]
    fn a_legacy_item_without_an_item_key_is_cloned_into_a_keyed_one() {
        let keys = ring();
        let mut source = legacy_login("l1", "Router", "hunter2", &keys);
        source.login.as_mut().unwrap().uris = Some(vec![LoginUri {
            uri: enc("http://router.lan", &keys.user()),
            r#match: Some(1),
            ..LoginUri::default()
        }]);
        let draft = reveal::draft(&source, &keys).unwrap();
        let request = cloned(&draft, &source, &keys);
        assert!(request.key.is_some());
        let reread = reveal::draft(&stored(&request, "copy"), &keys).unwrap();
        let expected = ItemDraft {
            revision_date: reread.revision_date.clone(),
            ..draft
        };
        assert!(reread == expected);
    }

    /// The draft shows an address that fails its checksum as a blank row, and so does the form.
    #[test]
    fn an_unverified_address_is_left_out() {
        let keys = ring();
        let mut source = source(&keys);
        source.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri_checksum = None;
        let draft = reveal::draft(&source, &keys).unwrap();
        let copy = stored(&cloned(&draft, &source, &keys), "copy");
        let ItemData::Login { uris, .. } = reveal::draft(&copy, &keys).unwrap().data else {
            panic!("login expected");
        };
        assert_eq!(uris, [ItemUri::from("https://second.example.org")]);
    }

    #[test]
    fn hidden_passwords_read_only_items_and_stale_drafts_are_refused() {
        let keys = ring();
        let source = source(&keys);
        let draft = reveal::draft(&source, &keys).unwrap();
        let refusal = |changed: Cipher| prepare_clone(&draft, &changed, &keys).err();
        assert!(matches!(
            refusal(Cipher {
                view_password: false,
                ..source.clone()
            }),
            Some(Error::ReadOnly)
        ));
        assert!(matches!(
            refusal(Cipher {
                edit: false,
                ..source.clone()
            }),
            Some(Error::ReadOnly)
        ));
        assert!(matches!(
            refusal(Cipher {
                revision_date: "2026-11-09T09:00:00.000Z".into(),
                ..source.clone()
            }),
            Some(Error::Conflict)
        ));
    }
}
