use super::Vault;
use crate::{
    Result,
    index::Entry,
    keys::decrypt_text,
    model::{CopyField, ItemId, ItemSummary},
    reveal,
    uri_match::{self, DefaultMatch, PageUrl},
};
use std::sync::Arc;
use zeroize::Zeroizing;

/// An opaque view of one unlocked session and index revision.
#[derive(Clone, Copy)]
pub struct BrowserSnapshot {
    epoch: u64,
    revision: u64,
}

impl BrowserSnapshot {
    /// True when both snapshots come from the same unlocked session, whatever the index did since.
    #[must_use]
    pub fn same_session(self, other: Self) -> bool {
        self.epoch == other.epoch
    }

    /// The session and index this snapshot was taken from are still the current ones.
    pub(crate) const fn current(self, epoch: u64, revision: u64) -> bool {
        self.epoch == epoch && self.revision == revision
    }
}

#[derive(Clone, Copy)]
pub struct BrowserFields {
    pub username: bool,
    pub password: bool,
}

pub struct BrowserCredentials {
    pub username: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    /// The item matched the page by its own URIs, with no other-site confirmation needed.
    pub matched: bool,
    pub reprompt: bool,
    pub has_totp: bool,
}

pub struct LoginMatch {
    pub summary: ItemSummary,
    pub matched_uri: Arc<str>,
}

#[derive(Clone, Copy, Default)]
pub struct BrowserCardFields {
    pub cardholder_name: bool,
    pub number: bool,
    pub exp_month: bool,
    pub exp_year: bool,
    pub code: bool,
}

pub struct BrowserCard {
    pub cardholder_name: Option<String>,
    pub number: Option<Zeroizing<String>>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<Zeroizing<String>>,
    pub reprompt: bool,
}
fn matched_uri(entry: &Entry, page: &PageUrl, default: DefaultMatch) -> Option<Arc<str>> {
    entry
        .match_uris
        .iter()
        .find(|(uri, rule)| uri_match::matches(uri, *rule, default, page))
        .map(|(uri, _)| Arc::from(uri.as_str()))
}
impl Vault {
    /// Capture the unlocked session and index version before displaying a browser prompt.
    pub fn browser_snapshot(&self) -> Result<BrowserSnapshot> {
        let state = self.inner.read_state();
        let active = state.active.as_ref().ok_or(crate::Error::LoggedOut)?;
        let unlocked = active.unlocked.as_ref().ok_or(crate::Error::Locked)?;
        Ok(BrowserSnapshot {
            epoch: state.epoch,
            revision: unlocked.revision,
        })
    }

    /// Revalidate and reveal both requested fields under one vault read lock.
    /// `other_site_confirmed` must come from the prompt for this snapshot and item.
    pub fn browser_reveal(
        &self,
        snapshot: BrowserSnapshot,
        id: &ItemId,
        page: &PageUrl,
        default: DefaultMatch,
        other_site_confirmed: bool,
        fields: BrowserFields,
    ) -> Result<BrowserCredentials> {
        let state = self.inner.read_state();
        let active = state.active.as_ref().ok_or(crate::Error::LoggedOut)?;
        let unlocked = active.unlocked.as_ref().ok_or(crate::Error::Locked)?;
        if state.epoch != snapshot.epoch || unlocked.revision != snapshot.revision {
            return Err(crate::Error::Conflict);
        }
        let entry = unlocked
            .data
            .login_entries()
            .find(|entry| entry.summary.id == *id)
            .ok_or(crate::Error::NotFound)?;
        let matched = matched_uri(entry, page, default).is_some();
        if !other_site_confirmed && !matched {
            return Err(crate::Error::NotFound);
        }
        let field = |requested: bool, field| {
            if !requested {
                return Ok(None);
            }
            match reveal::reveal(&entry.cipher, &unlocked.keys, field, 0) {
                Ok(value) => Ok(Some(value)),
                Err(crate::Error::NoSuchField) => Ok(None),
                Err(error) => Err(error),
            }
        };
        Ok(BrowserCredentials {
            username: field(fields.username, CopyField::Username)?,
            password: field(fields.password, CopyField::Password)?,
            matched,
            reprompt: entry.summary.reprompt,
            has_totp: entry.summary.has_totp,
        })
    }

    /// Non-deleted logins, favourites first then by name. Requires an unlocked vault.
    pub fn logins_for(&self, page: &PageUrl, default: DefaultMatch) -> Result<Vec<LoginMatch>> {
        self.inner.read_unlocked(|_, unlocked| {
            let mut found: Vec<_> = unlocked
                .data
                .login_entries()
                .filter_map(|entry| {
                    Some(LoginMatch {
                        summary: entry.summary.clone(),
                        matched_uri: matched_uri(entry, page, default)?,
                    })
                })
                .collect();
            // The index is already sorted by name; preserve that order within each group.
            found.sort_by_key(|item| !item.summary.favorite);
            Ok(found)
        })
    }
    /// Encrypts `plaintext` under the active account's user key, for data the daemon must keep
    /// while the vault is locked. Returns the account it is bound to and the encrypted text.
    pub fn seal_local(&self, plaintext: &[u8]) -> Result<(Arc<str>, String)> {
        self.inner.read_unlocked(|active, unlocked| {
            let sealed = vk_crypto::EncString::encrypt_octets(plaintext, &unlocked.keys.user())?;
            Ok((Arc::clone(&active.id), sealed.to_string()))
        })
    }

    /// Opens what [`Self::seal_local`] returned. Fails unless `account` is the active, unlocked one.
    pub fn open_local(&self, account: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.inner.read_unlocked(|active, unlocked| {
            if &*active.id != account {
                return Err(crate::Error::Locked);
            }
            let sealed = crate::keys::parse(sealed)?;
            let user_key = unlocked.keys.user();
            match sealed.decrypt(&user_key) {
                Ok(opened) => Ok(opened),
                // Sealed before this device upgraded the account to V2.
                Err(error) => match super::upgrade::retired_user_key(&active.record, &user_key) {
                    Some(retired) => Ok(sealed.decrypt(&retired)?),
                    None => Err(error.into()),
                },
            }
        })
    }

    /// Non-deleted, non-archived cards, favourites first then by name. Requires an unlocked vault.
    pub fn cards_for_browser(&self) -> Result<Vec<ItemSummary>> {
        self.inner.read_unlocked(|_, unlocked| {
            let mut found: Vec<_> = unlocked
                .data
                .card_entries()
                .map(|entry| entry.summary.clone())
                .collect();
            // The index is already sorted by name; preserve that order within each group.
            found.sort_by_key(|item| !item.favorite);
            Ok(found)
        })
    }

    /// Revalidate and reveal the requested card fields under one vault read lock.
    pub fn browser_reveal_card(
        &self,
        snapshot: BrowserSnapshot,
        id: &ItemId,
        fields: BrowserCardFields,
    ) -> Result<BrowserCard> {
        let state = self.inner.read_state();
        let active = state.active.as_ref().ok_or(crate::Error::LoggedOut)?;
        let unlocked = active.unlocked.as_ref().ok_or(crate::Error::Locked)?;
        if state.epoch != snapshot.epoch || unlocked.revision != snapshot.revision {
            return Err(crate::Error::Conflict);
        }
        let entry = unlocked
            .data
            .card_entries()
            .find(|entry| entry.summary.id == *id)
            .ok_or(crate::Error::NotFound)?;
        let card = entry.cipher.card.as_ref().ok_or(crate::Error::NotFound)?;
        let key = unlocked.keys.cipher_key(&entry.cipher)?;
        let secret = |requested: bool, raw: Option<&str>| -> Result<Option<Zeroizing<String>>> {
            if !requested {
                return Ok(None);
            }
            let value = decrypt_text(raw, &key)?;
            Ok((!value.is_empty()).then_some(value))
        };
        let plain = |requested: bool, raw: Option<&str>| -> Result<Option<String>> {
            Ok(secret(requested, raw)?.map(|value| value.as_str().to_owned()))
        };
        Ok(BrowserCard {
            cardholder_name: plain(fields.cardholder_name, card.cardholder_name.as_deref())?,
            number: secret(fields.number, card.number.as_deref())?,
            exp_month: plain(fields.exp_month, card.exp_month.as_deref())?,
            exp_year: plain(fields.exp_year, card.exp_year.as_deref())?,
            code: secret(fields.code, card.code.as_deref())?,
            reprompt: entry.summary.reprompt,
        })
    }

    /// Validate a picker selection against the current unlocked index.
    pub fn login_matches(
        &self,
        id: &ItemId,
        page: &PageUrl,
        default: DefaultMatch,
    ) -> Result<bool> {
        self.inner.read_unlocked(|_, unlocked| {
            Ok(unlocked.data.login_entries().any(|entry| {
                entry.summary.id == *id && matched_uri(entry, page, default).is_some()
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, MemorySecretStore, VaultConfig, VaultService, index::VaultData, testutil};

    fn assert_atomic_reveal(vault: &Vault, page: &PageUrl) {
        let snapshot = vault.browser_snapshot().unwrap();
        let fields = vault
            .browser_reveal(
                snapshot,
                &ItemId("a".into()),
                page,
                DefaultMatch::Domain,
                false,
                BrowserFields {
                    username: true,
                    password: true,
                },
            )
            .unwrap();
        assert_eq!(fields.username.as_deref().map(String::as_str), Some("u"));
        assert_eq!(fields.password.as_deref().map(String::as_str), Some("p"));
        let username_only = vault
            .browser_reveal(
                snapshot,
                &ItemId("a".into()),
                page,
                DefaultMatch::Domain,
                false,
                BrowserFields {
                    username: true,
                    password: false,
                },
            )
            .unwrap();
        assert_eq!(
            username_only.username.as_deref().map(String::as_str),
            Some("u")
        );
        assert!(username_only.password.is_none());
        let other = PageUrl::new("https://other.org", "/").unwrap();
        assert!(matches!(
            vault.browser_reveal(
                snapshot,
                &ItemId("a".into()),
                &other,
                DefaultMatch::Domain,
                false,
                BrowserFields {
                    username: true,
                    password: true
                }
            ),
            Err(Error::NotFound)
        ));
        assert!(
            vault
                .browser_reveal(
                    snapshot,
                    &ItemId("a".into()),
                    &other,
                    DefaultMatch::Domain,
                    true,
                    BrowserFields {
                        username: false,
                        password: false
                    }
                )
                .is_ok()
        );
        assert!(matches!(
            vault.browser_reveal(
                snapshot,
                &ItemId("d".into()),
                page,
                DefaultMatch::Domain,
                true,
                BrowserFields {
                    username: true,
                    password: true
                }
            ),
            Err(Error::NotFound)
        ));
        assert_snapshot_invalidation(vault, page, snapshot);
    }

    fn assert_snapshot_invalidation(vault: &Vault, page: &PageUrl, snapshot: BrowserSnapshot) {
        let context = vault.inner.unlocked_ctx().unwrap();
        vault.inner.apply(&context, |_, _| {});
        assert!(matches!(
            vault.browser_reveal(
                snapshot,
                &ItemId("a".into()),
                page,
                DefaultMatch::Domain,
                false,
                BrowserFields {
                    username: true,
                    password: true
                }
            ),
            Err(Error::Conflict)
        ));
        let snapshot = vault.browser_snapshot().unwrap();
        vault.inner.write_state().epoch += 1;
        assert!(matches!(
            vault.browser_reveal(
                snapshot,
                &ItemId("a".into()),
                page,
                DefaultMatch::Domain,
                false,
                BrowserFields {
                    username: true,
                    password: true
                }
            ),
            Err(Error::Conflict)
        ));
    }

    /// Sealed data opens only for its account while unlocked; locks `vault`.
    fn assert_sealing_then_lock(vault: &Vault) {
        let (account, sealed) = vault.seal_local(b"generated").unwrap();
        assert_eq!(&*account, testutil::USER_ID);
        assert!(!sealed.contains("generated"));
        assert_eq!(
            vault.open_local(&account, &sealed).unwrap().as_slice(),
            b"generated"
        );
        assert!(vault.open_local("another-account", &sealed).is_err());
        vault.lock();
        assert!(matches!(vault.seal_local(b"x"), Err(Error::Locked)));
        assert!(matches!(
            vault.open_local(&account, &sealed),
            Err(Error::Locked)
        ));
    }

    #[tokio::test]
    async fn browser_lookup_filters_orders_and_requires_unlock() {
        let dir = std::env::temp_dir().join(format!("vk-browser-{}", uuid::Uuid::new_v4()));
        let account_dir = dir.join("accounts").join(testutil::USER_ID);
        std::fs::create_dir_all(&account_dir).unwrap();
        std::fs::write(
            dir.join("accounts.json"),
            serde_json::json!({"accounts": [{
                "id": testutil::USER_ID, "server": "https://example.com", "email": "a@example.com"
            }]})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            account_dir.join("account.json"),
            serde_json::json!({
                "id": testutil::USER_ID, "server": "https://example.com", "email": "a@example.com",
                "kdf": {"kind": 0, "iterations": 600_000}, "key": "unused"
            })
            .to_string(),
        )
        .unwrap();
        let config = VaultConfig::new(
            dir.clone(),
            vk_api::DeviceInfo {
                identifier: uuid::Uuid::new_v4(),
                name: "test".into(),
                device_type: 7,
            },
            tokio::runtime::Handle::current(),
        );
        let vault = Vault::open(config, Arc::new(MemorySecretStore::new())).unwrap();
        let page = PageUrl::new("https://sub.second.example.org", "/").unwrap();
        assert!(matches!(
            vault.logins_for(&page, DefaultMatch::Domain),
            Err(Error::Locked)
        ));
        let keys = testutil::ring();
        let a = testutil::login("a", "Alpha", "u", "p", &keys);
        let mut b = testutil::login("b", "Beta", "u", "p", &keys);
        b.favorite = true;
        let mut deleted = testutil::login("d", "Deleted", "u", "p", &keys);
        deleted.deleted_date = Some("2026-11-10".into());
        let data = VaultData::build(
            testutil::sync(
                vec![a, b, deleted, testutil::card("c", "Card", &keys)],
                vec![],
            ),
            &keys,
        );
        vault.inner.write_state().active.as_mut().unwrap().unlocked =
            Some(super::super::Unlocked::new(keys, data));
        assert_atomic_reveal(&vault, &page);
        let found = vault.logins_for(&page, DefaultMatch::Domain).unwrap();
        assert_eq!(
            found.iter().map(|m| &*m.summary.id.0).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(&*found[0].matched_uri, "https://second.example.org");
        for (id, expected) in [
            ("a", true),
            ("b", true),
            ("d", false),
            ("c", false),
            ("missing", false),
        ] {
            assert_eq!(
                vault
                    .login_matches(&ItemId(id.into()), &page, DefaultMatch::Domain)
                    .unwrap(),
                expected
            );
        }
        let exact = PageUrl::new("https://example.com", "/login").unwrap();
        assert!(
            vault
                .login_matches(&ItemId("a".into()), &exact, DefaultMatch::Host)
                .unwrap()
        );
        let other = PageUrl::new("https://example.com", "/other").unwrap();
        assert!(
            !vault
                .login_matches(&ItemId("a".into()), &other, DefaultMatch::Domain)
                .unwrap()
        );
        assert_sealing_then_lock(&vault);
        assert!(matches!(
            vault.login_matches(&ItemId("a".into()), &page, DefaultMatch::Domain),
            Err(Error::Locked)
        ));
        drop(vault);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn open_test_vault(prefix: &str) -> (std::path::PathBuf, Vault) {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        let account_dir = dir.join("accounts").join(testutil::USER_ID);
        std::fs::create_dir_all(&account_dir).unwrap();
        std::fs::write(
            dir.join("accounts.json"),
            serde_json::json!({"accounts": [{
                "id": testutil::USER_ID, "server": "https://example.com", "email": "a@example.com"
            }]})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            account_dir.join("account.json"),
            serde_json::json!({
                "id": testutil::USER_ID, "server": "https://example.com", "email": "a@example.com",
                "kdf": {"kind": 0, "iterations": 600_000}, "key": "unused"
            })
            .to_string(),
        )
        .unwrap();
        let config = VaultConfig::new(
            dir.clone(),
            vk_api::DeviceInfo {
                identifier: uuid::Uuid::new_v4(),
                name: "test".into(),
                device_type: 7,
            },
            tokio::runtime::Handle::current(),
        );
        let vault = Vault::open(config, Arc::new(MemorySecretStore::new())).unwrap();
        (dir, vault)
    }

    #[tokio::test]
    async fn browser_card_lookup_and_reveal_respect_filters_and_snapshots() {
        let (dir, vault) = open_test_vault("vk-browser-card");
        assert!(matches!(vault.cards_for_browser(), Err(Error::Locked)));

        let keys = testutil::ring();
        let c1 = testutil::card("c1", "Alpha Card", &keys);
        let mut c2 = testutil::card("c2", "Beta Card", &keys);
        c2.favorite = true;
        let mut deleted = testutil::card("c3", "Deleted Card", &keys);
        deleted.deleted_date = Some("2026-11-10".into());
        let mut archived = testutil::card("c4", "Archived Card", &keys);
        archived.archived_date = Some("2026-11-10".into());
        let login = testutil::login("l1", "Login", "u", "p", &keys);
        let data = VaultData::build(
            testutil::sync(vec![c1, c2, deleted, archived, login], vec![]),
            &keys,
        );
        vault.inner.write_state().active.as_mut().unwrap().unlocked =
            Some(super::super::Unlocked::new(keys, data));

        let cards = vault.cards_for_browser().unwrap();
        assert_eq!(
            cards.iter().map(|c| &*c.id.0).collect::<Vec<_>>(),
            ["c2", "c1"]
        );

        let snapshot = vault.browser_snapshot().unwrap();
        let full = vault
            .browser_reveal_card(
                snapshot,
                &ItemId("c1".into()),
                BrowserCardFields {
                    cardholder_name: true,
                    number: true,
                    exp_month: true,
                    exp_year: true,
                    code: true,
                },
            )
            .unwrap();
        assert_eq!(full.cardholder_name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(
            full.number.as_deref().map(String::as_str),
            Some("4111111111114242")
        );
        assert_eq!(full.exp_month.as_deref(), Some("12"));
        assert_eq!(full.exp_year.as_deref(), Some("2031"));
        assert_eq!(full.code.as_deref().map(String::as_str), Some("123"));

        let partial = vault
            .browser_reveal_card(
                snapshot,
                &ItemId("c1".into()),
                BrowserCardFields {
                    number: true,
                    ..BrowserCardFields::default()
                },
            )
            .unwrap();
        assert!(partial.cardholder_name.is_none());
        assert!(partial.number.is_some());
        assert!(partial.code.is_none());

        assert!(matches!(
            vault.browser_reveal_card(snapshot, &ItemId("l1".into()), BrowserCardFields::default()),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            vault.browser_reveal_card(snapshot, &ItemId("c3".into()), BrowserCardFields::default()),
            Err(Error::NotFound)
        ));

        let context = vault.inner.unlocked_ctx().unwrap();
        vault.inner.apply(&context, |_, _| {});
        assert!(matches!(
            vault.browser_reveal_card(snapshot, &ItemId("c1".into()), BrowserCardFields::default()),
            Err(Error::Conflict)
        ));

        vault.lock();
        assert!(matches!(vault.cards_for_browser(), Err(Error::Locked)));
        drop(vault);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
