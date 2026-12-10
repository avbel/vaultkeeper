//! Password report: which logins reuse a password, have a weak one, or belong to a breached site
//! since the password was set.
//!
//! One pass over the live logins reduces each decrypted password to a SHA-1 digest and a zxcvbn
//! score and drops the plaintext. The digest also yields the k-anonymity range prefix of the
//! exposed-password check (see `vault::report`); neither it nor the digest ever leaves the
//! process.

use std::{collections::HashMap, sync::Arc};

use chrono::NaiveDate;
use sha1::{Digest, Sha1};
use vk_api::models::Cipher;
use zeroize::Zeroizing;

use crate::{
    index::VaultData,
    keys::KeyRing,
    model::{CopyField, ItemId},
    reveal::reveal,
    site_breaches::{Catalog, SiteBreachHit, utc_day},
    uri_match::saved_registrable_domain,
};

/// Bitwarden's regular-expression match rule: the address is a pattern, not a site.
const REGEX_RULE: u8 = 4;

/// What a report run checks over the network beyond the local reused and weak findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportChecks {
    /// Each password against Pwned Passwords (a hash prefix per password).
    pub exposed: bool,
    /// Each login's site against the public list of breached sites (fetched whole).
    pub site_breaches: bool,
}

/// zxcvbn grades 0 to 4; the Bitwarden clients call 0 to 2 weak.
const WEAK_SCORE_MAX: u8 = 2;
const PREFIX_LEN: usize = vk_api::PREFIX_LEN;

/// A login with a finding. Items without any are not listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordReportItem {
    pub id: ItemId,
    /// The zxcvbn score (0 to 2) when the password is weak.
    pub weak: Option<u8>,
    /// Logins that share a password share a group number.
    pub reused_group: Option<u32>,
    /// How many times the password appears in known breaches.
    pub exposed: Option<u32>,
    /// The site was breached after the password was set.
    pub site_breach: Option<SiteBreachHit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordReport {
    pub items: Vec<PasswordReportItem>,
    /// False when the exposed check was not asked for, or did not finish (a failed lookup, the
    /// deadline, offline, a cancel); `exposed` is then missing on every item.
    pub exposed_checked: bool,
    /// False when the breached-sites check was not asked for, or no list could be had;
    /// `site_breach` is then missing on every item.
    pub site_breaches_checked: bool,
    /// `YYYY-MM-DD` of the list used when it is older than a day because a refresh failed.
    pub site_breaches_as_of: Option<Arc<str>>,
}

/// A live login as the report scans it.
pub(crate) struct Candidate {
    cipher: Cipher,
    /// The registrable domains of its web addresses.
    domains: Box<[String]>,
}

/// What survives of a decrypted password.
pub(crate) struct Scored {
    pub id: Arc<str>,
    pub revision_date: String,
    digest: Zeroizing<[u8; 20]>,
    score: u8,
    domains: Box<[String]>,
    /// The UTC day the password was last set: its own revision date, else the item's creation.
    password_date: Option<NaiveDate>,
}

impl Scored {
    /// The five hex characters sent to the range API.
    pub(crate) fn prefix(&self) -> String {
        hex_upper(self.digest.as_slice())[..PREFIX_LEN].to_owned()
    }

    /// The rest of the digest. It identifies the password to anyone holding the range reply, so
    /// it is wiped on drop.
    pub(crate) fn suffix(&self) -> Zeroizing<String> {
        Zeroizing::new(hex_upper(self.digest.as_slice())[PREFIX_LEN..].to_owned())
    }
}

fn hex_upper(bytes: &[u8]) -> Zeroizing<String> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    hex
}

pub(crate) fn is_weak(score: u8) -> bool {
    score <= WEAK_SCORE_MAX
}

/// The live logins whose password the member may see. Cloned so that scoring, which is slow,
/// runs without holding the session lock.
pub(crate) fn candidates(data: &VaultData) -> Vec<Candidate> {
    data.login_entries()
        .filter(|entry| entry.summary.has_password && entry.summary.view_password)
        .map(|entry| {
            let mut domains: Vec<String> = entry
                .match_uris
                .iter()
                .filter(|(_, rule)| *rule != Some(REGEX_RULE))
                .filter_map(|(uri, _)| saved_registrable_domain(uri))
                .collect();
            domains.sort_unstable();
            domains.dedup();
            Candidate {
                cipher: entry.cipher.clone(),
                domains: domains.into_boxed_slice(),
            }
        })
        .collect()
}

pub(crate) fn scan(keys: &KeyRing, candidates: &[Candidate]) -> Vec<Scored> {
    candidates
        .iter()
        .filter_map(|candidate| match score_one(keys, candidate) {
            Ok(scored) => scored,
            Err(error) => {
                tracing::warn!(%error, item = %candidate.cipher.id, "item skipped in the password report");
                None
            }
        })
        .collect()
}

fn score_one(keys: &KeyRing, candidate: &Candidate) -> crate::Result<Option<Scored>> {
    let cipher = &candidate.cipher;
    let password = reveal(cipher, keys, CopyField::Password, 0)?;
    if password.is_empty() {
        return Ok(None);
    }
    let username = reveal(cipher, keys, CopyField::Username, 0).unwrap_or_default();
    let inputs = [username.as_str()];
    // Accepted limitation: zxcvbn copies the password (its first 100 characters, its own cap)
    // into plain Strings and match tokens it never wipes; no scorer takes a zeroizing input.
    let score = u8::from(zxcvbn::zxcvbn(&password, &inputs).score());
    Ok(Some(Scored {
        id: Arc::from(cipher.id.as_str()),
        revision_date: cipher.revision_date.clone(),
        digest: Zeroizing::new(Sha1::digest(password.as_bytes()).into()),
        score,
        domains: candidate.domains.clone(),
        password_date: password_date(cipher),
    }))
}

fn password_date(cipher: &Cipher) -> Option<NaiveDate> {
    let revised = cipher
        .login
        .as_ref()
        .and_then(|login| login.password_revision_date.as_deref());
    revised
        .and_then(utc_day)
        .or_else(|| cipher.creation_date.as_deref().and_then(utc_day))
}

/// Folds the scan, the exposed counts (by item id) and the breached sites into the report's
/// item list.
pub(crate) fn build(
    scored: &[Scored],
    exposed: &HashMap<Arc<str>, u32>,
    site_breaches: Option<&Catalog>,
) -> Vec<PasswordReportItem> {
    let groups = reuse_groups(scored);
    scored
        .iter()
        .zip(groups)
        .filter_map(|(item, reused_group)| {
            let weak = is_weak(item.score).then_some(item.score);
            let exposed = exposed.get(&item.id).copied().filter(|count| *count > 0);
            let site_breach =
                site_breaches.and_then(|catalog| catalog.hit(&item.domains, item.password_date));
            let found = weak.is_some()
                || reused_group.is_some()
                || exposed.is_some()
                || site_breach.is_some();
            found.then(|| PasswordReportItem {
                id: ItemId(Arc::clone(&item.id)),
                weak,
                reused_group,
                exposed,
                site_breach,
            })
        })
        .collect()
}

/// A group number per item, in the order of `scored`; `None` for a password used once.
fn reuse_groups(scored: &[Scored]) -> Vec<Option<u32>> {
    // Keyed by reference so no digest is copied out of its zeroizing box.
    let mut by_digest: HashMap<&[u8; 20], Vec<usize>> = HashMap::new();
    for (position, item) in scored.iter().enumerate() {
        by_digest.entry(&*item.digest).or_default().push(position);
    }
    let mut groups = vec![None; scored.len()];
    let mut next = 0_u32;
    for (position, item) in scored.iter().enumerate() {
        if groups[position].is_some() {
            continue;
        }
        if let Some(shared) = by_digest.get(&*item.digest)
            && shared.len() > 1
        {
            for member in shared {
                groups[*member] = Some(next);
            }
            next += 1;
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{self, card, folder, login, note, ring};

    const STRONG: &str = "correct horse battery staple 7#kQ";

    fn data(ciphers: Vec<Cipher>, keys: &KeyRing) -> VaultData {
        VaultData::build(testutil::sync(ciphers, vec![folder("f1", "F", keys)]), keys)
    }

    fn report_of(ciphers: Vec<Cipher>, keys: &KeyRing) -> Vec<PasswordReportItem> {
        let data = data(ciphers, keys);
        build(&scan(keys, &candidates(&data)), &HashMap::new(), None)
    }

    fn find<'a>(items: &'a [PasswordReportItem], id: &str) -> Option<&'a PasswordReportItem> {
        items.iter().find(|item| &*item.id.0 == id)
    }

    #[test]
    fn scores_up_to_two_are_weak() {
        assert!(is_weak(0) && is_weak(1) && is_weak(2));
        assert!(!is_weak(3) && !is_weak(4));
    }

    #[test]
    fn a_common_password_is_weak_and_a_passphrase_is_not() {
        let keys = ring();
        let items = report_of(
            vec![
                login("a", "Weak", "u", "password", &keys),
                login("b", "Strong", "u", STRONG, &keys),
            ],
            &keys,
        );
        assert_eq!(items.len(), 1);
        let weak = find(&items, "a").expect("weak item listed");
        assert_eq!(weak.weak, Some(0));
        assert_eq!((weak.reused_group, weak.exposed), (None, None));
    }

    #[test]
    fn the_username_counts_against_the_password() {
        let keys = ring();
        let password = "zebrafish-owner-1";
        assert!(
            u8::from(zxcvbn::zxcvbn(password, &[]).score()) > WEAK_SCORE_MAX,
            "strong without the username"
        );
        let items = report_of(
            vec![login("a", "Me", "zebrafish-owner", password, &keys)],
            &keys,
        );
        assert!(find(&items, "a").is_some_and(|item| item.weak.is_some()));
    }

    #[test]
    fn logins_sharing_a_password_form_one_group() {
        let keys = ring();
        let items = report_of(
            vec![
                login("a", "A", "u1", STRONG, &keys),
                login("b", "B", "u2", STRONG, &keys),
                login(
                    "c",
                    "C",
                    "u3",
                    "another passphrase of Quite Some Length 91!",
                    &keys,
                ),
                login(
                    "d",
                    "D",
                    "u4",
                    "yet a different long passphrase 55 zeta?",
                    &keys,
                ),
                login(
                    "e",
                    "E",
                    "u5",
                    "yet a different long passphrase 55 zeta?",
                    &keys,
                ),
            ],
            &keys,
        );
        let group = |id| find(&items, id).and_then(|item| item.reused_group);
        assert!(group("a").is_some());
        assert_eq!(group("a"), group("b"));
        assert!(group("d").is_some());
        assert_eq!(group("d"), group("e"));
        assert_ne!(group("a"), group("d"));
        assert!(
            find(&items, "c").is_none(),
            "a unique strong password has no finding"
        );
    }

    #[test]
    fn trash_hidden_passwords_and_other_kinds_are_left_out() {
        let keys = ring();
        let mut trashed = login("t", "Trashed", "u", "password", &keys);
        trashed.deleted_date = Some("2026-11-01T00:00:00.000Z".into());
        let mut hidden = login("h", "Hidden", "u", "password", &keys);
        hidden.view_password = false;
        let mut no_password = login("n", "NoPassword", "u", "password", &keys);
        no_password.login = no_password.login.map(|login| vk_api::models::Login {
            password: None,
            ..login
        });
        let items = report_of(
            vec![
                trashed,
                hidden,
                no_password,
                card("c", "Card", &keys),
                note("o", "Note", &keys),
                login("a", "Live", "u", "password", &keys),
            ],
            &keys,
        );
        let ids: Vec<&str> = items.iter().map(|item| &*item.id.0).collect();
        assert_eq!(ids, ["a"]);
    }

    #[test]
    fn exposed_counts_are_listed_and_zero_is_ignored() {
        let keys = ring();
        let data = data(
            vec![
                login("a", "A", "u1", STRONG, &keys),
                login(
                    "b",
                    "B",
                    "u2",
                    "another passphrase of Quite Some Length 91!",
                    &keys,
                ),
            ],
            &keys,
        );
        let scored = scan(&keys, &candidates(&data));
        let exposed = HashMap::from([(Arc::from("a"), 7), (Arc::from("b"), 0)]);
        let items = build(&scored, &exposed, None);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].exposed, Some(7));
    }

    #[test]
    fn the_range_prefix_and_suffix_split_the_sha1_of_the_password() {
        let keys = ring();
        let data = data(vec![login("a", "A", "u", "password", &keys)], &keys);
        let scored = scan(&keys, &candidates(&data));
        // https://haveibeenpwned.com/API/v3#PwnedPasswords documents this vector.
        assert_eq!(scored[0].prefix(), "5BAA6");
        assert_eq!(&*scored[0].suffix(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }
}
