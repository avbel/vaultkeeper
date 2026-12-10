//! Breached sites: the public list from Have I Been Pwned, reduced to what matching needs, and
//! the rule that flags a login. Everything here is local; the list is fetched whole, so nothing
//! about the vault reaches the service (see `vault::site_breaches` for the fetch and the cache).

use std::{collections::HashMap, sync::Arc, time::Duration};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use vk_api::SiteBreach;

use crate::uri_match::saved_registrable_domain;

/// The list is untrusted input: bounds on what one copy may hold.
const MAX_BREACHES: usize = 50_000;
const MAX_TITLE_CHARS: usize = 120;
const PASSWORDS_CLASS: &str = "Passwords";
const DATE_FORMAT: &str = "%Y-%m-%d";

/// A breach of a login's site that happened after its password was last set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteBreachHit {
    pub title: Arc<str>,
    /// `YYYY-MM-DD`.
    pub breach_date: Arc<str>,
    /// `YYYY-MM-DD` in UTC; `None` when the vault does not say when the password was set.
    pub password_date: Option<Arc<str>>,
}

/// One usable breach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownBreach {
    pub title: String,
    /// The registrable domain, as `saved_registrable_domain` gives it.
    pub domain: String,
    pub date: NaiveDate,
}

/// The cache file. Read back as untrusted input: entries that do not parse are dropped.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CachedList {
    /// RFC 3339.
    fetched_at: String,
    breaches: Vec<StoredBreach>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredBreach {
    title: String,
    domain: String,
    date: String,
}

impl CachedList {
    pub(crate) fn new(fetched_at: DateTime<Utc>, breaches: &[KnownBreach]) -> Self {
        Self {
            fetched_at: fetched_at.to_rfc3339(),
            breaches: breaches
                .iter()
                .map(|breach| StoredBreach {
                    title: breach.title.clone(),
                    domain: breach.domain.clone(),
                    date: breach.date.format(DATE_FORMAT).to_string(),
                })
                .collect(),
        }
    }

    /// `None` when the fetch time does not parse; the copy then counts as missing.
    pub(crate) fn into_parts(self) -> Option<(DateTime<Utc>, Vec<KnownBreach>)> {
        let fetched_at = DateTime::parse_from_rfc3339(&self.fetched_at)
            .ok()?
            .with_timezone(&Utc);
        let breaches = self
            .breaches
            .into_iter()
            .filter_map(|stored| {
                Some(KnownBreach {
                    date: NaiveDate::parse_from_str(&stored.date, DATE_FORMAT).ok()?,
                    domain: saved_registrable_domain(&stored.domain)?,
                    title: stored.title,
                })
            })
            .collect();
        Some((fetched_at, breaches))
    }
}

/// Breaches by registrable domain, newest first.
#[derive(Debug, Default)]
pub(crate) struct Catalog {
    by_domain: HashMap<String, Vec<KnownBreach>>,
}

/// Keeps the breaches that leaked passwords of a real site: with a domain, a valid date, and
/// not marked fabricated, a spam list, malware or a stealer log.
pub(crate) fn usable(breaches: Vec<SiteBreach>) -> Vec<KnownBreach> {
    breaches
        .into_iter()
        .filter(|breach| {
            !(breach.is_fabricated
                || breach.is_spam_list
                || breach.is_malware
                || breach.is_stealer_log)
                && breach
                    .data_classes
                    .iter()
                    .any(|class| class == PASSWORDS_CLASS)
        })
        .filter_map(|breach| {
            let date = NaiveDate::parse_from_str(&breach.breach_date, DATE_FORMAT).ok()?;
            let domain = saved_registrable_domain(breach.domain.trim())?;
            let title = if breach.title.trim().is_empty() {
                breach.name
            } else {
                breach.title
            };
            Some(KnownBreach {
                title,
                domain,
                date,
            })
        })
        .collect()
}

impl Catalog {
    /// Also used for a copy read back from disk, so the bounds hold whatever the file says.
    pub(crate) fn new(breaches: Vec<KnownBreach>) -> Self {
        let mut by_domain: HashMap<String, Vec<KnownBreach>> = HashMap::new();
        for breach in breaches.into_iter().take(MAX_BREACHES) {
            let breach = KnownBreach {
                title: clean_title(&breach.title),
                ..breach
            };
            by_domain
                .entry(breach.domain.clone())
                .or_default()
                .push(breach);
        }
        for list in by_domain.values_mut() {
            list.sort_by_key(|breach| std::cmp::Reverse(breach.date));
        }
        Self { by_domain }
    }

    /// The newest breach of any of `domains` on or after the day the password was set. A password
    /// with no known date counts as set before every breach.
    pub(crate) fn hit(
        &self,
        domains: &[String],
        password_date: Option<NaiveDate>,
    ) -> Option<SiteBreachHit> {
        domains
            .iter()
            .filter_map(|domain| self.by_domain.get(domain))
            .filter_map(|list| {
                list.iter()
                    .find(|breach| password_date.is_none_or(|set| set <= breach.date))
            })
            .max_by_key(|breach| breach.date)
            .map(|breach| SiteBreachHit {
                title: Arc::from(breach.title.as_str()),
                breach_date: Arc::from(breach.date.format(DATE_FORMAT).to_string()),
                password_date: password_date
                    .map(|date| Arc::from(date.format(DATE_FORMAT).to_string())),
            })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_domain.values().map(Vec::len).sum()
    }
}

/// The UTC day of an RFC 3339 time from the server; `None` for anything else.
pub(crate) fn utc_day(time: &str) -> Option<NaiveDate> {
    DateTime::parse_from_rfc3339(time)
        .ok()
        .map(|time| time.with_timezone(&Utc).date_naive())
}

/// A copy fetched in the future (a clock set back since) is not fresh.
pub(crate) fn is_fresh(fetched_at: DateTime<Utc>, now: DateTime<Utc>, fresh_for: Duration) -> bool {
    (now - fetched_at).to_std().is_ok_and(|age| age < fresh_for)
}

fn clean_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TITLE_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breach(domain: &str, date: &str) -> SiteBreach {
        SiteBreach {
            name: "Name".into(),
            title: format!("{domain} {date}"),
            domain: domain.into(),
            breach_date: date.into(),
            data_classes: vec!["Email addresses".into(), "Passwords".into()],
            ..SiteBreach::default()
        }
    }

    fn day(text: &str) -> NaiveDate {
        NaiveDate::parse_from_str(text, DATE_FORMAT).expect("date")
    }

    fn catalog(breaches: Vec<SiteBreach>) -> Catalog {
        Catalog::new(usable(breaches))
    }

    fn domains(list: &[&str]) -> Vec<String> {
        list.iter().map(|domain| (*domain).to_owned()).collect()
    }

    #[test]
    fn a_password_set_on_or_before_the_breach_day_is_at_risk() {
        let catalog = catalog(vec![breach("adobe.com", "2013-10-04")]);
        let adobe = domains(&["adobe.com"]);
        let before = catalog
            .hit(&adobe, Some(day("2012-05-01")))
            .expect("before");
        assert_eq!(
            before,
            SiteBreachHit {
                title: Arc::from("adobe.com 2013-10-04"),
                breach_date: Arc::from("2013-10-04"),
                password_date: Some(Arc::from("2012-05-01")),
            }
        );
        assert!(
            catalog.hit(&adobe, Some(day("2013-10-04"))).is_some(),
            "same day"
        );
        assert!(
            catalog.hit(&adobe, Some(day("2013-10-05"))).is_none(),
            "day after"
        );
        let unknown = catalog.hit(&adobe, None).expect("unknown date");
        assert_eq!(unknown.password_date, None);
    }

    #[test]
    fn only_password_breaches_of_real_sites_count() {
        let flagged = |edit: fn(&mut SiteBreach)| {
            let mut entry = breach("adobe.com", "2013-10-04");
            edit(&mut entry);
            catalog(vec![entry])
                .hit(&domains(&["adobe.com"]), None)
                .is_some()
        };
        assert!(flagged(|_| {}));
        assert!(!flagged(|b| b.is_fabricated = true));
        assert!(!flagged(|b| b.is_spam_list = true));
        assert!(!flagged(|b| b.is_malware = true));
        assert!(!flagged(|b| b.is_stealer_log = true));
        assert!(!flagged(|b| b.data_classes = vec!["Email addresses".into()]));
        assert!(!flagged(|b| b.data_classes = vec!["passwords".into()]));
        assert!(!flagged(|b| b.domain = String::new()));
        assert!(!flagged(|b| b.breach_date = "2013-13-01".into()));
        assert!(!flagged(|b| b.breach_date = "04/10/2013".into()));
    }

    #[test]
    fn breach_domains_are_reduced_like_login_addresses() {
        let catalog = catalog(vec![
            breach("Accounts.ADOBE.com.", "2013-10-04"),
            breach("bücher.de", "2020-01-01"),
            breach("github.io", "2020-01-01"),
        ]);
        assert!(catalog.hit(&domains(&["adobe.com"]), None).is_some());
        assert!(catalog.hit(&domains(&["xn--bcher-kva.de"]), None).is_some());
        assert!(catalog.hit(&domains(&["bob.github.io"]), None).is_none());
        assert!(catalog.hit(&domains(&["notadobe.com"]), None).is_none());
    }

    #[test]
    fn the_newest_breach_that_applies_wins() {
        let catalog = catalog(vec![
            breach("site.com", "2015-01-01"),
            breach("site.com", "2021-06-01"),
            breach("other.com", "2019-03-03"),
        ]);
        let set = Some(day("2018-01-01"));
        let one = catalog.hit(&domains(&["site.com"]), set).expect("hit");
        assert_eq!(&*one.breach_date, "2021-06-01");
        let old_only = catalog.hit(&domains(&["site.com"]), Some(day("2014-01-01")));
        assert_eq!(old_only.expect("hit").breach_date.as_ref(), "2021-06-01");
        let between = catalog
            .hit(&domains(&["site.com"]), Some(day("2016-01-01")))
            .expect("hit");
        assert_eq!(&*between.breach_date, "2021-06-01");
        assert!(
            catalog
                .hit(&domains(&["site.com"]), Some(day("2021-06-02")))
                .is_none()
        );
        let two = catalog
            .hit(&domains(&["other.com", "site.com"]), set)
            .expect("hit");
        assert_eq!(
            &*two.breach_date, "2021-06-01",
            "across a login's addresses"
        );
        let older = super::Catalog::new(usable(vec![
            breach("x.com", "2010-01-01"),
            breach("x.com", "2012-01-01"),
        ]));
        assert_eq!(
            &*older
                .hit(&domains(&["x.com"]), Some(day("2011-01-01")))
                .expect("hit")
                .breach_date,
            "2012-01-01"
        );
    }

    #[test]
    fn utc_days_of_server_times() {
        assert_eq!(
            utc_day("2013-10-04T23:30:00-05:00"),
            Some(day("2013-10-05"))
        );
        assert_eq!(
            utc_day("2013-10-04T23:30:00.1234567Z"),
            Some(day("2013-10-04"))
        );
        assert_eq!(
            utc_day("2013-10-04T00:30:00+02:00"),
            Some(day("2013-10-03"))
        );
        assert_eq!(utc_day("2013-10-04"), None);
        assert_eq!(utc_day("garbage"), None);
    }

    #[test]
    fn a_copy_is_fresh_for_less_than_a_day() {
        let fetched = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .expect("time")
            .with_timezone(&Utc);
        let at = |hours: i64, seconds: i64| {
            fetched + chrono::Duration::hours(hours) + chrono::Duration::seconds(seconds)
        };
        let day = Duration::from_hours(24);
        assert!(is_fresh(fetched, at(0, 0), day));
        assert!(is_fresh(fetched, at(23, 3599), day));
        assert!(!is_fresh(fetched, at(24, 0), day));
        assert!(!is_fresh(fetched, at(0, -1), day), "fetched in the future");
    }

    #[test]
    fn titles_are_cleaned_and_bounded() {
        let mut entry = breach("site.com", "2020-01-01");
        entry.title = format!("  Evil\u{1b}[31m\n{}", "x".repeat(500));
        let catalog = catalog(vec![entry]);
        let hit = catalog.hit(&domains(&["site.com"]), None).expect("hit");
        assert!(hit.title.starts_with("Evil[31m"));
        assert!(!hit.title.chars().any(char::is_control));
        assert_eq!(hit.title.chars().count(), MAX_TITLE_CHARS - 2);

        let mut untitled = breach("site.com", "2020-01-01");
        untitled.title = " ".into();
        let hit = catalog_of(untitled);
        assert_eq!(&*hit.title, "Name");
    }

    fn catalog_of(entry: SiteBreach) -> SiteBreachHit {
        catalog(vec![entry])
            .hit(&domains(&["site.com"]), None)
            .expect("hit")
    }

    #[test]
    fn the_cache_file_round_trips_and_drops_what_does_not_parse() {
        let fetched = DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .expect("time")
            .with_timezone(&Utc);
        let kept = usable(vec![breach("adobe.com", "2013-10-04")]);
        let json = serde_json::to_string(&CachedList::new(fetched, &kept)).expect("json");
        let back: CachedList = serde_json::from_str(&json).expect("parse");
        assert_eq!(back.into_parts(), Some((fetched, kept.clone())));

        let tampered = json.replace("2013-10-04", "not a date").replace(
            "\"breaches\":[",
            "\"breaches\":[{\"title\":\"t\",\"domain\":\"site.com\",\"date\":\"2020-01-01\"},",
        );
        let (_, breaches) = serde_json::from_str::<CachedList>(&tampered)
            .expect("parse")
            .into_parts()
            .expect("parts");
        assert_eq!(breaches.len(), 1);
        assert_eq!(breaches[0].domain, "site.com");

        let bad_time = json.replace("2026-12-10T12:00:00+00:00", "yesterday");
        assert_ne!(bad_time, json);
        let parsed: CachedList = serde_json::from_str(&bad_time).expect("parse");
        assert!(parsed.into_parts().is_none());
    }

    #[test]
    fn a_copy_holds_at_most_the_bound() {
        let many: Vec<KnownBreach> = (0..MAX_BREACHES + 5)
            .map(|index| KnownBreach {
                title: "t".into(),
                domain: format!("site{index}.com"),
                date: day("2020-01-01"),
            })
            .collect();
        assert_eq!(Catalog::new(many).len(), MAX_BREACHES);
    }
}
