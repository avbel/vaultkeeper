//! Password report view: which items each Reports entry lists.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use vk_vault::model::{ItemSummary, PasswordReport, ReportChecks, SiteBreachHit};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Exposed,
    Breached,
    Reused,
    Weak,
}

impl ReportKind {
    #[must_use]
    pub fn label(self) -> String {
        vk_i18n::t(match self {
            Self::Exposed => "report-exposed",
            Self::Breached => "report-breached",
            Self::Reused => "report-reused",
            Self::Weak => "report-weak",
        })
    }

    /// The network checks the entry's list depends on.
    #[must_use]
    pub const fn needs(self) -> ReportChecks {
        ReportChecks {
            exposed: matches!(self, Self::Exposed),
            site_breaches: matches!(self, Self::Breached),
        }
    }

    /// What a run for this entry asks for: its own check, plus the other network check the
    /// loaded report had, while still enabled, so switching between Exposed and Breached keeps
    /// both counts. Reused and Weak never use the network.
    #[must_use]
    pub const fn run_checks(
        self,
        loaded: Option<ReportChecks>,
        enabled: ReportChecks,
    ) -> ReportChecks {
        let needs = self.needs();
        if !needs.exposed && !needs.site_breaches {
            return needs;
        }
        let (kept_exposed, kept_sites) = match loaded {
            Some(loaded) => (loaded.exposed, loaded.site_breaches),
            None => (false, false),
        };
        ReportChecks {
            exposed: needs.exposed || (kept_exposed && enabled.exposed),
            site_breaches: needs.site_breaches || (kept_sites && enabled.site_breaches),
        }
    }
}

#[derive(Debug, Default)]
pub struct ReportView {
    exposed: HashSet<Arc<str>>,
    breached: HashSet<Arc<str>>,
    reused: HashSet<Arc<str>>,
    weak: HashSet<Arc<str>>,
    site_breaches: HashMap<Arc<str>, SiteBreachHit>,
    exposed_checked: bool,
    site_breaches_checked: bool,
    site_breaches_as_of: Option<Arc<str>>,
    /// What the run asked for, which may be more than what it could check.
    checks: ReportChecks,
}

impl ReportView {
    #[must_use]
    pub fn new(report: &PasswordReport, checks: ReportChecks) -> Self {
        let ids = |keep: &dyn Fn(&vk_vault::model::PasswordReportItem) -> bool| {
            report
                .items
                .iter()
                .filter(|item| keep(item))
                .map(|item| Arc::clone(&item.id.0))
                .collect::<HashSet<_>>()
        };
        Self {
            exposed: ids(&|item| item.exposed.is_some()),
            breached: ids(&|item| item.site_breach.is_some()),
            reused: ids(&|item| item.reused_group.is_some()),
            weak: ids(&|item| item.weak.is_some()),
            site_breaches: report
                .items
                .iter()
                .filter_map(|item| {
                    let hit = item.site_breach.clone()?;
                    Some((Arc::clone(&item.id.0), hit))
                })
                .collect(),
            exposed_checked: report.exposed_checked,
            site_breaches_checked: report.site_breaches_checked,
            site_breaches_as_of: report.site_breaches_as_of.clone(),
            checks,
        }
    }

    #[must_use]
    pub fn ids(&self, kind: ReportKind) -> &HashSet<Arc<str>> {
        match kind {
            ReportKind::Exposed => &self.exposed,
            ReportKind::Breached => &self.breached,
            ReportKind::Reused => &self.reused,
            ReportKind::Weak => &self.weak,
        }
    }

    #[must_use]
    pub fn count(&self, kind: ReportKind) -> usize {
        self.ids(kind).len()
    }

    /// Whether this report serves the entry without another run.
    #[must_use]
    pub const fn covers(&self, kind: ReportKind) -> bool {
        let needs = kind.needs();
        (!needs.exposed || self.checks.exposed)
            && (!needs.site_breaches || self.checks.site_breaches)
    }

    #[must_use]
    pub const fn checks(&self) -> ReportChecks {
        self.checks
    }

    /// False when the entry's network check was off or failed; its count then means nothing.
    #[must_use]
    pub const fn checked(&self, kind: ReportKind) -> bool {
        match kind {
            ReportKind::Exposed => self.exposed_checked,
            ReportKind::Breached => self.site_breaches_checked,
            ReportKind::Reused | ReportKind::Weak => true,
        }
    }

    /// The day of the breached-sites list when a refresh failed and an older one was used.
    #[must_use]
    pub fn site_breaches_as_of(&self) -> Option<&str> {
        self.site_breaches_as_of.as_deref()
    }

    /// The detail pane's line for an item the Breached entry lists.
    #[must_use]
    pub fn breach_notice(&self, id: &str) -> Option<String> {
        let hit = self.site_breaches.get(id)?;
        Some(match &hit.password_date {
            Some(set) => vk_i18n::t3(
                "report-breach-with-date",
                "title",
                hit.title.as_ref(),
                "date",
                hit.breach_date.as_ref(),
                "set",
                set.as_ref(),
            ),
            None => vk_i18n::t2(
                "report-breach-unknown-date",
                "title",
                hit.title.as_ref(),
                "date",
                hit.breach_date.as_ref(),
            ),
        })
    }

    #[must_use]
    pub fn narrow(&self, kind: ReportKind, items: &[ItemSummary]) -> Arc<[ItemSummary]> {
        let ids = self.ids(kind);
        items
            .iter()
            .filter(|item| ids.contains(&*item.id.0))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use vk_vault::model::{ItemId, ItemKind, PasswordReportItem};

    use super::*;

    const NONE: ReportChecks = ReportChecks {
        exposed: false,
        site_breaches: false,
    };
    const BOTH: ReportChecks = ReportChecks {
        exposed: true,
        site_breaches: true,
    };

    fn summary(id: &str) -> ItemSummary {
        ItemSummary {
            keyless: false,
            id: ItemId(Arc::from(id)),
            kind: ItemKind::Login,
            name: Arc::from(id),
            subtitle: Arc::from(""),
            favorite: false,
            folder_id: None,
            organization_id: None,
            primary_uri: None,
            has_password: true,
            has_totp: false,
            reprompt: false,
            deleted: false,
            archived: false,
            editable: true,
            view_password: true,
        }
    }

    fn item(
        id: &str,
        weak: Option<u8>,
        group: Option<u32>,
        exposed: Option<u32>,
    ) -> PasswordReportItem {
        PasswordReportItem {
            id: ItemId(Arc::from(id)),
            weak,
            reused_group: group,
            exposed,
            site_breach: None,
        }
    }

    fn hit(password_date: Option<&str>) -> SiteBreachHit {
        SiteBreachHit {
            title: Arc::from("Adobe"),
            breach_date: Arc::from("2013-10-04"),
            password_date: password_date.map(Arc::from),
        }
    }

    fn report(items: Vec<PasswordReportItem>) -> PasswordReport {
        PasswordReport {
            items,
            exposed_checked: true,
            site_breaches_checked: true,
            site_breaches_as_of: None,
        }
    }

    #[test]
    fn each_kind_lists_only_its_items() {
        let breached = PasswordReportItem {
            site_breach: Some(hit(None)),
            ..item("d", None, None, None)
        };
        let view = ReportView::new(
            &report(vec![
                item("a", Some(0), Some(0), None),
                item("b", None, Some(0), Some(5)),
                item("c", Some(2), None, None),
                breached,
            ]),
            BOTH,
        );
        assert_eq!(view.count(ReportKind::Weak), 2);
        assert_eq!(view.count(ReportKind::Reused), 2);
        assert_eq!(view.count(ReportKind::Exposed), 1);
        assert_eq!(view.count(ReportKind::Breached), 1);
        assert!(view.checked(ReportKind::Exposed) && view.checked(ReportKind::Breached));
        let all = [summary("a"), summary("b"), summary("c"), summary("d")];
        let narrowed = view.narrow(ReportKind::Weak, &all);
        let weak: Vec<&str> = narrowed.iter().map(|item| &*item.id.0).collect();
        assert_eq!(weak, ["a", "c"]);
        let breached = view.narrow(ReportKind::Breached, &all);
        assert_eq!(breached.len(), 1);
        assert_eq!(&*breached[0].id.0, "d");
        assert!(view.narrow(ReportKind::Exposed, &[summary("a")]).is_empty());
    }

    #[test]
    fn only_exposed_and_breached_use_the_network() {
        let sites_only = ReportChecks {
            exposed: false,
            site_breaches: true,
        };
        let exposed_only = ReportChecks {
            exposed: true,
            site_breaches: false,
        };
        assert_eq!(ReportKind::Reused.run_checks(Some(BOTH), BOTH), NONE);
        assert_eq!(ReportKind::Weak.run_checks(Some(BOTH), BOTH), NONE);
        assert_eq!(ReportKind::Exposed.run_checks(None, BOTH), exposed_only);
        assert_eq!(ReportKind::Breached.run_checks(None, BOTH), sites_only);
        assert_eq!(
            ReportKind::Breached.run_checks(Some(exposed_only), BOTH),
            BOTH
        );
        assert_eq!(ReportKind::Exposed.run_checks(Some(sites_only), BOTH), BOTH);
        assert_eq!(
            ReportKind::Breached.run_checks(Some(exposed_only), sites_only),
            sites_only,
            "a check turned off is not kept"
        );
        assert_eq!(
            ReportKind::Exposed.run_checks(Some(sites_only), exposed_only),
            exposed_only
        );
    }

    #[test]
    fn a_report_covers_the_entries_its_checks_serve() {
        let local = ReportView::new(&report(vec![]), NONE);
        assert!(local.covers(ReportKind::Reused) && local.covers(ReportKind::Weak));
        assert!(!local.covers(ReportKind::Exposed) && !local.covers(ReportKind::Breached));
        let sites = ReportView::new(
            &report(vec![]),
            ReportChecks {
                exposed: false,
                site_breaches: true,
            },
        );
        assert!(sites.covers(ReportKind::Breached) && !sites.covers(ReportKind::Exposed));
        assert!(ReportView::new(&report(vec![]), BOTH).covers(ReportKind::Exposed));
    }

    #[test]
    fn the_notice_names_the_breach_and_the_password_date() {
        let items = vec![
            PasswordReportItem {
                site_breach: Some(hit(Some("2012-05-01"))),
                ..item("dated", None, None, None)
            },
            PasswordReportItem {
                site_breach: Some(hit(None)),
                ..item("undated", None, None, None)
            },
        ];
        let view = ReportView::new(&report(items), BOTH);
        assert_eq!(
            view.breach_notice("dated").as_deref(),
            Some(
                "Adobe breach on 2013-10-04 · password last set 2012-05-01. Change this password."
            )
        );
        let undated = view.breach_notice("undated").expect("notice");
        assert!(undated.starts_with("Adobe breach on 2013-10-04 · the vault does not say"));
        assert_eq!(view.breach_notice("other"), None);
    }

    #[test]
    fn an_unchecked_entry_is_marked() {
        let view = ReportView::new(
            &PasswordReport {
                items: vec![],
                exposed_checked: false,
                site_breaches_checked: false,
                site_breaches_as_of: Some(Arc::from("2026-12-01")),
            },
            BOTH,
        );
        assert!(!view.checked(ReportKind::Exposed) && !view.checked(ReportKind::Breached));
        assert!(view.checked(ReportKind::Weak));
        assert_eq!(view.site_breaches_as_of(), Some("2026-12-01"));
    }
}
