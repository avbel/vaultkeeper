//! A stand-in for the vault's password report: passwords shorter than eight characters count
//! as weak (score 0), equal passwords as reused, the literal "password" as exposed, and logins
//! named "… (old)" as on a site breached after their password was set.

use std::{collections::HashMap, sync::Arc};

use vk_vault::model::{ItemData, PasswordReport, PasswordReportItem, ReportChecks, SiteBreachHit};

use super::{MockSiteList, data::MockItem};

const MOCK_WEAK_BELOW: usize = 8;
pub const MOCK_EXPOSED_PASSWORD: &str = "password";
pub const MOCK_EXPOSED_COUNT: u32 = 1234;
pub const MOCK_BREACHED_SUFFIX: &str = " (old)";
const MOCK_BREACH_DATE: &str = "2025-03-14";
const MOCK_PASSWORD_DATE: &str = "2024-01-10";

pub fn report<'a>(
    items: impl Iterator<Item = &'a MockItem>,
    checks: ReportChecks,
    site_list: MockSiteList,
) -> PasswordReport {
    let check_exposed = checks.exposed;
    let sites_checked = checks.site_breaches && site_list != MockSiteList::Missing;
    let logins: Vec<_> = items
        .filter(|item| {
            !item.summary.deleted && !item.summary.archived && item.summary.view_password
        })
        .filter_map(|item| match &item.draft.data {
            ItemData::Login { password, .. } if !password.is_empty() => Some((
                item.summary.id.clone(),
                password.as_str().to_owned(),
                Arc::clone(&item.summary.name),
            )),
            _ => None,
        })
        .collect();
    let mut groups: HashMap<&str, u32> = HashMap::new();
    let mut sizes: HashMap<&str, usize> = HashMap::new();
    for (_, password, _) in &logins {
        *sizes.entry(password).or_default() += 1;
    }
    let items = logins
        .iter()
        .filter_map(|(id, password, name)| {
            let next = u32::try_from(groups.len()).unwrap_or(u32::MAX);
            let reused_group =
                (sizes[password.as_str()] > 1).then(|| *groups.entry(password).or_insert(next));
            let weak = (password.chars().count() < MOCK_WEAK_BELOW).then_some(0);
            let exposed =
                (check_exposed && password == MOCK_EXPOSED_PASSWORD).then_some(MOCK_EXPOSED_COUNT);
            let site_breach = name
                .strip_suffix(MOCK_BREACHED_SUFFIX)
                .filter(|_| sites_checked)
                .map(|site| SiteBreachHit {
                    title: Arc::from(site),
                    breach_date: Arc::from(MOCK_BREACH_DATE),
                    password_date: Some(Arc::from(MOCK_PASSWORD_DATE)),
                });
            let found = weak.is_some()
                || reused_group.is_some()
                || exposed.is_some()
                || site_breach.is_some();
            found.then(|| PasswordReportItem {
                id: id.clone(),
                weak,
                reused_group,
                exposed,
                site_breach,
            })
        })
        .collect();
    PasswordReport {
        items,
        exposed_checked: check_exposed,
        site_breaches_checked: sites_checked,
        site_breaches_as_of: match site_list {
            MockSiteList::Stale(day) if checks.site_breaches => Some(Arc::from(day)),
            _ => None,
        },
    }
}
