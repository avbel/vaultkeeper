//! A stand-in for the vault's password report: passwords shorter than eight characters count
//! as weak (score 0), equal passwords as reused, and the literal "password" as exposed.

use std::collections::HashMap;

use vk_vault::model::{ItemData, PasswordReport, PasswordReportItem};

use super::data::MockItem;

const MOCK_WEAK_BELOW: usize = 8;
pub const MOCK_EXPOSED_PASSWORD: &str = "password";
pub const MOCK_EXPOSED_COUNT: u32 = 1234;

pub fn report<'a>(
    items: impl Iterator<Item = &'a MockItem>,
    check_exposed: bool,
) -> PasswordReport {
    let logins: Vec<_> = items
        .filter(|item| {
            !item.summary.deleted && !item.summary.archived && item.summary.view_password
        })
        .filter_map(|item| match &item.draft.data {
            ItemData::Login { password, .. } if !password.is_empty() => {
                Some((item.summary.id.clone(), password.as_str().to_owned()))
            }
            _ => None,
        })
        .collect();
    let mut groups: HashMap<&str, u32> = HashMap::new();
    let mut sizes: HashMap<&str, usize> = HashMap::new();
    for (_, password) in &logins {
        *sizes.entry(password).or_default() += 1;
    }
    let items = logins
        .iter()
        .filter_map(|(id, password)| {
            let next = u32::try_from(groups.len()).unwrap_or(u32::MAX);
            let reused_group =
                (sizes[password.as_str()] > 1).then(|| *groups.entry(password).or_insert(next));
            let weak = (password.chars().count() < MOCK_WEAK_BELOW).then_some(0);
            let exposed =
                (check_exposed && password == MOCK_EXPOSED_PASSWORD).then_some(MOCK_EXPOSED_COUNT);
            (weak.is_some() || reused_group.is_some() || exposed.is_some()).then(|| {
                PasswordReportItem {
                    id: id.clone(),
                    weak,
                    reused_group,
                    exposed,
                }
            })
        })
        .collect();
    PasswordReport {
        items,
        exposed_checked: check_exposed,
    }
}
