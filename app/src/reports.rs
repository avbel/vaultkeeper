//! Password report view: which items each Reports entry lists.

use std::{collections::HashSet, sync::Arc};

use vk_vault::model::{ItemSummary, PasswordReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Exposed,
    Reused,
    Weak,
}

impl ReportKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exposed => "Exposed",
            Self::Reused => "Reused",
            Self::Weak => "Weak",
        }
    }
}

#[derive(Debug, Default)]
pub struct ReportView {
    exposed: HashSet<Arc<str>>,
    reused: HashSet<Arc<str>>,
    weak: HashSet<Arc<str>>,
    exposed_checked: bool,
}

impl ReportView {
    #[must_use]
    pub fn new(report: &PasswordReport) -> Self {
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
            reused: ids(&|item| item.reused_group.is_some()),
            weak: ids(&|item| item.weak.is_some()),
            exposed_checked: report.exposed_checked,
        }
    }

    #[must_use]
    pub fn ids(&self, kind: ReportKind) -> &HashSet<Arc<str>> {
        match kind {
            ReportKind::Exposed => &self.exposed,
            ReportKind::Reused => &self.reused,
            ReportKind::Weak => &self.weak,
        }
    }

    #[must_use]
    pub fn count(&self, kind: ReportKind) -> usize {
        self.ids(kind).len()
    }

    /// False when the breach check was off or a lookup failed.
    #[must_use]
    pub const fn exposed_checked(&self) -> bool {
        self.exposed_checked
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

    fn summary(id: &str) -> ItemSummary {
        ItemSummary {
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
        }
    }

    #[test]
    fn each_kind_lists_only_its_items() {
        let view = ReportView::new(&PasswordReport {
            items: vec![
                item("a", Some(0), Some(0), None),
                item("b", None, Some(0), Some(5)),
                item("c", Some(2), None, None),
            ],
            exposed_checked: true,
        });
        assert_eq!(view.count(ReportKind::Weak), 2);
        assert_eq!(view.count(ReportKind::Reused), 2);
        assert_eq!(view.count(ReportKind::Exposed), 1);
        assert!(view.exposed_checked());
        let all = [summary("a"), summary("b"), summary("c"), summary("d")];
        let narrowed = view.narrow(ReportKind::Weak, &all);
        let weak: Vec<&str> = narrowed.iter().map(|item| &*item.id.0).collect();
        assert_eq!(weak, ["a", "c"]);
        assert!(view.narrow(ReportKind::Exposed, &[summary("a")]).is_empty());
    }
}
