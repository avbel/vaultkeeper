//! Manager sidebar: entries, per-entry counts and the `Filter` each entry selects.

use std::sync::Arc;

use vk_vault::model::{
    CollectionView, Filter, FolderView, ItemCounts, ItemKind, OrganizationView, RecordKind,
};

use crate::{
    reports::{ReportKind, ReportView},
    ui::SidebarEntry,
    viewmodel::SHORTCUT_KINDS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidebarKey {
    Header,
    All,
    Favorites,
    Kind(ItemKind),
    NoFolder,
    Folder(Arc<str>),
    Organization(Arc<str>),
    Collection {
        organization: Arc<str>,
        id: Arc<str>,
    },
    Archive,
    Trash,
    /// Lists Sends instead of items.
    Send,
    /// Items the password report flags; the list is narrowed to them after the usual search.
    Report(ReportKind),
}

const ICON_ALL: i32 = 0;
const ICON_FAVORITES: i32 = 1;
const ICON_FOLDER: i32 = 7;
const ICON_ORG: i32 = 8;
const ICON_COLLECTION: i32 = 9;
const ICON_TRASH: i32 = 10;
const ICON_SEND: i32 = 11;
const ICON_EXPOSED: i32 = 12;
const ICON_REUSED: i32 = 13;
const ICON_WEAK: i32 = 14;
const ICON_BANK_ACCOUNT: i32 = 15;
const ICON_DRIVERS_LICENSE: i32 = 16;
const ICON_PASSPORT: i32 = 17;
const ICON_ARCHIVE: i32 = 18;

const REPORT_KINDS: [(ReportKind, i32); 3] = [
    (ReportKind::Exposed, ICON_EXPOSED),
    (ReportKind::Reused, ICON_REUSED),
    (ReportKind::Weak, ICON_WEAK),
];

/// What the Reports group shows: the breach entry only once the user opted in, and counts once a
/// report has run.
#[derive(Clone, Copy)]
pub struct ReportsPane<'a> {
    pub exposed_enabled: bool,
    pub view: Option<&'a ReportView>,
}

const fn kind_icon(kind: ItemKind) -> i32 {
    match kind {
        ItemKind::Login => 2,
        ItemKind::Card => 3,
        ItemKind::Identity => 4,
        ItemKind::SecureNote => 5,
        ItemKind::SshKey => 6,
        ItemKind::Record(RecordKind::BankAccount) => ICON_BANK_ACCOUNT,
        ItemKind::Record(RecordKind::DriversLicense) => ICON_DRIVERS_LICENSE,
        ItemKind::Record(RecordKind::Passport) => ICON_PASSPORT,
        ItemKind::Unsupported(_) => 0,
    }
}

const fn kind_plural(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "Logins",
        ItemKind::Card => "Cards",
        ItemKind::Identity => "Identities",
        ItemKind::SecureNote => "Secure notes",
        ItemKind::SshKey => "SSH keys",
        ItemKind::Record(RecordKind::BankAccount) => "Bank accounts",
        ItemKind::Record(RecordKind::DriversLicense) => "Driver's licenses",
        ItemKind::Record(RecordKind::Passport) => "Passports",
        ItemKind::Unsupported(_) => "Other",
    }
}

#[derive(Default)]
pub struct SidebarData {
    pub keys: Vec<SidebarKey>,
    pub entries: Vec<SidebarEntry>,
}

impl SidebarData {
    fn push(&mut self, key: SidebarKey, kind: i32, label: &str, count: Option<usize>, icon: i32) {
        self.keys.push(key);
        self.entries.push(SidebarEntry {
            kind,
            label: label.into(),
            count: count
                .map(|count| count.to_string())
                .unwrap_or_default()
                .into(),
            icon,
            busy: false,
        });
    }

    fn header(&mut self, label: &str) {
        self.push(SidebarKey::Header, 0, label, None, 0);
    }

    #[must_use]
    pub fn index_of(&self, key: &SidebarKey) -> Option<usize> {
        self.keys.iter().position(|candidate| candidate == key)
    }
}

fn sorted_by_name<T>(items: &[T], name: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_by_cached_key(|item| name(item).to_lowercase());
    sorted
}

#[must_use]
pub fn build(
    folders: &[FolderView],
    organizations: &[OrganizationView],
    collections: &[CollectionView],
    counts: &ItemCounts,
    reports: ReportsPane<'_>,
) -> SidebarData {
    let mut data = SidebarData::default();
    data.push(SidebarKey::All, 1, "All items", Some(counts.all), ICON_ALL);
    data.push(
        SidebarKey::Favorites,
        1,
        "Favorites",
        Some(counts.favorites),
        ICON_FAVORITES,
    );
    data.header("Types");
    // The kinds without a ⌘ shortcut follow the ones that have one.
    let record_kinds = RecordKind::ALL.map(ItemKind::Record);
    for kind in SHORTCUT_KINDS.into_iter().chain(record_kinds) {
        let count = counts.kinds.get(&kind).copied().unwrap_or(0);
        data.push(
            SidebarKey::Kind(kind),
            1,
            kind_plural(kind),
            Some(count),
            kind_icon(kind),
        );
    }
    data.header("Folders");
    data.push(
        SidebarKey::NoFolder,
        1,
        "No folder",
        Some(counts.no_folder),
        ICON_FOLDER,
    );
    for folder in sorted_by_name(folders, |folder| &folder.name) {
        let count = counts.folders.get(&folder.id).copied().unwrap_or(0);
        data.push(
            SidebarKey::Folder(Arc::clone(&folder.id)),
            2,
            &folder.name,
            Some(count),
            ICON_FOLDER,
        );
    }
    if !organizations.is_empty() {
        data.header("Collections");
    }
    for organization in sorted_by_name(organizations, |organization| &organization.name) {
        let count = counts
            .organizations
            .get(&organization.id)
            .copied()
            .unwrap_or(0);
        let key = SidebarKey::Organization(Arc::clone(&organization.id));
        data.push(key, 3, &organization.name, Some(count), ICON_ORG);
        let own = collections
            .iter()
            .filter(|collection| collection.organization_id == organization.id)
            .cloned()
            .collect::<Vec<_>>();
        for collection in sorted_by_name(&own, |collection| &collection.name) {
            let key = SidebarKey::Collection {
                organization: Arc::clone(&organization.id),
                id: Arc::clone(&collection.id),
            };
            data.push(key, 4, &collection.name, None, ICON_COLLECTION);
        }
    }
    data.header("Reports");
    for (kind, icon) in REPORT_KINDS {
        if kind == ReportKind::Exposed && !reports.exposed_enabled {
            continue;
        }
        let count = reports
            .view
            .filter(|view| kind != ReportKind::Exposed || view.exposed_checked())
            .map(|view| view.count(kind));
        data.push(SidebarKey::Report(kind), 1, kind.label(), count, icon);
    }
    data.header("");
    data.push(SidebarKey::Send, 1, "Send", Some(counts.sends), ICON_SEND);
    data.push(
        SidebarKey::Archive,
        1,
        "Archive",
        Some(counts.archive),
        ICON_ARCHIVE,
    );
    data.push(
        SidebarKey::Trash,
        1,
        "Trash",
        Some(counts.trash),
        ICON_TRASH,
    );
    data
}

#[must_use]
pub fn filter_for(key: &SidebarKey) -> Option<Filter> {
    let filter = match key {
        SidebarKey::Header => return None,
        // The item filter is unused while Sends are listed.
        SidebarKey::All | SidebarKey::Send | SidebarKey::Report(_) => Filter::default(),
        SidebarKey::Favorites => Filter {
            favorites_only: true,
            ..Filter::default()
        },
        SidebarKey::Kind(kind) => Filter {
            kind: Some(*kind),
            ..Filter::default()
        },
        SidebarKey::NoFolder => Filter {
            folder: Some(None),
            ..Filter::default()
        },
        SidebarKey::Folder(id) => Filter {
            folder: Some(Some(Arc::clone(id))),
            ..Filter::default()
        },
        SidebarKey::Organization(organization) => Filter {
            organization: Some(Some(Arc::clone(organization))),
            ..Filter::default()
        },
        SidebarKey::Collection { organization, id } => Filter {
            organization: Some(Some(Arc::clone(organization))),
            collection: Some(Arc::clone(id)),
            ..Filter::default()
        },
        SidebarKey::Archive => Filter {
            archive: true,
            ..Filter::default()
        },
        SidebarKey::Trash => Filter {
            trash: true,
            ..Filter::default()
        },
    };
    Some(filter)
}

#[cfg(test)]
mod tests {
    use vk_vault::model::{ItemId, ItemSummary, PasswordReport, PasswordReportItem};

    use super::*;

    fn item(
        kind: ItemKind,
        folder: Option<&str>,
        org: Option<&str>,
        favorite: bool,
    ) -> ItemSummary {
        ItemSummary {
            id: ItemId(Arc::from("x")),
            kind,
            name: Arc::from("n"),
            subtitle: Arc::from(""),
            favorite,
            folder_id: folder.map(Arc::from),
            organization_id: org.map(Arc::from),
            primary_uri: None,
            has_password: false,
            has_totp: false,
            reprompt: false,
            deleted: false,
            archived: false,
            editable: true,
            view_password: true,
        }
    }

    const NO_REPORTS: ReportsPane<'static> = ReportsPane {
        exposed_enabled: false,
        view: None,
    };

    fn folder(id: &str, name: &str) -> FolderView {
        FolderView {
            id: Arc::from(id),
            name: Arc::from(name),
        }
    }

    #[test]
    fn build_orders_sections_and_sorts_folders() {
        let items = [item(ItemKind::Login, Some("b"), Some("o"), false)];
        let counts = ItemCounts::tally(&items, 3);
        let data = build(
            &[folder("b", "work"), folder("a", "Finance")],
            &[OrganizationView {
                id: Arc::from("o"),
                name: Arc::from("Acme"),
            }],
            &[CollectionView {
                id: Arc::from("c"),
                organization_id: Arc::from("o"),
                name: Arc::from("Engineering"),
                read_only: false,
            }],
            &counts,
            ReportsPane {
                exposed_enabled: false,
                view: None,
            },
        );
        let labels: Vec<String> = data
            .entries
            .iter()
            .map(|entry| entry.label.to_string())
            .collect();
        assert_eq!(
            labels,
            [
                "All items",
                "Favorites",
                "Types",
                "Logins",
                "Cards",
                "Identities",
                "Secure notes",
                "SSH keys",
                "Bank accounts",
                "Driver's licenses",
                "Passports",
                "Folders",
                "No folder",
                "Finance",
                "work",
                "Collections",
                "Acme",
                "Engineering",
                "Reports",
                "Reused",
                "Weak",
                "",
                "Send",
                "Archive",
                "Trash",
            ]
        );
        assert_eq!(data.keys.len(), data.entries.len());
        let work = data
            .index_of(&SidebarKey::Folder(Arc::from("b")))
            .expect("work");
        assert_eq!(data.entries[work].count, "1");
        assert_eq!(data.entries[work].kind, 2);
        let collection = data
            .entries
            .iter()
            .find(|entry| entry.label == "Engineering")
            .expect("c");
        assert_eq!(collection.kind, 4);
        assert_eq!(collection.count, "");
        let send = data.index_of(&SidebarKey::Send).expect("send");
        assert_eq!(data.entries[send].count, "3");
        assert_eq!(data.entries[send].icon, ICON_SEND);
    }

    #[test]
    fn the_exposed_entry_needs_the_opt_in_and_counts_follow_the_report() {
        let off = build(&[], &[], &[], &ItemCounts::default(), NO_REPORTS);
        assert!(
            off.index_of(&SidebarKey::Report(ReportKind::Exposed))
                .is_none()
        );
        let reused = off
            .index_of(&SidebarKey::Report(ReportKind::Reused))
            .expect("reused");
        assert_eq!(
            off.entries[reused].count, "",
            "no count before a report ran"
        );

        let view = ReportView::new(&PasswordReport {
            items: vec![PasswordReportItem {
                id: ItemId(Arc::from("a")),
                weak: Some(1),
                reused_group: None,
                exposed: Some(9),
            }],
            exposed_checked: true,
        });
        let on = build(
            &[],
            &[],
            &[],
            &ItemCounts::default(),
            ReportsPane {
                exposed_enabled: true,
                view: Some(&view),
            },
        );
        let count = |kind| {
            let index = on.index_of(&SidebarKey::Report(kind)).expect("entry");
            on.entries[index].count.to_string()
        };
        assert_eq!(count(ReportKind::Exposed), "1");
        assert_eq!(count(ReportKind::Weak), "1");
        assert_eq!(count(ReportKind::Reused), "0");
        assert_eq!(
            filter_for(&SidebarKey::Report(ReportKind::Weak)),
            Some(Filter::default())
        );
    }

    #[test]
    fn an_unchecked_breach_report_shows_no_exposed_count() {
        let view = ReportView::new(&PasswordReport {
            items: vec![PasswordReportItem {
                id: ItemId(Arc::from("a")),
                weak: Some(0),
                reused_group: None,
                exposed: Some(3),
            }],
            exposed_checked: false,
        });
        let data = build(
            &[],
            &[],
            &[],
            &ItemCounts::default(),
            ReportsPane {
                exposed_enabled: true,
                view: Some(&view),
            },
        );
        let count = |kind| {
            let index = data.index_of(&SidebarKey::Report(kind)).expect("entry");
            data.entries[index].count.to_string()
        };
        assert_eq!(count(ReportKind::Exposed), "");
        assert_eq!(count(ReportKind::Weak), "1");
    }

    #[test]
    fn no_collections_section_without_organizations() {
        let data = build(&[], &[], &[], &ItemCounts::default(), NO_REPORTS);
        assert!(
            data.entries
                .iter()
                .all(|entry| entry.label != "Collections")
        );
    }

    #[test]
    fn filters_per_key() {
        assert_eq!(filter_for(&SidebarKey::Header), None);
        assert_eq!(filter_for(&SidebarKey::All), Some(Filter::default()));
        assert!(
            filter_for(&SidebarKey::Favorites)
                .expect("f")
                .favorites_only
        );
        assert_eq!(
            filter_for(&SidebarKey::Kind(ItemKind::Card))
                .expect("k")
                .kind,
            Some(ItemKind::Card)
        );
        assert_eq!(
            filter_for(&SidebarKey::NoFolder).expect("n").folder,
            Some(None)
        );
        assert_eq!(
            filter_for(&SidebarKey::Folder(Arc::from("f")))
                .expect("f")
                .folder,
            Some(Some(Arc::from("f")))
        );
        let collection = SidebarKey::Collection {
            organization: Arc::from("o"),
            id: Arc::from("c"),
        };
        let by_collection = filter_for(&collection).expect("c");
        assert_eq!(by_collection.organization, Some(Some(Arc::from("o"))));
        assert_eq!(by_collection.collection, Some(Arc::from("c")));
        assert_eq!(
            filter_for(&SidebarKey::Organization(Arc::from("o")))
                .expect("o")
                .collection,
            None
        );
        assert!(filter_for(&SidebarKey::Trash).expect("t").trash);
        assert_eq!(filter_for(&SidebarKey::Send), Some(Filter::default()));
    }
}
