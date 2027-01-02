//! Manager sidebar: entries, per-entry counts and the `Filter` each entry selects.

use std::{collections::HashMap, sync::Arc};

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
    /// Replaces the item list and detail with the emergency access panes.
    Emergency,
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
const ICON_EMERGENCY: i32 = ICON_WEAK;
const ICON_BANK_ACCOUNT: i32 = 15;
const ICON_DRIVERS_LICENSE: i32 = 16;
const ICON_PASSPORT: i32 = 17;
const ICON_ARCHIVE: i32 = 18;
const ICON_BREACHED: i32 = 19;

const REPORT_KINDS: [(ReportKind, i32); 4] = [
    (ReportKind::Exposed, ICON_EXPOSED),
    (ReportKind::Breached, ICON_BREACHED),
    (ReportKind::Reused, ICON_REUSED),
    (ReportKind::Weak, ICON_WEAK),
];

/// What the Reports group shows: the Exposed and Breached entries only once the user opted in to
/// their check, and counts once a report has run.
#[derive(Clone, Copy)]
pub struct ReportsPane<'a> {
    pub exposed_enabled: bool,
    pub site_breaches_enabled: bool,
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

fn kind_plural(kind: ItemKind) -> String {
    vk_i18n::t(match kind {
        ItemKind::Login => "sidebar-kind-logins",
        ItemKind::Card => "sidebar-kind-cards",
        ItemKind::Identity => "sidebar-kind-identities",
        ItemKind::SecureNote => "sidebar-kind-notes",
        ItemKind::SshKey => "sidebar-kind-ssh-keys",
        ItemKind::Record(RecordKind::BankAccount) => "sidebar-kind-bank-accounts",
        ItemKind::Record(RecordKind::DriversLicense) => "sidebar-kind-drivers-licenses",
        ItemKind::Record(RecordKind::Passport) => "sidebar-kind-passports",
        ItemKind::Unsupported(_) => "sidebar-kind-other",
    })
}

#[derive(Default)]
pub struct SidebarData {
    pub keys: Vec<SidebarKey>,
    pub entries: Vec<SidebarEntry>,
}

impl SidebarData {
    fn push(&mut self, key: SidebarKey, kind: i32, label: &str, count: Option<usize>, icon: i32) {
        self.push_entry(key, kind, label, label, 0, count, icon);
    }

    #[allow(clippy::too_many_arguments, reason = "one field each of SidebarEntry")]
    fn push_entry(
        &mut self,
        key: SidebarKey,
        kind: i32,
        label: &str,
        path: &str,
        depth: usize,
        count: Option<usize>,
        icon: i32,
    ) {
        self.keys.push(key);
        self.entries.push(SidebarEntry {
            kind,
            label: label.into(),
            path: path.into(),
            depth: i32::try_from(depth).unwrap_or(i32::MAX),
            count: count.map_or_default(|count| count.to_string()).into(),
            icon,
            busy: false,
            can_add_folder: false,
        });
    }

    fn header(&mut self, label: &str) {
        self.push(SidebarKey::Header, 0, label, None, 0);
    }

    fn folders_header(&mut self, label: &str) {
        self.header(label);
        if let Some(last) = self.entries.last_mut() {
            last.can_add_folder = true;
        }
    }

    #[must_use]
    pub fn index_of(&self, key: &SidebarKey) -> Option<usize> {
        self.keys.iter().position(|candidate| candidate == key)
    }
}

/// A folder placed in the folder tree, which Bitwarden derives from `/` in folder names.
pub struct NestedFolder<'a> {
    pub folder: &'a FolderView,
    pub depth: usize,
    /// The name below the parent folder; the whole name for a top-level folder.
    pub label: &'a str,
}

/// Bitwarden's nesting: outer slashes don't count, and a folder sits under the folder whose name
/// (matched case-sensitively, the first of duplicates) is the longest leading part of its path.
/// "A/B/C" without an "A/B" folder sits under "A" as "B/C"; without "A" too it is top-level.
/// Depth-first, siblings sorted by label.
#[must_use]
pub fn nest_folders(folders: &[FolderView]) -> Vec<NestedFolder<'_>> {
    let paths: Vec<&str> = folders
        .iter()
        .map(|folder| folder.name.trim_matches('/'))
        .collect();
    let mut first_with_path: HashMap<&str, usize> = HashMap::new();
    for (index, path) in paths.iter().copied().enumerate() {
        first_with_path.entry(path).or_insert(index);
    }
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); folders.len()];
    let mut roots = Vec::new();
    let mut labels = Vec::with_capacity(folders.len());
    for (index, path) in paths.iter().copied().enumerate() {
        let parent = path.rmatch_indices('/').find_map(|(slash, _)| {
            let parent = *first_with_path.get(&path[..slash])?;
            Some((parent, &path[slash + 1..]))
        });
        let label = if let Some((parent, label)) = parent {
            children[parent].push(index);
            label
        } else {
            roots.push(index);
            path
        };
        labels.push(if label.is_empty() {
            folders[index].name.as_ref()
        } else {
            label
        });
    }
    let sort = |indices: &mut Vec<usize>| {
        indices.sort_by_cached_key(|&index| (labels[index].to_lowercase(), index));
    };
    sort(&mut roots);
    children.iter_mut().for_each(sort);

    let mut nested = Vec::with_capacity(folders.len());
    let mut stack: Vec<(usize, usize)> = roots.iter().rev().map(|&index| (index, 0)).collect();
    while let Some((index, depth)) = stack.pop() {
        nested.push(NestedFolder {
            folder: &folders[index],
            depth,
            label: labels[index],
        });
        stack.extend(
            children[index]
                .iter()
                .rev()
                .map(|&child| (child, depth + 1)),
        );
    }
    nested
}

fn sorted_by_name<T>(items: &[T], name: impl Fn(&T) -> &str) -> Vec<&T> {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_by_cached_key(|item| name(item).to_lowercase());
    sorted
}

fn push_organizations(
    data: &mut SidebarData,
    organizations: &[OrganizationView],
    collections: &[CollectionView],
    counts: &ItemCounts,
) {
    if !organizations.is_empty() {
        data.header(&vk_i18n::t("sidebar-collections-header"));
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
}

/// Only the kinds the vault has items of; without any, the group is left out altogether.
fn push_kinds(data: &mut SidebarData, counts: &ItemCounts) {
    // The kinds without a ⌘ shortcut follow the ones that have one.
    let present: Vec<(ItemKind, usize)> = SHORTCUT_KINDS
        .into_iter()
        .chain(RecordKind::ALL.map(ItemKind::Record))
        .filter_map(|kind| {
            let count = counts.kinds.get(&kind).copied().unwrap_or(0);
            (count > 0).then_some((kind, count))
        })
        .collect();
    if present.is_empty() {
        return;
    }
    data.header(&vk_i18n::t("sidebar-types-header"));
    for (kind, count) in present {
        data.push(
            SidebarKey::Kind(kind),
            1,
            &kind_plural(kind),
            Some(count),
            kind_icon(kind),
        );
    }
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
    data.push(
        SidebarKey::All,
        1,
        &vk_i18n::t("sidebar-all-items"),
        Some(counts.all),
        ICON_ALL,
    );
    data.push(
        SidebarKey::Favorites,
        1,
        &vk_i18n::t("sidebar-favorites"),
        Some(counts.favorites),
        ICON_FAVORITES,
    );
    push_kinds(&mut data, counts);
    data.folders_header(&vk_i18n::t("sidebar-folders-header"));
    data.push(
        SidebarKey::NoFolder,
        1,
        &vk_i18n::t("sidebar-no-folder"),
        Some(counts.no_folder),
        ICON_FOLDER,
    );
    for NestedFolder {
        folder,
        depth,
        label,
    } in nest_folders(folders)
    {
        let count = counts.folders.get(&folder.id).copied().unwrap_or(0);
        data.push_entry(
            SidebarKey::Folder(Arc::clone(&folder.id)),
            2,
            label,
            &folder.name,
            depth,
            Some(count),
            ICON_FOLDER,
        );
    }
    push_organizations(&mut data, organizations, collections, counts);
    data.header(&vk_i18n::t("sidebar-reports-header"));
    for (kind, icon) in REPORT_KINDS {
        let enabled = match kind {
            ReportKind::Exposed => reports.exposed_enabled,
            ReportKind::Breached => reports.site_breaches_enabled,
            ReportKind::Reused | ReportKind::Weak => true,
        };
        if !enabled {
            continue;
        }
        let count = reports
            .view
            .filter(|view| view.covers(kind) && view.checked(kind))
            .map(|view| view.count(kind));
        data.push(SidebarKey::Report(kind), 1, &kind.label(), count, icon);
    }
    data.header("");
    data.push(
        SidebarKey::Send,
        1,
        &vk_i18n::t("sidebar-send"),
        Some(counts.sends),
        ICON_SEND,
    );
    data.push(
        SidebarKey::Emergency,
        1,
        &vk_i18n::t("sidebar-emergency-access"),
        None,
        ICON_EMERGENCY,
    );
    data.push(
        SidebarKey::Archive,
        1,
        &vk_i18n::t("sidebar-archive"),
        Some(counts.archive),
        ICON_ARCHIVE,
    );
    data.push(
        SidebarKey::Trash,
        1,
        &vk_i18n::t("sidebar-trash"),
        Some(counts.trash),
        ICON_TRASH,
    );
    data
}

#[must_use]
pub fn filter_for(key: &SidebarKey) -> Option<Filter> {
    let filter = match key {
        SidebarKey::Header => return None,
        // The item filter is unused while Sends or emergency grants are shown.
        SidebarKey::All | SidebarKey::Send | SidebarKey::Emergency | SidebarKey::Report(_) => {
            Filter::default()
        }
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
    use vk_vault::model::{
        ItemId, ItemSummary, PasswordReport, PasswordReportItem, ReportChecks, SiteBreachHit,
    };

    use super::*;

    fn item(
        kind: ItemKind,
        folder: Option<&str>,
        org: Option<&str>,
        favorite: bool,
    ) -> ItemSummary {
        ItemSummary {
            keyless: false,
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
        site_breaches_enabled: false,
        view: None,
    };
    const BOTH: ReportChecks = ReportChecks {
        exposed: true,
        site_breaches: true,
    };

    fn folder(id: &str, name: &str) -> FolderView {
        FolderView {
            id: Arc::from(id),
            name: Arc::from(name),
        }
    }

    #[test]
    fn build_orders_sections_and_sorts_folders() {
        let items = [
            item(ItemKind::Login, Some("b"), Some("o"), false),
            item(ItemKind::Card, None, None, false),
            item(ItemKind::Identity, None, None, false),
            item(ItemKind::SecureNote, None, None, false),
            item(ItemKind::SshKey, None, None, false),
            item(ItemKind::Record(RecordKind::BankAccount), None, None, false),
            item(
                ItemKind::Record(RecordKind::DriversLicense),
                None,
                None,
                false,
            ),
            item(ItemKind::Record(RecordKind::Passport), None, None, false),
        ];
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
            NO_REPORTS,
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
                "Emergency access",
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
    fn types_without_live_items_are_left_out_with_their_empty_header() {
        let kinds = |items: &[ItemSummary]| -> Vec<(String, String)> {
            build(&[], &[], &[], &ItemCounts::tally(items, 0), NO_REPORTS)
                .entries
                .iter()
                .skip_while(|entry| entry.label != "Types")
                .take_while(|entry| entry.label != "Folders")
                .map(|entry| (entry.label.to_string(), entry.count.to_string()))
                .collect()
        };
        let row = |label: &str, count: &str| (label.to_owned(), count.to_owned());
        let trashed = ItemSummary {
            deleted: true,
            ..item(ItemKind::Identity, None, None, false)
        };
        let archived = ItemSummary {
            archived: true,
            ..item(ItemKind::SshKey, None, None, false)
        };
        let passport = item(ItemKind::Record(RecordKind::Passport), None, None, false);
        let card = item(ItemKind::Card, None, None, false);
        assert_eq!(
            kinds(&[
                passport,
                card.clone(),
                card,
                trashed.clone(),
                archived.clone()
            ]),
            [row("Types", ""), row("Cards", "2"), row("Passports", "1")]
        );
        assert_eq!(kinds(&[trashed, archived]), []);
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

        assert!(
            off.index_of(&SidebarKey::Report(ReportKind::Breached))
                .is_none()
        );

        let view = ReportView::new(
            &PasswordReport {
                items: vec![PasswordReportItem {
                    id: ItemId(Arc::from("a")),
                    weak: Some(1),
                    reused_group: None,
                    exposed: Some(9),
                    site_breach: Some(SiteBreachHit {
                        title: Arc::from("Adobe"),
                        breach_date: Arc::from("2013-10-04"),
                        password_date: None,
                    }),
                }],
                exposed_checked: true,
                site_breaches_checked: true,
                site_breaches_as_of: None,
            },
            BOTH,
        );
        let on = build(
            &[],
            &[],
            &[],
            &ItemCounts::default(),
            ReportsPane {
                exposed_enabled: true,
                site_breaches_enabled: true,
                view: Some(&view),
            },
        );
        let count = |kind| {
            let index = on.index_of(&SidebarKey::Report(kind)).expect("entry");
            on.entries[index].count.to_string()
        };
        assert_eq!(count(ReportKind::Exposed), "1");
        assert_eq!(count(ReportKind::Breached), "1");
        let breached = on
            .index_of(&SidebarKey::Report(ReportKind::Breached))
            .expect("breached");
        assert_eq!(on.entries[breached].icon, ICON_BREACHED);
        assert_eq!(count(ReportKind::Weak), "1");
        assert_eq!(count(ReportKind::Reused), "0");
        assert_eq!(
            filter_for(&SidebarKey::Report(ReportKind::Weak)),
            Some(Filter::default())
        );
    }

    #[test]
    fn an_unchecked_breach_report_shows_no_exposed_count() {
        let view = ReportView::new(
            &PasswordReport {
                items: vec![PasswordReportItem {
                    id: ItemId(Arc::from("a")),
                    weak: Some(0),
                    reused_group: None,
                    exposed: Some(3),
                    site_breach: None,
                }],
                exposed_checked: false,
                site_breaches_checked: false,
                site_breaches_as_of: None,
            },
            BOTH,
        );
        let data = build(
            &[],
            &[],
            &[],
            &ItemCounts::default(),
            ReportsPane {
                exposed_enabled: true,
                site_breaches_enabled: true,
                view: Some(&view),
            },
        );
        let count = |kind| {
            let index = data.index_of(&SidebarKey::Report(kind)).expect("entry");
            data.entries[index].count.to_string()
        };
        assert_eq!(count(ReportKind::Exposed), "");
        assert_eq!(count(ReportKind::Breached), "");
        assert_eq!(count(ReportKind::Weak), "1");
    }

    fn nested(folders: &[FolderView]) -> Vec<(String, usize, String)> {
        nest_folders(folders)
            .iter()
            .map(|nested| {
                (
                    nested.folder.id.to_string(),
                    nested.depth,
                    nested.label.to_owned(),
                )
            })
            .collect()
    }

    fn row(id: &str, depth: usize, label: &str) -> (String, usize, String) {
        (id.to_owned(), depth, label.to_owned())
    }

    #[test]
    fn folders_nest_by_slash_in_tree_order() {
        let folders = [
            folder("ab", "A B"),
            folder("abc", "A/B/C"),
            folder("ax", "A/x"),
            folder("a", "A"),
            folder("ab2", "A/B"),
            folder("z", "Z"),
        ];
        assert_eq!(
            nested(&folders),
            [
                row("a", 0, "A"),
                row("ab2", 1, "B"),
                row("abc", 2, "C"),
                row("ax", 1, "x"),
                row("ab", 0, "A B"),
                row("z", 0, "Z"),
            ]
        );
    }

    #[test]
    fn a_folder_without_its_parent_nests_under_the_nearest_ancestor_or_stays_top_level() {
        let folders = [
            folder("w", "Work"),
            folder("deep", "Work/Clients/Acme"),
            folder("orphan", "Home/Garden"),
        ];
        assert_eq!(
            nested(&folders),
            [
                row("orphan", 0, "Home/Garden"),
                row("w", 0, "Work"),
                row("deep", 1, "Clients/Acme"),
            ]
        );
    }

    #[test]
    fn nesting_ignores_outer_slashes_and_matches_names_case_sensitively() {
        let folders = [
            folder("a", "A/"),
            folder("child", "/A/b/"),
            folder("lower", "a/c"),
            folder("slashes", "//"),
            folder("a2", "A"),
        ];
        assert_eq!(
            nested(&folders),
            [
                row("slashes", 0, "//"),
                row("a", 0, "A"),
                row("child", 1, "b"),
                row("a2", 0, "A"),
                row("lower", 0, "a/c"),
            ],
            "children go to the first of duplicate parents; \"a/c\" has no parent \"a\""
        );
    }

    #[test]
    fn nested_folders_show_their_leaf_indented_with_the_full_path() {
        let data = build(
            &[folder("w", "Work"), folder("i", "Work/Infra")],
            &[],
            &[],
            &ItemCounts::default(),
            NO_REPORTS,
        );
        let infra = data
            .index_of(&SidebarKey::Folder(Arc::from("i")))
            .expect("infra");
        let entry = &data.entries[infra];
        assert_eq!(
            (entry.label.as_str(), entry.path.as_str(), entry.depth),
            ("Infra", "Work/Infra", 1)
        );
        assert_eq!(data.entries[infra - 1].label, "Work");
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
        assert_eq!(filter_for(&SidebarKey::Emergency), Some(Filter::default()));
    }
}
