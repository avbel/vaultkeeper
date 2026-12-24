//! Select eligible targets for a save prompt; password comparison happens separately.

use vk_ipc::browser::protocol::SaveKind;
use vk_vault::model::ItemSummary;

pub enum SaveTarget<'a> {
    Ignore,
    Create,
    Compare(&'a ItemSummary),
    Choose(Vec<&'a ItemSummary>),
}

/// `matches` must be the current vault's non-deleted login matches for the page.
#[must_use]
pub fn select<'a>(username: &str, kind: &SaveKind, matches: &'a [ItemSummary]) -> SaveTarget<'a> {
    if username.is_empty() {
        if !matches!(kind, SaveKind::Change) {
            return SaveTarget::Ignore;
        }
        let editable: Vec<_> = matches.iter().filter(|item| item.editable).collect();
        return match editable.as_slice() {
            [] => SaveTarget::Ignore,
            [item] => SaveTarget::Compare(item),
            _ => SaveTarget::Choose(editable),
        };
    }
    let folded = username.to_lowercase();
    let same_user = |item: &&ItemSummary| item.subtitle.to_lowercase() == folded;
    let editable: Vec<_> = matches
        .iter()
        .filter(same_user)
        .filter(|item| item.editable)
        .collect();
    // Domain matching can return several logins of one account name (one per subdomain); the
    // order they come back in says nothing about which one the user just changed.
    match editable.as_slice() {
        [item] => SaveTarget::Compare(item),
        [] if matches.iter().any(|item| same_user(&item)) => SaveTarget::Ignore,
        [] => SaveTarget::Create,
        _ => SaveTarget::Choose(editable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vk_vault::model::{ItemId, ItemKind};

    fn item(id: &str, username: &str, editable: bool) -> ItemSummary {
        ItemSummary {
            keyless: false,
            id: ItemId(id.into()),
            kind: ItemKind::Login,
            name: id.into(),
            subtitle: username.into(),
            favorite: false,
            folder_id: None,
            organization_id: None,
            primary_uri: None,
            has_password: true,
            has_totp: false,
            reprompt: false,
            deleted: false,
            archived: false,
            editable,
            view_password: true,
        }
    }

    #[test]
    fn chooses_only_editable_targets_without_silently_duplicating_read_only_items() {
        let matches = [
            item("a", "User", false),
            item("b", "user", true),
            item("c", "other", true),
        ];
        assert!(
            matches!(select("USER", &SaveKind::Login, &matches), SaveTarget::Compare(item) if item.id.0.as_ref() == "b")
        );
        assert!(matches!(
            select("new", &SaveKind::Login, &matches),
            SaveTarget::Create
        ));
        assert!(matches!(
            select("", &SaveKind::Login, &matches),
            SaveTarget::Ignore
        ));
        assert!(
            matches!(select("", &SaveKind::Change, &matches), SaveTarget::Choose(items) if items.len() == 2)
        );
        assert!(matches!(
            select("User", &SaveKind::Login, &matches[..1]),
            SaveTarget::Ignore
        ));
        assert!(matches!(
            select("", &SaveKind::Change, &matches[..1]),
            SaveTarget::Ignore
        ));
        assert!(matches!(
            select("", &SaveKind::Change, &matches[1..2]),
            SaveTarget::Compare(_)
        ));
    }

    #[test]
    fn asks_when_several_editable_logins_share_the_username() {
        let matches = [
            item("app-a", "user", true),
            item("app-b", "User", true),
            item("ro", "user", false),
            item("other", "other", true),
        ];
        assert!(
            matches!(select("user", &SaveKind::Login, &matches), SaveTarget::Choose(items)
                if items.iter().map(|item| item.id.0.as_ref()).eq(["app-a", "app-b"]))
        );
        assert!(matches!(
            select("other", &SaveKind::Login, &matches),
            SaveTarget::Compare(item) if item.id.0.as_ref() == "other"
        ));
    }
}
