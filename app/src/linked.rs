//! Linked custom fields: the item's own fields one can point at, with the IDs of upstream's
//! `LinkedIdType` in the order its clients list them.

use vk_vault::model::ItemData;

/// An upstream ID and the translation key of the field it names.
type Target = (u32, &'static str);

const LOGIN: [Target; 2] = [(100, "field-username"), (101, "field-password")];
const CARD: [Target; 6] = [
    (300, "field-cardholder-name"),
    (305, "field-number"),
    (304, "field-brand"),
    (301, "field-exp-month"),
    (302, "field-exp-year"),
    (303, "field-security-code"),
];
const IDENTITY: [Target; 19] = [
    (400, "field-title"),
    (416, "field-first-name"),
    (401, "field-middle-name"),
    (418, "field-full-name"),
    (417, "field-last-name"),
    (413, "field-username"),
    (409, "field-company"),
    (412, "field-ssn"),
    (414, "field-passport-number"),
    (415, "field-license-number"),
    (410, "field-email"),
    (411, "field-phone"),
    (402, "field-address-1"),
    (403, "field-address-2"),
    (404, "field-address-3"),
    (405, "field-city"),
    (406, "field-state"),
    (407, "field-postal-code"),
    (408, "field-country"),
];

/// Empty for the kinds upstream has no linked fields for.
const fn targets(data: &ItemData) -> &'static [Target] {
    match data {
        ItemData::Login { .. } => &LOGIN,
        ItemData::Card { .. } => &CARD,
        ItemData::Identity(_) => &IDENTITY,
        ItemData::SecureNote | ItemData::SshKey { .. } | ItemData::Record(_) => &[],
    }
}

/// The picker's options; [`index_of`] and [`id_at`] index into them.
#[must_use]
pub fn labels(data: &ItemData) -> Vec<String> {
    targets(data)
        .iter()
        .map(|(_, label)| vk_i18n::t(label))
        .collect()
}

/// -1 (nothing picked) for a link this kind of item does not know.
#[must_use]
pub fn index_of(data: &ItemData, linked_id: Option<u32>) -> i32 {
    targets(data)
        .iter()
        .position(|(id, _)| Some(*id) == linked_id)
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(-1)
}

#[must_use]
pub fn id_at(data: &ItemData, index: i32) -> Option<u32> {
    let index = usize::try_from(index).ok()?;
    targets(data).get(index).map(|(id, _)| *id)
}

/// The detail pane's text for a linked field.
#[must_use]
pub fn describe(data: &ItemData, linked_id: Option<u32>) -> String {
    targets(data)
        .iter()
        .find(|(id, _)| Some(*id) == linked_id)
        .map_or_else(
            || vk_i18n::t("detail-linked-unknown"),
            |(_, label)| vk_i18n::t1("detail-linked", "field", vk_i18n::t(label)),
        )
}

#[cfg(test)]
mod tests {
    use vk_vault::model::{
        CARD_LINKED_IDS, IDENTITY_LINKED_IDS, ItemKind, LOGIN_LINKED_IDS, RecordKind,
    };

    use super::*;

    fn data(kind: ItemKind) -> ItemData {
        crate::edit_form::new_draft(kind, None).expect("draft").data
    }

    #[test]
    fn each_kind_offers_exactly_the_ids_the_vault_accepts_for_it() {
        for (kind, ids) in [
            (ItemKind::Login, LOGIN_LINKED_IDS),
            (ItemKind::Card, CARD_LINKED_IDS),
            (ItemKind::Identity, IDENTITY_LINKED_IDS),
        ] {
            let data = data(kind);
            let count = i32::try_from(labels(&data).len()).expect("few");
            let mut offered: Vec<u32> = (0..count).filter_map(|at| id_at(&data, at)).collect();
            offered.sort_unstable();
            assert_eq!(offered, ids.collect::<Vec<_>>(), "{kind:?}");
        }
        for kind in [
            ItemKind::SecureNote,
            ItemKind::SshKey,
            ItemKind::Record(RecordKind::Passport),
        ] {
            assert!(labels(&data(kind)).is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn a_link_reads_as_the_name_of_its_field() {
        let login = data(ItemKind::Login);
        assert_eq!(labels(&login), ["Username", "Password"]);
        assert_eq!(index_of(&login, Some(101)), 1);
        assert_eq!(describe(&login, Some(101)), "Linked: Password");
        // 305 is a card's number: a login cannot hold it.
        for unknown in [None, Some(305), Some(999)] {
            assert_eq!(index_of(&login, unknown), -1);
            assert_eq!(describe(&login, unknown), "Linked to an unknown field");
        }
        assert_eq!(id_at(&login, -1), None);
        assert_eq!(id_at(&login, 2), None);
    }
}
