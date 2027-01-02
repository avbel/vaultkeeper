//! Edit form: one generic field list per item kind, mapped back onto the draft on save.

use std::sync::Arc;

use vk_vault::model::{
    CollectionView, IdentityData, ItemData, ItemDraft, ItemKind, ItemSummary, ItemUri, RecordData,
};
use zeroize::Zeroizing;

use crate::ui::EditField;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("Name is required")]
    NameRequired,
    #[error("Custom field name is required")]
    CustomNameRequired,
    #[error("This custom field name is reserved for the options below")]
    ReservedCustomName,
    #[error("Unsupported items cannot be edited")]
    Unsupported,
}

impl EditError {
    #[must_use]
    pub fn message(&self) -> vk_i18n::Message {
        vk_i18n::msg(match self {
            Self::NameRequired => "edit-err-name-required",
            Self::CustomNameRequired => "edit-err-custom-name-required",
            Self::ReservedCustomName => "edit-err-reserved-custom-name",
            Self::Unsupported => "edit-err-unsupported",
        })
    }
}

#[derive(Clone, Copy)]
struct Spec {
    secret: bool,
    multiline: bool,
    mono: bool,
    generate: bool,
}

const TEXT: Spec = Spec {
    secret: false,
    multiline: false,
    mono: false,
    generate: false,
};
const SECRET: Spec = Spec {
    secret: true,
    mono: true,
    ..TEXT
};
const MONO: Spec = Spec { mono: true, ..TEXT };
const MULTILINE: Spec = Spec {
    multiline: true,
    ..TEXT
};

fn field(key: &str, label: &str, value: &str, spec: Spec) -> EditField {
    EditField {
        key: key.into(),
        label: label.into(),
        value: value.into(),
        secret: spec.secret,
        multiline: spec.multiline,
        mono: spec.mono,
        generate: spec.generate,
        custom: false,
        custom_type: 0,
        custom_name: "".into(),
        withheld: false,
        linked_index: 0,
        uri: false,
        match_index: 0,
    }
}

/// `match_index` counts the picker's choices: "Default", then Bitwarden's rules from 0. A rule
/// this version does not know points past the choices, so it shows blank and is kept.
fn uri_row(index: usize, saved: &ItemUri) -> EditField {
    let number = i64::try_from(index + 1).unwrap_or(i64::MAX);
    let label = vk_i18n::t1("field-uri-numbered", "number", number);
    EditField {
        uri: true,
        match_index: saved.match_rule.map_or(0, |rule| i32::from(rule) + 1),
        ..field(&format!("uri:{index}"), &label, &saved.uri, TEXT)
    }
}

const RECORD_PREFIX: &str = "record:";

const IDENTITY_KEYS: [(&str, &str); 18] = [
    ("title", "field-title"),
    ("first_name", "field-first-name"),
    ("middle_name", "field-middle-name"),
    ("last_name", "field-last-name"),
    ("company", "field-company"),
    ("email", "field-email"),
    ("phone", "field-phone"),
    ("address1", "field-address-1"),
    ("address2", "field-address-2"),
    ("address3", "field-address-3"),
    ("city", "field-city"),
    ("state", "field-state"),
    ("postal_code", "field-postal-code"),
    ("country", "field-country"),
    ("username", "field-username"),
    ("ssn", "field-ssn"),
    ("passport_number", "field-passport-number"),
    ("license_number", "field-license-number"),
];

fn identity_value<'a>(identity: &'a IdentityData, key: &str) -> &'a str {
    match key {
        "title" => &identity.title,
        "first_name" => &identity.first_name,
        "middle_name" => &identity.middle_name,
        "last_name" => &identity.last_name,
        "company" => &identity.company,
        "email" => &identity.email,
        "phone" => &identity.phone,
        "address1" => &identity.address1,
        "address2" => &identity.address2,
        "address3" => &identity.address3,
        "city" => &identity.city,
        "state" => &identity.state,
        "postal_code" => &identity.postal_code,
        "country" => &identity.country,
        "username" => &identity.username,
        "ssn" => &identity.ssn,
        "passport_number" => &identity.passport_number,
        "license_number" => &identity.license_number,
        _ => "",
    }
}

fn set_identity(identity: &mut IdentityData, key: &str, value: &str) {
    let target = match key {
        "title" => &mut identity.title,
        "first_name" => &mut identity.first_name,
        "middle_name" => &mut identity.middle_name,
        "last_name" => &mut identity.last_name,
        "company" => &mut identity.company,
        "email" => &mut identity.email,
        "phone" => &mut identity.phone,
        "address1" => &mut identity.address1,
        "address2" => &mut identity.address2,
        "address3" => &mut identity.address3,
        "city" => &mut identity.city,
        "state" => &mut identity.state,
        "postal_code" => &mut identity.postal_code,
        "country" => &mut identity.country,
        "username" => &mut identity.username,
        "ssn" => {
            identity.ssn = Zeroizing::new(value.to_owned());
            return;
        }
        "passport_number" => {
            identity.passport_number = Zeroizing::new(value.to_owned());
            return;
        }
        "license_number" => {
            identity.license_number = Zeroizing::new(value.to_owned());
            return;
        }
        _ => return,
    };
    value.clone_into(target);
}

fn t_field(key: &str, label_key: &str, value: &str, spec: Spec) -> EditField {
    field(key, &vk_i18n::t(label_key), value, spec)
}

fn data_fields(data: &ItemData, out: &mut Vec<EditField>) {
    match data {
        ItemData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            out.push(t_field("username", "field-username", username, TEXT));
            let generate = Spec {
                generate: true,
                ..SECRET
            };
            out.push(t_field("password", "field-password", password, generate));
            out.push(t_field("totp", "field-totp-key", totp, SECRET));
            if uris.is_empty() {
                out.push(uri_field(0));
            }
            out.extend(
                uris.iter()
                    .enumerate()
                    .map(|(index, saved)| uri_row(index, saved)),
            );
        }
        ItemData::Card {
            cardholder_name,
            brand,
            number,
            exp_month,
            exp_year,
            code,
        } => {
            out.push(t_field(
                "cardholder",
                "field-cardholder-name",
                cardholder_name,
                TEXT,
            ));
            out.push(t_field("brand", "field-brand", brand, TEXT));
            out.push(t_field("number", "field-number", number, SECRET));
            out.push(t_field("exp_month", "field-exp-month", exp_month, TEXT));
            out.push(t_field("exp_year", "field-exp-year", exp_year, TEXT));
            out.push(t_field("code", "field-security-code", code, SECRET));
        }
        ItemData::Identity(identity) => {
            for (key, label_key) in IDENTITY_KEYS {
                let spec = if matches!(key, "ssn" | "passport_number" | "license_number") {
                    SECRET
                } else {
                    TEXT
                };
                out.push(t_field(key, label_key, identity_value(identity, key), spec));
            }
        }
        ItemData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            let private = Spec {
                multiline: true,
                ..SECRET
            };
            out.push(t_field(
                "private_key",
                "field-private-key",
                private_key,
                private,
            ));
            let wrapped = Spec {
                multiline: true,
                ..MONO
            };
            out.push(t_field(
                "public_key",
                "field-public-key",
                public_key,
                wrapped,
            ));
            out.push(t_field(
                "fingerprint",
                "field-fingerprint",
                fingerprint,
                MONO,
            ));
        }
        ItemData::Record(record) => {
            for (record_field, value) in record.entries() {
                let spec = if record_field.secret { SECRET } else { TEXT };
                let key = format!("{RECORD_PREFIX}{}", record_field.key);
                let label = crate::viewmodel::record_field_label(record_field);
                out.push(field(&key, &label, value, spec));
            }
        }
        ItemData::SecureNote => {}
    }
}

/// The rows' labels in the current language; what was typed stays. A web address added in the form
/// is not in `base`, so its number comes from the key.
pub fn relabel(fields: &slint::VecModel<EditField>, base: &ItemDraft) {
    use slint::Model as _;
    let fresh = edit_fields(base);
    for (index, mut row) in fields.iter().enumerate() {
        let label = match row.key.strip_prefix("uri:").map(str::parse::<i64>) {
            Some(Ok(uri)) => vk_i18n::t1("field-uri-numbered", "number", uri + 1).into(),
            _ => match fresh.iter().find(|field| field.key == row.key) {
                Some(field) if !row.custom => field.label.clone(),
                _ => continue,
            },
        };
        if row.label != label {
            row.label = label;
            fields.set_row_data(index, row);
        }
    }
}

#[must_use]
pub fn edit_fields(draft: &ItemDraft) -> Vec<EditField> {
    let mut out = vec![field("name", &vk_i18n::t("field-name"), &draft.name, TEXT)];
    data_fields(&draft.data, &mut out);
    for (index, custom) in draft.fields.iter().enumerate() {
        if draft.is_reserved_field(&custom.name) {
            continue;
        }
        let spec = Spec {
            multiline: true,
            ..if custom.hidden { SECRET } else { TEXT }
        };
        let mut row = field(
            &format!("custom:{index}"),
            &custom.name,
            &custom.value,
            spec,
        );
        row.mono = false;
        row.withheld = custom.withheld;
        row.custom = true;
        row.custom_type = i32::from(custom.field_type);
        row.custom_name = custom.name.as_str().into();
        row.linked_index = crate::linked::index_of(&draft.data, custom.linked_id);
        out.push(row);
    }
    out.push(field(
        "notes",
        &vk_i18n::t("field-notes"),
        &draft.notes,
        MULTILINE,
    ));
    out
}

/// The next empty URI field for "+ Add URI".
#[must_use]
pub fn uri_field(index: usize) -> EditField {
    uri_row(index, &ItemUri::default())
}

#[must_use]
pub fn custom_field(kind: i32) -> EditField {
    let mut row = field(
        "custom:new",
        &vk_i18n::t("field-custom-field"),
        if kind == 2 { "false" } else { "" },
        Spec {
            multiline: true,
            ..if kind == 1 { SECRET } else { TEXT }
        },
    );
    row.mono = false;
    row.custom = true;
    row.custom_type = kind;
    row
}

fn indexed(key: &str, prefix: &str) -> Option<usize> {
    key.strip_prefix(prefix)?.parse().ok()
}

fn apply_data(data: &mut ItemData, key: &str, value: &str) {
    match data {
        ItemData::Login {
            username,
            password,
            totp,
            uris,
        } => match key {
            "username" => value.clone_into(username),
            "password" => *password = Zeroizing::new(value.to_owned()),
            "totp" => *totp = Zeroizing::new(value.trim().to_owned()),
            _ => {
                if let Some(index) = indexed(key, "uri:") {
                    if uris.len() <= index {
                        uris.resize(index + 1, ItemUri::default());
                    }
                    value.trim().clone_into(&mut uris[index].uri);
                }
            }
        },
        ItemData::Card {
            cardholder_name,
            brand,
            number,
            exp_month,
            exp_year,
            code,
        } => match key {
            "cardholder" => value.clone_into(cardholder_name),
            "brand" => value.clone_into(brand),
            "number" => *number = Zeroizing::new(value.to_owned()),
            "exp_month" => value.trim().clone_into(exp_month),
            "exp_year" => value.trim().clone_into(exp_year),
            "code" => *code = Zeroizing::new(value.to_owned()),
            _ => {}
        },
        ItemData::Identity(identity) => set_identity(identity, key, value),
        ItemData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => match key {
            "private_key" => *private_key = Zeroizing::new(value.to_owned()),
            "public_key" => value.trim().clone_into(public_key),
            "fingerprint" => value.trim().clone_into(fingerprint),
            _ => {}
        },
        ItemData::Record(record) => {
            let index = key
                .strip_prefix(RECORD_PREFIX)
                .and_then(|name| record.kind().index_of(name));
            if let Some(index) = index {
                record.set(index, value);
            }
        }
        ItemData::SecureNote => {}
    }
}

/// Applies the form's `(key, value)` pairs to `draft`. A cleared URI row stays as a blank entry
/// so every URI keeps its position, and with it its stored extras; the vault drops blanks.
pub fn apply<'a>(
    mut draft: ItemDraft,
    values: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<ItemDraft, EditError> {
    for (key, value) in values {
        match key {
            "name" => value.trim().clone_into(&mut draft.name),
            "notes" => draft.notes = Zeroizing::new(value.to_owned()),
            _ => {
                if let Some(index) = indexed(key, "custom:")
                    && let Some(custom) = draft.fields.get_mut(index)
                {
                    custom.value = Zeroizing::new(value.to_owned());
                } else {
                    apply_data(&mut draft.data, key, value);
                }
            }
        }
    }
    if draft.name.is_empty() {
        return Err(EditError::NameRequired);
    }
    Ok(draft)
}

/// The match rules picked in `rows` on a draft the same rows were [`apply`]-ed to.
#[must_use]
pub fn with_match_rules(mut draft: ItemDraft, rows: &[EditField]) -> ItemDraft {
    if let ItemData::Login { uris, .. } = &mut draft.data {
        for row in rows.iter().filter(|row| row.uri) {
            if let Some(saved) = indexed(&row.key, "uri:").and_then(|index| uris.get_mut(index)) {
                saved.match_rule = u8::try_from(row.match_index - 1).ok();
            }
        }
    }
    draft
}

/// Whether a copy of the item can be made: never of one whose password the member may not see,
/// and an organization item needs a collection that takes new items.
#[must_use]
pub fn can_clone(summary: &ItemSummary, draft: &ItemDraft, collections: &[CollectionView]) -> bool {
    summary.editable
        && !summary.deleted
        && summary.view_password
        && (draft.organization_id.is_none() || !writable(draft, collections).is_empty())
}

fn writable(draft: &ItemDraft, collections: &[CollectionView]) -> Vec<Arc<str>> {
    draft
        .collection_ids
        .iter()
        .filter(|id| {
            collections
                .iter()
                .any(|collection| collection.id == **id && !collection.read_only)
        })
        .cloned()
        .collect()
}

/// The draft a clone's form starts from. It keeps `revision_date`: the vault checks that the
/// original is still the version this was read from.
#[must_use]
pub fn clone_draft(draft: &ItemDraft, collections: &[CollectionView]) -> ItemDraft {
    ItemDraft {
        name: vk_i18n::t1("edit-clone-name", "name", draft.name.as_str()),
        collection_ids: writable(draft, collections),
        passkey: None,
        ..draft.clone()
    }
}

/// An empty draft for "+ New".
pub fn new_draft(kind: ItemKind, folder_id: Option<Arc<str>>) -> Result<ItemDraft, EditError> {
    let data = match kind {
        ItemKind::Login => ItemData::Login {
            username: String::new(),
            password: Zeroizing::new(String::new()),
            totp: Zeroizing::new(String::new()),
            uris: Vec::new(),
        },
        ItemKind::SecureNote => ItemData::SecureNote,
        ItemKind::Card => ItemData::Card {
            cardholder_name: String::new(),
            brand: String::new(),
            number: Zeroizing::new(String::new()),
            exp_month: String::new(),
            exp_year: String::new(),
            code: Zeroizing::new(String::new()),
        },
        ItemKind::Identity => ItemData::Identity(Box::default()),
        ItemKind::SshKey => ItemData::SshKey {
            private_key: Zeroizing::new(String::new()),
            public_key: String::new(),
            fingerprint: String::new(),
        },
        ItemKind::Record(kind) => ItemData::Record(RecordData::new(kind)),
        ItemKind::Unsupported(_) => return Err(EditError::Unsupported),
    };
    Ok(ItemDraft {
        name: String::new(),
        notes: Zeroizing::new(String::new()),
        folder_id,
        organization_id: None,
        collection_ids: Vec::new(),
        favorite: false,
        reprompt: false,
        fields: Vec::new(),
        data,
        revision_date: None,
        passkey: None,
    })
}

#[cfg(test)]
mod tests {
    use vk_vault::model::{CustomField, ItemId, RecordKind};

    use super::*;

    fn login() -> ItemDraft {
        let mut draft = new_draft(ItemKind::Login, None).expect("draft");
        draft.name = "GitHub".to_owned();
        draft.data = ItemData::Login {
            username: "octocat".to_owned(),
            password: Zeroizing::new("hunter2".to_owned()),
            totp: Zeroizing::new(String::new()),
            uris: vec!["https://github.com".into()],
        };
        draft.fields = vec![CustomField {
            name: "PIN".to_owned(),
            value: Zeroizing::new("1234".to_owned()),
            hidden: true,
            field_type: 1,
            source_index: None,
            withheld: false,
            linked_id: None,
        }];
        draft
    }

    fn addresses(uris: &[ItemUri]) -> Vec<&str> {
        uris.iter().map(|saved| saved.uri.as_str()).collect()
    }

    fn values(fields: &[EditField]) -> Vec<(String, String)> {
        fields
            .iter()
            .map(|field| (field.key.to_string(), field.value.to_string()))
            .collect()
    }

    fn apply_owned(draft: ItemDraft, pairs: &[(String, String)]) -> Result<ItemDraft, EditError> {
        apply(
            draft,
            pairs
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
    }

    #[test]
    fn login_form_lists_fields_in_order() {
        let fields = edit_fields(&login());
        let keys: Vec<String> = fields.iter().map(|field| field.key.to_string()).collect();
        assert_eq!(
            keys,
            [
                "name", "username", "password", "totp", "uri:0", "custom:0", "notes"
            ]
        );
        let password = &fields[2];
        assert!(password.secret && password.generate && password.mono);
        assert_eq!(password.value, "hunter2");
        assert!(fields[6].multiline);
    }

    #[test]
    fn unchanged_form_round_trips() {
        let draft = login();
        let pairs = values(&edit_fields(&draft));
        let applied = apply_owned(draft.clone(), &pairs).expect("apply");
        assert!(applied == draft);
    }

    #[test]
    fn edits_are_applied_and_cleared_uris_keep_their_position() {
        let mut pairs = values(&edit_fields(&login()));
        for (key, value) in &mut pairs {
            match key.as_str() {
                "name" => *value = "  GitHub (work) ".to_owned(),
                "password" => *value = "correct horse".to_owned(),
                "custom:0" => *value = "9999".to_owned(),
                _ => {}
            }
        }
        pairs.push(("uri:1".to_owned(), String::new()));
        pairs.push(("uri:2".to_owned(), "https://gist.github.com".to_owned()));
        let applied = apply_owned(login(), &pairs).expect("apply");
        assert_eq!(applied.name, "GitHub (work)");
        assert_eq!(applied.fields[0].value.as_str(), "9999");
        let ItemData::Login { password, uris, .. } = &applied.data else {
            panic!("login expected");
        };
        assert_eq!(password.as_str(), "correct horse");
        assert_eq!(
            addresses(uris),
            ["https://github.com", "", "https://gist.github.com"]
        );

        let cleared = vec![("uri:0".to_owned(), "  ".to_owned())];
        let applied = apply_owned(applied, &cleared).expect("apply");
        let ItemData::Login { uris, .. } = &applied.data else {
            panic!("login expected");
        };
        assert_eq!(addresses(uris), ["", "", "https://gist.github.com"]);
    }

    #[test]
    fn match_rules_follow_their_rows_and_an_unknown_one_is_kept() {
        let mut draft = login();
        draft.data = ItemData::Login {
            username: String::new(),
            password: Zeroizing::default(),
            totp: Zeroizing::default(),
            uris: [Some(0), None, Some(9)]
                .map(|match_rule| ItemUri {
                    uri: "https://a.example".to_owned(),
                    match_rule,
                })
                .to_vec(),
        };
        let mut rows = edit_fields(&draft);
        assert!(with_match_rules(draft.clone(), &rows) == draft);

        let second = rows
            .iter_mut()
            .find(|row| row.key == "uri:1")
            .expect("second address");
        second.match_index = 6;
        let ItemData::Login { uris, .. } = with_match_rules(draft, &rows).data else {
            panic!("login expected");
        };
        let rules: Vec<_> = uris.iter().map(|saved| saved.match_rule).collect();
        assert_eq!(rules, [Some(0), Some(5), Some(9)]);
    }

    fn summary() -> ItemSummary {
        ItemSummary {
            id: ItemId("i1".into()),
            kind: ItemKind::Login,
            name: "GitHub".into(),
            subtitle: "".into(),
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
            keyless: false,
        }
    }

    #[test]
    fn a_clone_goes_only_into_collections_that_take_new_items() {
        let collection = |id: &str, read_only| CollectionView {
            id: id.into(),
            organization_id: "org".into(),
            name: id.into(),
            read_only,
        };
        let collections = [collection("rw", false), collection("ro", true)];
        let shared = |ids: &[&str]| ItemDraft {
            organization_id: Some("org".into()),
            collection_ids: ids.iter().map(|id| Arc::from(*id)).collect(),
            ..login()
        };
        let both = shared(&["ro", "rw"]);
        assert!(can_clone(&summary(), &both, &collections));
        let copy = clone_draft(&both, &collections);
        assert_eq!(copy.collection_ids, [Arc::from("rw")]);
        assert_eq!(copy.name, "GitHub - Clone");

        let read_only = shared(&["ro"]);
        assert!(!can_clone(&summary(), &read_only, &collections));
        let hidden = ItemSummary {
            view_password: false,
            ..summary()
        };
        assert!(!can_clone(&hidden, &both, &collections));
        let personal = login();
        assert!(can_clone(&summary(), &personal, &[]));
    }

    #[test]
    fn a_record_form_masks_the_fields_the_official_clients_mask() {
        let draft = new_draft(ItemKind::Record(RecordKind::BankAccount), None).expect("draft");
        let masked: Vec<String> = edit_fields(&draft)
            .iter()
            .filter(|field| field.secret)
            .map(|field| field.label.to_string())
            .collect();
        assert_eq!(masked, ["Account number", "PIN", "SWIFT code", "IBAN"]);
    }

    #[test]
    fn name_is_required() {
        let pairs = vec![("name".to_owned(), "   ".to_owned())];
        assert_eq!(
            apply_owned(login(), &pairs).err(),
            Some(EditError::NameRequired)
        );
    }

    #[test]
    fn every_kind_has_a_form_that_round_trips() {
        for kind in crate::viewmodel::NEW_KINDS {
            let mut draft = new_draft(kind, Some(std::sync::Arc::from("f"))).expect("draft");
            draft.name = "x".to_owned();
            let mut pairs = values(&edit_fields(&draft));
            for (key, value) in &mut pairs {
                if key != "name" && !key.starts_with("uri:") {
                    *value = format!("v-{key}");
                }
            }
            let applied = apply_owned(draft, &pairs).expect("apply");
            let reread = values(&edit_fields(&applied));
            let expected: Vec<(String, String)> = pairs
                .into_iter()
                .filter(|(key, _)| !key.starts_with("uri:"))
                .collect();
            let reread: Vec<(String, String)> = reread
                .into_iter()
                .filter(|(key, _)| !key.starts_with("uri:"))
                .collect();
            assert_eq!(reread, expected, "{kind:?}");
            assert_eq!(applied.folder_id.as_deref(), Some("f"));
        }
        assert_eq!(
            new_draft(ItemKind::Unsupported(9), None).err(),
            Some(EditError::Unsupported)
        );
    }

    #[test]
    fn uri_field_is_numbered_from_one() {
        let uri = uri_field(2);
        assert_eq!((uri.key.as_str(), uri.label.as_str()), ("uri:2", "URI 3"));
    }

    #[test]
    fn the_ssh_private_key_field_is_a_masked_multiline_secret() {
        let draft = new_draft(ItemKind::SshKey, None).expect("draft");
        let fields = edit_fields(&draft);
        let private = fields
            .iter()
            .find(|field| field.key == "private_key")
            .expect("private key field");
        assert!(private.secret && private.multiline && private.mono);
    }

    #[test]
    fn ssh_approval_markers_are_options_not_custom_fields() {
        let mut draft = new_draft(ItemKind::SshKey, None).expect("draft");
        draft.set_skip_ssh_approval(true, false);
        assert!(edit_fields(&draft).iter().all(|field| !field.custom));
        let labels: Vec<String> = crate::detail::fields(&draft)
            .into_iter()
            .map(|spec| spec.label)
            .collect();
        assert!(labels.contains(&"SSH approval".to_owned()));
        assert!(
            !labels.iter().any(|label| label.starts_with("vaultkeeper.")),
            "the stored marker is not shown: {labels:?}"
        );
    }
}
