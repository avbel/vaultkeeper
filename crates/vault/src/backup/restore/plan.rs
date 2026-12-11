//! What a restore does with each item of the file: which already exist in the vault, which folders
//! they go to, and which zip entries belong to which item. Pure functions over decrypted data.

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use vk_api::models::cipher_type;

use super::{
    document::{DocFolder, DocItem, filled},
    request::{CARD_KEYS, IDENTITY_KEYS, map_value, stored_name, stored_uris},
    source::ZipKind,
};
use crate::{backup::archive, model::RESERVED_FIELDS};

pub(crate) type Fingerprint = [u8; 32];

/// An item already in the vault, decrypted.
pub(crate) struct Existing {
    pub id: String,
    pub in_trash: bool,
    pub editable: bool,
    /// `None` for an item that doesn't decrypt or has a type the export leaves out.
    pub fingerprint: Option<Fingerprint>,
    pub attachment_names: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Create,
    /// The item itself is still in the vault (index into the existing items): left alone.
    SameId(usize),
    /// An item with the same content, typically created by an earlier restore of this file;
    /// it is given the file's attachments it lacks.
    SameContent(usize),
}

/// Matches each item of the file to an existing one: first by id, then by content. Content is
/// compared as a multiset, so two identical items in the file against one in the vault still
/// restore one; a second restore of the same file finds every item.
pub(crate) fn match_existing(items: &[DocItem], existing: &[Existing]) -> Vec<Target> {
    let by_id: HashMap<&str, usize> = existing
        .iter()
        .enumerate()
        .map(|(index, item)| (item.id.as_str(), index))
        .collect();
    let mut claimed = vec![false; existing.len()];
    let mut targets: Vec<Option<Target>> = items
        .iter()
        .map(|item| {
            let found = item.id.as_deref().and_then(|id| by_id.get(id).copied())?;
            claimed[found] = true;
            Some(Target::SameId(found))
        })
        .collect();
    let mut pool: HashMap<Fingerprint, Vec<usize>> = HashMap::new();
    for (index, item) in existing.iter().enumerate().rev() {
        if let (false, Some(fingerprint)) = (claimed[index], item.fingerprint) {
            pool.entry(fingerprint).or_default().push(index);
        }
    }
    for (target, item) in targets.iter_mut().zip(items) {
        if target.is_none() {
            let found = pool.get_mut(&fingerprint(item)).and_then(Vec::pop);
            *target = Some(found.map_or(Target::Create, Target::SameContent));
        }
    }
    targets
        .into_iter()
        .map(|t| t.unwrap_or(Target::Create))
        .collect()
}

/// The item's content as a restore stores it (see [`super::request`]): type, name, notes, the
/// type's values and the custom fields in order. Ids, dates, folder, favorite, password history
/// and Vaultkeeper's own marker fields are left out, and an empty value counts as none. A file
/// item and the vault item restored from it hash the same, so a rerun finds it.
pub(crate) fn fingerprint(item: &DocItem) -> Fingerprint {
    let mut hash = Hasher(Sha256::new());
    hash.byte(item.kind);
    hash.text(Some(stored_name(item)));
    hash.text(filled(item.notes.as_ref()));
    match item.kind {
        cipher_type::LOGIN => hash_login(&mut hash, item),
        cipher_type::SECURE_NOTE => {
            hash.byte(item.secure_note.as_ref().map_or(0, |note| note.kind));
        }
        cipher_type::CARD => {
            for name in CARD_KEYS {
                hash.text(map_value(item.card.as_ref(), name));
            }
        }
        cipher_type::IDENTITY => {
            for name in IDENTITY_KEYS {
                hash.text(map_value(item.identity.as_ref(), name));
            }
        }
        cipher_type::SSH_KEY => {
            let ssh = item.ssh_key.as_ref();
            hash.text(ssh.and_then(|ssh| filled(ssh.private_key.as_ref())));
            hash.text(ssh.and_then(|ssh| filled(ssh.public_key.as_ref())));
            hash.text(ssh.and_then(|ssh| filled(ssh.key_fingerprint.as_ref())));
        }
        _ => {}
    }
    for field in item.fields.as_deref().unwrap_or_default() {
        let name = filled(field.name.as_ref());
        if name.is_some_and(|name| RESERVED_FIELDS.contains(&name)) {
            continue;
        }
        hash.text(name);
        hash.text(filled(field.value.as_ref()));
        hash.byte(field.kind);
        hash.text(field.linked_id.map(|id| id.to_string()).as_deref());
    }
    hash.0.finalize().into()
}

fn hash_login(hash: &mut Hasher, item: &DocItem) {
    let login = item.login.as_ref();
    hash.text(login.and_then(|login| filled(login.username.as_ref())));
    hash.text(login.and_then(|login| filled(login.password.as_ref())));
    hash.text(login.and_then(|login| filled(login.totp.as_ref())));
    for (uri, match_rule) in stored_uris(login) {
        hash.text(Some(uri));
        hash.byte(match_rule.unwrap_or(u8::MAX));
    }
    let passkeys = login.and_then(|login| login.fido2_credentials.as_deref());
    for passkey in passkeys.unwrap_or_default() {
        hash.text(
            passkey
                .get("credentialId")
                .and_then(|id| filled(id.as_ref())),
        );
    }
}

struct Hasher(Sha256);

impl Hasher {
    fn byte(&mut self, value: u8) {
        self.0.update([value]);
    }

    /// Length-prefixed, so ("ab", "c") and ("a", "bc") differ and none differs from "".
    fn text(&mut self, value: Option<&str>) {
        let value = value.unwrap_or_default();
        self.0
            .update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_le_bytes());
        self.0.update(value.as_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FolderRef {
    Existing(String),
    /// Index into the names to create.
    New(usize),
}

pub(crate) struct FolderPlan {
    /// File folder id → where its restored items go.
    pub assign: HashMap<String, FolderRef>,
    pub to_create: Vec<String>,
}

/// Folders for the items being created: matched by name to the vault's, the rest created once
/// per name. A folder no restored item uses is not created.
pub(crate) fn plan_folders(
    file_folders: &[DocFolder],
    used: &[&str],
    vault_folders: &[(String, String)],
) -> FolderPlan {
    let mut plan = FolderPlan {
        assign: HashMap::new(),
        to_create: Vec::new(),
    };
    for folder in file_folders {
        if !used.contains(&folder.id.as_str()) || plan.assign.contains_key(&folder.id) {
            continue;
        }
        let name = folder.name.trim();
        if name.is_empty() {
            continue;
        }
        let target = if let Some((id, _)) = vault_folders.iter().find(|(_, known)| known == name) {
            FolderRef::Existing(id.clone())
        } else if let Some(index) = plan.to_create.iter().position(|known| known == name) {
            FolderRef::New(index)
        } else {
            plan.to_create.push(name.to_owned());
            FolderRef::New(plan.to_create.len() - 1)
        };
        plan.assign.insert(folder.id.clone(), target);
    }
    plan
}

/// The item of the file an attachments-zip entry belongs to, if that is certain.
pub(crate) struct Owners<'a> {
    kind: &'a ZipKind,
    by_key: HashMap<String, Vec<usize>>,
}

impl<'a> Owners<'a> {
    pub(crate) fn new(kind: &'a ZipKind, items: &[DocItem]) -> Self {
        let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, item) in items.iter().enumerate() {
            // Bitwarden's zip leaves out deleted and organization items and doesn't count them.
            let in_bitwarden_zip = item.deleted_date.is_none() && item.organization_id.is_none();
            if matches!(kind, ZipKind::Bitwarden) && !in_bitwarden_zip {
                continue;
            }
            let key = match kind {
                ZipKind::Own { .. } => item.id.clone(),
                ZipKind::Bitwarden => Some(bitwarden_folder_name(
                    filled(item.name.as_ref()).unwrap_or_default(),
                )),
            };
            if let Some(key) = key {
                by_key.entry(key).or_default().push(index);
            }
        }
        Self { kind, by_key }
    }

    /// Bitwarden's zip names each item's folder after the item and numbers repeats in an order
    /// the file doesn't show (`Name`, `Name_1`, …); entries of a repeated name are not guessed.
    pub(crate) fn owner(&self, folder: &str) -> Option<usize> {
        let found = match self.by_key.get(folder) {
            Some(found) if found.len() == 1 => found[0],
            _ => return None,
        };
        if let ZipKind::Bitwarden = self.kind
            && let Some((base, number)) = folder.rsplit_once('_')
            && number.parse::<u32>().is_ok()
            && self
                .by_key
                .get(base)
                .is_some_and(|repeated| repeated.len() > 1)
        {
            return None;
        }
        Some(found)
    }

    /// An item's attachment names as this zip spells them, repeats numbered the way both zips
    /// number them (`a.pdf`, `a_1.pdf`, …), to tell which entries the item already has.
    pub(crate) fn spelled(&self, file_names: &[String]) -> Vec<String> {
        let mut seen: HashMap<String, usize> = HashMap::new();
        file_names
            .iter()
            .map(|name| {
                let spelled = match self.kind {
                    ZipKind::Own { .. } => archive::sanitize(name),
                    ZipKind::Bitwarden => bitwarden_file_name(name),
                };
                let count = seen.entry(spelled.clone()).or_default();
                let numbered = numbered(&spelled, *count);
                *count += 1;
                numbered
            })
            .collect()
    }
}

/// The `n`th repeat of `name`: `stem_n.ext`, or the name itself for the first.
fn numbered(name: &str, n: usize) -> String {
    if n == 0 {
        return name.to_owned();
    }
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem}_{n}.{extension}"),
        _ => format!("{name}_{n}"),
    }
}

const BITWARDEN_REPLACED: [char; 9] = ['/', '\\', '>', '<', ':', '"', '|', '?', '*'];

/// `cipher.name.replace(/[/\\><:"|?*]/g, "_").replace(/__+/g, "_")` from Bitwarden's
/// `getDecryptedExportZip`.
pub(crate) fn bitwarden_folder_name(name: &str) -> String {
    collapse_underscores(name.chars().map(|c| {
        if BITWARDEN_REPLACED.contains(&c) {
            '_'
        } else {
            c
        }
    }))
}

/// The attachment name as `getDecryptedExportZip` writes it: the dots of the stem dropped, the
/// same characters and dots replaced, the last extension kept.
pub(crate) fn bitwarden_file_name(name: &str) -> String {
    let parts: Vec<&str> = name.split('.').collect();
    let (stem, suffix) = match parts.split_last() {
        Some((last, rest)) if !rest.is_empty() => (rest.concat(), format!(".{last}")),
        _ => (name.to_owned(), String::new()),
    };
    let stem = collapse_underscores(stem.chars().map(|c| {
        if BITWARDEN_REPLACED.contains(&c) || c == '.' {
            '_'
        } else {
            c
        }
    }));
    format!("{stem}{suffix}")
}

fn collapse_underscores(chars: impl Iterator<Item = char>) -> String {
    let mut out = String::new();
    for c in chars {
        if !(c == '_' && out.ends_with('_')) {
            out.push(c);
        }
    }
    out
}

/// Types restore can create; others (and items from the trash) are left out.
pub(crate) const fn restorable(kind: u8) -> bool {
    matches!(
        kind,
        cipher_type::LOGIN
            | cipher_type::SECURE_NOTE
            | cipher_type::CARD
            | cipher_type::IDENTITY
            | cipher_type::SSH_KEY
    )
}
