//! KeePass databases (`.kdbx` 3 and 4) opened with a password. Groups become folders, unknown
//! strings custom fields, and the versions an entry keeps its password history. The Recycle Bin
//! is left out.
//!
//! The `keepass` crate does not zeroize the decrypted XML; it is freed as soon as the entries are
//! read. The crate is a patched copy (`vendor/PATCHES.md`): what a database unpacks to is limited.

mod header;
mod totp;

use std::io::ErrorKind;

use keepass::{
    Database, DatabaseKey,
    db::{EntryRef, GroupId, GroupRef, Value, fields},
    error::DatabaseOpenError,
};
use zeroize::Zeroizing;

use super::{
    document::{DocHistory, Document, Text},
    entry::{self, Entry, field},
};
use crate::{BackupProblem, Error, Result};

/// The first bytes of every KeePass file, whatever its version.
pub(super) const MAGIC: &[u8; 4] = b"\x03\xd9\xa2\x9a";
/// Bitwarden's clients keep this many.
const MAX_HISTORY: usize = 5;
/// Further addresses of an entry, as KeePassXC and Keepass2Android store them (`KP2A_URL_1`, …).
const MORE_URLS: &str = "KP2A_URL";
const TAGS: &str = "Tags";

pub(super) struct Parsed {
    pub doc: Document,
    /// Attachments of the imported entries, which are not read.
    pub attachments: usize,
}

pub(super) fn parse(data: &[u8], password: Option<&str>) -> Result<Parsed> {
    header::check(data).map_err(Error::Backup)?;
    let password = password
        .filter(|password| !password.is_empty())
        .ok_or(Error::InvalidPassword)?;
    let key = DatabaseKey::new().with_password(password);
    let db = Database::parse(data, key).map_err(|error| match error {
        DatabaseOpenError::Key(_) => Error::InvalidPassword,
        DatabaseOpenError::Io(error) if error.kind() == ErrorKind::FileTooLarge => {
            Error::Backup(BackupProblem::TooLarge)
        }
        _ => Error::Backup(BackupProblem::KeePassUnreadable),
    })?;
    let mut reader = Reader {
        recycle_bin: db.recycle_bin().map(|group| group.id()),
        entries: Vec::new(),
        attachments: 0,
    };
    reader.group(&db.root(), None);
    Ok(Parsed {
        doc: entry::document(reader.entries),
        attachments: reader.attachments,
    })
}

struct Reader {
    recycle_bin: Option<GroupId>,
    entries: Vec<Entry>,
    attachments: usize,
}

impl Reader {
    /// `path` is `None` for the root group, whose entries get no folder.
    fn group(&mut self, group: &GroupRef<'_>, path: Option<&str>) {
        if self.recycle_bin == Some(group.id()) {
            return;
        }
        for entry in group.entries() {
            self.attachments += entry.attachments().count();
            self.entries.push(read_entry(&entry, path));
        }
        for child in group.groups() {
            let path = path.map_or_else(
                || child.name.clone(),
                |path| format!("{path}/{}", child.name),
            );
            self.group(&child, Some(&path));
        }
    }
}

fn read_entry(source: &EntryRef<'_>, folder: Option<&str>) -> Entry {
    let (totp, totp_names) = totp::read(source).unzip();
    let mut entry = Entry {
        name: text(source, fields::TITLE),
        username: text(source, fields::USERNAME),
        password: text(source, fields::PASSWORD),
        totp,
        uris: text(source, fields::URL).into_iter().collect(),
        notes: text(source, fields::NOTES),
        folder: folder.map(str::to_owned),
        history: history(source),
        ..Entry::default()
    };
    let used: &[&str] = totp_names.unwrap_or_default();
    // The crate keeps them in a hash map; a fixed order lets a second import find the same item.
    let mut others: Vec<(&String, &Value<String>)> = source
        .fields
        .iter()
        .filter(|(name, value)| {
            !fields::KNOWN_FIELDS.contains(&name.as_str())
                && !used.contains(&name.as_str())
                && !value.get().is_empty()
        })
        .collect();
    others.sort_by_key(|(name, _)| name.as_str());
    for (name, value) in others {
        if name == MORE_URLS || name.starts_with("KP2A_URL_") {
            entry.uris.push(Zeroizing::new(value.get().clone()));
        } else {
            entry
                .fields
                .push(field(name, value.get(), value.is_protected()));
        }
    }
    if !source.tags.is_empty() {
        entry
            .fields
            .push(field(TAGS, &source.tags.join(", "), false));
    }
    entry
}

fn text(entry: &EntryRef<'_>, name: &str) -> Option<Text> {
    entry
        .get(name)
        .filter(|value| !value.trim().is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

/// The passwords the entry had before, newest first, each dated by the version that replaced it.
fn history(entry: &EntryRef<'_>) -> Vec<DocHistory> {
    let Some(history) = &entry.history else {
        return Vec::new();
    };
    let mut versions: Vec<_> = history
        .get_entries()
        .iter()
        .map(|version| (version.get_password(), version.times.last_modification))
        .collect();
    versions.sort_by_key(|(_, modified)| *modified);
    versions.push((entry.get_password(), entry.times.last_modification));
    versions
        .windows(2)
        .rev()
        .filter_map(|pair| {
            let [(old, _), (new, replaced)] = pair else {
                return None;
            };
            let old = old.filter(|old| !old.is_empty() && Some(*old) != *new)?;
            Some(DocHistory {
                password: Zeroizing::new(old.to_owned()),
                last_used_date: replaced
                    .filter(|date| (1970..=9999).contains(&date.year()))
                    .map(|date| format!("{date}Z")),
            })
        })
        .take(MAX_HISTORY)
        .collect()
}

#[cfg(test)]
mod tests;
