//! Backup file names, publishing and retention. Every file is written under a hidden
//! `.vaultkeeper-*.part` name in the target folder and renamed once complete, so a sync client
//! never uploads half a backup and a crash leaves only a part file to sweep.

use std::{
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use url::Url;

use crate::util::TempFile;

const SCHEDULED_PREFIX: &str = "vaultkeeper-backup";
const EXPORT_PREFIX: &str = "vaultkeeper-export";
const PART_PREFIX: &str = ".vaultkeeper-";
const PART_SUFFIX: &str = ".part";
const JSON_SUFFIX: &str = ".json";
pub(crate) const ZIP_SUFFIX: &str = "_attachments.zip";
const STAMP_FORMAT: &str = "%Y%m%d-%H%M%S";
const STAMP_LEN: usize = "20261210-030000".len();
/// Another device may be writing into a shared folder; only leftovers this old are removed.
const STALE_PART: Duration = Duration::from_hours(24);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Written by the schedule and pruned to the newest N.
    Scheduled,
    /// Written on request; never pruned.
    Export,
}

pub(crate) struct SetNames {
    pub json: String,
    pub zip: String,
}

/// Names the account in file names: e-mail, server host and port, reduced to characters every
/// file system and sync service accepts, and a short hash of the account id. The readable part
/// can coincide for two accounts (`a_b@` and `a-b@`, two servers under one host); the hash keeps
/// their retention apart in a shared folder.
pub(crate) fn account_tag(email: &str, server: &Url, account_id: &str) -> String {
    let host = server.host_str().unwrap_or("server");
    let raw = match server.port() {
        Some(port) => format!("{email}-{host}-{port}"),
        None => format!("{email}-{host}"),
    };
    let id_hash = Sha256::digest(account_id.as_bytes());
    let suffix = id_hash[..4]
        .iter()
        .fold(String::with_capacity(8), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    let readable: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("{readable}-{suffix}")
}

pub(crate) fn set_names(kind: Kind, tag: &str, at: DateTime<Utc>) -> SetNames {
    let prefix = match kind {
        Kind::Scheduled => SCHEDULED_PREFIX,
        Kind::Export => EXPORT_PREFIX,
    };
    let stem = format!("{prefix}_{tag}_{}", at.format(STAMP_FORMAT));
    SetNames {
        json: format!("{stem}{JSON_SUFFIX}"),
        zip: format!("{stem}{ZIP_SUFFIX}"),
    }
}

/// A hidden file in `folder` that is removed unless [`publish`] renamed it.
pub(crate) fn part_file(folder: &Path) -> TempFile {
    TempFile::at(folder.join(format!(
        "{PART_PREFIX}{}{PART_SUFFIX}",
        uuid::Uuid::new_v4().simple()
    )))
}

/// Moves a finished part file to `dest`, refusing to replace a file already there. A hard link
/// fails atomically on an existing name; FAT and exFAT drives have no links, and there a check
/// and a rename have to do.
pub(crate) fn publish(part: &Path, dest: &Path) -> io::Result<()> {
    let exists = || {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists", dest.display()),
        )
    };
    match fs::hard_link(part, dest) {
        Ok(()) => fs::remove_file(part),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Err(exists()),
        Err(_) if dest.exists() => Err(exists()),
        Err(_) => fs::rename(part, dest),
    }
}

/// Makes the renames durable: without it a power loss can undo them on some file systems. The
/// files are complete either way, so a failure is only logged. Windows has no directory handle
/// to flush; NTFS journals the rename itself.
pub(crate) fn sync_dir(folder: &Path) {
    #[cfg(unix)]
    if let Err(error) = fs::File::open(folder).and_then(|dir| dir.sync_all()) {
        tracing::warn!(%error, "could not flush the backup folder");
    }
    #[cfg(not(unix))]
    let _ = folder;
}

/// Removes part files left by a crash at least a day ago.
pub(crate) fn sweep_parts(folder: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !(name.starts_with(PART_PREFIX) && name.ends_with(PART_SUFFIX)) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| now.duration_since(modified).unwrap_or_default() > STALE_PART);
        if old && let Err(error) = fs::remove_file(entry.path()) {
            tracing::warn!(%error, "could not remove an old backup part file");
        }
    }
}

/// One file of this account's scheduled backups: its timestamp and whether it is the JSON.
fn scheduled_file<'a>(name: &'a str, tag: &str) -> Option<(&'a str, bool)> {
    let rest = name.strip_prefix(SCHEDULED_PREFIX)?.strip_prefix('_')?;
    let rest = rest.strip_prefix(tag)?.strip_prefix('_')?;
    let stamp = rest.get(..STAMP_LEN)?;
    let valid = stamp.char_indices().all(|(index, c)| {
        if index == 8 {
            c == '-'
        } else {
            c.is_ascii_digit()
        }
    });
    if !valid {
        return None;
    }
    match &rest[STAMP_LEN..] {
        JSON_SUFFIX => Some((stamp, true)),
        ZIP_SUFFIX => Some((stamp, false)),
        _ => None,
    }
}

/// Keeps this account's newest `keep` complete scheduled backups (a JSON marks a set complete)
/// and deletes its older files. Files newer than the newest kept set are left alone: another
/// device may still be writing them. Returns how many files were removed.
pub(crate) fn prune(folder: &Path, tag: &str, keep: usize) -> io::Result<usize> {
    let mut files: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((stamp, is_json)) = scheduled_file(&name, tag) {
            files.push((stamp.to_owned(), entry.path(), is_json));
        }
    }
    let mut complete: Vec<&str> = files
        .iter()
        .filter(|(_, _, is_json)| *is_json)
        .map(|(stamp, _, _)| stamp.as_str())
        .collect();
    complete.sort_unstable_by(|a, b| b.cmp(a));
    complete.truncate(keep.max(1));
    let Some(newest) = complete.first().copied() else {
        return Ok(0);
    };
    let kept: Vec<String> = complete.iter().map(|stamp| (*stamp).to_owned()).collect();
    let newest = newest.to_owned();
    let mut removed = 0;
    for (stamp, path, _) in &files {
        if kept.contains(stamp) || *stamp > newest {
            continue;
        }
        fs::remove_file(path)?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::temp_root;

    fn stamp(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("date")
            .with_timezone(&Utc)
    }

    #[test]
    fn tags_name_the_account_safely() {
        let server = Url::parse("https://Vault.Example.com:8443/").expect("url");
        let tag = account_tag("Alice_B@example.com", &server, "id-1");
        assert!(
            tag.starts_with("alice-b@example.com-vault.example.com-8443-"),
            "{tag}"
        );
        let plain = Url::parse("https://vault.example.com").expect("url");
        assert!(account_tag("a@b.c", &plain, "id-1").starts_with("a@b.c-vault.example.com-"));
        assert_ne!(
            account_tag("a_b@x.com", &plain, "id-1"),
            account_tag("a-b@x.com", &plain, "id-2"),
            "two accounts whose names read the same keep apart"
        );
        assert_eq!(tag, account_tag("Alice_B@example.com", &server, "id-1"));
    }

    #[test]
    fn scheduled_and_exported_sets_have_different_prefixes() {
        let at = stamp("2026-12-10T03:04:05Z");
        let scheduled = set_names(Kind::Scheduled, "a@b.c-h", at);
        assert_eq!(
            scheduled.json,
            "vaultkeeper-backup_a@b.c-h_20261210-030405.json"
        );
        assert_eq!(
            scheduled.zip,
            "vaultkeeper-backup_a@b.c-h_20261210-030405_attachments.zip"
        );
        let export = set_names(Kind::Export, "a@b.c-h", at);
        assert_eq!(
            export.json,
            "vaultkeeper-export_a@b.c-h_20261210-030405.json"
        );
        assert_eq!(scheduled_file(&export.json, "a@b.c-h"), None);
    }

    #[test]
    fn only_this_accounts_scheduled_files_match() {
        let tag = "a@b.c-h";
        assert_eq!(
            scheduled_file("vaultkeeper-backup_a@b.c-h_20261210-030405.json", tag),
            Some(("20261210-030405", true))
        );
        assert_eq!(
            scheduled_file(
                "vaultkeeper-backup_a@b.c-h_20261210-030405_attachments.zip",
                tag
            ),
            Some(("20261210-030405", false))
        );
        for other in [
            "vaultkeeper-backup_a@b.c-h-8443_20261210-030405.json",
            "vaultkeeper-backup_a@b.c-h_20261210-030405.json.bak",
            "vaultkeeper-backup_a@b.c-h_2026121x-030405.json",
            "vaultkeeper-backup_a@b.c-h_20261210-030405 (1).json",
            "notes.json",
        ] {
            assert_eq!(scheduled_file(other, tag), None, "{other}");
        }
    }

    #[test]
    fn prune_keeps_the_newest_complete_sets_and_nothing_else_is_touched() {
        let dir = temp_root();
        fs::create_dir_all(&dir).expect("dir");
        let tag = "a@b.c-h";
        let names = [
            // Three complete sets, one with attachments.
            "vaultkeeper-backup_a@b.c-h_20261201-000000.json",
            "vaultkeeper-backup_a@b.c-h_20261202-000000.json",
            "vaultkeeper-backup_a@b.c-h_20261202-000000_attachments.zip",
            "vaultkeeper-backup_a@b.c-h_20261203-000000.json",
            // A zip whose JSON never arrived, older than the newest set.
            "vaultkeeper-backup_a@b.c-h_20261202-120000_attachments.zip",
            // Newer than every complete set: maybe still being written elsewhere.
            "vaultkeeper-backup_a@b.c-h_20261204-000000_attachments.zip",
            // Not ours to delete.
            "vaultkeeper-export_a@b.c-h_20261101-000000.json",
            "vaultkeeper-backup_other@b.c-h_20261101-000000.json",
            "holiday.jpg",
        ];
        for name in names {
            fs::write(dir.join(name), b"x").expect("write");
        }
        let removed = prune(&dir, tag, 2).expect("prune");
        let mut left: Vec<String> = fs::read_dir(&dir)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(removed, 2);
        assert_eq!(
            left,
            [
                "holiday.jpg",
                "vaultkeeper-backup_a@b.c-h_20261202-000000.json",
                "vaultkeeper-backup_a@b.c-h_20261202-000000_attachments.zip",
                "vaultkeeper-backup_a@b.c-h_20261203-000000.json",
                "vaultkeeper-backup_a@b.c-h_20261204-000000_attachments.zip",
                "vaultkeeper-backup_other@b.c-h_20261101-000000.json",
                "vaultkeeper-export_a@b.c-h_20261101-000000.json",
            ]
        );
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn publish_never_replaces_a_file_and_sweep_spares_fresh_parts() {
        let dir = temp_root();
        fs::create_dir_all(&dir).expect("dir");
        let part = part_file(&dir);
        fs::write(part.path(), b"new").expect("write");
        let dest = dir.join("a.json");
        fs::write(&dest, b"old").expect("write");
        assert_eq!(
            publish(part.path(), &dest).expect_err("exists").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&dest).expect("read"), b"old");

        sweep_parts(&dir, SystemTime::now());
        assert!(
            part.path().exists(),
            "a fresh part file belongs to a running backup"
        );
        sweep_parts(&dir, SystemTime::now() + STALE_PART * 2);
        assert!(!part.path().exists());
        fs::remove_dir_all(dir).expect("cleanup");
    }
}
