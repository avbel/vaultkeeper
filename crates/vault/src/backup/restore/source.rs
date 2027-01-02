//! Opening the file the user picked: a Bitwarden JSON export in any of its three forms, a
//! Vaultkeeper backup with the attachments zip next to it, Bitwarden's zip with attachments, or
//! another app's export: a CSV file or a KeePass database.
//! The file is untrusted: it must be a regular file, and everything read from it is capped.

use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::Value;
use vk_api::models::{Cipher, Folder, cipher_type};
use vk_crypto::{SymmetricKey, enc_buffer};
use zeroize::{Zeroize, Zeroizing};
use zip::{ZipArchive, result::ZipError};

use super::{
    csv,
    document::{DocItem, Document, Text, filled},
    keepass,
};
use crate::{
    BackupProblem, Error, Result,
    backup::{
        envelope,
        export::{
            self, ARCHIVE_NOTE_INTRO, ARCHIVE_NOTE_NAME, ARCHIVE_PASSWORD_FIELD, Contents,
            archive_note_intro,
        },
        files::ZIP_SUFFIX,
    },
    keys::{KeyRing, parse},
    store::create_private_file,
};

/// The plaintext, the sealed text and the parsed items are all in memory at once.
const MAX_FILE_BYTES: u64 = 64 << 20;
const MAX_ZIP_ENTRIES: usize = 10_000;
/// Bitwarden's own attachment limit is 500 MB.
pub(crate) const MAX_ATTACHMENT_BYTES: u64 = 500 << 20;
const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";
const BITWARDEN_DATA: &str = "data.json";
const BITWARDEN_ATTACHMENTS: &str = "attachments/";

pub(crate) enum ZipKind {
    /// A Vaultkeeper attachments zip: AES entries named `<item id>/<file name>`.
    Own { password: Text },
    /// Bitwarden's export zip: plain entries named `attachments/<item name>/<file name>`.
    Bitwarden,
}

pub(crate) struct ZipEntry {
    pub index: usize,
    /// The item id (own zip) or the mangled item name (Bitwarden zip) the entry belongs to.
    pub owner: String,
    pub file_name: String,
}

pub(crate) struct AttachmentSource {
    pub path: PathBuf,
    pub kind: ZipKind,
    pub entries: Vec<ZipEntry>,
}

pub(crate) struct Opened {
    pub doc: Document,
    /// Opened with the stored backup password or the account's own key, so the file came from
    /// this user and Vaultkeeper's own marker fields in it are kept.
    pub trusted: bool,
    pub attachments: Option<AttachmentSource>,
    /// A Vaultkeeper backup whose attachments zip is not next to it.
    pub attachments_missing: bool,
    /// Items of an account-restricted export that did not decrypt, or broken rows of a CSV file.
    pub unreadable: usize,
    /// Attachments the file holds and restore does not read (KeePass).
    pub skipped_attachments: usize,
}

pub(crate) struct Passwords<'a> {
    /// Typed by the user; empty counts as none.
    pub given: Option<&'a str>,
    /// The stored backup password, tried when none is given.
    pub stored: Option<&'a str>,
}

/// Reads and decrypts the backup at `path`. A password-protected file with no usable password,
/// or the wrong one, is [`Error::InvalidPassword`].
pub(crate) fn open(path: &Path, passwords: &Passwords<'_>, keys: &KeyRing) -> Result<Opened> {
    let meta = fs::metadata(path).map_err(unreadable)?;
    if !meta.is_file() {
        return Err(Error::Backup(BackupProblem::NotAFile));
    }
    let mut file = File::open(path).map_err(unreadable)?;
    let mut magic = [0u8; 4];
    let head = read_head(&mut file, &mut magic)?;
    if head == magic.len() && &magic == ZIP_MAGIC {
        return open_bitwarden_zip(path, passwords, keys);
    }
    let file = File::open(path).map_err(unreadable)?;
    if head == magic.len() && &magic == keepass::MAGIC {
        let data = read_bytes(file, MAX_FILE_BYTES)?;
        return open_keepass(&data, passwords);
    }
    let text = read_capped(file, MAX_FILE_BYTES)?;
    if !text.trim_start().starts_with('{') {
        return open_csv(path, &text);
    }
    let decoded = decode_json(&text, passwords, keys)?;
    drop(text);
    let mut opened = Opened {
        doc: decoded.doc,
        trusted: decoded.trusted,
        attachments: None,
        attachments_missing: false,
        unreadable: decoded.unreadable,
        skipped_attachments: 0,
    };
    attach_own_archive(path, &mut opened)?;
    Ok(opened)
}

/// The stored backup password is never tried: a database is not one of this app's backups.
fn open_keepass(data: &[u8], passwords: &Passwords<'_>) -> Result<Opened> {
    let parsed = keepass::parse(data, passwords.given)?;
    Ok(Opened {
        doc: parsed.doc,
        trusted: false,
        attachments: None,
        attachments_missing: false,
        unreadable: 0,
        skipped_attachments: parsed.attachments,
    })
}

fn open_csv(path: &Path, text: &str) -> Result<Opened> {
    let parsed = csv::parse(text).map_err(|problem| {
        let named_csv = path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("csv"));
        // Any other text is not a CSV file with the wrong columns, just not an export.
        if problem == BackupProblem::CsvColumns && !named_csv {
            not_an_export()
        } else {
            Error::Backup(problem)
        }
    })?;
    Ok(Opened {
        doc: parsed.doc,
        trusted: false,
        attachments: None,
        attachments_missing: false,
        unreadable: parsed.unreadable,
        skipped_attachments: 0,
    })
}

fn read_head(file: &mut File, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]).map_err(unreadable)? {
            0 => break,
            read => filled += read,
        }
    }
    Ok(filled)
}

struct Decoded {
    doc: Document,
    trusted: bool,
    unreadable: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Probe {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
}

fn decode_json(text: &str, passwords: &Passwords<'_>, keys: &KeyRing) -> Result<Decoded> {
    let probe: Probe = serde_json::from_str(text).map_err(|_| not_an_export())?;
    match (probe.encrypted, probe.password_protected) {
        (false, _) => Ok(Decoded {
            doc: parse_document(text)?,
            trusted: false,
            unreadable: 0,
        }),
        (true, true) => {
            let given = passwords.given.filter(|password| !password.is_empty());
            let (password, stored) = match (given, passwords.stored) {
                (Some(given), _) => (given, false),
                (None, Some(stored)) => (stored, true),
                (None, None) => return Err(Error::InvalidPassword),
            };
            let plain = envelope::open(text, password)?;
            Ok(Decoded {
                doc: parse_document(&plain)?,
                trusted: stored,
                unreadable: 0,
            })
        }
        (true, false) => decode_restricted(text, keys),
    }
}

fn parse_document(text: &str) -> Result<Document> {
    serde_json::from_str(text).map_err(|_| not_an_export())
}

#[derive(Deserialize)]
struct Restricted {
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    validation: String,
    #[serde(default)]
    folders: Vec<RestrictedFolder>,
    items: Vec<Value>,
}

#[derive(Deserialize)]
struct RestrictedFolder {
    id: String,
    name: String,
}

/// Bitwarden's "account restricted" export: the vault's own ciphertext under the user key. It is
/// decrypted the way a backup decrypts the vault, so the rest of the restore sees plain items.
fn decode_restricted(text: &str, keys: &KeyRing) -> Result<Decoded> {
    let restricted: Restricted = serde_json::from_str(text).map_err(|_| not_an_export())?;
    parse(&restricted.validation)?
        .decrypt(&keys.user())
        .map_err(|_| Error::Backup(BackupProblem::OtherKey))?;
    let ciphers = restricted
        .items
        .into_iter()
        .map(|item| serde_json::from_value(without_nulls(item)))
        .collect::<serde_json::Result<Vec<Cipher>>>()
        .map_err(|_| not_an_export())?;
    let contents = Contents {
        folders: restricted
            .folders
            .into_iter()
            .map(|folder| Folder {
                id: folder.id,
                name: folder.name,
                revision_date: String::new(),
            })
            .collect(),
        ciphers,
    };
    let plain = export::build(&contents, keys, None)?;
    Ok(Decoded {
        doc: parse_document(&plain.json)?,
        trusted: true,
        unreadable: plain.skipped,
    })
}

/// Bitwarden writes `"collectionIds": null`; the cipher model reads a missing key as empty but
/// a null one as an error.
fn without_nulls(item: Value) -> Value {
    match item {
        Value::Object(map) => {
            Value::Object(map.into_iter().filter(|(_, v)| !v.is_null()).collect())
        }
        other => other,
    }
}

/// Finds the archive note of a Vaultkeeper backup, takes it out of the items, and opens the zip
/// next to the JSON. Only a note naming exactly that zip counts: a vault that once imported a
/// backup holds older notes as ordinary items, and those are restored like any other.
fn attach_own_archive(path: &Path, opened: &mut Opened) -> Result<()> {
    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
        return Ok(());
    };
    let zip_name = format!("{stem}{ZIP_SUFFIX}");
    let Some((position, password)) = find_archive_note(&opened.doc.items, &zip_name) else {
        // A backup renamed after it was written no longer names its zip: its note stays an item
        // (it holds the zip's password), and the user is told the attachments were not found.
        opened.attachments_missing = opened.doc.items.iter().any(is_archive_note);
        return Ok(());
    };
    opened.doc.items.remove(position);
    let zip = path.with_file_name(&zip_name);
    if !zip.is_file() {
        opened.attachments_missing = true;
        return Ok(());
    }
    let entries = list_entries(&zip, |name| {
        name.split_once('/')
            .map(|(owner, file)| (owner.to_owned(), file.to_owned()))
    })?;
    opened.attachments = Some(AttachmentSource {
        path: zip,
        kind: ZipKind::Own { password },
        entries,
    });
    Ok(())
}

fn is_archive_note(item: &DocItem) -> bool {
    item.kind == cipher_type::SECURE_NOTE
        && filled(item.name.as_ref()).is_some_and(|name| name.starts_with(ARCHIVE_NOTE_NAME))
        && filled(item.notes.as_ref()).is_some_and(|notes| notes.starts_with(ARCHIVE_NOTE_INTRO))
}

fn find_archive_note(items: &[DocItem], zip_name: &str) -> Option<(usize, Text)> {
    let intro = archive_note_intro(zip_name);
    items.iter().enumerate().find_map(|(position, item)| {
        let named =
            filled(item.name.as_ref()).is_some_and(|name| name.starts_with(ARCHIVE_NOTE_NAME));
        let introduced = filled(item.notes.as_ref()).is_some_and(|notes| notes.starts_with(&intro));
        if item.kind != cipher_type::SECURE_NOTE || !named || !introduced {
            return None;
        }
        let password = item
            .fields
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find_map(|field| {
                let is_password = filled(field.name.as_ref()) == Some(ARCHIVE_PASSWORD_FIELD);
                is_password.then(|| filled(field.value.as_ref())).flatten()
            })?;
        Some((position, Zeroizing::new(password.to_owned())))
    })
}

fn open_bitwarden_zip(path: &Path, passwords: &Passwords<'_>, keys: &KeyRing) -> Result<Opened> {
    let mut archive = open_zip(path)?;
    let data = match archive.by_name(BITWARDEN_DATA) {
        Ok(data) if !data.encrypted() => read_capped(data, MAX_FILE_BYTES)?,
        Ok(_) | Err(ZipError::FileNotFound | ZipError::UnsupportedArchive(_)) => {
            return Err(Error::Backup(BackupProblem::OwnZip));
        }
        Err(error) => return Err(zip_error(&error)),
    };
    drop(archive);
    let decoded = decode_json(&data, passwords, keys)?;
    drop(data);
    let entries = list_entries(path, |name| {
        let (owner, file) = name.strip_prefix(BITWARDEN_ATTACHMENTS)?.split_once('/')?;
        Some((owner.to_owned(), file.to_owned()))
    })?;
    Ok(Opened {
        doc: decoded.doc,
        trusted: decoded.trusted,
        attachments: Some(AttachmentSource {
            path: path.to_owned(),
            kind: ZipKind::Bitwarden,
            entries,
        }),
        attachments_missing: false,
        unreadable: decoded.unreadable,
        skipped_attachments: 0,
    })
}

fn open_zip(path: &Path) -> Result<ZipArchive<BufReader<File>>> {
    let file = File::open(path).map_err(unreadable)?;
    let archive = ZipArchive::new(BufReader::new(file)).map_err(|error| zip_error(&error))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(Error::Backup(BackupProblem::TooLarge));
    }
    Ok(archive)
}

/// The file entries of the zip whose names `split` turns into (owner, file name). Names are only
/// ever compared, never used as paths.
fn list_entries(
    path: &Path,
    split: impl Fn(&str) -> Option<(String, String)>,
) -> Result<Vec<ZipEntry>> {
    let archive = open_zip(path)?;
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let Some(Ok(name)) = archive.name_for_index(index) else {
            continue;
        };
        let Some((owner, file_name)) = split(&name) else {
            continue;
        };
        if owner.is_empty() || file_name.is_empty() || file_name.contains('/') {
            continue;
        }
        entries.push(ZipEntry {
            index,
            owner,
            file_name,
        });
    }
    Ok(entries)
}

/// Streams one entry, decrypted from the zip, into `out` in Bitwarden's attachment format under
/// `key`; returns the encrypted size. No plaintext is written to disk.
pub(crate) fn encrypt_entry(
    source: &AttachmentSource,
    entry: &ZipEntry,
    key: &SymmetricKey,
    out: &Path,
) -> Result<u64> {
    let mut archive = open_zip(&source.path)?;
    let file = match &source.kind {
        ZipKind::Own { password } => archive.by_index_decrypt(entry.index, password.as_bytes()),
        ZipKind::Bitwarden => archive.by_index(entry.index),
    }
    .map_err(|error| zip_error(&error))?;
    let reader = Capped {
        inner: file,
        left: MAX_ATTACHMENT_BYTES,
    };
    let mut writer = BufWriter::new(create_private_file(out)?);
    let size = enc_buffer::encrypt_stream(key, reader, &mut writer)?;
    writer.flush()?;
    Ok(size)
}

/// Fails once more than the cap has been read, whatever the zip's headers claim.
struct Capped<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        let read_len = u64::try_from(read).unwrap_or(u64::MAX);
        if read_len > self.left {
            return Err(io::Error::other(BackupProblem::TooLarge));
        }
        self.left -= read_len;
        Ok(read)
    }
}

fn read_bytes(reader: impl Read, cap: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(Error::Backup(BackupProblem::TooLarge));
    }
    Ok(bytes)
}

fn read_capped(reader: impl Read, cap: u64) -> Result<Zeroizing<String>> {
    let mut bytes = read_bytes(reader, cap)?;
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|error| {
            error.into_bytes().zeroize();
            not_an_export()
        })
}

fn unreadable(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        Error::Backup(BackupProblem::UnreadableFile)
    } else {
        Error::Io(error)
    }
}

fn not_an_export() -> Error {
    Error::Backup(BackupProblem::NotAnExport)
}

pub(crate) fn zip_error(error: &ZipError) -> Error {
    match error {
        ZipError::Io(io) if io.kind() == io::ErrorKind::PermissionDenied => {
            Error::Backup(BackupProblem::UnreadableFile)
        }
        ZipError::CompressionMethodNotSupported(_) | ZipError::UnsupportedArchive(_) => {
            Error::Backup(BackupProblem::ZipCompression)
        }
        other => Error::Backup(BackupProblem::ZipUnreadable(other.to_string())),
    }
}
