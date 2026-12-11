//! The attachments of one backup: a zip whose entries are AES-256 encrypted (WinZip AE-2), so
//! 7-Zip, Keka and The Unarchiver open it with the password. Entry names are
//! `<item id>/<file name>`; zip64 records are added only for entries that need them.

use std::{
    collections::HashSet,
    fs::File,
    io::{self, Write},
    path::Path,
};

use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;
use zip::{
    AesMode, CompressionMethod, ZipWriter,
    write::{FileOptions, SimpleFileOptions},
};

use crate::{Error, Result, store::create_private_file};

/// AE-2 derives its key with 1,000 rounds of PBKDF2-SHA1, cheap to guess against; a random
/// password of this length is out of reach anyway. Letters and digits only, so every zip tool
/// reads it the same way.
const PASSWORD_LEN: usize = 32;
const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
/// Above this an entry needs its zip64 sizes up front; AES and the 16-byte padding of the
/// attachment format are covered by the margin.
const ZIP64_ENTRY_THRESHOLD: u64 = 0xFFFF_FFFF - (1 << 20);
const FALLBACK_NAME: &str = "attachment";

pub(crate) fn random_password() -> Result<Zeroizing<String>> {
    let mut password = Zeroizing::new(String::with_capacity(PASSWORD_LEN));
    let mut byte = [0u8; 1];
    while password.len() < PASSWORD_LEN {
        SysRng
            .try_fill_bytes(&mut byte)
            .map_err(|error| Error::Io(io::Error::other(error.to_string())))?;
        // Rejection sampling keeps every character equally likely.
        let limit = u8::try_from(256 - 256 % PASSWORD_ALPHABET.len()).unwrap_or(u8::MAX);
        if byte[0] < limit {
            password.push(char::from(
                PASSWORD_ALPHABET[usize::from(byte[0]) % PASSWORD_ALPHABET.len()],
            ));
        }
    }
    Ok(password)
}

pub(crate) struct Archive {
    writer: ZipWriter<File>,
    password: Zeroizing<String>,
    names: HashSet<String>,
    modified: zip::DateTime,
}

impl Archive {
    pub(crate) fn create(
        path: &Path,
        password: Zeroizing<String>,
        modified: chrono::DateTime<chrono::Utc>,
    ) -> Result<Self> {
        use chrono::{Datelike, Timelike};
        let modified = zip::DateTime::from_date_and_time(
            u16::try_from(modified.year()).unwrap_or(1980),
            u8::try_from(modified.month()).unwrap_or(1),
            u8::try_from(modified.day()).unwrap_or(1),
            u8::try_from(modified.hour()).unwrap_or(0),
            u8::try_from(modified.minute()).unwrap_or(0),
            u8::try_from(modified.second()).unwrap_or(0),
        )
        .unwrap_or_default();
        Ok(Self {
            writer: ZipWriter::new(create_private_file(path)?),
            password,
            names: HashSet::new(),
            modified,
        })
    }

    /// Adds one entry, its content written by `fill`. A failing `fill` leaves no entry behind
    /// and the archive usable for the next one.
    pub(crate) fn add(
        &mut self,
        item_id: &str,
        file_name: &str,
        size_hint: u64,
        fill: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        let name = self.unique_name(item_id, file_name);
        let options: FileOptions<'_, '_, ()> = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .last_modified_time(self.modified)
            .large_file(size_hint >= ZIP64_ENTRY_THRESHOLD)
            .with_aes_encryption(AesMode::Aes256, &self.password);
        self.writer
            .start_file(name.as_str(), options)
            .map_err(|error| zip_error(&error))?;
        if let Err(error) = fill(&mut self.writer) {
            self.writer
                .abort_file()
                .map_err(|error| zip_error(&error))?;
            return Err(error);
        }
        self.names.insert(name);
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Writes the central directory and flushes the file to disk.
    pub(crate) fn finish(self) -> Result<()> {
        let file = self.writer.finish().map_err(|error| zip_error(&error))?;
        file.sync_all()?;
        Ok(())
    }

    fn unique_name(&self, item_id: &str, file_name: &str) -> String {
        let dir = sanitize(item_id);
        let file = sanitize(file_name);
        let (stem, extension) = match file.rsplit_once('.') {
            Some((stem, extension)) if !stem.is_empty() => (stem, format!(".{extension}")),
            _ => (file.as_str(), String::new()),
        };
        let mut candidate = format!("{dir}/{stem}{extension}");
        let mut counter = 1;
        while self.names.contains(&candidate) {
            candidate = format!("{dir}/{stem}_{counter}{extension}");
            counter += 1;
        }
        candidate
    }
}

/// Keeps a name every file system accepts: no separators, reserved or control characters, no
/// leading dots that would hide the file.
pub(crate) fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        FALLBACK_NAME.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn zip_error(error: &zip::result::ZipError) -> Error {
    Error::Io(io::Error::other(error.to_string()))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::store::tests::temp_root;

    #[test]
    fn passwords_are_long_random_and_alphanumeric() {
        let first = random_password().expect("random");
        let second = random_password().expect("random");
        assert_eq!(first.len(), PASSWORD_LEN);
        assert!(first.bytes().all(|byte| PASSWORD_ALPHABET.contains(&byte)));
        assert_ne!(*first, *second);
    }

    #[test]
    fn names_are_cleaned_and_kept_apart() {
        assert_eq!(sanitize("a/b\\c:d*?.pdf"), "a_b_c_d__.pdf");
        assert_eq!(sanitize("  ..hidden "), "hidden");
        assert_eq!(sanitize("\u{7}"), "_");
        assert_eq!(sanitize("..."), FALLBACK_NAME);
    }

    #[test]
    fn entries_are_encrypted_and_read_back_with_the_password() {
        let dir = temp_root();
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("a.zip");
        let password = random_password().expect("random");
        let mut archive =
            Archive::create(&path, password.clone(), chrono::Utc::now()).expect("archive");
        archive
            .add("item-1", "scan.pdf", 5, |out| Ok(out.write_all(b"hello")?))
            .expect("first");
        archive
            .add("item-1", "scan.pdf", 5, |out| Ok(out.write_all(b"again")?))
            .expect("second");
        let failed = archive.add("item-2", "broken.bin", 5, |out| {
            out.write_all(b"partial")?;
            Err(Error::NotFound)
        });
        assert!(matches!(failed, Err(Error::NotFound)));
        archive.finish().expect("finish");

        let mut zip = zip::ZipArchive::new(File::open(&path).expect("open")).expect("zip");
        let names: Vec<String> = zip
            .file_names()
            .map(|name| name.expect("name").into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"item-1/scan.pdf".to_owned()));
        assert!(names.contains(&"item-1/scan_1.pdf".to_owned()));
        assert!(
            zip.by_name("item-1/scan.pdf").is_err(),
            "readable without a password"
        );
        let mut text = String::new();
        zip.by_name_decrypt("item-1/scan.pdf", password.as_bytes())
            .expect("decrypts")
            .read_to_string(&mut text)
            .expect("read");
        assert_eq!(text, "hello");
        assert!(zip.by_name_decrypt("item-1/scan.pdf", b"wrong").is_err());
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
