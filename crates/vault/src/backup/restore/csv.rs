//! CSV exports of browsers and other password managers. The header row decides what each column
//! is, so one table serves them all: Chrome, Edge, Firefox, Safari, Bitwarden, LastPass,
//! 1Password, Dashlane, NordPass, Proton Pass, KeePass and KeePassXC. A column the table does not
//! know is kept as a hidden custom field.
//!
//! Parsed here rather than with the `csv` crate, whose record buffers are not zeroized.

use zeroize::Zeroizing;

use super::{
    document::{DocField, Document, Text},
    entry::{self, Entry, field},
};
use crate::BackupProblem;

const DELIMITERS: [char; 3] = [',', ';', '\t'];
/// More than any export has; they bound the memory and time a made-up file can take.
const MAX_COLUMNS: usize = 1_000;
const MAX_ROWS: usize = 100_000;
const QUOTE: char = '"';
/// The address LastPass gives a secure note.
const LASTPASS_NOTE_URL: &str = "http://sn";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    Url,
    Username,
    Email,
    Password,
    Totp,
    Notes,
    Folder(FolderStyle),
    Favorite,
    Reprompt,
    Archived,
    /// Bitwarden's custom fields: a `name: value` line each.
    Fields,
    /// Bookkeeping of the other app (ids, dates, icons): dropped.
    Ignored,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FolderStyle {
    Plain,
    /// KeePassXC starts every path with the database's root group.
    UnderRoot,
    /// LastPass separates nested folders with `\`.
    Backslash,
}

impl Column {
    fn from_header(header: &str) -> Self {
        let key: String = header
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        match key.as_str() {
            "name" | "title" | "account" => Self::Name,
            "url" | "uri" | "loginuri" | "website" | "webaddress" => Self::Url,
            "username" | "loginusername" | "loginname" | "login" | "user" => Self::Username,
            "email" => Self::Email,
            "password" | "loginpassword" => Self::Password,
            "totp" | "logintotp" | "otp" | "otpauth" | "otpurl" | "otpsecret" => Self::Totp,
            "notes" | "note" | "extra" | "comments" | "comment" => Self::Notes,
            "folder" | "category" | "vault" => Self::Folder(FolderStyle::Plain),
            "group" => Self::Folder(FolderStyle::UnderRoot),
            "grouping" => Self::Folder(FolderStyle::Backslash),
            "favorite" | "fav" => Self::Favorite,
            "reprompt" => Self::Reprompt,
            "archived" | "archiveddate" => Self::Archived,
            "fields" => Self::Fields,
            "type"
            | "icon"
            | "guid"
            | "httprealm"
            | "formactionorigin"
            | "timecreated"
            | "timelastused"
            | "timepasswordchanged"
            | "lastmodified"
            | "created"
            | "createtime"
            | "modifytime" => Self::Ignored,
            _ => Self::Unknown,
        }
    }
}

struct Header {
    names: Vec<Text>,
    columns: Vec<Column>,
}

impl Header {
    /// `None` unless the row names a password column and something to tell the logins apart by.
    fn recognise(names: Vec<Text>) -> Option<Self> {
        let mut columns: Vec<Column> = Vec::with_capacity(names.len());
        for name in &names {
            let column = Column::from_header(name);
            // A second column of the same meaning would overwrite the first.
            let repeated = column != Column::Ignored && columns.contains(&column);
            columns.push(if repeated { Column::Unknown } else { column });
        }
        let has = |wanted: &[Column]| wanted.iter().any(|column| columns.contains(column));
        let known = has(&[Column::Password])
            && has(&[Column::Name, Column::Url, Column::Username, Column::Email]);
        known.then_some(Self { names, columns })
    }
}

pub(super) struct Parsed {
    pub doc: Document,
    /// Rows with more values than the header has columns: which value is which is not known.
    pub unreadable: usize,
}

/// `Err(CsvColumns)` when the first row is no header this table knows.
pub(super) fn parse(text: &str) -> Result<Parsed, BackupProblem> {
    let text = text.trim_start_matches('\u{feff}');
    let (header, rows) = DELIMITERS
        .iter()
        .find_map(|&delimiter| {
            let mut rows = Rows {
                rest: text,
                delimiter,
                number: 0,
            };
            let names = rows.next()?.ok()?;
            Some((Header::recognise(names)?, rows))
        })
        .ok_or(BackupProblem::CsvColumns)?;
    let mut entries = Vec::new();
    let mut unreadable = 0;
    for row in rows {
        let row = row?;
        if entries.len() + unreadable == MAX_ROWS {
            return Err(BackupProblem::TooLarge);
        }
        if row.iter().all(|value| value.trim().is_empty()) {
            continue;
        }
        if row.len() > header.columns.len() {
            unreadable += 1;
            continue;
        }
        entries.push(entry(&header, row));
    }
    Ok(Parsed {
        doc: entry::document(entries),
        unreadable,
    })
}

fn entry(header: &Header, row: Vec<Text>) -> Entry {
    let mut entry = Entry::default();
    let mut email = None;
    let columns = header.columns.iter().zip(&header.names);
    for ((column, name), value) in columns.zip(row) {
        if value.trim().is_empty() {
            continue;
        }
        match column {
            Column::Name => entry.name = Some(value),
            Column::Url if value.as_str() == LASTPASS_NOTE_URL => {}
            Column::Url => entry.uris = split_urls(&value),
            Column::Username => entry.username = Some(value),
            Column::Email => email = Some((name, value)),
            Column::Password => entry.password = Some(value),
            Column::Totp => entry.totp = Some(value),
            Column::Notes => entry.notes = Some(value),
            Column::Folder(style) => entry.folder = folder(&value, *style),
            Column::Favorite => entry.favorite = is_true(&value),
            Column::Reprompt => entry.reprompt = is_true(&value),
            // Bitwarden writes the date it was archived, 1Password a yes or no.
            Column::Archived => entry.archived = !is_false(&value),
            Column::Fields => entry.fields.extend(bitwarden_fields(&value)),
            Column::Ignored => {}
            Column::Unknown => entry.fields.push(field(name, &value, true)),
        }
    }
    match (email, &entry.username) {
        (Some((_, email)), None) => entry.username = Some(email),
        (Some((name, email)), Some(username)) if *username != email => {
            entry.fields.push(field(name, &email, false));
        }
        _ => {}
    }
    entry
}

fn is_true(value: &str) -> bool {
    matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes")
}

fn is_false(value: &str) -> bool {
    matches!(value.trim().to_lowercase().as_str(), "0" | "false" | "no")
}

/// Bitwarden and Proton Pass put several addresses in one value, separated by commas. A comma is
/// also allowed inside an address, so it separates only when an address follows it.
fn split_urls(value: &str) -> Vec<Text> {
    let parts: Vec<&str> = value.split(',').map(str::trim).collect();
    if parts.iter().all(|part| part.contains("://")) {
        parts
            .into_iter()
            .map(|part| Zeroizing::new(part.to_owned()))
            .collect()
    } else {
        vec![Zeroizing::new(value.trim().to_owned())]
    }
}

fn folder(value: &str, style: FolderStyle) -> Option<String> {
    let path = match style {
        FolderStyle::Plain => value.to_owned(),
        FolderStyle::UnderRoot => value.split_once('/')?.1.to_owned(),
        FolderStyle::Backslash => value.replace('\\', "/"),
    };
    let path = path.trim();
    (!path.is_empty()).then(|| path.to_owned())
}

/// A line without `: ` continues the value above it. The export does not say which fields were
/// hidden, so all of them are.
fn bitwarden_fields(value: &str) -> Vec<DocField> {
    let mut fields: Vec<(&str, Text)> = Vec::new();
    for line in value.lines() {
        match (line.split_once(": "), fields.last_mut()) {
            (Some((name, value)), _) => fields.push((name, Zeroizing::new(value.to_owned()))),
            (None, Some((_, above))) => {
                *above = Zeroizing::new(format!("{}\n{line}", above.as_str()));
            }
            (None, None) => fields.push(("", Zeroizing::new(line.to_owned()))),
        }
    }
    fields
        .iter()
        .map(|(name, value)| field(name, value, true))
        .collect()
}

/// The records of RFC 4180 text: quoted values may hold delimiters, line breaks and doubled quotes.
struct Rows<'a> {
    rest: &'a str,
    delimiter: char,
    number: usize,
}

impl Iterator for Rows<'_> {
    type Item = Result<Vec<Text>, BackupProblem>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        self.number += 1;
        let mut row = Vec::new();
        loop {
            let Some((value, more)) = self.value() else {
                self.rest = "";
                return Some(Err(BackupProblem::CsvQuote(self.number)));
            };
            if row.len() == MAX_COLUMNS {
                self.rest = "";
                return Some(Err(BackupProblem::TooLarge));
            }
            row.push(value);
            if !more {
                return Some(Ok(row));
            }
        }
    }
}

impl Rows<'_> {
    /// The next value, and whether its row goes on; `None` when a quote is never closed.
    fn value(&mut self) -> Option<(Text, bool)> {
        let quoted = match self.rest.strip_prefix(QUOTE) {
            Some(inner) => {
                let end = closing_quote(inner)?;
                self.rest = &inner[end + QUOTE.len_utf8()..];
                inner[..end].replace("\"\"", "\"")
            }
            None => String::new(),
        };
        let mut value = Zeroizing::new(quoted);
        let end = self
            .rest
            .find([self.delimiter, '\n'])
            .unwrap_or(self.rest.len());
        value.push_str(self.rest[..end].trim_end_matches('\r'));
        let more = self.rest[end..].starts_with(self.delimiter);
        self.rest = self.rest.get(end + 1..).unwrap_or_default();
        Some((value, more))
    }
}

fn closing_quote(inner: &str) -> Option<usize> {
    let mut from = 0;
    loop {
        let quote = from + inner[from..].find(QUOTE)?;
        if !inner[quote + 1..].starts_with(QUOTE) {
            return Some(quote);
        }
        from = quote + 2;
    }
}

#[cfg(test)]
mod tests;
