//! What an entry of another password manager becomes: a login, or a secure note when it holds
//! nothing a login would.

use std::collections::BTreeSet;

use vk_api::models::cipher_type;
use zeroize::Zeroizing;

use super::document::{
    DocField, DocFolder, DocHistory, DocItem, DocLogin, DocSecureNote, DocUri, Document, Text,
};

const TEXT_FIELD: u8 = 0;
const HIDDEN_FIELD: u8 = 1;

/// One entry of the file; empty values count as missing.
#[derive(Default)]
pub(super) struct Entry {
    pub name: Option<Text>,
    pub username: Option<Text>,
    pub password: Option<Text>,
    pub totp: Option<Text>,
    pub uris: Vec<Text>,
    pub notes: Option<Text>,
    /// Nested folders are spelled `Parent/Child`, as Bitwarden does.
    pub folder: Option<String>,
    pub favorite: bool,
    pub reprompt: bool,
    pub archived: bool,
    pub fields: Vec<DocField>,
    pub history: Vec<DocHistory>,
}

pub(super) fn field(name: &str, value: &str, hidden: bool) -> DocField {
    DocField {
        name: Some(Zeroizing::new(name.to_owned())),
        value: Some(Zeroizing::new(value.to_owned())),
        kind: if hidden { HIDDEN_FIELD } else { TEXT_FIELD },
        linked_id: None,
    }
}

impl Entry {
    fn into_item(self) -> DocItem {
        let is_login = self.username.is_some()
            || self.password.is_some()
            || self.totp.is_some()
            || !self.uris.is_empty();
        let name = self
            .name
            .or_else(|| self.uris.first().map(|uri| site_name(uri)))
            .or_else(|| self.username.clone());
        let mut item = DocItem {
            kind: cipher_type::SECURE_NOTE,
            name,
            notes: self.notes,
            folder_id: self.folder,
            favorite: self.favorite,
            reprompt: u8::from(self.reprompt),
            archived_date: self.archived.then(String::new),
            fields: Some(self.fields),
            ..DocItem::default()
        };
        if is_login {
            item.kind = cipher_type::LOGIN;
            item.password_history = Some(self.history);
            item.login = Some(DocLogin {
                username: self.username,
                password: self.password,
                totp: self.totp,
                uris: Some(
                    self.uris
                        .into_iter()
                        .map(|uri| DocUri {
                            uri: Some(uri),
                            match_rule: None,
                        })
                        .collect(),
                ),
                fido2_credentials: None,
            });
        } else {
            item.secure_note = Some(DocSecureNote::default());
        }
        item
    }
}

/// The host of a web address, or the address itself when it has none.
fn site_name(uri: &str) -> Text {
    let host = url::Url::parse(uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));
    Zeroizing::new(host.unwrap_or_else(|| uri.to_owned()))
}

/// The folders are the ones the entries name; a folder's path is its id.
pub(super) fn document(entries: Vec<Entry>) -> Document {
    let paths: BTreeSet<&str> = entries
        .iter()
        .filter_map(|entry| entry.folder.as_deref())
        .collect();
    let folders = paths
        .into_iter()
        .map(|path| DocFolder {
            id: path.to_owned(),
            name: Zeroizing::new(path.to_owned()),
        })
        .collect();
    Document {
        folders,
        items: entries.into_iter().map(Entry::into_item).collect(),
    }
}
