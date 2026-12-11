//! Calls that change many items in one request. The server stops at the first item it refuses
//! without saying which ones it already changed, so a caller that gets an error must re-sync
//! instead of assuming either outcome.

use serde_json::json;

use super::Client;
use crate::Result;

/// The most ids one bulk request may carry: Bitwarden's server refuses longer lists.
pub const BULK_LIMIT: usize = 500;

/// What a bulk request does to every item it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkChange {
    /// Soft delete: into the trash.
    Trash,
    Restore,
    Archive,
    Unarchive,
    /// Permanent delete.
    Delete,
}

impl Client {
    /// `PUT /api/ciphers/move` with `{ids, folderId}`; `None` takes the items out of their folders.
    pub async fn move_ciphers(
        &self,
        access_token: &str,
        ids: &[impl AsRef<str>],
        folder_id: Option<&str>,
    ) -> Result<()> {
        let url = self.transport.endpoint(&["api", "ciphers", "move"])?;
        let body = json!({ "ids": id_list(ids), "folderId": folder_id });
        self.call_empty(
            self.transport
                .put(url)
                .bearer_auth(access_token)
                .json(&body),
        )
        .await
    }

    /// `PUT /api/ciphers/{delete,restore,archive,unarchive}` or `DELETE /api/ciphers`, each with
    /// `{ids}`. The changed items some of them send back are dropped: the caller re-syncs.
    pub async fn change_ciphers(
        &self,
        access_token: &str,
        change: BulkChange,
        ids: &[impl AsRef<str>],
    ) -> Result<()> {
        let body = json!({ "ids": id_list(ids) });
        let request = match change {
            BulkChange::Delete => self
                .transport
                .delete(self.transport.endpoint(&["api", "ciphers"])?),
            BulkChange::Trash => self.put_bulk("delete")?,
            BulkChange::Restore => self.put_bulk("restore")?,
            BulkChange::Archive => self.put_bulk("archive")?,
            BulkChange::Unarchive => self.put_bulk("unarchive")?,
        };
        self.call_empty(request.bearer_auth(access_token).json(&body))
            .await
    }

    fn put_bulk(&self, action: &str) -> Result<reqwest::RequestBuilder> {
        let url = self.transport.endpoint(&["api", "ciphers", action])?;
        Ok(self.transport.put(url))
    }
}

fn id_list(ids: &[impl AsRef<str>]) -> Vec<&str> {
    ids.iter().map(AsRef::as_ref).collect()
}
