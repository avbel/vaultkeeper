//! `backups/<user_id>.json`: the backup password (an EncString under the user key,
//! so only an unlocked vault can use it) and how the scheduled backups went, which the tray reads
//! while the vault is locked.

use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    BackupProblem,
    model::{BackupFailure, BackupStatus},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BackupState {
    #[serde(default)]
    pub password: Option<String>,
    /// Unix seconds of the last scheduled backup that finished, or found nothing changed.
    #[serde(default)]
    pub last_success: Option<u64>,
    #[serde(default)]
    pub last_error: Option<StoredFailure>,
    /// [`super::export::digest`] of the data the last scheduled backup holds.
    #[serde(default)]
    pub last_digest: Option<String>,
    /// That backup's JSON; a new copy is written when it is gone, whatever the digest says.
    #[serde(default)]
    pub last_file: Option<PathBuf>,
    #[serde(default)]
    pub last_items: usize,
    /// Items and attachments the last scheduled backup left out.
    #[serde(default)]
    pub last_skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredFailure {
    pub message: String,
    /// Absent in older files; a reason another version wrote falls back to `message`.
    #[serde(default, deserialize_with = "known_problem")]
    pub problem: Option<BackupProblem>,
    pub at: u64,
}

impl BackupState {
    pub(crate) fn status(&self) -> BackupStatus {
        BackupStatus {
            password_set: self.password.is_some(),
            last_success: self.last_success.map(from_unix),
            skipped: self.last_skipped,
            last_error: self.last_error.as_ref().map(|failure| BackupFailure {
                message: failure.message.clone(),
                problem: failure.problem.clone(),
                at: from_unix(failure.at),
            }),
        }
    }
}

fn known_problem<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BackupProblem>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

fn from_unix(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_or_older_file_reads_as_not_configured() {
        let state: BackupState = serde_json::from_str("{}").expect("parse");
        assert_eq!(state.status(), BackupStatus::default());
        let state: BackupState =
            serde_json::from_str(r#"{"password":"2.x|y|z","lastSuccess":60,"future":1}"#)
                .expect("parse");
        let status = state.status();
        assert!(status.password_set);
        assert_eq!(
            status.last_success,
            Some(UNIX_EPOCH + Duration::from_mins(1))
        );
    }

    #[test]
    fn a_failure_keeps_its_reason_and_an_unknown_reason_keeps_its_text() {
        let failure = StoredFailure {
            message: "text".to_owned(),
            problem: Some(BackupProblem::FolderUnavailable("/mnt/usb".to_owned())),
            at: 60,
        };
        let json = serde_json::to_string(&failure).expect("serialize");
        let read: StoredFailure = serde_json::from_str(&json).expect("parse");
        assert_eq!(read.problem, failure.problem);
        for json in [
            r#"{"message":"text","at":60}"#,
            r#"{"message":"text","at":60,"problem":"FromTheFuture"}"#,
        ] {
            let read: StoredFailure = serde_json::from_str(json).expect("parse");
            assert_eq!((read.message.as_str(), read.problem), ("text", None));
        }
    }
}
