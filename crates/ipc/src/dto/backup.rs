//! Wire mirror of the backup calls. Paths cross as bytes, like attachment paths.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use vk_vault::model::{BackupFailure, BackupOutcome, BackupStatus, RestoreOutcome};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStatusDto {
    pub password_set: bool,
    /// Unix seconds.
    pub last_success: Option<u64>,
    pub last_error: Option<(String, Option<vk_vault::BackupProblem>, u64)>,
    pub skipped: u64,
}

#[derive(Serialize, Deserialize)]
pub enum BackupModeDto {
    Scheduled {
        keep: u32,
    },
    Export {
        master_password: Zeroizing<String>,
        password: Zeroizing<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupOutcomeDto {
    pub file: Vec<u8>,
    pub attachments_file: Option<Vec<u8>>,
    pub items: u64,
    pub skipped_items: u64,
    pub attachments: u64,
    pub skipped_attachments: u64,
    pub unchanged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreOutcomeDto {
    pub restored: u64,
    pub folders_created: u64,
    pub attachments: u64,
    pub already_present: u64,
    pub in_trash: u64,
    pub skipped_items: u64,
    pub skipped_attachments: u64,
    pub attachments_missing: bool,
    pub stopped: Option<vk_vault::RestoreStop>,
}

fn count_to_wire(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn count_from_wire(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

impl From<RestoreOutcome> for RestoreOutcomeDto {
    fn from(outcome: RestoreOutcome) -> Self {
        Self {
            restored: count_to_wire(outcome.restored),
            folders_created: count_to_wire(outcome.folders_created),
            attachments: count_to_wire(outcome.attachments),
            already_present: count_to_wire(outcome.already_present),
            in_trash: count_to_wire(outcome.in_trash),
            skipped_items: count_to_wire(outcome.skipped_items),
            skipped_attachments: count_to_wire(outcome.skipped_attachments),
            attachments_missing: outcome.attachments_missing,
            stopped: outcome.stopped,
        }
    }
}

impl From<RestoreOutcomeDto> for RestoreOutcome {
    fn from(outcome: RestoreOutcomeDto) -> Self {
        Self {
            restored: count_from_wire(outcome.restored),
            folders_created: count_from_wire(outcome.folders_created),
            attachments: count_from_wire(outcome.attachments),
            already_present: count_from_wire(outcome.already_present),
            in_trash: count_from_wire(outcome.in_trash),
            skipped_items: count_from_wire(outcome.skipped_items),
            skipped_attachments: count_from_wire(outcome.skipped_attachments),
            attachments_missing: outcome.attachments_missing,
            stopped: outcome.stopped,
        }
    }
}

fn unix(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn from_unix(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

impl From<BackupStatus> for BackupStatusDto {
    fn from(status: BackupStatus) -> Self {
        Self {
            password_set: status.password_set,
            last_success: status.last_success.map(unix),
            last_error: status
                .last_error
                .map(|failure| (failure.message, failure.problem, unix(failure.at))),
            skipped: u64::try_from(status.skipped).unwrap_or(u64::MAX),
        }
    }
}

impl From<BackupStatusDto> for BackupStatus {
    fn from(status: BackupStatusDto) -> Self {
        Self {
            password_set: status.password_set,
            last_success: status.last_success.map(from_unix),
            last_error: status
                .last_error
                .map(|(message, problem, at)| BackupFailure {
                    message,
                    problem,
                    at: from_unix(at),
                }),
            skipped: usize::try_from(status.skipped).unwrap_or(usize::MAX),
        }
    }
}

pub(crate) fn outcome_to_wire(
    outcome: &BackupOutcome,
    path_bytes: impl Fn(&std::path::Path) -> Vec<u8>,
) -> BackupOutcomeDto {
    let count = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
    BackupOutcomeDto {
        file: path_bytes(&outcome.file),
        attachments_file: outcome.attachments_file.as_deref().map(&path_bytes),
        items: count(outcome.items),
        skipped_items: count(outcome.skipped_items),
        attachments: count(outcome.attachments),
        skipped_attachments: count(outcome.skipped_attachments),
        unchanged: outcome.unchanged,
    }
}

pub(crate) fn outcome_from_wire(
    outcome: BackupOutcomeDto,
    os_path: impl Fn(Vec<u8>) -> std::path::PathBuf,
) -> BackupOutcome {
    let count = |value: u64| usize::try_from(value).unwrap_or(usize::MAX);
    BackupOutcome {
        file: os_path(outcome.file),
        attachments_file: outcome.attachments_file.map(&os_path),
        items: count(outcome.items),
        skipped_items: count(outcome.skipped_items),
        attachments: count(outcome.attachments),
        skipped_attachments: count(outcome.skipped_attachments),
        unchanged: outcome.unchanged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trips_to_the_second() {
        let status = BackupStatus {
            password_set: true,
            last_success: Some(from_unix(1_800_000_000)),
            last_error: Some(BackupFailure {
                message: "The backup folder is not available".to_owned(),
                problem: Some(vk_vault::BackupProblem::FolderUnavailable(
                    "/mnt/usb".to_owned(),
                )),
                at: from_unix(1_800_000_100),
            }),
            skipped: 4,
        };
        assert_eq!(
            BackupStatus::from(BackupStatusDto::from(status.clone())),
            status
        );
        assert_eq!(
            BackupStatus::from(BackupStatusDto::from(BackupStatus::default())),
            BackupStatus::default()
        );
    }

    #[test]
    fn restore_outcome_round_trips() {
        let outcome = RestoreOutcome {
            restored: 12,
            folders_created: 2,
            attachments: 3,
            already_present: 40,
            in_trash: 1,
            skipped_items: 4,
            skipped_attachments: 5,
            attachments_missing: true,
            stopped: Some(vk_vault::RestoreStop::Locked),
        };
        assert_eq!(
            RestoreOutcome::from(RestoreOutcomeDto::from(outcome.clone())),
            outcome
        );
    }
}
