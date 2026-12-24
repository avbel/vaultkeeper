//! Scheduled backups: the settings, when the next run is due and what the tray says about it.
//! The run itself is `VaultService::backup`; the daemon decides when (see `daemon::backup`).

use std::{
    path::PathBuf,
    time::{Duration, SystemTime},
};

use serde::{Deserialize, Serialize};
use vk_vault::model::BackupStatus;

const DAY: Duration = Duration::from_hours(24);
/// A failed run is tried again after this long, or at once on "Back up now".
pub const RETRY_AFTER_FAILURE: Duration = Duration::from_hours(1);
pub const KEEP_MIN: u16 = 1;
pub const KEEP_MAX: u16 = 99;
const DEFAULT_KEEP: u16 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupSchedule {
    Daily,
    #[default]
    Weekly,
}

impl BackupSchedule {
    #[must_use]
    pub const fn interval(self) -> Duration {
        match self {
            Self::Daily => DAY,
            Self::Weekly => Duration::from_hours(24 * 7),
        }
    }

    #[must_use]
    pub const fn index(self) -> i32 {
        match self {
            Self::Daily => 0,
            Self::Weekly => 1,
        }
    }

    #[must_use]
    pub const fn from_index(index: i32) -> Self {
        if index == 0 {
            Self::Daily
        } else {
            Self::Weekly
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupSettings {
    pub enabled: bool,
    /// Must exist when a backup runs; an unplugged drive is reported, never created.
    pub folder: Option<PathBuf>,
    pub schedule: BackupSchedule,
    /// How many scheduled backups stay in the folder.
    pub keep: u16,
}

impl Default for BackupSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            folder: None,
            schedule: BackupSchedule::default(),
            keep: DEFAULT_KEEP,
        }
    }
}

impl BackupSettings {
    #[must_use]
    pub fn keep(&self) -> u32 {
        u32::from(self.keep.clamp(KEEP_MIN, KEEP_MAX))
    }

    /// The folder when scheduled backups are on and one is chosen.
    #[must_use]
    pub fn active_folder(&self) -> Option<&PathBuf> {
        self.folder.as_ref().filter(|_| self.enabled)
    }
}

/// A failure newer than the last success, which is what the tray and the retry go by.
fn open_failure(status: &BackupStatus) -> Option<&vk_vault::model::BackupFailure> {
    status.last_error.as_ref().filter(|failure| {
        status
            .last_success
            .is_none_or(|success| failure.at > success)
    })
}

fn failure_text(failure: &vk_vault::model::BackupFailure) -> String {
    failure.problem.as_ref().map_or_else(
        || failure.message.clone(),
        |problem| crate::viewmodel::backup_problem_text(problem).to_string(),
    )
}

/// How long until the next scheduled run is due; zero when it is due now.
#[must_use]
pub fn due_in(settings: &BackupSettings, status: &BackupStatus, now: SystemTime) -> Duration {
    let next = match (open_failure(status), status.last_success) {
        (Some(failure), _) => failure.at + RETRY_AFTER_FAILURE,
        (None, Some(success)) => success + settings.schedule.interval(),
        (None, None) => return Duration::ZERO,
    };
    next.duration_since(now).unwrap_or_default()
}

/// The tray's warning about the active account's backups, if there is one to give: not set up,
/// failed, or older than twice the schedule.
#[must_use]
pub fn tray_warning(
    settings: &BackupSettings,
    status: Option<&BackupStatus>,
    now: SystemTime,
) -> Option<String> {
    if !settings.enabled {
        return None;
    }
    let status = status?;
    if settings.folder.is_none() || !status.password_set {
        return Some(vk_i18n::t("backup-tray-not-set-up"));
    }
    if let Some(failure) = open_failure(status) {
        return Some(vk_i18n::t1(
            "backup-tray-failed",
            "error",
            failure_text(failure),
        ));
    }
    let Some(success) = status.last_success else {
        return Some(vk_i18n::t("backup-tray-no-backup-yet"));
    };
    let age = now.duration_since(success).unwrap_or_default();
    if age > settings.schedule.interval() * 2 {
        let days = age.as_secs() / DAY.as_secs();
        return Some(vk_i18n::tn(
            "backup-tray-days-ago",
            "days",
            i64::try_from(days).unwrap_or(i64::MAX),
        ));
    }
    (status.skipped > 0).then(|| left_out(status.skipped))
}

fn left_out(skipped: usize) -> String {
    vk_i18n::tn(
        "backup-tray-skipped",
        "count",
        i64::try_from(skipped).unwrap_or(i64::MAX),
    )
}

/// Shorter passwords are refused; the file may sit in a cloud folder for years.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Why a new backup or export password can't be used, if it can't.
#[must_use]
pub fn password_problem(password: &str, repeat: &str) -> Option<vk_i18n::Message> {
    if password != repeat {
        Some(vk_i18n::msg("backup-password-mismatch"))
    } else if password.chars().count() < MIN_PASSWORD_CHARS {
        Some(vk_i18n::msg("backup-password-too-short"))
    } else {
        None
    }
}

/// The Settings line about the active account's backups, and whether it reports a failure.
#[must_use]
pub fn status_text(status: &BackupStatus, now: chrono::NaiveDateTime) -> (String, bool) {
    if let Some(failure) = open_failure(status) {
        return (
            vk_i18n::t1("backup-status-failed", "error", failure_text(failure)),
            true,
        );
    }
    if !status.password_set {
        return (vk_i18n::t("backup-status-set-password"), false);
    }
    match status.last_success.map(crate::viewmodel::local_time) {
        None => (vk_i18n::t("backup-status-none-yet"), false),
        Some(last) if last.date() == now.date() => (
            vk_i18n::t1("backup-status-today", "time", crate::dates::clock(last)),
            false,
        ),
        Some(last) => (
            vk_i18n::t1("backup-status-at", "time", crate::dates::full(last)),
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use vk_vault::model::BackupFailure;

    use super::*;

    fn at(hours: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_hours(hours)
    }

    fn enabled(schedule: BackupSchedule) -> BackupSettings {
        BackupSettings {
            enabled: true,
            folder: Some(PathBuf::from("/backups")),
            schedule,
            keep: 7,
        }
    }

    fn status(success: Option<u64>, failure: Option<u64>) -> BackupStatus {
        BackupStatus {
            password_set: true,
            last_success: success.map(at),
            last_error: failure.map(|hours| BackupFailure {
                message: "The backup folder /Volumes/USB is not available".to_owned(),
                problem: None,
                at: at(hours),
            }),
            skipped: 0,
        }
    }

    #[test]
    fn the_first_backup_is_due_at_once_and_the_next_one_a_schedule_later() {
        let daily = enabled(BackupSchedule::Daily);
        assert_eq!(due_in(&daily, &status(None, None), at(100)), Duration::ZERO);
        assert_eq!(
            due_in(&daily, &status(Some(100), None), at(110)),
            Duration::from_hours(14)
        );
        assert_eq!(
            due_in(&daily, &status(Some(100), None), at(130)),
            Duration::ZERO
        );
        let weekly = enabled(BackupSchedule::Weekly);
        assert_eq!(
            due_in(&weekly, &status(Some(100), None), at(100)),
            Duration::from_hours(168)
        );
    }

    #[test]
    fn a_failure_is_retried_after_an_hour_and_an_old_one_is_ignored() {
        let daily = enabled(BackupSchedule::Daily);
        assert_eq!(
            due_in(&daily, &status(Some(100), Some(120)), at(120)),
            RETRY_AFTER_FAILURE
        );
        // Succeeded since: the schedule counts from the success.
        assert_eq!(
            due_in(&daily, &status(Some(130), Some(120)), at(130)),
            Duration::from_hours(24)
        );
    }

    #[test]
    fn the_tray_warns_only_when_on_and_something_is_wrong() {
        let daily = enabled(BackupSchedule::Daily);
        let now = at(1000);
        assert_eq!(
            tray_warning(&BackupSettings::default(), Some(&status(None, None)), now),
            None
        );
        assert_eq!(
            tray_warning(&daily, Some(&status(Some(990), None)), now),
            None
        );
        assert_eq!(
            tray_warning(&daily, Some(&status(Some(960), None)), now),
            None
        );
        assert_eq!(
            tray_warning(&daily, Some(&status(Some(951), None)), now).as_deref(),
            Some("Last backup 2 days ago")
        );
        assert_eq!(
            tray_warning(&daily, Some(&status(None, None)), now).as_deref(),
            Some("No backup yet — unlock to back up")
        );
        assert_eq!(
            tray_warning(&daily, Some(&status(Some(990), Some(995))), now).as_deref(),
            Some("Backup failed: The backup folder /Volumes/USB is not available")
        );
        let no_password = BackupStatus {
            password_set: false,
            ..status(None, None)
        };
        assert_eq!(
            tray_warning(&daily, Some(&no_password), now).as_deref(),
            Some("Backups are not set up — open Settings")
        );
        assert_eq!(tray_warning(&daily, None, now), None, "logged out");
        let partial = BackupStatus {
            skipped: 3,
            ..status(Some(990), None)
        };
        assert_eq!(
            tray_warning(&daily, Some(&partial), now).as_deref(),
            Some("Last backup left out 3 unreadable items, web addresses or files")
        );
    }

    #[test]
    fn passwords_must_match_and_be_long_enough() {
        assert_eq!(password_problem("abcdefgh", "abcdefgh"), None);
        assert_eq!(
            password_problem("abcdefgh", "abcdefgx")
                .map(|text| text.to_string())
                .as_deref(),
            Some("The two passwords differ")
        );
        assert_eq!(
            password_problem("short", "short")
                .map(|text| text.to_string())
                .as_deref(),
            Some("Use at least 8 characters")
        );
        assert_eq!(
            password_problem("ääääääää", "ääääääää"),
            None,
            "characters, not bytes"
        );
    }

    #[test]
    fn the_settings_line_names_the_failure_first() {
        let now = crate::viewmodel::local_time(at(1000));
        assert_eq!(
            status_text(&status(Some(990), Some(995)), now),
            (
                "Last backup failed: The backup folder /Volumes/USB is not available".to_owned(),
                true
            )
        );
        let unset = BackupStatus::default();
        assert_eq!(
            status_text(&unset, now),
            ("Set a backup password to start".to_owned(), false)
        );
        assert_eq!(
            status_text(&status(None, None), now),
            ("No backup yet".to_owned(), false)
        );
        let (today, failed) = status_text(&status(Some(1000), None), now);
        assert!(today.starts_with("Last backup today, "), "{today}");
        assert!(!failed);
        let (older, _) = status_text(&status(Some(900), None), now);
        assert!(
            older.starts_with("Last backup ") && !older.contains("today"),
            "{older}"
        );
    }

    #[test]
    fn keep_is_clamped_and_old_settings_files_load() {
        let settings: BackupSettings = serde_json::from_str(r#"{"keep": 0}"#).expect("parse");
        assert_eq!(settings.keep(), 1);
        assert_eq!(settings.schedule, BackupSchedule::Weekly);
        assert!(!settings.enabled);
        let settings: BackupSettings = serde_json::from_str(r#"{"keep": 500}"#).expect("parse");
        assert_eq!(settings.keep(), 99);
    }
}
