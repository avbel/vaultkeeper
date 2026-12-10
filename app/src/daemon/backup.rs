//! When scheduled backups run. A backup needs the unlocked vault, so the timer sleeps until the
//! next one is due and looks again whenever the vault changes (an unlock, a finished sync), the
//! settings change or the machine wakes; it never ticks.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use vk_vault::{
    VaultService,
    model::{BackupMode, BackupRequest, BackupStatus, SessionState},
};

use super::Daemon;
use crate::backup::{BackupSettings, RETRY_AFTER_FAILURE, due_in};

/// After a run cut short (a lock, a lost connection), the next attempt waits at least this long.
const MIN_GAP: Duration = Duration::from_mins(1);

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Run,
    /// `None`: nothing to do until something changes.
    Wait(Option<Duration>),
}

/// What the vault looks like to the schedule.
struct Session {
    unlocked: bool,
    /// Online, with a full sync done since start: the backup holds the server's current data.
    synced: bool,
    status: Option<BackupStatus>,
}

fn decide(
    settings: &BackupSettings,
    session: &Session,
    now: SystemTime,
    since_attempt: Option<Duration>,
    gap: Duration,
) -> Step {
    if settings.active_folder().is_none() || !session.unlocked || !session.synced {
        return Step::Wait(None);
    }
    let Some(status) = session.status.as_ref().filter(|status| status.password_set) else {
        return Step::Wait(None);
    };
    let due = due_in(settings, status, now);
    if !due.is_zero() {
        return Step::Wait(Some(due));
    }
    match since_attempt {
        Some(since) if since < gap => Step::Wait(Some(gap.saturating_sub(since))),
        _ => Step::Run,
    }
}

pub(super) async fn run(daemon: Arc<Daemon>) {
    let mut last_attempt: Option<Instant> = None;
    let mut gap = MIN_GAP;
    loop {
        let settings = daemon.settings().backup.clone();
        let vault = daemon.vault();
        let session = Session {
            unlocked: matches!(vault.state(), SessionState::Unlocked { .. }),
            synced: !vault.is_offline() && vault.last_sync().is_some(),
            status: vault.backup_status().ok(),
        };
        let step = decide(
            &settings,
            &session,
            SystemTime::now(),
            last_attempt.map(|at| at.elapsed()),
            gap,
        );
        let wait = match step {
            Step::Run => {
                last_attempt = Some(Instant::now());
                // A run that reported success but left the status due (its result could not be
                // saved) must not repeat a full backup every minute.
                gap = if back_up(&daemon, &settings).await {
                    RETRY_AFTER_FAILURE
                } else {
                    MIN_GAP
                };
                continue;
            }
            Step::Wait(wait) => wait,
        };
        tokio::select! {
            () = super::core::sleep_or_forever(wait) => {}
            () = daemon.backup_wake().notified() => {}
        }
    }
}

/// How often the tray re-reads how old the last backup is.
const CLOCK: Duration = Duration::from_hours(1);

pub(super) async fn clock(daemon: Arc<Daemon>) {
    loop {
        tokio::time::sleep(CLOCK).await;
        daemon.tick_backup_clock();
    }
}

/// `true` when the vault reported a finished backup.
async fn back_up(daemon: &Daemon, settings: &BackupSettings) -> bool {
    let Some(folder) = settings.active_folder() else {
        return false;
    };
    let request = BackupRequest {
        folder: folder.clone(),
        mode: BackupMode::Scheduled {
            keep: settings.keep(),
        },
    };
    match daemon.vault().backup(request).await {
        Ok(outcome) if outcome.unchanged => {
            tracing::info!("backup: nothing changed");
            true
        }
        Ok(outcome) => {
            tracing::info!(
                items = outcome.items,
                skipped_items = outcome.skipped_items,
                attachments = outcome.attachments,
                skipped_attachments = outcome.skipped_attachments,
                "backup written"
            );
            true
        }
        Err(error) => {
            tracing::warn!(%error, "scheduled backup failed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::backup::BackupSchedule;

    fn settings() -> BackupSettings {
        BackupSettings {
            enabled: true,
            folder: Some(PathBuf::from("/backups")),
            schedule: BackupSchedule::Daily,
            keep: 7,
        }
    }

    fn session(password_set: bool) -> Session {
        Session {
            unlocked: true,
            synced: true,
            status: Some(BackupStatus {
                password_set,
                last_success: None,
                last_error: None,
                skipped: 0,
            }),
        }
    }

    #[test]
    fn runs_only_when_on_unlocked_synced_and_set_up() {
        let now = SystemTime::now();
        assert_eq!(
            decide(&settings(), &session(true), now, None, MIN_GAP),
            Step::Run
        );
        let off = BackupSettings {
            enabled: false,
            ..settings()
        };
        assert_eq!(
            decide(&off, &session(true), now, None, MIN_GAP),
            Step::Wait(None)
        );
        let no_folder = BackupSettings {
            folder: None,
            ..settings()
        };
        assert_eq!(
            decide(&no_folder, &session(true), now, None, MIN_GAP),
            Step::Wait(None)
        );
        assert_eq!(
            decide(&settings(), &session(false), now, None, MIN_GAP),
            Step::Wait(None)
        );
        let locked = Session {
            unlocked: false,
            ..session(true)
        };
        assert_eq!(
            decide(&settings(), &locked, now, None, MIN_GAP),
            Step::Wait(None)
        );
        let offline = Session {
            synced: false,
            ..session(true)
        };
        assert_eq!(
            decide(&settings(), &offline, now, None, MIN_GAP),
            Step::Wait(None)
        );
    }

    #[test]
    fn waits_until_due_and_never_retries_within_a_minute() {
        let now = SystemTime::now();
        let mut recent = session(true);
        if let Some(status) = recent.status.as_mut() {
            status.last_success = Some(now - Duration::from_hours(1));
        }
        assert_eq!(
            decide(&settings(), &recent, now, None, MIN_GAP),
            Step::Wait(Some(Duration::from_hours(23)))
        );
        assert_eq!(
            decide(
                &settings(),
                &session(true),
                now,
                Some(Duration::from_secs(20)),
                MIN_GAP
            ),
            Step::Wait(Some(Duration::from_secs(40)))
        );
        assert_eq!(
            decide(
                &settings(),
                &session(true),
                now,
                Some(Duration::from_mins(2)),
                MIN_GAP
            ),
            Step::Run
        );
        assert_eq!(
            decide(
                &settings(),
                &session(true),
                now,
                Some(Duration::from_mins(2)),
                RETRY_AFTER_FAILURE
            ),
            Step::Wait(Some(Duration::from_mins(58))),
            "a success that left the status due backs off for an hour"
        );
    }
}
