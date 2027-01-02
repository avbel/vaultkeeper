//! When the daemon locks the vault: after `lock_timeout` without user activity (wall clock, so
//! time asleep counts), and on sleep or screen lock when `lock_on_sleep` is set, independently.
//! With `logout_on_timeout` the timeout logs the account out instead.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use vk_platform::power::PowerEvent;
use vk_vault::LastUnlock;

use crate::settings::{LockTimeout, Settings};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockCheck {
    LockNow,
    LogOutNow,
    /// Look again after this long (the activity may have moved on by then).
    After(Duration),
    /// No timer (nothing to lock or log out, or the timeout is "never").
    Never,
}

/// The settings the timer follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutRule {
    pub after: LockTimeout,
    pub log_out: bool,
}

impl From<&Settings> for TimeoutRule {
    fn from(settings: &Settings) -> Self {
        Self {
            after: settings.lock_timeout,
            log_out: settings.logout_on_timeout,
        }
    }
}

#[must_use]
pub fn check(rule: TimeoutRule, last_activity: SystemTime, now: SystemTime) -> LockCheck {
    let LockTimeout::Minutes(minutes) = rule.after else {
        return LockCheck::Never;
    };
    let limit = Duration::from_secs(u64::from(minutes) * 60);
    // A clock set back reads as "just now", never as a lock.
    let idle = now.duration_since(last_activity).unwrap_or_default();
    match limit.checked_sub(idle) {
        Some(left) if !left.is_zero() => LockCheck::After(left),
        _ if rule.log_out => LockCheck::LogOutNow,
        _ => LockCheck::LockNow,
    }
}

/// What the timer has to do about the active account.
///
/// The unlock counts as activity before the timeout is evaluated, so an unlock without keyboard or
/// mouse input (an SSH request answered with Touch ID after a long idle) never locks again at once,
/// whichever of the timer and the state loop runs first.
///
/// When the timeout logs out, it goes on after a lock: most sessions are locked by sleep or the
/// screen lock before the timeout, and would otherwise never be logged out. An account not unlocked
/// since the start has no `unlock`, so one that waits locked after a login to the computer stays
/// logged in.
#[must_use]
pub fn look(
    unlock: Option<LastUnlock>,
    rule: TimeoutRule,
    activity: &Activity,
    now: SystemTime,
) -> LockCheck {
    match unlock {
        Some(unlock) if unlock.open || rule.log_out => {
            activity.touch_at(unlock.at);
            check(rule, activity.last(), now)
        }
        _ => LockCheck::Never,
    }
}

/// Whether `event` locks the vault right away.
#[must_use]
pub const fn locks_on(event: PowerEvent, lock_on_sleep: bool) -> bool {
    lock_on_sleep && matches!(event, PowerEvent::WillSleep | PowerEvent::ScreenLocked)
}

/// The last user action, as unix seconds; updated from any thread without waking the timer.
#[derive(Debug)]
pub struct Activity(AtomicU64);

impl Activity {
    #[must_use]
    pub fn new() -> Self {
        let activity = Self(AtomicU64::new(0));
        activity.touch();
        activity
    }

    pub fn touch(&self) {
        self.touch_at(SystemTime::now());
    }

    /// Never moves the last activity back.
    pub fn touch_at(&self, now: SystemTime) {
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.0.fetch_max(seconds, Ordering::Relaxed);
    }

    #[must_use]
    pub fn last(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_762_600_000 + seconds)
    }

    const fn lock_after(minutes: u16) -> TimeoutRule {
        TimeoutRule {
            after: LockTimeout::Minutes(minutes),
            log_out: false,
        }
    }

    const fn log_out_after(minutes: u16) -> TimeoutRule {
        TimeoutRule {
            after: LockTimeout::Minutes(minutes),
            log_out: true,
        }
    }

    fn open_since(seconds: u64) -> LastUnlock {
        LastUnlock {
            at: at(seconds),
            open: true,
        }
    }

    fn locked_after_unlock_at(seconds: u64) -> LastUnlock {
        LastUnlock {
            at: at(seconds),
            open: false,
        }
    }

    #[test]
    fn minutes_count_from_the_last_activity() {
        let fifteen = lock_after(15);
        assert_eq!(
            check(fifteen, at(0), at(0)),
            LockCheck::After(Duration::from_mins(15))
        );
        assert_eq!(
            check(fifteen, at(0), at(600)),
            LockCheck::After(Duration::from_mins(5))
        );
        assert_eq!(check(fifteen, at(0), at(900)), LockCheck::LockNow);
        assert_eq!(
            check(fifteen, at(0), at(7200)),
            LockCheck::LockNow,
            "asleep for two hours"
        );
        assert_eq!(
            check(lock_after(1), at(30), at(0)),
            LockCheck::After(Duration::from_mins(1)),
            "a clock set back never locks"
        );
    }

    #[test]
    fn never_has_no_timer() {
        assert_eq!(
            check(
                TimeoutRule {
                    after: LockTimeout::Never,
                    log_out: true
                },
                at(0),
                at(99_999)
            ),
            LockCheck::Never
        );
    }

    #[test]
    fn sleep_and_screen_lock_lock_when_the_setting_is_on() {
        assert!(locks_on(PowerEvent::WillSleep, true));
        assert!(locks_on(PowerEvent::ScreenLocked, true));
        assert!(!locks_on(PowerEvent::DidWake, true));
        assert!(!locks_on(PowerEvent::ScreenUnlocked, true));
        assert!(!locks_on(PowerEvent::WillSleep, false));
        assert!(!locks_on(PowerEvent::ScreenLocked, false));
    }

    fn idle_since(time: SystemTime) -> Activity {
        let activity = Activity(AtomicU64::new(0));
        activity.touch_at(time);
        activity
    }

    #[test]
    fn an_unlock_after_a_long_idle_restarts_the_timeout() {
        let fifteen = lock_after(15);
        let activity = idle_since(at(0));
        assert_eq!(look(None, fifteen, &activity, at(1200)), LockCheck::Never);
        // The state loop has not touched the activity yet: the timer must not lock on the
        // 20-minute-old value.
        assert_eq!(
            look(Some(open_since(1200)), fifteen, &activity, at(1200)),
            LockCheck::After(Duration::from_mins(15))
        );
        assert_eq!(activity.last(), at(1200));
        assert_eq!(
            look(Some(open_since(1200)), fifteen, &activity, at(1200 + 900)),
            LockCheck::LockNow,
            "idle for the timeout after the unlock"
        );
    }

    #[test]
    fn an_unlock_seen_before_is_not_activity_again() {
        let fifteen = lock_after(15);
        let activity = idle_since(at(0));
        assert_eq!(
            look(Some(open_since(60)), fifteen, &activity, at(60)),
            LockCheck::After(Duration::from_mins(15))
        );
        assert_eq!(
            look(Some(open_since(60)), fifteen, &activity, at(960)),
            LockCheck::LockNow
        );
        assert_eq!(
            look(Some(open_since(2000)), fifteen, &activity, at(2000)),
            LockCheck::After(Duration::from_mins(15)),
            "the next unlock counts again"
        );
    }

    #[test]
    fn with_log_out_the_timeout_logs_out_an_unlocked_vault() {
        let activity = idle_since(at(0));
        assert_eq!(
            look(Some(open_since(0)), log_out_after(15), &activity, at(0)),
            LockCheck::After(Duration::from_mins(15))
        );
        assert_eq!(
            look(Some(open_since(0)), log_out_after(15), &activity, at(900)),
            LockCheck::LogOutNow
        );
    }

    #[test]
    fn with_log_out_the_timeout_goes_on_after_a_lock() {
        let activity = idle_since(at(0));
        let locked = Some(locked_after_unlock_at(0));
        assert_eq!(
            look(locked, log_out_after(15), &activity, at(300)),
            LockCheck::After(Duration::from_mins(10)),
            "locked by sleep after five minutes"
        );
        assert_eq!(
            look(locked, log_out_after(15), &activity, at(7200)),
            LockCheck::LogOutNow,
            "woken two hours later"
        );
        assert_eq!(
            look(locked, lock_after(15), &activity, at(7200)),
            LockCheck::Never,
            "without the option a locked vault has no timer"
        );
    }

    #[test]
    fn a_lock_right_after_the_unlock_still_counts_the_timeout_from_the_unlock() {
        let activity = idle_since(at(0));
        assert_eq!(
            look(
                Some(locked_after_unlock_at(7200)),
                log_out_after(15),
                &activity,
                at(7260)
            ),
            LockCheck::After(Duration::from_mins(14))
        );
    }

    #[test]
    fn an_account_not_unlocked_since_the_start_is_not_logged_out() {
        let activity = idle_since(at(0));
        assert_eq!(
            look(None, log_out_after(15), &activity, at(7200)),
            LockCheck::Never
        );
    }

    #[test]
    fn activity_never_moves_back() {
        let activity = idle_since(at(100));
        activity.touch_at(at(50));
        assert_eq!(activity.last(), at(100));
    }

    #[test]
    fn activity_moves_forward() {
        let activity = Activity::new();
        let first = activity.last();
        assert!(
            SystemTime::now().duration_since(first).unwrap_or_default() < Duration::from_secs(2)
        );
        activity.touch();
        assert!(activity.last() >= first);
    }
}
