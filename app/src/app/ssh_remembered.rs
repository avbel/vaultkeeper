//! Settings' list of SSH keys approved without asking again. The daemon owns the approvals and
//! pushes the full list on every change; this only formats it and sends "forget" back.

use chrono::{DateTime, Local, NaiveDateTime};
use slint::{ComponentHandle, ModelRc, VecModel};
use vk_ipc::SshRememberedKey;
use vk_vault::VaultService;

use super::App;
use crate::ui::{RememberedKeyRow, SettingsWindow};

/// Absolute times, so nothing on screen has to tick while Settings is open.
fn until_text(until: Option<NaiveDateTime>, forwarding: bool, now: NaiveDateTime) -> String {
    let when = until.map_or_else(
        || vk_i18n::t("ssh-remember-until-lock-short"),
        |until| {
            let time = until.format("%H:%M").to_string();
            let days = until.date().signed_duration_since(now.date()).num_days();
            match days {
                ..=0 => vk_i18n::t1("ssh-until-today", "time", time),
                1 => vk_i18n::t1("ssh-until-tomorrow", "time", time),
                _ => vk_i18n::t2(
                    "ssh-until-date",
                    "date",
                    until.format("%b %-d").to_string(),
                    "time",
                    time,
                ),
            }
        },
    );
    if forwarding {
        vk_i18n::t1("ssh-until-forwarding", "when", when)
    } else {
        when
    }
}

fn rows(keys: &[SshRememberedKey], now: NaiveDateTime) -> Vec<RememberedKeyRow> {
    keys.iter()
        .map(|key| {
            let until = key
                .until_unix
                .and_then(|secs| i64::try_from(secs).ok())
                .and_then(|secs| DateTime::from_timestamp(secs, 0))
                .map(|utc| utc.with_timezone(&Local).naive_local());
            RememberedKeyRow {
                cipher_id: key.cipher_id.as_str().into(),
                name: key.name.as_str().into(),
                until: until_text(until, key.forwarding, now).into(),
            }
        })
        .collect()
}

impl<S: VaultService> App<S> {
    pub(super) fn ssh_remembered_changed(&self, keys: Vec<SshRememberedKey>) {
        self.ssh_remembered.replace(keys);
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            self.show_remembered_keys(&window);
        }
    }

    pub(super) fn show_remembered_keys(&self, window: &SettingsWindow) {
        let rows = rows(&self.ssh_remembered.borrow(), Local::now().naive_local());
        window.set_remembered_keys(ModelRc::new(VecModel::from(rows)));
    }
}

#[cfg(test)]
mod tests {
    use chrono::NaiveDate;

    use super::*;

    fn at(day: u32, hour: u32, minute: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 12, day)
            .and_then(|date| date.and_hms_opt(hour, minute, 0))
            .expect("a valid date")
    }

    #[test]
    fn a_time_today_has_no_date() {
        assert_eq!(
            until_text(Some(at(19, 14, 35)), false, at(19, 14, 5)),
            "until 14:35"
        );
    }

    #[test]
    fn past_midnight_says_tomorrow() {
        assert_eq!(
            until_text(Some(at(20, 0, 10)), false, at(19, 23, 40)),
            "until tomorrow 00:10"
        );
    }

    #[test]
    fn until_lock_and_forwarding_are_spelled_out() {
        assert_eq!(until_text(None, false, at(19, 9, 0)), "until lock");
        assert_eq!(
            until_text(None, true, at(19, 9, 0)),
            "until lock · forwarding"
        );
    }
}
