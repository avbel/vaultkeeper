//! Settings → Browsers: the master switch, per-browser installs, fill and save options and the
//! list of paired browsers.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use slint::{ModelRc, VecModel};
use vk_ipc::browser::protocol::KnownBrowser;
use vk_vault::VaultService;

use super::{App, handler};
use crate::{
    browser_status,
    daemon::browser::{manifests::ManifestBrowser, pairing::PairingEntry, usage::Usage},
    settings::{BrowserMatch, Settings},
    ui::{DetectedBrowserRow, PairedBrowserRow, SettingsWindow},
    viewmodel::{local_time, short_time},
};

/// A pairing idle this long is pointed out as one that may be left over.
const IDLE_HINT_SECS: u64 = 90 * 86_400;

/// What the row says about a paired browser's use, and the hint when it has sat idle for 3
/// months. Without a record, a browser paired before recording began was perhaps used then.
fn usage_line(
    entry: &PairingEntry,
    usage: Option<&Usage>,
    now: u64,
    format: impl Fn(u64) -> String,
) -> (String, String) {
    let last = usage.and_then(|usage| usage.used.get(&entry.public_key).copied());
    let (text, idle_since) = match (last, usage) {
        (Some(last), _) => (
            vk_i18n::t1("settings-browser-last-used", "time", format(last)),
            Some(last),
        ),
        (None, Some(usage)) if entry.added >= usage.since => {
            (vk_i18n::t("settings-browser-never-used"), Some(entry.added))
        }
        (None, Some(usage)) => (
            vk_i18n::t("settings-browser-not-used-since-update"),
            Some(usage.since),
        ),
        (None, None) => (vk_i18n::t("settings-browser-not-used-since-update"), None),
    };
    let idle = idle_since.is_some_and(|since| now.saturating_sub(since) >= IDLE_HINT_SECS);
    (
        text,
        if idle {
            vk_i18n::t("settings-browser-idle-hint")
        } else {
            String::new()
        },
    )
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn detected_rows(installed: &[ManifestBrowser], settings: &Settings) -> Vec<DetectedBrowserRow> {
    ManifestBrowser::ALL
        .into_iter()
        .zip(0..)
        .filter(|(browser, _)| installed.contains(browser))
        .map(|(browser, index)| DetectedBrowserRow {
            index,
            name: browser.identity().display_name().into(),
            note: if browser.verifiable() {
                String::new()
            } else {
                vk_i18n::t("settings-browser-unverifiable")
            }
            .into(),
            on: browser.switch(settings),
        })
        .collect()
}

/// Safari has no manifest to write, so it is not in `ManifestBrowser::ALL`; its row comes after
/// those.
fn safari_index() -> i32 {
    i32::try_from(ManifestBrowser::ALL.len()).unwrap_or(i32::MAX)
}

fn safari_row(settings: &Settings) -> DetectedBrowserRow {
    DetectedBrowserRow {
        index: safari_index(),
        name: KnownBrowser::Safari.display_name().into(),
        note: vk_i18n::t("settings-browser-safari-note").into(),
        on: settings.browser_safari,
    }
}

fn browser_at(index: i32) -> Option<ManifestBrowser> {
    ManifestBrowser::ALL
        .get(usize::try_from(index).ok()?)
        .copied()
}

const fn match_index(mode: BrowserMatch) -> i32 {
    match mode {
        BrowserMatch::Domain => 0,
        BrowserMatch::Host => 1,
    }
}

const fn match_mode(index: i32) -> BrowserMatch {
    if index == 1 {
        BrowserMatch::Host
    } else {
        BrowserMatch::Domain
    }
}

fn show_state(window: &SettingsWindow, settings: &Settings) {
    window.set_browser_integration(settings.browser_integration);
    window.set_browser_state(
        browser_status::state_line(
            settings.browser_integration,
            browser_status::start_blocker(),
        )
        .into(),
    );
}

impl<S: VaultService> App<S> {
    pub(super) fn fill_browser_settings(&self, window: &SettingsWindow, settings: &Settings) {
        show_state(window, settings);
        let installed = self.hooks.browsers.installed();
        let safari = crate::os::safari::is_bundled().then(|| safari_row(settings));
        let rows: Vec<_> = detected_rows(&installed, settings)
            .into_iter()
            .chain(safari)
            .collect();
        window.set_detected_browsers(ModelRc::new(VecModel::from(rows)));
        window.set_browser_unverified(settings.browser_unverified);
        window.set_browser_biometric(settings.browser_touch_id);
        window.set_browser_save_prompts(settings.browser_save_prompts);
        window.set_browser_copy_totp(settings.browser_copy_totp);
        window.set_browser_fill_single(settings.browser_fill_single);
        window.set_browser_autofill(settings.browser_autofill);
        window.set_browser_passkeys(settings.browser_passkeys);
        window.set_browser_match_index(match_index(settings.browser_default_match));
        self.show_paired_browsers(window);
    }

    fn show_paired_browsers(&self, window: &SettingsWindow) {
        let usage = self.hooks.browsers.usage();
        let now = SystemTime::now();
        let local_now = local_time(now);
        let format = |secs| {
            short_time(
                local_time(UNIX_EPOCH + Duration::from_secs(secs)),
                local_now,
            )
        };
        let rows: Vec<PairedBrowserRow> = self
            .hooks
            .browsers
            .paired()
            .into_iter()
            .map(|entry| {
                let (used, hint) = usage_line(&entry, usage.as_ref(), unix_secs(now), format);
                PairedBrowserRow {
                    name: crate::viewmodel::browser_name(
                        entry.browser.display_name(),
                        "browser-unverified",
                    )
                    .into(),
                    fingerprint: entry.fingerprint.into(),
                    key: entry.public_key.into(),
                    used: used.into(),
                    hint: hint.into(),
                }
            })
            .collect();
        window.set_paired_browsers(ModelRc::new(VecModel::from(rows)));
    }

    pub(super) fn bind_browser_settings(&self, window: &SettingsWindow) {
        window.on_browser_integration_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_integration = enabled);
            if let Some(window) = app.settings_window.borrow().as_ref() {
                show_state(window, &app.settings.borrow());
            }
        }));
        window.on_browser_install_toggled(handler!(self, |app, index, enabled| {
            if let Some(browser) = browser_at(index) {
                app.update_settings(|settings| *browser.switch_mut(settings) = enabled);
            } else if index == safari_index() {
                app.update_settings(|settings| settings.browser_safari = enabled);
            }
        }));
        window.on_browser_unverified_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_unverified = enabled);
        }));
        window.on_browser_biometric_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_touch_id = enabled);
        }));
        window.on_browser_save_prompts_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_save_prompts = enabled);
        }));
        window.on_browser_copy_totp_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_copy_totp = enabled);
        }));
        window.on_browser_fill_single_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_fill_single = enabled);
        }));
        window.on_browser_autofill_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_autofill = enabled);
        }));
        window.on_browser_passkeys_toggled(handler!(self, |app, enabled| {
            app.update_settings(|settings| settings.browser_passkeys = enabled);
        }));
        window.on_browser_match_selected(handler!(self, |app, index| {
            app.update_settings(|settings| settings.browser_default_match = match_mode(index));
            app.refresh_edit_settings();
        }));
        window.on_paired_browser_removed(handler!(self, |app, key| {
            app.report(app.hooks.browsers.remove(&key));
            if let Some(window) = app.settings_window.borrow().as_ref() {
                app.show_paired_browsers(window);
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE_HINT: &str = "Not used for 3 months";

    fn entry(key: &str, added: u64) -> PairingEntry {
        PairingEntry {
            public_key: key.to_owned(),
            browser: vk_ipc::browser::protocol::KnownBrowser::Chrome,
            caller: "extension".to_owned(),
            added,
            fingerprint: String::new(),
        }
    }

    #[test]
    fn a_paired_browser_shows_its_last_use_and_a_hint_after_3_months_idle() {
        const DAY: u64 = 86_400;
        let now = 1_000 * DAY;
        let usage = Usage {
            since: 500 * DAY,
            used: [
                ("recent".to_owned(), now - DAY),
                ("old".to_owned(), now - 90 * DAY),
            ]
            .into(),
        };
        let line = |key, added| {
            usage_line(&entry(key, added), Some(&usage), now, |secs| {
                format!("@{secs}")
            })
        };
        assert_eq!(
            line("recent", DAY),
            (format!("Last used @{}", now - DAY), String::new())
        );
        assert_eq!(line("old", DAY).1, IDLE_HINT);
        assert_eq!(
            line("fresh", now - DAY),
            ("Never used".to_owned(), String::new())
        );
        assert_eq!(
            line("idle", now - 91 * DAY),
            ("Never used".to_owned(), IDLE_HINT.to_owned())
        );
        // Paired before recording began: idle counted from then.
        assert_eq!(
            line("legacy", DAY),
            ("Not used since update".to_owned(), IDLE_HINT.to_owned())
        );
        let since_recent = Usage {
            since: now - DAY,
            used: std::collections::BTreeMap::new(),
        };
        assert_eq!(
            usage_line(&entry("legacy", DAY), Some(&since_recent), now, |_| {
                String::new()
            }),
            ("Not used since update".to_owned(), String::new())
        );
        assert_eq!(
            usage_line(&entry("any", DAY), None, now, |_| String::new()),
            ("Not used since update".to_owned(), String::new()),
            "no file yet: nothing known, no hint"
        );
    }

    #[test]
    fn match_choice_round_trips_through_the_segmented_index() {
        for mode in [BrowserMatch::Domain, BrowserMatch::Host] {
            assert_eq!(match_mode(match_index(mode)), mode);
        }
        assert_eq!(match_mode(7), BrowserMatch::Domain);
    }

    #[test]
    fn the_safari_row_follows_its_switch_and_points_at_no_other_browser() {
        let on = Settings {
            browser_safari: true,
            ..Settings::default()
        };
        assert!(safari_row(&on).on);
        let row = safari_row(&Settings::default());
        assert!(!row.on);
        assert_eq!(row.name, "Safari");
        assert!(!row.note.is_empty());
        assert_eq!(browser_at(row.index), None);
    }

    #[test]
    fn detected_rows_keep_the_settings_order_and_point_back_at_their_browser() {
        let settings = Settings {
            browser_brave: false,
            ..Settings::default()
        };
        let rows = detected_rows(
            &[
                ManifestBrowser::Firefox,
                ManifestBrowser::Brave,
                ManifestBrowser::Chromium,
            ],
            &settings,
        );
        let names: Vec<_> = rows.iter().map(|row| row.name.to_string()).collect();
        assert_eq!(names, ["Brave", "Chromium", "Firefox"]);
        for row in &rows {
            let browser = browser_at(row.index).expect("index");
            assert_eq!(row.name, browser.identity().display_name());
            assert_eq!(row.on, browser.switch(&settings));
        }
        assert!(!rows[0].on);
        assert_eq!(rows[0].note, "");
        assert_eq!(rows[1].note.is_empty(), cfg!(target_os = "linux"));
        assert_eq!(browser_at(-1), None);
        let past_the_end = i32::try_from(ManifestBrowser::ALL.len()).expect("small");
        assert_eq!(browser_at(past_the_end - 1), Some(ManifestBrowser::IceCat));
        assert_eq!(browser_at(past_the_end), None);
    }
}
