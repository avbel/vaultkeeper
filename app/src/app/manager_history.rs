//! Manager detail pane: the login's password history, with reveal, copy and restore. The
//! entries are the ones every Bitwarden client keeps (the last five replaced passwords, synced
//! with the item); restoring one saves it as the current password, which moves the replaced one
//! to the top of the history.

use std::rc::Rc;

use chrono::{DateTime, Local, TimeZone};
use slint::{ModelRc, VecModel};
use vk_vault::{
    VaultService,
    model::{ItemData, ItemDraft, ItemId, PasswordHistoryEntry},
};
use zeroize::Zeroizing;

use super::{App, handler, manager_edit::SaveTarget, reprompt::Pending};
use crate::{
    detail::MASK,
    ui::{HistoryRow, ManagerWindow},
    viewmodel,
};

/// The shown item's history. Decrypted entries live only as long as the pane shows the item,
/// like its draft.
#[derive(Default)]
pub(super) struct History {
    entries: Vec<PasswordHistoryEntry>,
    revealed: Vec<bool>,
    pub(super) visible: bool,
}

impl History {
    pub(super) fn new(entries: Vec<PasswordHistoryEntry>, visible: bool) -> Self {
        Self {
            revealed: vec![false; entries.len()],
            visible: visible && !entries.is_empty(),
            entries,
        }
    }

    /// A reload of the same item keeps what is revealed, and with it the restore confirmation,
    /// only while the panel stays open on the same entries in the same places: a confirmation
    /// must never move to another password. The flag says whether they were kept.
    pub(super) fn reload(
        entries: Vec<PasswordHistoryEntry>,
        previous: Option<&Self>,
        visible: bool,
    ) -> (Self, bool) {
        let fresh = Self::new(entries, visible);
        match previous.filter(|previous| fresh.visible && previous.entries == fresh.entries) {
            Some(previous) => (
                Self {
                    revealed: previous.revealed.clone(),
                    ..fresh
                },
                true,
            ),
            None => (fresh, false),
        }
    }

    fn rows(&self) -> Vec<HistoryRow> {
        self.entries
            .iter()
            .zip(&self.revealed)
            .map(|(entry, revealed)| HistoryRow {
                password: if *revealed {
                    entry.password.as_str().into()
                } else {
                    MASK.into()
                },
                date: history_date(&entry.last_used, &Local).into(),
                revealed: *revealed,
            })
            .collect()
    }

    /// The values the window shows, for the leak checks of [`App::view_strings`].
    pub(super) fn strings(&self) -> Vec<String> {
        if !self.visible {
            return Vec::new();
        }
        self.rows()
            .into_iter()
            .flat_map(|row| [row.password.to_string(), row.date.to_string()])
            .collect()
    }
}

/// Calendar date of an RFC 3339 time in `zone`; the server's text as it is when it does not
/// parse.
pub(super) fn history_date<Tz: TimeZone>(rfc3339: &str, zone: &Tz) -> String
where
    Tz::Offset: std::fmt::Display,
{
    DateTime::parse_from_rfc3339(rfc3339).map_or_else(
        |_| rfc3339.to_owned(),
        |time| crate::dates::day_month_year(time.with_timezone(zone).date_naive()),
    )
}

pub(super) fn render_history(window: &ManagerWindow, history: &History, keep_confirm: bool) {
    window.set_history_count(i32::try_from(history.entries.len()).unwrap_or(i32::MAX));
    window.set_history_visible(history.visible);
    window.set_history_rows(ModelRc::from(Rc::new(VecModel::from(history.rows()))));
    if !keep_confirm {
        window.set_history_confirm(-1);
    }
}

/// The draft with `password` as the login's current password; `None` for other kinds.
fn with_password(draft: &ItemDraft, password: &Zeroizing<String>) -> Option<ItemDraft> {
    let ItemData::Login {
        username,
        totp,
        uris,
        ..
    } = &draft.data
    else {
        return None;
    };
    Some(ItemDraft {
        data: ItemData::Login {
            username: username.clone(),
            password: password.clone(),
            totp: totp.clone(),
            uris: uris.clone(),
        },
        ..draft.clone()
    })
}

impl<S: VaultService> App<S> {
    /// Only logins have a password history, so other kinds skip the round trip to the daemon.
    pub(super) fn history_entries(
        &self,
        id: &ItemId,
        draft: &ItemDraft,
    ) -> Vec<PasswordHistoryEntry> {
        if !matches!(draft.data, ItemData::Login { .. }) {
            return Vec::new();
        }
        self.vault.password_history(id).unwrap_or_else(|error| {
            tracing::warn!(%error, "password history unavailable");
            Vec::new()
        })
    }

    pub(super) fn bind_manager_history(&self, window: &ManagerWindow) {
        window.on_history_toggle(handler!(self, |app| app.toggle_history()));
        window.on_history_reveal(handler!(self, |app, index| app.reveal_history(index)));
        window.on_history_copy(handler!(self, false, |app, index| app.copy_history(index)));
        window.on_history_restore(handler!(self, |app, index| app.restore_history(index)));
    }

    /// True when the shown item still asks for the master password; the panel then opens only
    /// once it is confirmed.
    fn history_needs_reprompt(&self) -> bool {
        let Some(summary) = self.detail_summary_needing_reprompt() else {
            return false;
        };
        self.request_reprompt(&summary, Pending::ShowHistory);
        true
    }

    fn toggle_history(&self) {
        let opening = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.detail.as_ref())
            .is_some_and(|detail| !detail.history.visible);
        if opening && self.history_needs_reprompt() {
            return;
        }
        self.set_history_visible(opening);
    }

    pub(super) fn set_history_visible(&self, visible: bool) {
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        let Some(detail) = manager.detail.as_mut() else {
            return;
        };
        let entries = std::mem::take(&mut detail.history.entries);
        detail.history = History::new(entries, visible);
        render_history(&manager.window, &detail.history, false);
    }

    fn reveal_history(&self, index: i32) {
        if self.history_needs_reprompt() {
            return;
        }
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        let Some(detail) = manager.detail.as_mut() else {
            return;
        };
        let Some(shown) = usize::try_from(index)
            .ok()
            .and_then(|index| detail.history.revealed.get_mut(index))
        else {
            return;
        };
        *shown = !*shown;
        render_history(&manager.window, &detail.history, true);
    }

    fn history_password(&self, index: i32) -> Option<Zeroizing<String>> {
        let guard = self.manager.borrow();
        let detail = guard.as_ref()?.detail.as_ref()?;
        let entry = detail.history.entries.get(usize::try_from(index).ok()?)?;
        Some(entry.password.clone())
    }

    fn copy_history(&self, index: i32) -> bool {
        if self.history_needs_reprompt() {
            return false;
        }
        self.history_password(index).is_some_and(|password| {
            self.copy_text(vk_i18n::msg("history-copy-label-old-password"), &password)
        })
    }

    fn restore_history(&self, index: i32) {
        if self.history_needs_reprompt() {
            return;
        }
        let target = {
            let guard = self.manager.borrow();
            guard
                .as_ref()
                .and_then(|manager| manager.detail.as_ref())
                .filter(|detail| detail.summary.editable && !detail.summary.deleted)
                .map(|detail| (detail.summary.id.clone(), detail.draft.clone()))
        };
        let (Some((id, draft)), Some(password)) = (target, self.history_password(index)) else {
            return;
        };
        let Some(draft) = with_password(&draft, &password) else {
            return;
        };
        if !self.require_online() {
            return;
        }
        self.save_item(
            SaveTarget::Existing(id),
            draft,
            |app, result| match result {
                Ok(_) => app.toast(vk_i18n::msg("history-password-restored"), false),
                Err(error) => app.toast(viewmodel::error_text(error), true),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::FixedOffset;

    use super::*;

    fn entry(password: &str, last_used: &str) -> PasswordHistoryEntry {
        PasswordHistoryEntry {
            password: Zeroizing::new(password.to_owned()),
            last_used: Arc::from(last_used),
        }
    }

    #[test]
    fn rows_stay_masked_until_revealed() {
        let mut history = History::new(
            vec![
                entry("hunter2", "2026-10-28T12:00:00.000Z"),
                entry("swordfish", "2026-06-11T12:00:00.000Z"),
            ],
            true,
        );
        history.revealed[1] = true;
        let rows = history.rows();
        assert_eq!(rows[0].password, MASK);
        assert!(!rows[0].revealed);
        assert_eq!(rows[1].password, "swordfish");
        assert!(rows[1].revealed);
        assert!(history.strings().contains(&"swordfish".to_owned()));
        assert!(!history.strings().contains(&"hunter2".to_owned()));
    }

    #[test]
    fn an_empty_history_never_shows_the_panel() {
        assert!(!History::new(Vec::new(), true).visible);
        assert_eq!(
            History::new(Vec::new(), true).strings(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn dates_show_the_day_in_the_given_zone_and_keep_unparsable_text() {
        let utc = FixedOffset::east_opt(0).expect("offset");
        let auckland_summer = FixedOffset::east_opt(13 * 3600).expect("offset");
        let honolulu = FixedOffset::west_opt(10 * 3600).expect("offset");
        let time = "2026-10-28T12:00:00.000Z";
        assert_eq!(history_date(time, &utc), "28 Oct 2026");
        assert_eq!(history_date(time, &auckland_summer), "29 Oct 2026");
        assert_eq!(
            history_date("2026-10-28T05:00:00Z", &honolulu),
            "27 Oct 2026"
        );
        assert_eq!(history_date("yesterday", &utc), "yesterday");
    }

    #[test]
    fn a_reload_keeps_reveals_and_the_confirmation_only_on_unchanged_entries() {
        let first = || {
            vec![
                entry("a", "2026-10-28T12:00:00.000Z"),
                entry("b", "2026-06-11T12:00:00.000Z"),
            ]
        };
        let mut shown = History::new(first(), true);
        shown.revealed[1] = true;

        let (same, kept) = History::reload(first(), Some(&shown), true);
        assert!(kept);
        assert_eq!(same.revealed, [false, true]);

        let mut shifted_entries = first();
        shifted_entries.insert(0, entry("c", "2026-11-30T12:00:00.000Z"));
        let (shifted, kept) = History::reload(shifted_entries, Some(&shown), true);
        assert!(!kept, "a new entry on top moves every row");
        assert_eq!(shifted.revealed, [false, false, false]);

        let (closed, kept) = History::reload(first(), Some(&shown), false);
        assert!(!kept && !closed.visible);
        assert_eq!(closed.revealed, [false, false]);
    }

    #[test]
    fn restoring_replaces_only_the_login_password() {
        let draft = ItemDraft {
            name: "GitHub".to_owned(),
            notes: Zeroizing::default(),
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: true,
            reprompt: false,
            fields: Vec::new(),
            data: ItemData::Login {
                username: "octocat".to_owned(),
                password: Zeroizing::new("current".to_owned()),
                totp: Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned()),
                uris: vec!["https://github.com".into()],
            },
            revision_date: Some(Arc::from("rev-1")),
            passkey: None,
        };
        let restored = with_password(&draft, &Zeroizing::new("older".to_owned())).expect("a login");
        let expected = ItemDraft {
            data: ItemData::Login {
                username: "octocat".to_owned(),
                password: Zeroizing::new("older".to_owned()),
                totp: Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned()),
                uris: vec!["https://github.com".into()],
            },
            ..draft.clone()
        };
        assert!(restored == expected);
        let note = ItemDraft {
            data: ItemData::SecureNote,
            ..draft
        };
        assert!(with_password(&note, &Zeroizing::new("older".to_owned())).is_none());
    }
}
