//! The tray menu as plain data. Slint builds the macOS and Windows menu from `tray.slint`; the
//! Linux StatusNotifierItem has no markup, so this mirrors that file item for item.

use crate::daemon::routing::TrayAction;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Item {
        label: String,
        enabled: bool,
        action: TrayAction,
    },
    /// A disabled line of text.
    Note(String),
    Submenu {
        label: String,
        items: Vec<Entry>,
    },
    Separator,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuState {
    pub locked: bool,
    pub logged_in: bool,
    pub accounts: Vec<String>,
    pub syncing: bool,
    /// "Sync now (last synced 12:04)"; empty gives a plain "Sync now".
    pub sync_title: String,
    /// A backup warning; clicking it opens Settings. Empty hides it.
    pub backup_label: String,
    /// Empty hides the update item.
    pub update_label: String,
    /// Empty hides the "Forget SSH approvals" item.
    pub ssh_forget_label: String,
    pub update_enabled: bool,
    /// A package manager replaced the binary under this daemon (Linux).
    pub restart_to_update: bool,
    /// The daemon cannot start its replacement itself (see `daemon::relaunch`).
    pub restart_by_hand: bool,
    /// The restart reconnects a service or program the sandbox pinned; no new version is waiting.
    pub restart_reconnects: bool,
}

/// The host reads `_` in a label as an access-key marker, so a literal one is doubled; an
/// account e-mail such as `first_last@example.com` would otherwise lose it.
#[must_use]
pub fn escape_label(label: &str) -> String {
    label.replace('_', "__")
}

fn item(label: &str, action: TrayAction) -> Entry {
    Entry::Item {
        label: label.to_owned(),
        enabled: true,
        action,
    }
}

#[must_use]
pub fn build(state: &MenuState) -> Vec<Entry> {
    let accounts = state
        .accounts
        .iter()
        .enumerate()
        .map(|(index, label)| {
            item(
                label,
                TrayAction::SwitchAccount(i32::try_from(index).unwrap_or(i32::MAX)),
            )
        })
        .collect();
    // "Open vault" comes first because it is what a double-click on the icon runs elsewhere.
    let mut entries = vec![
        item(&vk_i18n::t("tray-open-vault"), TrayAction::OpenVault),
        item(&vk_i18n::t("tray-quick-search"), TrayAction::QuickSearch),
        item(&vk_i18n::t("tray-generator"), TrayAction::Generator),
        item(&vk_i18n::t("tray-new-send"), TrayAction::NewSend),
        item(&vk_i18n::t("tray-settings"), TrayAction::Settings),
        Entry::Submenu {
            label: vk_i18n::t("tray-accounts"),
            items: accounts,
        },
        Entry::Separator,
    ];
    if !state.ssh_forget_label.is_empty() && !state.locked {
        entries.push(item(
            &state.ssh_forget_label,
            TrayAction::ForgetSshApprovals,
        ));
    }
    entries.extend([
        Entry::Item {
            label: vk_i18n::t(if state.locked {
                "tray-unlock"
            } else {
                "tray-lock"
            }),
            enabled: state.logged_in,
            action: TrayAction::LockToggle,
        },
        Entry::Item {
            label: if state.syncing {
                vk_i18n::t("tray-syncing")
            } else if state.sync_title.is_empty() {
                vk_i18n::t("tray-sync-now")
            } else {
                state.sync_title.clone()
            },
            enabled: !state.locked && !state.syncing,
            action: TrayAction::SyncNow,
        },
    ]);
    if !state.backup_label.is_empty() && state.logged_in {
        entries.push(item(&state.backup_label, TrayAction::Settings));
    }
    entries.push(Entry::Separator);
    if !state.update_label.is_empty() {
        entries.push(Entry::Item {
            label: state.update_label.clone(),
            enabled: state.update_enabled,
            action: TrayAction::Update,
        });
    }
    if state.restart_to_update && state.restart_by_hand {
        let note = vk_i18n::t(if state.restart_reconnects {
            "tray-reconnect-by-hand"
        } else {
            "tray-restart-by-hand"
        });
        entries.push(Entry::Note(note));
    } else if state.restart_to_update {
        let label = vk_i18n::t(if state.restart_reconnects {
            "tray-restart-to-reconnect"
        } else {
            "tray-restart-to-finish-update"
        });
        entries.push(item(&label, TrayAction::RestartUpdated));
    }
    entries.push(item(&vk_i18n::t("tray-quit"), TrayAction::Quit));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::tray::ssh_forget_label;

    fn labels(entries: &[Entry]) -> Vec<&str> {
        entries
            .iter()
            .map(|entry| match entry {
                Entry::Item { label, .. } | Entry::Submenu { label, .. } => label.as_str(),
                Entry::Note(text) => text.as_str(),
                Entry::Separator => "-",
            })
            .collect()
    }

    fn unlocked() -> MenuState {
        MenuState {
            logged_in: true,
            ..MenuState::default()
        }
    }

    #[test]
    fn tray_menu_has_the_slint_items_in_order() {
        let entries = build(&unlocked());
        assert_eq!(
            labels(&entries),
            [
                "Open vault",
                "Quick search",
                "Password Generator",
                "New Send",
                "Settings",
                "Accounts",
                "-",
                "Lock",
                "Sync now",
                "-",
                "Quit"
            ]
        );
    }

    #[test]
    fn the_forget_item_comes_before_lock_and_counts_keys() {
        assert_eq!(ssh_forget_label(0), "");
        assert_eq!(ssh_forget_label(1), "Forget SSH approval (1 key)");
        let entries = build(&MenuState {
            ssh_forget_label: ssh_forget_label(3),
            ..unlocked()
        });
        assert_eq!(
            labels(&entries)[6..10],
            ["-", "Forget SSH approvals (3 keys)", "Lock", "Sync now"]
        );
    }

    #[test]
    fn a_restart_the_daemon_cannot_do_is_a_note_not_an_action() {
        let entries = build(&MenuState {
            restart_to_update: true,
            restart_by_hand: true,
            ..unlocked()
        });
        assert!(entries.contains(&Entry::Note(
            "Quit and start Vaultkeeper again to finish the update".to_owned()
        )));
        assert!(!entries.iter().any(|entry| matches!(
            entry,
            Entry::Item {
                action: TrayAction::RestartUpdated,
                ..
            }
        )));
        let hidden = build(&MenuState {
            restart_by_hand: true,
            ..unlocked()
        });
        assert!(!hidden.contains(&Entry::Note(
            "Quit and start Vaultkeeper again to finish the update".to_owned()
        )));
    }

    #[test]
    fn a_restart_that_only_reconnects_does_not_promise_an_update() {
        let entries = build(&MenuState {
            restart_to_update: true,
            restart_reconnects: true,
            ..unlocked()
        });
        let shown = labels(&entries);
        assert_eq!(
            shown[shown.len() - 2..],
            ["Restart Vaultkeeper to reconnect", "Quit"]
        );
        let by_hand = build(&MenuState {
            restart_to_update: true,
            restart_by_hand: true,
            restart_reconnects: true,
            ..unlocked()
        });
        assert!(by_hand.contains(&Entry::Note(
            "Quit and start Vaultkeeper again to reconnect".to_owned()
        )));
    }

    #[test]
    fn tray_restart_item_shows_only_once_updated() {
        assert!(!labels(&build(&unlocked())).contains(&"Restart to finish the update"));
        let entries = build(&MenuState {
            restart_to_update: true,
            ..unlocked()
        });
        let shown = labels(&entries);
        assert_eq!(
            shown[shown.len() - 2..],
            ["Restart to finish the update", "Quit"]
        );
        assert!(entries.iter().any(|entry| matches!(
            entry,
            Entry::Item {
                action: TrayAction::RestartUpdated,
                enabled: true,
                ..
            }
        )));
    }

    #[test]
    fn tray_lock_item_follows_the_session() {
        let state = MenuState {
            locked: true,
            ..unlocked()
        };
        assert_eq!(labels(&build(&state))[7], "Unlock");
        let logged_out = MenuState::default();
        assert!(matches!(
            build(&logged_out)[7],
            Entry::Item { enabled: false, .. }
        ));
    }

    #[test]
    fn tray_sync_is_disabled_while_locked_or_syncing() {
        let sync_enabled = |state: &MenuState| {
            matches!(
                build(state)[8],
                Entry::Item {
                    enabled: true,
                    action: TrayAction::SyncNow,
                    ..
                }
            )
        };
        assert!(sync_enabled(&unlocked()));
        assert!(!sync_enabled(&MenuState {
            locked: true,
            ..unlocked()
        }));
        assert!(!sync_enabled(&MenuState {
            syncing: true,
            ..unlocked()
        }));
        assert_eq!(
            labels(&build(&MenuState {
                syncing: true,
                ..unlocked()
            }))[8],
            "Syncing…"
        );
    }

    #[test]
    fn a_backup_warning_follows_the_sync_item_and_opens_settings() {
        let state = MenuState {
            sync_title: "Sync now (last synced 12:04)".to_owned(),
            backup_label: "Last backup 9 days ago".to_owned(),
            ..unlocked()
        };
        let entries = build(&state);
        let shown = labels(&entries);
        let at = shown
            .iter()
            .position(|label| *label == "Last backup 9 days ago")
            .expect("warning shown");
        assert_eq!(shown[at - 1], "Sync now (last synced 12:04)");
        assert!(matches!(
            &entries[at],
            Entry::Item {
                enabled: true,
                action: TrayAction::Settings,
                ..
            }
        ));
        assert!(!labels(&build(&unlocked())).contains(&"Last backup 9 days ago"));
    }

    #[test]
    fn the_sync_item_carries_the_last_sync_and_no_separate_line() {
        let state = MenuState {
            sync_title: "Sync now (last synced 12:04)".to_owned(),
            ..unlocked()
        };
        let entries = build(&state);
        assert!(matches!(
            &entries[8],
            Entry::Item { label, action: TrayAction::SyncNow, .. }
                if label == "Sync now (last synced 12:04)"
        ));
        assert!(!entries.iter().any(|e| matches!(e, Entry::Note(_))));
        let syncing = MenuState {
            syncing: true,
            ..state
        };
        assert_eq!(labels(&build(&syncing))[8], "Syncing…");
    }

    #[test]
    fn tray_accounts_switch_by_index() {
        let state = MenuState {
            accounts: vec!["✓ a@x @ one".to_owned(), "b@x @ two".to_owned()],
            ..unlocked()
        };
        let Entry::Submenu { items, .. } = &build(&state)[5] else {
            panic!("the sixth entry is the Accounts submenu");
        };
        assert_eq!(
            items[1],
            Entry::Item {
                label: "b@x @ two".to_owned(),
                enabled: true,
                action: TrayAction::SwitchAccount(1)
            }
        );
    }

    #[test]
    fn tray_labels_double_their_underscores() {
        assert_eq!(
            escape_label("first_last@example.com"),
            "first__last@example.com"
        );
        assert_eq!(escape_label("Open vault"), "Open vault");
    }

    #[test]
    fn tray_update_item_appears_only_with_a_label() {
        assert!(!build(&unlocked()).iter().any(|e| matches!(
            e,
            Entry::Item {
                action: TrayAction::Update,
                ..
            }
        )));
        let state = MenuState {
            update_label: "Install Vaultkeeper 0.2.0 and Restart".to_owned(),
            update_enabled: false,
            ..unlocked()
        };
        let entries = build(&state);
        assert!(entries.iter().any(|e| matches!(
            e,
            Entry::Item {
                enabled: false,
                action: TrayAction::Update,
                ..
            }
        )));
        assert_eq!(labels(&entries).last(), Some(&"Quit"));
    }
}
