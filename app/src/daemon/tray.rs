//! The daemon's only UI: the `TrayIcon` component (no window, nothing rendered). Its menu items
//! are routed like every other trigger, and it follows the vault and settings through watches on
//! the Slint event loop.

#[cfg(not(target_os = "linux"))]
use std::time::{Duration, Instant};
use std::{
    cell::{Cell, RefCell},
    sync::Arc,
};

use slint::language::ColorScheme;
#[cfg(not(target_os = "linux"))]
use slint::{ModelRc, SharedString, VecModel};
use vk_vault::{VaultService, model::SessionState};

use super::{
    Daemon,
    routing::{self, Effect, TrayAction},
};
use crate::{
    hooks::TypingTarget,
    os::taskbar::{self, Glyph},
    settings::TrayIconChoice,
    ui::TrayIcon,
    viewmodel::{host, local_time, tray_sync_title},
};

#[cfg(any(target_os = "linux", test))]
mod icon;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod menu;

/// What the daemon's shell keeps alive: Slint's status item, or the StatusNotifierItem service
/// on Linux (whose id Slint hard-codes to `slint-tray`).
#[cfg(not(target_os = "linux"))]
pub(crate) type Handle = TrayIcon;
#[cfg(target_os = "linux")]
pub(crate) use linux::{Handle, install};

#[cfg(target_os = "macos")]
const ATTACH_RETRY: Duration = Duration::from_millis(250);

#[cfg(not(target_os = "linux"))]
pub fn install(daemon: &Arc<Daemon>) -> anyhow::Result<TrayIcon> {
    let tray = TrayIcon::new()?;
    crate::i18n::bind(&tray.global::<crate::ui::I18n>());
    let on = |action: TrayAction| {
        let daemon = Arc::clone(daemon);
        move || run(&daemon, action)
    };
    tray.on_quick_search(on(TrayAction::QuickSearch));
    tray.on_open_vault(on(TrayAction::OpenVault));
    tray.on_generator(on(TrayAction::Generator));
    tray.on_new_send(on(TrayAction::NewSend));
    tray.on_settings(on(TrayAction::Settings));
    tray.on_lock_toggle(on(TrayAction::LockToggle));
    tray.on_sync_now(on(TrayAction::SyncNow));
    tray.on_update(on(TrayAction::Update));
    tray.on_forget_ssh(on(TrayAction::ForgetSshApprovals));
    tray.on_quit(on(TrayAction::Quit));
    let switch = Arc::clone(daemon);
    tray.on_switch_account(move |index| run(&switch, TrayAction::SwitchAccount(index)));
    let clicks = DoubleClick::default();
    let open = Arc::clone(daemon);
    tray.on_icon_clicked(move || {
        if clicks.click(Instant::now(), taskbar::double_click_time()) {
            run(&open, TrayAction::OpenVault);
        }
    });
    refresh(&tray, daemon);
    tray.show()?;
    #[cfg(target_os = "macos")]
    {
        follow_menu_bar(&tray, daemon);
        follow_reopen(daemon);
    }
    follow_taskbar(&tray);
    let weak = tray.as_weak();
    let watched = Arc::clone(daemon);
    follow_changes(daemon, move || {
        weak.upgrade()
            .map(|tray| refresh(&tray, &watched))
            .is_some()
    })?;
    Ok(tray)
}

/// Pairs single clicks into double-clicks. A completed pair is consumed, so a third quick click
/// starts a new pair instead of opening the vault twice.
#[cfg(not(target_os = "linux"))]
#[derive(Default)]
struct DoubleClick {
    pending: Cell<Option<Instant>>,
}

#[cfg(not(target_os = "linux"))]
impl DoubleClick {
    fn click(&self, now: Instant, window: Duration) -> bool {
        let paired = self
            .pending
            .get()
            .is_some_and(|first| now.saturating_duration_since(first) <= window);
        self.pending.set(if paired { None } else { Some(now) });
        paired
    }
}

/// On Linux the tray menu is a desktop popup that holds the keyboard focus, so "the window that
/// had the focus" is unknowable here and may be one of Vaultkeeper's own, which would get the
/// typed password once the menu closes. The Quick Panel from the tray has no auto-type target.
fn tray_typing_target(front: Option<TypingTarget>) -> Option<TypingTarget> {
    front.filter(|_| !cfg!(target_os = "linux"))
}

fn run(daemon: &Arc<Daemon>, action: TrayAction) {
    let vault = daemon.vault();
    let effects = routing::tray(action, &vault.state(), &vault.accounts(), || {
        tray_typing_target(daemon.typing_target())
    });
    for effect in effects {
        if effect == Effect::Quit {
            if let Err(error) = slint::quit_event_loop() {
                tracing::error!(%error, "cannot quit the event loop");
            }
        } else {
            daemon.apply(effect);
        }
    }
}

/// What the menu shows, read from the daemon. Both the Slint and the Linux menu are built from
/// this, so the labels cannot drift apart.
struct Snapshot {
    locked: bool,
    logged_in: bool,
    accounts: Vec<String>,
    syncing: bool,
    sync_title: String,
    /// Empty unless the active account's backups need attention.
    backup_label: String,
    update_label: String,
    update_enabled: bool,
    /// "Forget SSH approvals (2 keys)"; empty while nothing is remembered.
    ssh_forget_label: String,
    #[cfg(target_os = "linux")]
    restart_to_update: bool,
    #[cfg(target_os = "linux")]
    restart_by_hand: bool,
    #[cfg(target_os = "linux")]
    restart_reconnects: bool,
}

/// The tray's forget item; empty while no key is remembered. Never shows a time: the menu is
/// rebuilt on changes, not on a clock.
#[must_use]
pub(super) fn ssh_forget_label(keys: usize) -> String {
    if keys == 0 {
        String::new()
    } else {
        vk_i18n::tn(
            "tray-forget-ssh",
            "count",
            i64::try_from(keys).unwrap_or(i64::MAX),
        )
    }
}

/// Empty hides the item: with automatic updates off the menu does not offer update checks.
fn update_item_label(auto_update: bool, status: Option<&super::update::Status>) -> String {
    status
        .filter(|_| auto_update)
        .map(super::update::Status::tray_label)
        .unwrap_or_default()
}

fn snapshot(daemon: &Daemon) -> Snapshot {
    let vault = daemon.vault();
    let state = vault.state();
    let accounts = vault
        .accounts()
        .iter()
        .map(|account| {
            let mark = if account.active { "✓ " } else { "" };
            format!("{mark}{} @ {}", account.email, host(&account.server))
        })
        .collect();
    let sync = daemon.tray_sync();
    let last_sync = vault.last_sync();
    let sync_title = tray_sync_title(
        last_sync.map(local_time),
        chrono::Local::now().naive_local(),
        sync.failure(vault.active_account_id().as_deref(), last_sync),
    );
    let update = daemon
        .subscribe_update()
        .map(|status| status.borrow().clone());
    let settings = daemon.settings();
    let update_label = update_item_label(settings.auto_update, update.as_ref());
    let backup_status = vault.backup_status().ok();
    let backup_label = crate::backup::tray_warning(
        &settings.backup,
        backup_status.as_ref(),
        std::time::SystemTime::now(),
    )
    .unwrap_or_default();
    Snapshot {
        locked: !matches!(state, SessionState::Unlocked { .. }),
        logged_in: !matches!(state, SessionState::LoggedOut),
        accounts,
        syncing: sync.running,
        sync_title,
        backup_label,
        update_label,
        update_enabled: update.is_none_or(|status| status.tray_enabled()),
        ssh_forget_label: ssh_forget_label(daemon.ssh_remembered_count()),
        #[cfg(target_os = "linux")]
        restart_to_update: daemon.upgraded().is_some(),
        #[cfg(target_os = "linux")]
        restart_by_hand: daemon.manual_restart(),
        #[cfg(target_os = "linux")]
        restart_reconnects: daemon.restart_reconnects(),
    }
}

#[cfg(not(target_os = "linux"))]
fn refresh(tray: &TrayIcon, daemon: &Daemon) {
    crate::i18n::bind(&tray.global::<crate::ui::I18n>());
    let snapshot = snapshot(daemon);
    tray.set_locked(snapshot.locked);
    tray.set_logged_in(snapshot.logged_in);
    let labels: Vec<SharedString> = snapshot.accounts.into_iter().map(Into::into).collect();
    tray.set_accounts(ModelRc::new(VecModel::from(labels)));
    tray.set_syncing(snapshot.syncing);
    tray.set_sync_title(snapshot.sync_title.into());
    tray.set_backup_label(snapshot.backup_label.into());
    tray.set_update_label(snapshot.update_label.into());
    tray.set_update_enabled(snapshot.update_enabled);
    tray.set_ssh_forget_label(snapshot.ssh_forget_label.into());
    refresh_scheme(tray, daemon);
}

/// The bar's appearance follows the wallpaper; `follow_menu_bar` calls this when it changes.
/// Before the status item has a window the system appearance is the best guess. The Settings
/// choice overrides both; the icon is the opposite shade of the bar it must read on,
/// so "White" is the scheme of a dark bar. `Blue` ignores the bar entirely. Windows has no
/// template images, so there the glyph is rasterised for the taskbar's theme and pixel size.
#[cfg(not(target_os = "linux"))]
fn refresh_scheme(tray: &TrayIcon, daemon: &Daemon) {
    apply_choice(tray, daemon.settings().tray_icon);
}

/// Also used by the `--mock` tray in the UI process, which has no `Daemon` to read the setting
/// from.
pub(crate) fn apply_choice(tray: &TrayIcon, choice: TrayIconChoice) {
    CHOICE.set(choice);
    let dark = match choice {
        TrayIconChoice::Blue => None,
        TrayIconChoice::White => Some(true),
        TrayIconChoice::Black => Some(false),
        TrayIconChoice::Auto if cfg!(windows) => taskbar::taskbar_dark(),
        TrayIconChoice::Auto => {
            crate::os::appkit::menu_bar_dark().or_else(crate::os::appkit::system_dark)
        }
    };
    tray.set_blue_icon(choice == TrayIconChoice::Blue);
    tray.set_menu_bar_scheme(match dark {
        Some(true) => ColorScheme::Dark,
        Some(false) => ColorScheme::Light,
        None => ColorScheme::Unknown,
    });
    render_icon(tray, Glyph::choose(choice, dark));
}

/// Skips the work while neither the glyph nor the pixel size changed, because `refresh` runs on
/// every vault and sync event.
fn render_icon(tray: &TrayIcon, glyph: Glyph) {
    let Some(px) = taskbar::icon_pixel_size() else {
        return;
    };
    if RENDERED.get() == Some((glyph, px)) {
        return;
    }
    let Some(image) = taskbar::rasterise(glyph, px) else {
        tracing::warn!(?glyph, px, "cannot rasterise the tray icon");
        return;
    };
    tray.set_rendered_icon(image);
    tray.set_use_rendered_icon(true);
    RENDERED.set(Some((glyph, px)));
}

/// The taskbar theme changes on a registry watcher thread; the refresh itself runs on the event
/// loop.
pub(crate) fn follow_taskbar(tray: &TrayIcon) {
    let weak = tray.as_weak();
    let watch = taskbar::watch_taskbar_theme(move || {
        if let Err(error) = weak.upgrade_in_event_loop(|tray| apply_choice(&tray, CHOICE.get())) {
            tracing::debug!(%error, "tray gone before a taskbar theme change");
        }
    });
    TASKBAR_WATCH.with_borrow_mut(|slot| *slot = watch);
}

/// Slint creates the status item on its first event-loop turn, so the window to observe does not
/// exist yet right after `show()`; a short retry timer bridges that gap and stops once attached.
#[cfg(target_os = "macos")]
fn follow_menu_bar(tray: &TrayIcon, daemon: &Arc<Daemon>) {
    let weak = tray.as_weak();
    let daemon = Arc::clone(daemon);
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, ATTACH_RETRY, move || {
        let Some(tray) = weak.upgrade() else {
            return;
        };
        let on_change = {
            let weak = tray.as_weak();
            let daemon = Arc::clone(&daemon);
            move || {
                if let Some(tray) = weak.upgrade() {
                    refresh_scheme(&tray, &daemon);
                }
            }
        };
        if let Some(watch) = crate::os::appkit::watch_menu_bar(on_change) {
            MENU_BAR_WATCH.with_borrow_mut(|slot| *slot = Some(watch));
            SCHEME_TIMER.with_borrow(|timer| timer.iter().for_each(slint::Timer::stop));
            refresh_scheme(&tray, &daemon);
        }
    });
    SCHEME_TIMER.with_borrow_mut(|slot| *slot = Some(timer));
}

/// Spotlight, Launchpad and Finder do not start a second process for a running app: macOS sends
/// it a reopen event instead, which opens the Manager here as the tray's double-click does.
/// Registered on the loop's first turn, because AppKit installs its own handler for the event
/// while the loop starts and would replace an earlier one.
#[cfg(target_os = "macos")]
fn follow_reopen(daemon: &Arc<Daemon>) {
    let daemon = Arc::clone(daemon);
    slint::Timer::single_shot(Duration::ZERO, move || {
        let watch = crate::os::appkit::watch_reopen(move || {
            tracing::info!("asked to reopen; opening the Manager");
            run(&daemon, TrayAction::OpenVault);
        });
        if watch.is_none() {
            tracing::warn!(
                "cannot watch for reopen requests; launching the app again does nothing"
            );
        }
        REOPEN_WATCH.with_borrow_mut(|slot| *slot = watch);
    });
}

thread_local! {
    /// The last applied setting, for the taskbar watcher, which has no settings to read.
    static CHOICE: Cell<TrayIconChoice> = const { Cell::new(TrayIconChoice::Auto) };
    static RENDERED: Cell<Option<(Glyph, u32)>> = const { Cell::new(None) };
    static TASKBAR_WATCH: RefCell<Option<taskbar::ThemeWatch>> = const { RefCell::new(None) };
    #[cfg(target_os = "macos")]
    static SCHEME_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
    #[cfg(target_os = "macos")]
    static REOPEN_WATCH: RefCell<Option<crate::os::appkit::ReopenWatch>> =
        const { RefCell::new(None) };
    #[cfg(target_os = "macos")]
    static MENU_BAR_WATCH: RefCell<Option<crate::os::appkit::MenuBarWatch>> =
        const { RefCell::new(None) };
}

/// Runs `refresh` on the event loop whenever the vault, settings, sync or update state changes,
/// until it returns `false` (the tray is gone).
fn follow_changes(
    daemon: &Arc<Daemon>,
    mut refresh: impl FnMut() -> bool + 'static,
) -> anyhow::Result<()> {
    let mut changes = daemon.vault().changes();
    let mut settings = daemon.subscribe_settings();
    let mut sync = daemon.subscribe_tray_sync();
    let mut update = daemon.subscribe_update();
    let mut upgraded = daemon.subscribe_upgraded();
    let mut backup_clock = daemon.subscribe_backup_clock();
    let mut ssh_approvals = daemon.subscribe_ssh_approvals();
    slint::spawn_local(async move {
        loop {
            tokio::select! {
                biased;
                vault = changes.changed() => if vault.is_err() { break },
                prefs = settings.changed() => if prefs.is_err() { break },
                status = sync.changed() => if status.is_err() { break },
                state = upgraded.changed() => if state.is_err() { break },
                tick = backup_clock.changed() => if tick.is_err() { break },
                tick = ssh_approvals.changed() => if tick.is_err() { break },
                status = async {
                    match update.as_mut() {
                        Some(update) => update.changed().await,
                        None => std::future::pending().await,
                    }
                } => if status.is_err() { break },
            }
            if !refresh() {
                break;
            }
        }
    })?;
    Ok(())
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_millis(500);

    #[test]
    fn two_quick_clicks_make_a_double_click() {
        let clicks = DoubleClick::default();
        let start = Instant::now();
        assert!(!clicks.click(start, WINDOW));
        assert!(clicks.click(start + Duration::from_millis(200), WINDOW));
    }

    #[test]
    fn slow_clicks_stay_single() {
        let clicks = DoubleClick::default();
        let start = Instant::now();
        assert!(!clicks.click(start, WINDOW));
        assert!(!clicks.click(start + Duration::from_millis(600), WINDOW));
        assert!(clicks.click(start + Duration::from_millis(700), WINDOW));
    }

    #[test]
    fn a_third_quick_click_starts_a_new_pair() {
        let clicks = DoubleClick::default();
        let start = Instant::now();
        assert!(!clicks.click(start, WINDOW));
        assert!(clicks.click(start + Duration::from_millis(100), WINDOW));
        assert!(!clicks.click(start + Duration::from_millis(200), WINDOW));
    }
}

#[cfg(test)]
mod target_tests {
    use super::*;

    #[test]
    fn update_item_is_hidden_when_auto_update_is_off() {
        let status = super::super::update::Status::UpToDate;
        assert_eq!(update_item_label(false, Some(&status)), "");
        assert_eq!(
            update_item_label(true, Some(&status)),
            "Vaultkeeper Is Up to Date"
        );
        assert_eq!(update_item_label(true, None), "");
    }

    #[test]
    fn a_tray_opened_panel_has_no_typing_target_on_linux_only() {
        let front = TypingTarget {
            pid: 42,
            name: "Safari".to_owned(),
        };
        let kept = tray_typing_target(Some(front.clone()));
        assert_eq!(kept, (!cfg!(target_os = "linux")).then_some(front));
        assert_eq!(tray_typing_target(None), None);
    }
}
