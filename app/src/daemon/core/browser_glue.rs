//! Joins the browser listener and its sessions to the daemon's UI, Touch ID, clipboard and
//! settings. The protocol and the flows live in `daemon::browser`; this file only owns lifetimes.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::{
    sync::{Mutex as AsyncMutex, Notify, watch},
    task::JoinHandle,
};
use vk_ipc::{
    BrowserPrompt, BrowserReply, DaemonEvent, TypingTarget, UiCommand,
    browser::protocol::{AppView, ErrorCode, FieldLimits, KnownBrowser, State, Theme},
};
use vk_vault::{VaultService, model::SessionState, uri_match::DefaultMatch};
use zeroize::Zeroizing;

use super::{Daemon, Identity, guard};
use crate::{
    daemon::browser::{
        activity::ActivityLog,
        address::{AddressOffer, AddressOffers},
        choices::ChoiceStore,
        control::BrowserControl,
        dispatch::{BrowserHost, Candidate, FillRecord, RealFills, serve},
        fill::Via,
        generated::{self, SharedGenerated},
        limits::Limits,
        manifests::{self, ExtensionIds, ManifestBrowser, Outcome},
        pairing::PairingStore,
        passkey::PasskeyVerification,
        safari_listener::{SafariOptions, SafariProblem},
        save::{Outcome as SaveOutcome, SaveError, SaveManager, SaveSettings},
        usage::UsageStore,
    },
    os::layout::{
        BROWSER_CHOICES_FILE, BROWSER_PAIRINGS_FILE, BROWSER_USAGE_FILE, browser_endpoint,
    },
    settings::{BrowserMatch, Settings, ThemeChoice},
};

/// Expired save candidates are wiped within this long even when no request arrives.
const SAVE_SWEEP: Duration = Duration::from_secs(60);
/// A compromised extension must not turn reconnects into a stream of pairing windows.
const PAIR_PROMPTS_PER_MINUTE: usize = 3;

pub(super) struct BrowserState {
    run: std::sync::Mutex<Option<JoinHandle<()>>>,
    store: std::sync::Mutex<Option<Arc<AsyncMutex<PairingStore>>>>,
    /// Moves whenever remembered approvals must be forgotten.
    epoch: std::sync::atomic::AtomicU64,
    /// Pushed to every session on a vault change or a pairing reload.
    changes: watch::Sender<u64>,
    pairings_changed: Notify,
    saves: Arc<AsyncMutex<SaveManager>>,
    address_offers: Arc<AsyncMutex<AddressOffers>>,
    /// Moves on every stop, ending save work started for the listener that went away.
    stopped: watch::Sender<u64>,
    /// The run task of the last stop, awaited before the next bind so its socket cleanup cannot
    /// remove the new socket.
    stopping: std::sync::Mutex<Option<JoinHandle<()>>>,
    log: ActivityLog,
    limits: std::sync::Mutex<HashMap<[u8; 65], Arc<std::sync::Mutex<Limits>>>>,
    /// Owned here rather than by the listener so a log out clears it while integration is off.
    choices: Arc<std::sync::Mutex<ChoiceStore>>,
    /// When each paired browser last used the vault; survives log out, unlike `choices`.
    usage: std::sync::Mutex<UsageStore>,
    /// Passwords generated for pages and not saved yet; kept while integration is off too.
    pub(super) generated: SharedGenerated,
    /// The account the vault was last seen locked or unlocked for; `None` once logged out.
    account: std::sync::Mutex<Option<Identity>>,
    pair_prompts: std::sync::Mutex<VecDeque<Instant>>,
    /// The listener reads it at every handshake, so the setting needs no restart.
    allow_unverified: Arc<AtomicBool>,
    safari_enabled: watch::Sender<bool>,
}

impl BrowserState {
    pub(super) fn new(data_dir: &Path, generated: SharedGenerated) -> Self {
        Self {
            run: std::sync::Mutex::new(None),
            store: std::sync::Mutex::new(None),
            epoch: std::sync::atomic::AtomicU64::new(0),
            changes: watch::Sender::new(0),
            pairings_changed: Notify::new(),
            saves: Arc::new(AsyncMutex::new(SaveManager::default())),
            address_offers: Arc::new(AsyncMutex::new(AddressOffers::default())),
            stopped: watch::Sender::new(0),
            stopping: std::sync::Mutex::new(None),
            log: ActivityLog::new(),
            limits: std::sync::Mutex::new(HashMap::new()),
            choices: Arc::new(std::sync::Mutex::new(ChoiceStore::load(
                &data_dir.join(BROWSER_CHOICES_FILE),
            ))),
            usage: std::sync::Mutex::new(UsageStore::load(
                &data_dir.join(BROWSER_USAGE_FILE),
                unix_now(),
            )),
            generated,
            account: std::sync::Mutex::new(None),
            pair_prompts: std::sync::Mutex::new(VecDeque::new()),
            allow_unverified: Arc::new(AtomicBool::new(false)),
            safari_enabled: watch::Sender::new(false),
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

const fn default_match(setting: BrowserMatch) -> DefaultMatch {
    match setting {
        BrowserMatch::Domain => DefaultMatch::Domain,
        BrowserMatch::Host => DefaultMatch::Host,
    }
}

/// The folder holding every app's data, as the Settings window sees it: the parent of ours.
fn app_support(data_dir: &std::path::Path) -> PathBuf {
    crate::daemon::browser::manifests::root(data_dir)
}

/// Whether `browser` may be served now: integration on and its own switch on; the unverified
/// identity has "Allow unverified browsers" for its switch. Read on every request, so turning a
/// switch off stops the browser's open sessions too.
fn browser_enabled(settings: &Settings, browser: KnownBrowser) -> bool {
    let switched_on = match ManifestBrowser::for_identity(browser) {
        Some(target) => target.switch(settings),
        None if browser == KnownBrowser::Safari => settings.browser_safari,
        None => settings.browser_unverified,
    };
    settings.browser_integration && switched_on
}

fn enabled_browsers(settings: &Settings) -> Vec<ManifestBrowser> {
    if !settings.browser_integration {
        return Vec::new();
    }
    ManifestBrowser::ALL
        .into_iter()
        .filter(|browser| browser.switch(settings))
        .collect()
}

impl Daemon {
    /// Brings the listener and the manifests in line with the settings. Safe to call on every
    /// settings change: it does nothing when nothing relevant moved.
    pub(super) fn reconcile_browser(self: &Arc<Self>) {
        let settings = self.settings();
        let wanted = settings.browser_integration;
        self.browser
            .allow_unverified
            .store(wanted && settings.browser_unverified, Ordering::SeqCst);
        let safari = browser_enabled(&settings, KnownBrowser::Safari);
        crate::os::safari::publish_enabled(safari);
        self.browser
            .safari_enabled
            .send_if_modified(|enabled| std::mem::replace(enabled, safari) != safari);
        let (present, running) = {
            let run = guard(&self.browser.run);
            (
                run.is_some(),
                run.as_ref().is_some_and(|task| !task.is_finished()),
            )
        };
        // A listener that failed to start, or ended, is started again here.
        if wanted && !running {
            // Its task installs the manifests once the listener is up, never before.
            self.start_browser();
            return;
        }
        if !wanted && present {
            self.stop_browser();
        }
        self.sync_manifests();
    }

    pub(super) fn stop_browser(&self) {
        if let Some(task) = guard(&self.browser.run).take() {
            task.abort();
            *guard(&self.browser.stopping) = Some(task);
        }
        *guard(&self.browser.store) = None;
        self.forget_browser_approvals();
        self.browser
            .stopped
            .send_modify(|value| *value = value.wrapping_add(1));
        // Remembering candidates for a listener that is off would keep passwords for nothing.
        let saves = Arc::clone(&self.browser.saves);
        drop(self.runtime.spawn(async move {
            saves.lock().await.clear();
        }));
    }

    fn start_browser(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        let previous = guard(&self.browser.stopping).take();
        let task = self.runtime.spawn(async move {
            if let Some(previous) = previous {
                let _ = previous.await;
            }
            let socket = browser_endpoint(&daemon.data_dir);
            let warned = Arc::clone(&daemon);
            let safari = crate::os::safari::is_bundled().then(|| SafariOptions {
                enabled: daemon.browser.safari_enabled.subscribe(),
                locate: crate::os::safari::extension,
                on_problem: Arc::new(move |problem| warned.safari_problem(problem)),
            });
            let control = match BrowserControl::start(
                socket,
                daemon.data_dir.join(BROWSER_PAIRINGS_FILE),
                Arc::clone(&daemon.browser.allow_unverified),
                safari,
            )
            .await
            {
                Ok(control) => control,
                Err(error) => {
                    daemon.browser_start_failed(&error);
                    return;
                }
            };
            let store = control.store();
            daemon.retain_paired_choices(&store).await;
            *guard(&daemon.browser.store) = Some(store);
            daemon.sync_manifests();
            let fills = Arc::new(RealFills {
                vault: Arc::clone(&daemon.vault),
            });
            let host = Arc::new(DaemonBrowser(Arc::clone(&daemon)));
            let sessions = Arc::clone(&daemon);
            let run = control.run(move |connection, store| {
                sessions.sync_manifests();
                serve(connection, store, Arc::clone(&fills), Arc::clone(&host))
            });
            tokio::select! {
                () = run => {}
                () = forward_changes(Arc::clone(&daemon)) => {}
            }
        });
        *guard(&self.browser.run) = Some(task);
    }

    /// A refusal for this build is already shown in Settings; anything else gets a toast.
    fn browser_start_failed(self: &Arc<Self>, error: &anyhow::Error) {
        tracing::warn!(error = ?error, "browser integration not started");
        if crate::browser_status::start_blocker().is_some() {
            return;
        }
        self.send_command(UiCommand::Toast {
            text: vk_i18n::msg("daemon-browser-start-failed").with("error", format!("{error:#}")),
            error: true,
        });
    }

    fn safari_problem(self: &Arc<Self>, problem: SafariProblem) {
        let text = match problem {
            SafariProblem::Taken => vk_i18n::msg("daemon-safari-socket-taken"),
            SafariProblem::NotStarted(error) => {
                vk_i18n::msg("daemon-browser-start-failed").with("error", error)
            }
        };
        self.send_command(UiCommand::Toast { text, error: true });
    }

    /// Installs the manifests of the enabled browsers, restores tampered ones and removes the
    /// rest, off the runtime threads because it touches the disk.
    pub(super) fn sync_manifests(self: &Arc<Self>) {
        let enabled = enabled_browsers(&self.settings());
        let root = app_support(&self.data_dir);
        let daemon = Arc::clone(self);
        drop(self.runtime.spawn_blocking(move || {
            for browser in manifests::unwanted(&enabled) {
                if let Err(error) = manifests::remove(&root, browser) {
                    tracing::warn!(%error, browser = browser.display_name(), "cannot remove the native messaging manifest");
                }
            }
            if enabled.is_empty() {
                return;
            }
            let exe = match manifests::current_exe_path() {
                Ok(exe) => exe,
                Err(error) => {
                    tracing::warn!(%error, "cannot resolve the executable for the manifests");
                    return;
                }
            };
            for (browser, result) in
                manifests::check_and_restore(&root, &enabled, &exe, &ExtensionIds::DEFAULT)
            {
                match result {
                    Ok(Outcome::Restored) => {
                        tracing::warn!(browser = browser.display_name(), "native messaging manifest restored");
                        daemon.browser.log.record(&format!(
                            "manifest_restored browser={}",
                            browser.display_name()
                        ));
                        daemon.send_command(UiCommand::Toast {
                            text: manifests::restored_toast(browser),
                            error: true,
                        });
                    }
                    Ok(Outcome::Written | Outcome::Unchanged | Outcome::NotInstalled) => {}
                    Err(error) => {
                        tracing::warn!(%error, browser = browser.display_name(), "cannot write the native messaging manifest");
                    }
                }
            }
        }));
    }

    /// Lock, logout, account switch, sleep and screen lock end every remembered approval.
    pub(super) fn forget_browser_approvals(&self) {
        self.browser.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// A browser whose pairing was removed loses its remembered logins and its last use.
    async fn retain_paired_choices(&self, store: &AsyncMutex<PairingStore>) {
        let paired: Vec<String> = store
            .lock()
            .await
            .paired
            .iter()
            .map(|entry| entry.public_key.clone())
            .collect();
        let retained = guard(&self.browser.choices).retain_keys(&paired);
        if let Err(error) = retained {
            tracing::warn!(%error, "cannot drop the remembered logins of removed browsers");
        }
        guard(&self.browser.usage).retain_keys(&paired);
    }

    /// Log out and an account switch forget the remembered logins; a lock, sleep or screen lock
    /// does not. `Locked` carries the account too, so lock -> other account -> unlock is a switch.
    pub(super) fn forget_browser_choices_on_account_change(&self, state: &SessionState) {
        let current = match state {
            SessionState::Locked { server, email } | SessionState::Unlocked { server, email } => {
                Some(Identity {
                    server: server.clone(),
                    email: email.clone(),
                })
            }
            SessionState::LoggedOut => None,
        };
        let previous = std::mem::replace(&mut *guard(&self.browser.account), current.clone());
        if !forgets_choices(previous.as_ref(), current.as_ref()) {
            return;
        }
        if let Err(error) = guard(&self.browser.choices).clear() {
            tracing::warn!(%error, "cannot forget the remembered browser logins");
        }
        guard(&self.browser.generated).clear();
    }

    /// Waits for an open save prompt to finish rather than skipping the wipe.
    pub(super) fn clear_browser_saves(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        drop(self.runtime.spawn(async move {
            daemon.browser.saves.lock().await.clear();
        }));
    }

    /// Picks up removed pairings written by the Settings window and drops their sessions.
    pub(super) async fn reload_browser_pairings(&self) {
        let store = guard(&self.browser.store).clone();
        let Some(store) = store else {
            return;
        };
        let mut locked = Arc::clone(&store).lock_owned().await;
        let reloaded = tokio::task::spawn_blocking(move || locked.reload()).await;
        match reloaded {
            Ok(Ok(())) => {
                self.retain_paired_choices(&store).await;
                self.browser.log.record("pairings reloaded");
                self.browser.pairings_changed.notify_one();
            }
            Ok(Err(error)) => tracing::warn!(%error, "cannot reload browser pairings"),
            Err(error) => tracing::error!(%error, "browser pairing reload task failed"),
        }
    }

    /// Evaluates the candidates held while the vault was locked.
    pub(super) fn browser_unlocked(self: &Arc<Self>) {
        let daemon = Arc::clone(self);
        let mut stopped = daemon.browser.stopped.subscribe();
        drop(self.runtime.spawn(async move {
            let Some(store) = guard(&daemon.browser.store).clone() else {
                return;
            };
            let settings = daemon.save_settings().await;
            let host = DaemonBrowser(Arc::clone(&daemon));
            let saves = Arc::clone(&daemon.browser.saves);
            let evaluate = async {
                saves
                    .lock()
                    .await
                    .on_unlocked(
                        &daemon.vault,
                        &settings,
                        &store,
                        &daemon.browser.generated,
                        |prompt| host.prompt(prompt),
                    )
                    .await
            };
            tokio::select! {
                results = evaluate => {
                    for result in results {
                        daemon.report_save(result);
                    }
                }
                // Dropping the prompts dismisses them; nothing is written for a stopped listener.
                _ = stopped.changed() => {}
            }
        }));
    }

    async fn save_settings(self: &Arc<Self>) -> SaveSettings {
        let settings = self.settings();
        let mut save = SaveSettings::new(
            settings.browser_save_prompts,
            default_match(settings.browser_default_match),
        );
        save.return_to = self.typing_target_off_main().await;
        save
    }

    fn report_save(self: &Arc<Self>, result: Result<SaveOutcome, SaveError>) {
        if let Err(error) = result {
            self.send_command(UiCommand::Toast {
                text: error.message(),
                error: true,
            });
        }
    }

    fn pair_prompt_allowed(&self) -> bool {
        let now = Instant::now();
        let mut shown = guard(&self.browser.pair_prompts);
        while shown
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(60))
        {
            shown.pop_front();
        }
        if shown.len() >= PAIR_PROMPTS_PER_MINUTE {
            return false;
        }
        shown.push_back(now);
        true
    }

    async fn browser_prompt(self: &Arc<Self>, prompt: BrowserPrompt) -> BrowserReply {
        let is_pair = matches!(prompt, BrowserPrompt::Pair { .. });
        if is_pair && !self.pair_prompt_allowed() {
            self.browser.log.record("pairing refused: too many prompts");
            tracing::warn!("too many browser pairing prompts; refused");
            return BrowserReply::Dismissed;
        }
        let (reply, answer) = tokio::sync::oneshot::channel();
        if !self.send(|seq| DaemonEvent::BrowserPrompt { seq, prompt, reply }) {
            return BrowserReply::Dismissed;
        }
        let reply = answer.await.unwrap_or(BrowserReply::Dismissed);
        if is_pair {
            let outcome = if matches!(reply, BrowserReply::PairApproved) {
                "approved"
            } else {
                "denied"
            };
            self.browser.log.record(&format!("pairing {outcome}"));
        }
        reply
    }

    /// Touch ID for one fill, one sheet at a time.
    async fn browser_presence(&self, reason: String) -> bool {
        let _turn = self.presence.lock().await;
        let touch_id = Arc::clone(&self.touch_id);
        match tokio::task::spawn_blocking(move || touch_id.authenticate(&reason)).await {
            Ok(Ok(())) => true,
            Ok(Err(failure)) => {
                tracing::info!(%failure, "Touch ID refused the browser fill");
                false
            }
            Err(error) => {
                tracing::error!(%error, "Touch ID task failed");
                false
            }
        }
    }

    async fn browser_unlock(self: &Arc<Self>) {
        match self.vault.state() {
            SessionState::Unlocked { .. } | SessionState::LoggedOut => return,
            SessionState::Locked { .. } => {}
        }
        let mut changes = self.vault.changes();
        // Subscribed before the command goes out, so an unlock cannot slip between the two.
        changes.borrow_and_update();
        self.send_command(UiCommand::UnlockInTray);
        while matches!(self.vault.state(), SessionState::Locked { .. }) {
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    fn browser_status(&self) -> (State, Theme) {
        let state = match self.vault.state() {
            SessionState::Unlocked { .. } => State::Unlocked,
            SessionState::Locked { .. } => State::Locked,
            SessionState::LoggedOut => State::LoggedOut,
        };
        let theme = match self.settings().theme {
            ThemeChoice::System => Theme::System,
            ThemeChoice::Light => Theme::Light,
            ThemeChoice::Dark => Theme::Dark,
        };
        (state, theme)
    }

    /// After a confirmed other-site fill, asks whether to add this site's address to the login.
    fn offer_address(self: &Arc<Self>, record: &FillRecord) {
        let Some(origin) = record.unsaved_address.clone() else {
            return;
        };
        let offer = AddressOffer {
            browser: record.browser.clone(),
            item: record.item.clone(),
            origin,
        };
        let enabled = self.settings().browser_save_prompts;
        let daemon = Arc::clone(self);
        let mut stopped = daemon.browser.stopped.subscribe();
        drop(self.runtime.spawn(async move {
            let host = DaemonBrowser(Arc::clone(&daemon));
            let offers = Arc::clone(&daemon.browser.address_offers);
            let run = async {
                offers
                    .lock()
                    .await
                    .offer(&daemon.vault, offer, enabled, |prompt| host.prompt(prompt))
                    .await
            };
            tokio::select! {
                result = run => match result {
                    Ok(outcome) => tracing::debug!(?outcome, "address offer finished"),
                    Err(error) => daemon.send_command(UiCommand::Toast {
                        text: error.message(),
                        error: true,
                    }),
                },
                _ = stopped.changed() => {}
            }
        }));
    }

    fn browser_filled(self: &Arc<Self>, record: &FillRecord) {
        let line = format!(
            "fill browser={} host={} item={} via={}",
            record.browser,
            record.host,
            record.item.0,
            match record.via {
                Via::Picker => "picker",
                Via::Remembered => "remembered",
                Via::Single => "single",
                Via::Auto => "auto",
            },
        );
        let daemon = Arc::clone(self);
        drop(
            self.runtime
                .spawn_blocking(move || daemon.browser.log.record(&line)),
        );
        if record.via == Via::Auto {
            return;
        }
        self.offer_address(record);
        let settings = self.settings();
        if !record.has_totp || !settings.browser_copy_totp {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        match self.vault.totp(&record.item, now) {
            Ok(code) => {
                if let Err(error) = self
                    .clipboard
                    .copy(&code.code, settings.clipboard_clear.duration())
                {
                    tracing::warn!(%error, "cannot copy the TOTP code");
                }
            }
            Err(error) => tracing::warn!(%error, "cannot read the TOTP code"),
        }
    }
}

/// Logged out, or another account than the one last seen. A first sighting after start-up is
/// neither, so the choices of the account the app was closed with survive a restart.
pub(super) fn forgets_choices(previous: Option<&Identity>, now: Option<&Identity>) -> bool {
    now.is_none() || previous.is_some_and(|previous| Some(previous) != now)
}

/// One watch for the sessions: it moves on every vault change and on a pairing reload, and each
/// session decides whether anything it cares about changed. Also sweeps expired save candidates.
async fn forward_changes(daemon: Arc<Daemon>) {
    let mut vault_changes = daemon.vault.changes();
    let mut sweep = tokio::time::interval(SAVE_SWEEP);
    loop {
        tokio::select! {
            changed = vault_changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = daemon.browser.pairings_changed.notified() => {}
            _ = sweep.tick() => {
                if let Ok(mut saves) = daemon.browser.saves.try_lock() {
                    saves.expire(std::time::Instant::now());
                }
                guard(&daemon.browser.generated).expire(SystemTime::now());
                continue;
            }
        }
        daemon
            .browser
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
    }
}

struct DaemonBrowser(Arc<Daemon>);

impl BrowserHost for DaemonBrowser {
    fn prompt(&self, prompt: BrowserPrompt) -> impl Future<Output = BrowserReply> + Send {
        let daemon = Arc::clone(&self.0);
        async move { daemon.browser_prompt(prompt).await }
    }

    fn presence(&self, reason: &str) -> impl Future<Output = bool> + Send {
        let daemon = Arc::clone(&self.0);
        let reason = reason.to_owned();
        async move { daemon.browser_presence(reason).await }
    }

    fn unlock(&self) -> impl Future<Output = ()> + Send {
        let daemon = Arc::clone(&self.0);
        async move { daemon.browser_unlock().await }
    }

    fn return_to(&self) -> impl Future<Output = Option<TypingTarget>> + Send {
        let daemon = Arc::clone(&self.0);
        async move { daemon.typing_target_off_main().await }
    }

    fn status(&self) -> (State, Theme) {
        self.0.browser_status()
    }

    fn limits(&self, key: &[u8; 65]) -> Arc<std::sync::Mutex<Limits>> {
        Arc::clone(
            guard(&self.0.browser.limits)
                .entry(*key)
                .or_insert_with(|| Arc::new(std::sync::Mutex::new(Limits::new(Instant::now())))),
        )
    }

    fn choices(&self) -> Arc<std::sync::Mutex<ChoiceStore>> {
        Arc::clone(&self.0.browser.choices)
    }

    fn default_match(&self) -> DefaultMatch {
        default_match(self.0.settings().browser_default_match)
    }

    fn browser_touch_id(&self) -> bool {
        self.0.settings().browser_touch_id
    }

    fn browser_fill_single(&self) -> bool {
        self.0.settings().browser_fill_single
    }

    fn browser_autofill(&self) -> bool {
        self.0.settings().browser_autofill
    }

    fn browser_passkeys(&self) -> bool {
        self.0.settings().browser_passkeys
    }

    fn passkey_verification(&self) -> PasskeyVerification {
        if self.0.touch_id.is_available() {
            PasskeyVerification::Biometric
        } else {
            PasskeyVerification::MasterPassword
        }
    }

    fn password_verified(&self, since: tokio::time::Instant) -> bool {
        self.0.vault.take_password_verification(since)
    }

    fn enabled(&self, browser: KnownBrowser) -> bool {
        browser_enabled(&self.0.settings(), browser) && !self.0.quitting.load(Ordering::SeqCst)
    }

    fn approvals_epoch(&self) -> u64 {
        self.0.browser.epoch.load(Ordering::SeqCst)
    }

    fn candidate(&self, candidate: Candidate) {
        let daemon = Arc::clone(&self.0);
        let mut stopped = daemon.browser.stopped.subscribe();
        drop(self.0.runtime.spawn(async move {
            let Some(store) = guard(&daemon.browser.store).clone() else {
                return;
            };
            let settings = daemon.save_settings().await;
            let host = DaemonBrowser(Arc::clone(&daemon));
            let saves = Arc::clone(&daemon.browser.saves);
            let save = async {
                saves
                    .lock()
                    .await
                    .submit(
                        &daemon.vault,
                        candidate,
                        &settings,
                        &store,
                        &daemon.browser.generated,
                        |prompt| host.prompt(prompt),
                    )
                    .await
            };
            tokio::select! {
                result = save => daemon.report_save(result),
                // Dropping the prompt dismisses it; nothing is written for a stopped listener.
                _ = stopped.changed() => {}
            }
        }));
    }

    fn generate(&self, origin: &str, limits: FieldLimits) -> Result<Zeroizing<String>, ErrorCode> {
        let password = generated::generate(&self.0.settings().generator, limits)
            .map_err(|_| ErrorCode::BadRequest)?;
        generated::remember(&self.0.vault, &self.0.browser.generated, origin, &password).map_err(
            |error| match error {
                vk_vault::Error::LoggedOut => ErrorCode::LoggedOut,
                _ => ErrorCode::Locked,
            },
        )?;
        self.0.activity.touch();
        Ok(password)
    }

    fn filled(&self, record: FillRecord) {
        self.0.browser_filled(&record);
    }

    fn open_app(&self, view: AppView) {
        self.0.send_command(match view {
            AppView::Manager => UiCommand::ShowManager,
            AppView::Settings => UiCommand::ShowSettings,
        });
    }

    fn note_activity(&self) {
        self.0.activity.touch();
    }

    fn used(&self, key: &[u8; 65]) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        guard(&self.0.browser.usage).record(&STANDARD.encode(key), unix_now());
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.0.browser.changes.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERIFIED: [KnownBrowser; 14] = [
        KnownBrowser::Chrome,
        KnownBrowser::Edge,
        KnownBrowser::Brave,
        KnownBrowser::Vivaldi,
        KnownBrowser::Opera,
        KnownBrowser::Arc,
        KnownBrowser::Helium,
        KnownBrowser::Chromium,
        KnownBrowser::Firefox,
        KnownBrowser::LibreWolf,
        KnownBrowser::Waterfox,
        KnownBrowser::Zen,
        KnownBrowser::Floorp,
        KnownBrowser::IceCat,
    ];

    const UNVERIFIED: [KnownBrowser; 2] = [
        KnownBrowser::UnverifiedChromium,
        KnownBrowser::UnverifiedFirefox,
    ];

    /// Integration on with every browser enabled, as a user who switched them all on.
    fn on() -> Settings {
        let mut settings = Settings {
            browser_integration: true,
            ..Settings::default()
        };
        for browser in crate::daemon::browser::manifests::ManifestBrowser::ALL {
            *browser.switch_mut(&mut settings) = true;
        }
        settings
    }

    #[test]
    fn safari_follows_its_own_switch_and_not_the_unverified_one() {
        let mut settings = Settings {
            browser_unverified: true,
            ..on()
        };
        assert!(!browser_enabled(&settings, KnownBrowser::Safari));
        settings.browser_safari = true;
        assert!(browser_enabled(&settings, KnownBrowser::Safari));
        settings.browser_integration = false;
        assert!(!browser_enabled(&settings, KnownBrowser::Safari));
    }

    #[test]
    fn each_browser_follows_only_its_own_switch() {
        type SwitchOff = fn(&mut Settings);
        let switch_off: [(KnownBrowser, SwitchOff); 14] = [
            (KnownBrowser::Chrome, |s| s.browser_chrome = false),
            (KnownBrowser::Edge, |s| s.browser_edge = false),
            (KnownBrowser::Brave, |s| s.browser_brave = false),
            (KnownBrowser::Vivaldi, |s| s.browser_vivaldi = false),
            (KnownBrowser::Opera, |s| s.browser_opera = false),
            (KnownBrowser::Arc, |s| s.browser_arc = false),
            (KnownBrowser::Helium, |s| s.browser_helium = false),
            (KnownBrowser::Chromium, |s| s.browser_chromium = false),
            (KnownBrowser::Firefox, |s| s.browser_firefox = false),
            (KnownBrowser::LibreWolf, |s| s.browser_librewolf = false),
            (KnownBrowser::Waterfox, |s| s.browser_waterfox = false),
            (KnownBrowser::Zen, |s| s.browser_zen = false),
            (KnownBrowser::Floorp, |s| s.browser_floorp = false),
            (KnownBrowser::IceCat, |s| s.browser_icecat = false),
        ];
        for (browser, off) in switch_off {
            let mut settings = on();
            assert!(
                browser_enabled(&settings, browser),
                "{browser:?} on by default"
            );
            off(&mut settings);
            for other in VERIFIED {
                assert_eq!(
                    browser_enabled(&settings, other),
                    other != browser,
                    "{browser:?} switched off, asking for {other:?}"
                );
            }
            for unverified in UNVERIFIED {
                assert!(!browser_enabled(&settings, unverified), "{unverified:?}");
            }
        }
    }

    #[test]
    fn the_unverified_browsers_need_their_own_setting_and_integration() {
        let mut settings = on();
        for unverified in UNVERIFIED {
            assert!(
                !browser_enabled(&settings, unverified),
                "{unverified:?} off by default"
            );
        }
        settings.browser_unverified = true;
        for unverified in UNVERIFIED {
            assert!(browser_enabled(&settings, unverified), "{unverified:?}");
        }
        settings.browser_integration = false;
        for browser in VERIFIED.into_iter().chain(UNVERIFIED) {
            assert!(
                !browser_enabled(&settings, browser),
                "{browser:?} with integration off"
            );
        }
    }
}
