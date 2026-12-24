//! Headless UI test harness: Slint's testing backend (one per test thread), the mock vault with
//! zero latency, recording hooks and a fixed clock.

#![allow(dead_code)]

use std::{
    path::PathBuf,
    rc::Rc,
    sync::{Arc, LazyLock, Mutex, PoisonError},
    time::Duration,
};

use i_slint_backend_testing::{
    AccessibleRole, ElementHandle, ElementRoot, TestingBackend, TestingBackendOptions,
};
use slint::{
    ComponentHandle,
    platform::{Key, WindowEvent},
};
use vaultkeeper::{
    App,
    autotype::{Stroke, typed_text},
    exec::Exec,
    hooks::{
        AutoType, AutoTypeDone, Biometrics, Clipboard, Clock, CopyStart, DockIcon, FileDialogs,
        GlobalHotkey, HookError, HookResult, Hooks, KeyCeremony, KeyEvent, KeyEvents, SecurityKeys,
        SettingsStore, SiteIconSource, SshKeyTool, TypingTarget, UrlOpener, WindowPlacement,
    },
    mock::{MOCK_KEY_ID, MockConfig, MockSecurityKey, MockVault},
    settings::Settings,
};

/// 1_700_000_010 is a multiple of 30, so this is 10 s into a TOTP window (20 s remaining).
pub const NOW: u64 = 1_700_000_020;

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("test runtime")
});

/// Runs vault calls a test makes directly, outside the UI.
pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    RUNTIME.block_on(future)
}

/// The testing backend is per thread; a thread reused by the test runner already has one.
pub fn init_backend() {
    let backend = TestingBackend::new(TestingBackendOptions {
        mock_time: true,
        threading: false,
    });
    let _ = slint::platform::set_platform(Box::new(backend));
}

#[derive(Default)]
pub struct RecordingClipboard {
    pub copies: Mutex<Vec<(String, Option<Duration>)>>,
    pub clears: Mutex<usize>,
    /// When set, the next copy waits on it the way a pending permission dialog makes it wait.
    pub pending: Mutex<Option<std::sync::mpsc::Receiver<HookResult<()>>>>,
}

impl RecordingClipboard {
    pub fn last(&self) -> Option<String> {
        self.copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .map(|(text, _)| text.clone())
    }

    pub fn count(&self) -> usize {
        self.copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn clears(&self) -> usize {
        *self.clears.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Clipboard for RecordingClipboard {
    fn copy(&self, text: &str, clear_after: Option<Duration>) -> HookResult<()> {
        self.copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((text.to_owned(), clear_after));
        Ok(())
    }

    fn begin_copy(&self, text: &str, clear_after: Option<Duration>) -> CopyStart {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let copied = self.copy(text, clear_after);
        pending.map_or(CopyStart::Done(copied), |outcome| CopyStart::Waiting {
            outcome,
            permission_dialog: true,
        })
    }

    fn clear_if_ours(&self) {
        *self.clears.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    }
}

#[derive(Default)]
pub struct FakeFiles {
    pub save_to: Mutex<Option<PathBuf>>,
    pub open: Mutex<Option<PathBuf>>,
    pub folder: Mutex<Option<PathBuf>>,
}

impl FileDialogs for FakeFiles {
    fn save_file(&self, _suggested_name: &str) -> Option<PathBuf> {
        self.save_to
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn open_file(&self) -> Option<PathBuf> {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn pick_folder(&self) -> Option<PathBuf> {
        self.folder
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[derive(Default)]
pub struct RecordingSettings {
    pub saved: Mutex<Option<Settings>>,
    /// An unreadable settings file was reset and the user has not been told yet.
    pub reset_notice: std::sync::atomic::AtomicBool,
}

impl SettingsStore for RecordingSettings {
    fn load(&self) -> Settings {
        self.saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    fn save(&self, settings: &Settings) -> HookResult<()> {
        *self.saved.lock().unwrap_or_else(PoisonError::into_inner) = Some(settings.clone());
        Ok(())
    }

    fn take_reset_notice(&self) -> bool {
        self.reset_notice
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }
}

/// Records the size the Quick Panel asks to be placed with.
#[derive(Default)]
pub struct RecordingPlacement {
    pub requested: Mutex<Option<(f32, f32)>>,
}

impl WindowPlacement for RecordingPlacement {
    fn quick_panel_origin(&self, width: f32, height: f32) -> Option<slint::LogicalPosition> {
        *self
            .requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((width, height));
        None
    }
}

pub struct FixedClock(pub Mutex<u64>);

impl Clock for FixedClock {
    fn unix_now(&self) -> u64 {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the next Touch ID prompt of [`ScriptedTouchId`] answers.
#[derive(Debug, Clone)]
pub enum TouchIdOutcome {
    Unlock,
    Cancel,
    Fail(&'static str),
}

thread_local! {
    /// Runs inside the next prompt, on the test thread (`Exec::blocking` runs it inline), so a
    /// test can look at the app while the system prompt would be on screen.
    static DURING_PROMPT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

pub fn during_next_prompt(probe: impl FnOnce() + 'static) {
    DURING_PROMPT.with(|slot| *slot.borrow_mut() = Some(Box::new(probe)));
}

/// A security key driven by the test: it records requests, PINs and cancels, and the test sends
/// the key's events with [`ScriptedSecurityKey::send`] and delivers them with [`elapse`].
#[derive(Default)]
pub struct ScriptedSecurityKey {
    pub requests: Mutex<Vec<(vk_webauthn::RequestOptions, String)>>,
    /// Whether each request also looked for Bluetooth keys.
    pub bluetooth: Mutex<Vec<bool>>,
    pub pins: Mutex<Vec<String>>,
    pub cancels: std::sync::atomic::AtomicUsize,
    events: Mutex<Option<KeyEvents>>,
}

impl ScriptedSecurityKey {
    pub fn send(&self, event: KeyEvent) {
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events
            .as_ref()
            .expect("a key request is running")
            .send(event)
            .expect("the login window listens");
        drop(events);
        elapse(Duration::from_millis(1));
    }

    /// Signs the last request with the key the mock server allows.
    pub fn touch(&self) {
        let (options, origin) = self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
            .expect("a key request");
        let client_data = vk_webauthn::ClientDataJson::new(
            vk_webauthn::Ceremony::Get,
            &options.challenge.0,
            &origin,
        );
        let assertion = vk_webauthn::get_assertion(
            &vk_webauthn::PasskeyKey::generate().expect("key"),
            MOCK_KEY_ID,
            options.rp_id.as_deref().unwrap_or_default(),
            vk_webauthn::FLAG_USER_PRESENT,
            0,
            &client_data,
        );
        self.send(KeyEvent::Done(Ok(assertion)));
    }

    pub fn cancels(&self) -> usize {
        self.cancels.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct ScriptedCeremony(Arc<ScriptedSecurityKey>);

impl KeyCeremony for ScriptedCeremony {
    fn enter_pin(&self, pin: zeroize::Zeroizing<String>) {
        self.0
            .pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(pin.to_string());
    }

    fn cancel(&self) {
        self.0
            .cancels
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

pub struct ScriptedKeys(pub Arc<ScriptedSecurityKey>);

impl SecurityKeys for ScriptedKeys {
    fn sign(
        &self,
        options: vk_webauthn::RequestOptions,
        origin: String,
        _parent: Option<u64>,
        bluetooth: bool,
        events: KeyEvents,
    ) -> HookResult<Box<dyn KeyCeremony>> {
        self.0
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((options, origin));
        self.0
            .bluetooth
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(bluetooth);
        *self.0.events.lock().unwrap_or_else(PoisonError::into_inner) = Some(events);
        Ok(Box::new(ScriptedCeremony(Arc::clone(&self.0))))
    }

    fn bluetooth_on_request(&self) -> bool {
        true
    }
}

/// Records the URLs the app opens in the browser.
#[derive(Default)]
pub struct RecordingOpener {
    pub opened: Mutex<Vec<String>>,
}

impl UrlOpener for RecordingOpener {
    fn open(&self, url: &str) -> HookResult<()> {
        self.opened.lock().expect("opened").push(url.to_owned());
        Ok(())
    }
}

/// Touch ID enrolled for every account, answering prompts from a script and counting them.
pub struct ScriptedTouchId {
    vault: Arc<MockVault>,
    outcomes: Mutex<std::collections::VecDeque<TouchIdOutcome>>,
    prompts: std::sync::atomic::AtomicUsize,
}

impl ScriptedTouchId {
    pub fn prompts(&self) -> usize {
        self.prompts.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn answer_next(&self, outcome: TouchIdOutcome) {
        self.outcomes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(outcome);
    }
}

impl Biometrics for ScriptedTouchId {
    fn is_available(&self) -> bool {
        true
    }

    fn is_enrolled(&self, _account_id: &str) -> bool {
        true
    }

    fn enroll(&self, _account_id: &str, _parent_window: Option<u64>) -> HookResult<()> {
        Ok(())
    }

    fn unlock(&self, account_id: &str, _parent_window: Option<u64>) -> HookResult<()> {
        self.prompts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(probe) = DURING_PROMPT.with(|slot| slot.borrow_mut().take()) {
            probe();
        }
        let outcome = self
            .outcomes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .expect("a scripted Touch ID answer");
        match outcome {
            TouchIdOutcome::Unlock => vk_vault::VaultService::unlock_with_user_key(
                &*self.vault,
                vaultkeeper::mock::mock_user_key(account_id),
            )
            .map_err(|error| HookError::Failed(error.to_string().into())),
            TouchIdOutcome::Cancel => Err(HookError::Cancelled),
            TouchIdOutcome::Fail(text) => Err(HookError::Failed(text.into())),
        }
    }

    fn unenroll(&self, _account_id: &str) -> HookResult<()> {
        Ok(())
    }
}

thread_local! {
    /// The `done` of typing that [`FakeAutoType::hold`] keeps running; it is not `Send`.
    static HELD_TYPING: std::cell::RefCell<Option<AutoTypeDone>> = std::cell::RefCell::new(None);
}

/// Auto-type that records what it would type. Safari is in front and Accessibility is granted
/// unless a test says otherwise.
pub struct FakeAutoType {
    pub frontmost: Mutex<Option<TypingTarget>>,
    pub trusted: std::sync::atomic::AtomicBool,
    pub trust_checks: Mutex<Vec<bool>>,
    pub typed: Mutex<Vec<(TypingTarget, String)>>,
    /// Apps a dismissed Quick Panel handed the front back to.
    pub given_back: Mutex<Vec<TypingTarget>>,
    /// The next run reports this instead of success.
    pub fail_with: Mutex<Option<String>>,
    /// Keeps the next run going until [`FakeAutoType::finish`] or a cancel.
    pub hold: std::sync::atomic::AtomicBool,
    pub cancels: std::sync::atomic::AtomicUsize,
}

pub fn safari() -> TypingTarget {
    TypingTarget {
        pid: 501,
        name: "Safari".to_owned(),
    }
}

impl Default for FakeAutoType {
    fn default() -> Self {
        Self {
            frontmost: Mutex::new(Some(safari())),
            trusted: std::sync::atomic::AtomicBool::new(true),
            trust_checks: Mutex::default(),
            typed: Mutex::default(),
            given_back: Mutex::default(),
            fail_with: Mutex::default(),
            hold: std::sync::atomic::AtomicBool::new(false),
            cancels: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl FakeAutoType {
    pub fn typed(&self) -> Vec<(TypingTarget, String)> {
        self.typed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn finish(result: HookResult<()>) {
        if let Some(done) = HELD_TYPING.with(|slot| slot.borrow_mut().take()) {
            done(result);
        }
    }
}

impl AutoType for FakeAutoType {
    fn frontmost(&self) -> Option<TypingTarget> {
        self.frontmost
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn is_trusted(&self, prompt: bool) -> bool {
        self.trust_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(prompt);
        self.trusted.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn start(&self, target: TypingTarget, strokes: Vec<Stroke>, done: AutoTypeDone) {
        self.typed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((target, typed_text(&strokes).to_string()));
        if self.hold.swap(false, std::sync::atomic::Ordering::SeqCst) {
            HELD_TYPING.with(|slot| *slot.borrow_mut() = Some(done));
            return;
        }
        let failure = self
            .fail_with
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        done(failure.map_or(Ok(()), |text| Err(HookError::Failed(text.into()))));
    }

    fn cancel(&self) {
        self.cancels
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self::finish(Err(HookError::Cancelled));
    }

    fn give_focus_back(&self, target: &TypingTarget) {
        self.given_back
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(target.clone());
    }
}

/// Counts how often the app was activated and hidden.
#[derive(Default)]
pub struct RecordingDock {
    pub activations: std::sync::atomic::AtomicUsize,
    pub hides: std::sync::atomic::AtomicUsize,
}

impl RecordingDock {
    pub fn hides(&self) -> usize {
        self.hides.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl DockIcon for RecordingDock {
    fn set_visible(&self, _visible: bool) {}

    fn activate(&self) {
        self.activations
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn hide(&self) {
        self.hides.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Accepts every shortcut, like the logging stub, and records the recorder's pause notices.
#[derive(Default)]
pub struct RecordingHotkey {
    pub pauses: Mutex<Vec<bool>>,
}

impl RecordingHotkey {
    pub fn pauses(&self) -> Vec<bool> {
        self.pauses.lock().expect("pauses").clone()
    }
}

impl GlobalHotkey for RecordingHotkey {
    fn register(&self, _accelerator: &str) -> HookResult<()> {
        Ok(())
    }

    fn pause(&self, recording: bool) {
        self.pauses.lock().expect("pauses").push(recording);
    }
}

pub struct Harness {
    pub app: Rc<App<MockVault>>,
    /// Set when [`Setup::scripted_touch_id`] is.
    pub touch_id: Option<Arc<ScriptedTouchId>>,
    /// Set when [`Setup::scripted_security_key`] is.
    pub security_key: Option<Arc<ScriptedSecurityKey>>,
    pub vault: Arc<MockVault>,
    pub clipboard: Arc<RecordingClipboard>,
    pub files: Arc<FakeFiles>,
    pub settings: Arc<RecordingSettings>,
    pub clock: Arc<FixedClock>,
    pub placement: Arc<RecordingPlacement>,
    pub autotype: Arc<FakeAutoType>,
    pub dock: Arc<RecordingDock>,
    pub hotkey: Arc<RecordingHotkey>,
    pub opener: Arc<RecordingOpener>,
}

pub struct Setup {
    pub unlocked: bool,
    pub offline: bool,
    pub settings: Settings,
    /// Replaces the mock SSH key tool (e.g. with the real one).
    pub ssh_keys: Option<Arc<dyn SshKeyTool>>,
    /// Replaces the mock Touch ID with [`ScriptedTouchId`].
    pub scripted_touch_id: bool,
    /// Replaces the offline site icon source, which has no icons.
    pub site_icons: Option<Arc<dyn SiteIconSource>>,
    /// Replaces the mock security key, which signs at once, with [`ScriptedSecurityKey`].
    pub scripted_security_key: bool,
    /// Replaces the empty list of passwords generated in the browser.
    pub generated: Option<Arc<dyn vaultkeeper::hooks::GeneratedPasswords>>,
    /// Replaces the source with no protection chains.
    pub security: Option<Arc<dyn vaultkeeper::hooks::SecurityStatus>>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            unlocked: true,
            offline: false,
            settings: Settings::default(),
            ssh_keys: None,
            scripted_touch_id: false,
            site_icons: None,
            scripted_security_key: false,
            generated: None,
            security: None,
        }
    }
}

pub fn harness(setup: Setup) -> Harness {
    init_backend();
    let vault = Arc::new(MockVault::new(&MockConfig {
        latency: Duration::ZERO,
        offline: setup.offline,
        unlocked: setup.unlocked,
    }));
    let clipboard = Arc::new(RecordingClipboard::default());
    let files = Arc::new(FakeFiles::default());
    let settings = Arc::new(RecordingSettings {
        saved: Mutex::new(Some(setup.settings)),
        ..RecordingSettings::default()
    });
    let clock = Arc::new(FixedClock(Mutex::new(NOW)));
    let placement = Arc::new(RecordingPlacement::default());
    let autotype = Arc::new(FakeAutoType::default());
    let dock = Arc::new(RecordingDock::default());
    let hotkey = Arc::new(RecordingHotkey::default());
    let opener = Arc::new(RecordingOpener::default());
    let defaults = Hooks::mock(&vault, &[]);
    let touch_id = setup.scripted_touch_id.then(|| {
        Arc::new(ScriptedTouchId {
            vault: Arc::clone(&vault),
            outcomes: Mutex::default(),
            prompts: std::sync::atomic::AtomicUsize::new(0),
        })
    });
    let security_key = setup
        .scripted_security_key
        .then(|| Arc::new(ScriptedSecurityKey::default()));
    let hooks = Hooks {
        biometrics: touch_id.as_ref().map_or_else(
            || Arc::clone(&defaults.biometrics),
            |touch_id| Arc::clone(touch_id) as Arc<dyn Biometrics>,
        ),
        clipboard: Arc::clone(&clipboard) as Arc<dyn Clipboard>,
        files: Arc::clone(&files) as Arc<dyn FileDialogs>,
        settings: Arc::clone(&settings) as Arc<dyn SettingsStore>,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        placement: Arc::clone(&placement) as Arc<dyn WindowPlacement>,
        autotype: Arc::clone(&autotype) as Arc<dyn AutoType>,
        dock: Arc::clone(&dock) as Arc<dyn DockIcon>,
        hotkey: Arc::clone(&hotkey) as Arc<dyn GlobalHotkey>,
        opener: Arc::clone(&opener) as Arc<dyn UrlOpener>,
        shell_path: Arc::clone(&defaults.shell_path),
        ssh_keys: setup
            .ssh_keys
            .unwrap_or_else(|| Arc::clone(&defaults.ssh_keys)),
        site_icons: setup
            .site_icons
            .unwrap_or_else(|| Arc::clone(&defaults.site_icons)),
        generated: setup
            .generated
            .unwrap_or_else(|| Arc::clone(&defaults.generated)),
        security: setup
            .security
            .unwrap_or_else(|| Arc::clone(&defaults.security)),
        security_keys: security_key.as_ref().map_or_else(
            || Arc::new(MockSecurityKey { instant: true }) as Arc<dyn SecurityKeys>,
            |key| Arc::new(ScriptedKeys(Arc::clone(key))) as Arc<dyn SecurityKeys>,
        ),
        ..defaults
    };
    let app = App::new(
        Arc::clone(&vault),
        Exec::blocking(RUNTIME.handle().clone()),
        hooks,
    );
    Harness {
        app,
        touch_id,
        security_key,
        vault,
        clipboard,
        files,
        settings,
        clock,
        placement,
        autotype,
        dock,
        hotkey,
        opener,
    }
}

/// Runs zero-delay timers (deferred window drops) and pending change handlers.
/// Settings' view of one global shortcut: its accelerator, symbols and note.
pub fn hotkey_view(
    window: &vaultkeeper::ui::SettingsWindow,
    slot: vk_ipc::HotkeySlot,
) -> vaultkeeper::ui::HotkeyView {
    slint::Model::row_data(&window.get_hotkeys(), slot.index()).expect("a row per slot")
}

pub fn pump() {
    i_slint_backend_testing::mock_elapsed_time(Duration::ZERO);
}

pub fn elapse(duration: Duration) {
    i_slint_backend_testing::mock_elapsed_time(duration);
}

/// Test scripts spell the system biometric as on macOS; the app says "Windows Hello" on Windows.
fn localised(label: &str) -> String {
    label.replace(
        "Touch ID",
        &vk_i18n::msg(vaultkeeper::os::BIOMETRIC_LABEL).english(),
    )
}

/// First element with this accessible label. Plain `Text` elements are labelled by their own text,
/// so lookups that act on a control skip them.
pub fn find(root: &impl ElementRoot, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(root, &localised(label))
        .next()
        .unwrap_or_else(|| panic!("no element labelled {label:?}"))
}

fn find_role(
    root: &impl ElementRoot,
    label: &str,
    wanted: impl Fn(AccessibleRole) -> bool,
) -> ElementHandle {
    ElementHandle::find_by_accessible_label(root, &localised(label))
        .find(|element| element.accessible_role().is_some_and(&wanted))
        .unwrap_or_else(|| panic!("no control labelled {label:?}"))
}

/// Settings shows one tab at a time, so a control is found only once its tab is open.
pub fn settings_tab(window: &impl ElementRoot, name: &str) {
    ElementHandle::find_by_accessible_label(window, name)
        .find(|element| element.accessible_role() == Some(AccessibleRole::Tab))
        .unwrap_or_else(|| panic!("no settings tab {name:?}"))
        .invoke_accessible_default_action();
    pump();
}

pub fn exists(root: &impl ElementRoot, label: &str) -> bool {
    ElementHandle::find_by_accessible_label(root, &localised(label))
        .next()
        .is_some()
}

pub fn control_exists(root: &impl ElementRoot, label: &str) -> bool {
    ElementHandle::find_by_accessible_label(root, &localised(label)).any(|element| {
        element
            .accessible_role()
            .is_some_and(|role| role != AccessibleRole::Text)
    })
}

pub fn has_role(root: &impl ElementRoot, label: &str, role: AccessibleRole) -> bool {
    ElementHandle::find_by_accessible_label(root, &localised(label))
        .any(|element| element.accessible_role() == Some(role))
}

pub fn click(root: &impl ElementRoot, label: &str) {
    find_role(root, label, |role| role != AccessibleRole::Text).invoke_accessible_default_action();
    pump();
}

pub fn type_into(root: &impl ElementRoot, label: &str, text: &str) {
    find_role(root, label, |role| role == AccessibleRole::TextInput).set_accessible_value(text);
    pump();
}

pub fn enabled(root: &impl ElementRoot, label: &str) -> bool {
    find_role(root, label, |role| role != AccessibleRole::Text)
        .accessible_enabled()
        .unwrap_or(true)
}

pub fn value_of(root: &impl ElementRoot, label: &str) -> String {
    find(root, label)
        .accessible_value()
        .map(|value| value.to_string())
        .unwrap_or_default()
}

#[derive(Clone, Copy, Default)]
pub struct Mods {
    pub cmd: bool,
    pub shift: bool,
}

pub const CMD: Mods = Mods {
    cmd: true,
    shift: false,
};
pub const SHIFT: Mods = Mods {
    cmd: false,
    shift: true,
};
pub const CMD_SHIFT: Mods = Mods {
    cmd: true,
    shift: true,
};

fn send(window: &slint::Window, text: slint::SharedString, pressed: bool) {
    let event = if pressed {
        WindowEvent::KeyPressed { text }
    } else {
        WindowEvent::KeyReleased { text }
    };
    window.dispatch_event(event);
}

/// Presses `text` with modifiers. Slint reports ⌘ as `control` on macOS, so ⌘ is `Key::Control`.
pub fn key(component: &impl ComponentHandle, text: &str, mods: Mods) {
    let window = component.window();
    if mods.cmd {
        send(window, Key::Control.into(), true);
    }
    if mods.shift {
        send(window, Key::Shift.into(), true);
    }
    send(window, text.into(), true);
    send(window, text.into(), false);
    if mods.shift {
        send(window, Key::Shift.into(), false);
    }
    if mods.cmd {
        send(window, Key::Control.into(), false);
    }
    pump();
}

pub fn special(key_code: Key) -> String {
    char::from(key_code).to_string()
}

pub fn set_size(component: &impl ComponentHandle, width: f32, height: f32) {
    component
        .window()
        .set_size(slint::LogicalSize::new(width, height));
    pump();
}
