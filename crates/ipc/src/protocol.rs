//! Messages exchanged over the socket.
//!
//! Compatibility rule: [`UiMessage::Hello`], [`DaemonMessage::Refused`] and [`Refusal`] keep their
//! variant positions and fields forever, so a UI and a daemon of different versions can still
//! tell each other that they differ. Everything else may change with [`PROTOCOL_VERSION`].

use std::{sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::dto::{
    AccountDto, AttachmentDto, AuthRequestDto, BackupModeDto, BackupOutcomeDto, BackupStatusDto,
    BatchActionDto, CollectionDto, CopyFieldDto, EmergencyReplyDto, EmergencyRequestDto, FilterDto,
    FolderDto, ItemCountsDto, ItemDraftDto, ItemSummaryDto, LoginRequestDto, LoginStepDto,
    OrganizationDto, PasswordHistoryEntryDto, PasswordReportDto, RestoreOutcomeDto, SendDraftDto,
    SendSummaryDto, SessionStateDto, TotpCodeDto, TwoFactorAnswerDto, WireError,
};

pub const PROTOCOL_VERSION: u32 = 46;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Login waits on the KDF and the server, sync and attachments on transfers, a Touch ID unlock
/// on the user.
const LONG_TIMEOUT: Duration = Duration::from_mins(10);
/// A restore creates items one request at a time and uploads every attachment; a large vault
/// takes well over the long timeout, and the daemon goes on after the client stops waiting.
const RESTORE_TIMEOUT: Duration = Duration::from_hours(4);
/// The V2 upgrade runs requests each allowed a sync's 10 minutes: seven for a failed retry
/// (settle, sync, rotation data, rotation, settle, then sync and rotation data to look for rows
/// under its key), about twice that after a 409, plus the KDF. The daemon finishes it even after
/// the client stops waiting.
const UPGRADE_TIMEOUT: Duration = Duration::from_hours(3);
/// A password change waits for a sync in progress and then runs its own, each allowed 10 minutes,
/// before the change and the new login. Giving up earlier would leave the user unsure which
/// password is the right one.
const PASSWORD_CHANGE_TIMEOUT: Duration = Duration::from_mins(30);

/// On Linux a first copy waits for the user to answer the desktop's clipboard permission dialog;
/// the daemon gives up on that after four minutes and must be the one to say so.
const CLIPBOARD_TIMEOUT: Duration = if cfg!(target_os = "linux") {
    Duration::from_mins(5)
} else {
    DEFAULT_TIMEOUT
};

/// UI -> daemon.
#[derive(Serialize, Deserialize)]
pub enum UiMessage {
    /// First message on every connection.
    Hello {
        protocol_version: u32,
    },
    Request {
        id: u64,
        call: Call,
    },
    SshApprovalReply {
        request_id: u64,
        approved: bool,
        remember: SshRemember,
    },
    /// Fire-and-forget news from the UI process; never answered.
    Notice(UiNotice),
    BrowserPromptReply {
        request_id: u64,
        reply: BrowserReply,
    },
}

/// What the UI process tells the daemon outside of `VaultService` calls.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UiNotice {
    /// `settings.json` was rewritten; the daemon re-reads it (hotkey, lock timeout, SSH agent).
    SettingsChanged,
    /// The user typed or clicked in a UI window; resets the lock timeout.
    Activity,
    /// The UI's main loop got to the daemon's event `seq` (see [`Event::Command`]), so the daemon
    /// can tell a hung UI from a slow one. Covers every earlier event too, so a dropped notice is
    /// made up for by the next.
    Alive(u64),
    /// A native modal dialog (file panel) holds the main loop; `false` when it closed.
    Modal(bool),
    /// A Settings shortcut recorder waits for a key (`false`: it stopped). The daemon's global
    /// hotkeys would take the press first, so they are off meanwhile.
    ShortcutRecording(bool),
    /// Not sent by a UI: the server queues it when a UI session ends, however it ended, so
    /// whatever the UI turned on (a hotkey pause) can be undone.
    Disconnected,
    /// Settings' "Change in system settings…": the daemon opens the desktop's shortcut dialog for
    /// the shortcuts it bound through the GlobalShortcuts portal.
    ConfigureShortcuts,
    /// Settings' "Forget" on a remembered SSH key (its cipher id), or on all of them (`None`).
    ForgetSshApproval(Option<String>),
}

/// Daemon -> UI.
#[derive(Serialize, Deserialize)]
pub enum DaemonMessage {
    /// Sent instead of [`DaemonMessage::Welcome`]; the daemon closes the socket right after.
    Refused(Refusal),
    Welcome(Box<Welcome>),
    Response {
        id: u64,
        result: Result<Reply, WireError>,
    },
    Event(Event),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    VersionMismatch {
        daemon: u32,
    },
    /// Another UI process holds the connection.
    Busy,
}

/// The handshake answer; it fills the client cache before the first call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub protocol_version: u32,
    /// Current value of the vault's `changes()` counter.
    pub revision: u64,
    pub snapshot: Snapshot,
}

/// What the UI reads synchronously and often, cached in the UI process. The daemon sends a fresh
/// one before every `Changed` and before the response to any state-changing call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub state: SessionStateDto,
    pub accounts: Vec<AccountDto>,
    pub is_offline: bool,
    /// Unix seconds of the last finished sync.
    pub last_sync: Option<u64>,
    pub folders: Result<Vec<FolderDto>, WireError>,
    pub organizations: Result<Vec<OrganizationDto>, WireError>,
    pub collections: Result<Vec<CollectionDto>, WireError>,
    pub counts: Result<ItemCountsDto, WireError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Event {
    Snapshot(Box<Snapshot>),
    /// New value of the vault's `changes()` counter.
    Changed(u64),
    OfflineChanged(bool),
    /// `seq` is the daemon's number for a command or SSH approval, increasing in the order it
    /// queued them; the UI acknowledges it with [`UiNotice::Alive`] from its main loop.
    Command {
        seq: u64,
        command: UiCommand,
    },
    /// Answer with [`UiMessage::SshApprovalReply`] carrying the same `request_id`.
    SshApproval {
        seq: u64,
        request_id: u64,
        prompt: SshPrompt,
    },
    /// Stands in for event `seq` that was withdrawn before it got here (an SSH approval the agent
    /// stopped waiting for); nothing to show, but it is acknowledged like the others.
    Skipped(u64),
    /// The daemon is quitting; the UI process should exit.
    Shutdown,
    BrowserPrompt {
        seq: u64,
        request_id: u64,
        prompt: BrowserPrompt,
    },
}

/// The app that was in front when the user asked for the Quick Panel; auto-type gives the focus
/// back to it and types there.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TypingTarget {
    pub pid: i32,
    pub name: String,
}

/// What the daemon asks the UI process to show.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UiCommand {
    ShowManager,
    /// `target` is read by the daemon when the request arrives: the UI process activates itself
    /// when it starts or shows a window, so by the time it sees the command the app the user
    /// was in is no longer in front.
    ShowQuickPanel {
        target: Option<TypingTarget>,
    },
    ShowUnlock,
    ShowLogin,
    ShowSettings,
    ShowGenerator,
    /// The Manager's New Send form, filled from `prefill` when the CLI asked with options.
    ShowNewSend {
        prefill: Option<SendPrefill>,
    },
    /// Another device asked to log in to the active account ("Log in with device" there); the
    /// UI shows the requests still waiting for an answer.
    ShowLoginRequests,
    /// The lock screen, with Touch ID offered once right away; after the unlock nothing else
    /// opens. For "Ask to unlock on start" and for SSH requests before the first unlock.
    UnlockInTray,
    /// The daemon rewrote `settings.json` (theme from the tray menu); re-read it.
    ReloadSettings,
    /// The global hotkey: open the Quick Panel, or close it when it is open. `target` as for
    /// [`UiCommand::ShowQuickPanel`].
    ToggleQuickPanel {
        target: Option<TypingTarget>,
    },
    /// The tray's "Sync now" ended; `error` is why it failed. Sent only to a running UI, which
    /// shows it if a window is open.
    SyncFinished {
        error: Option<vk_i18n::Message>,
    },
    /// A message from a daemon-side flow (a browser save that failed). Never opens a window on
    /// its own: it waits for the next one.
    Toast {
        text: vk_i18n::Message,
        error: bool,
    },
    /// The daemon could not start the SSH agent the saved setting asks for; `message` says why
    /// and what to do. The UI turns the setting off so Settings does not show a dead agent as on.
    SshAgentFailed {
        message: vk_i18n::Message,
    },
    /// Which global shortcuts the OS refused to register (taken by another app or reserved).
    /// Always the full picture, so it also clears a notice that no longer applies.
    HotkeyIssues {
        refused: PerSlot<bool>,
    },
    /// The SSH keys approved without asking again; always the full list, so an empty one clears
    /// the Settings block.
    SshRemembered {
        keys: Vec<SshRememberedKey>,
    },
    /// Who owns the shortcuts: Settings shows the desktop's own description of each (portal) or
    /// the compositor lines to paste (manual) instead of the plain recorders. Linux only.
    HotkeyBindings {
        mode: HotkeyMode,
        triggers: PerSlot<String>,
    },
    /// A single-use `xdg-activation` token for the window the next command opens, queued right
    /// before it. Linux only; the compositor ties focus to it.
    ActivationToken {
        token: ActivationToken,
    },
}

/// An `xdg-activation` token. A token is a bearer secret for one focus grant, so `Debug` hides it.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActivationToken(String);

impl ActivationToken {
    #[must_use]
    pub const fn new(token: String) -> Self {
        Self(token)
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for ActivationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActivationToken(..)")
    }
}

/// The global shortcuts, in the order Settings lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HotkeySlot {
    QuickPanel,
    Generator,
    NewSend,
}

impl HotkeySlot {
    pub const ALL: [Self; 3] = [Self::QuickPanel, Self::Generator, Self::NewSend];

    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// One value per [`HotkeySlot`], indexed by the slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PerSlot<T>(pub [T; 3]);

impl<T> std::ops::Index<HotkeySlot> for PerSlot<T> {
    type Output = T;

    fn index(&self, slot: HotkeySlot) -> &T {
        &self.0[slot.index()]
    }
}

impl<T> std::ops::IndexMut<HotkeySlot> for PerSlot<T> {
    fn index_mut(&mut self, slot: HotkeySlot) -> &mut T {
        &mut self.0[slot.index()]
    }
}

impl<T> PerSlot<T> {
    #[must_use]
    pub fn from_fn(value: impl FnMut(HotkeySlot) -> T) -> Self {
        Self(HotkeySlot::ALL.map(value))
    }
}

impl PerSlot<bool> {
    #[must_use]
    pub fn any(&self) -> bool {
        self.0.contains(&true)
    }
}

/// What `vaultkeeper send` put in the New Send form. It may carry the text and a password, so
/// `Debug` shows nothing and every value hashes alike (`UiCommand` needs `Hash`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendPrefill {
    /// Its deletion date is unused: the form counts `lifetime` from when it opens, which may be
    /// long after an unlock.
    pub draft: Box<SendDraftDto>,
    pub lifetime: i64,
}

impl std::hash::Hash for SendPrefill {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

impl std::fmt::Debug for SendPrefill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SendPrefill(..)")
    }
}

/// How a shortcut reaches the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum HotkeyMode {
    /// The daemon registers the saved accelerator itself (macOS, Windows).
    #[default]
    Recorder,
    /// The desktop's GlobalShortcuts portal holds the binding and may change it.
    Portal,
    /// No portal backend: the user binds `vaultkeeper search` in the compositor.
    Manual,
    /// The portal holds a session but its dialog for the shortcuts is not answered yet. Last,
    /// because the wire format carries the variant index.
    PortalPending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SshApprovalKind {
    /// A sign request for one key.
    Sign,
    /// The agent wants to list keys before the vault was first unlocked.
    List,
}

/// How long an approved SSH key is approved again without asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SshRemember {
    #[default]
    No,
    UntilLock,
    Minutes(u16),
}

/// One key the SSH agent signs with again without asking, as Settings lists it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SshRememberedKey {
    pub cipher_id: String,
    pub name: vk_i18n::Message,
    /// Unix seconds when the approval ends; `None` lasts until the vault locks.
    pub until_unix: Option<u64>,
    pub forwarding: bool,
}

/// The user's answer to an SSH approval. Dropping the sender instead counts as deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshDecision {
    pub approved: bool,
    pub remember: SshRemember,
}

impl SshDecision {
    pub const DENY: Self = Self {
        approved: false,
        remember: SshRemember::No,
    };

    #[must_use]
    pub const fn approve(remember: SshRemember) -> Self {
        Self {
            approved: true,
            remember,
        }
    }
}

/// Everything the approval window shows; the daemon resolves key names and fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshPrompt {
    pub kind: SshApprovalKind,
    pub process: vk_i18n::Message,
    pub pid: Option<u32>,
    pub key_name: vk_i18n::Message,
    pub fingerprint: String,
    /// The vault item behind the key; empty for list requests.
    pub cipher_id: String,
    /// The item is marked "Ask for master password": the prompt must verify it before approving.
    pub reprompt: bool,
    /// e.g. "git commit signing" or "agent forwarding".
    pub purpose: Option<vk_i18n::Message>,
    /// The app in front when the request arrived (usually the terminal running ssh); it gets
    /// the front back once the prompt is answered.
    pub return_to: Option<TypingTarget>,
}

/// Browser prompt content is supplied by the daemon, not by a web page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserPrompt {
    Pair {
        browser: String,
        fingerprint: String,
    },
    Fill {
        browser: String,
        host: String,
        insecure: bool,
        matches: Vec<ItemSummaryDto>,
        touch_id: bool,
        return_to: Option<TypingTarget>,
    },
    FillCard {
        browser: String,
        host: String,
        insecure: bool,
        cards: Vec<ItemSummaryDto>,
        touch_id: bool,
        return_to: Option<TypingTarget>,
    },
    Save {
        browser: String,
        host: String,
        username: String,
        update_of: Option<ItemSummaryDto>,
        choices: Vec<ItemSummaryDto>,
        return_to: Option<TypingTarget>,
        /// The password is one Vaultkeeper generated for this page.
        generated: bool,
        /// "New login" follows `choices`; the answer `Save { target: None }` picks it.
        allow_new: bool,
    },
    /// After an other-site fill the user confirmed: offer to add this site's address to the
    /// login, so it matches next time. The answer is `Save { target: Some(item) }` to add it and
    /// `Dismissed` otherwise. Shown without taking focus, like `Save`.
    AddAddress {
        browser: String,
        host: String,
        item: ItemSummaryDto,
    },
    /// A page asks for a vault passkey: to sign in (`save` false; `choices` are the logins holding
    /// one for the site) or to create one (`save` true; `choices` are logins to store it in). The
    /// answer is `Save { target }`, `None` meaning a new login, or `Dismissed` to leave the request
    /// to the browser. Touch ID follows in the daemon, unless `master_password` is set.
    Passkey {
        browser: String,
        host: String,
        save: bool,
        /// The account name the site gives a new passkey.
        user_name: String,
        choices: Vec<ItemSummaryDto>,
        return_to: Option<TypingTarget>,
        /// No biometric is available, so the prompt asks for the master password before it
        /// answers. The UI only checks it with `verify_master_password`; the daemon relies on
        /// the vault's own record of that check, never on the UI's word.
        master_password: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserReply {
    Dismissed,
    PairApproved,
    Fill {
        item_id: Arc<str>,
        confirmed_other_site: bool,
    },
    FillCard {
        item_id: Arc<str>,
    },
    Save {
        target: Option<Arc<str>>,
    },
    NeverForSite,
    /// The user moved to another window and the prompt went away on its own. Answered like
    /// `Dismissed`, but not counted as a cancel by the daemon's per-site cooldown.
    Abandoned,
}

/// Why a Touch ID enrolment or unlock in the daemon did not happen. Vault errors (locked, wrong
/// key) travel as [`WireError`] instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TouchIdFailure {
    #[error("Touch ID is not available")]
    Unavailable,
    #[error("cancelled")]
    Cancelled,
    /// The enrolment can never work again (fingerprints changed, corrupt file); the daemon has
    /// already removed it.
    #[error("fingerprints changed since enrolment")]
    Invalidated,
    /// The UI asked for an account that is no longer the active one.
    #[error("the active account changed")]
    AccountChanged,
    /// The system biometric has no gesture set up for this user (Windows Hello without a PIN).
    #[error("biometric authentication is not set up")]
    NotSetUp,
    #[error("{}", .0.english())]
    Failed(vk_i18n::Message),
}

/// One variant per `VaultService` method, except that key material never crosses the socket:
/// Touch ID enrolment and unlock run inside the daemon, and SSH keys stay with its agent.
/// Paths travel as raw OS bytes.
#[derive(Serialize, Deserialize)]
pub enum Call {
    State,
    Changes,
    Login {
        request: LoginRequestDto,
        two_factor: Option<TwoFactorAnswerDto>,
        new_device_otp: Option<String>,
    },
    SendEmailCode,
    StartDeviceLogin {
        server: String,
        email: String,
    },
    DeviceLogin {
        two_factor: Option<TwoFactorAnswerDto>,
        new_device_otp: Option<String>,
    },
    CancelDeviceLogin,
    UnlockWithPassword(Zeroizing<String>),
    UnlockWithPin(Zeroizing<String>),
    SetPin(Zeroizing<String>),
    RemovePin,
    AuthRequests,
    AnswerAuthRequest {
        id: Arc<str>,
        approve: bool,
    },
    /// Wraps the unlocked vault's user key for `account_id` (which must be the active account)
    /// in the Secure Enclave. Never prompts.
    EnrollTouchId {
        account_id: String,
        /// The UI's window handle (Windows) so the Hello dialog is parented to it; the daemon
        /// checks that it belongs to its UI child before using it. Other platforms leave it unset.
        #[serde(default)]
        parent_window: Option<u64>,
    },
    /// The daemon shows the Touch ID prompt, unwraps the key and unlocks `account_id`.
    UnlockWithTouchId {
        account_id: String,
        #[serde(default)]
        parent_window: Option<u64>,
    },
    VerifyMasterPassword(Zeroizing<String>),
    /// Upgrades the active account to V2 encryption with its master password.
    UpgradeEncryption(Zeroizing<String>),
    /// Changes the active account's master password; answered with [`Reply::PasswordChanged`].
    ChangeMasterPassword {
        current: Zeroizing<String>,
        new: Zeroizing<String>,
        hint: String,
    },
    /// Asks a server for the master password hint; answered with [`Reply::PasswordHint`].
    RequestPasswordHint {
        server: String,
        email: String,
    },
    Lock,
    Logout,
    Accounts,
    SwitchAccount(String),
    BeginAddAccount,
    Sync,
    IsOffline,
    Search {
        query: String,
        filter: FilterDto,
    },
    Folders,
    Organizations,
    Collections,
    Reveal {
        id: Arc<str>,
        field: CopyFieldDto,
    },
    Totp {
        id: Arc<str>,
        unix_time: u64,
    },
    Draft(Arc<str>),
    Save {
        id: Option<Arc<str>>,
        draft: Box<ItemDraftDto>,
    },
    SaveClone {
        source: Arc<str>,
        draft: Box<ItemDraftDto>,
    },
    Attachments(Arc<str>),
    DownloadAttachment {
        id: Arc<str>,
        attachment_id: String,
        dest: Vec<u8>,
    },
    UploadAttachment {
        id: Arc<str>,
        source: Vec<u8>,
    },
    DeleteAttachment {
        id: Arc<str>,
        attachment_id: String,
    },
    AssignCollections {
        id: Arc<str>,
        organization_id: String,
        collection_ids: Vec<Arc<str>>,
    },
    Trash(Arc<str>),
    Restore(Arc<str>),
    Archive(Arc<str>),
    Unarchive(Arc<str>),
    DeletePermanently(Arc<str>),
    CreateFolder(String),
    RenameFolder {
        id: String,
        name: String,
    },
    DeleteFolder(String),
    Sends,
    SendDraft(Arc<str>),
    /// The share link, which carries the Send's key; it crosses only when asked for.
    SendLink(Arc<str>),
    SaveSend {
        id: Option<Arc<str>>,
        draft: Box<SendDraftDto>,
    },
    DeleteSend(Arc<str>),
    RemoveSendPassword(Arc<str>),
    ProbeServer(String),
    /// The daemon puts `text` on the clipboard and owns its auto-clear.
    CopyToClipboard {
        text: Zeroizing<String>,
        clear_after_secs: Option<u64>,
    },
    /// Clears the clipboard if it still holds the daemon's last copy.
    ClearClipboard,
    /// The website icon of a host, as encoded image bytes.
    SiteIcon(String),
    CreateFileSend {
        draft: Box<SendDraftDto>,
        source: Vec<u8>,
    },
    /// Passwords generated for web pages that were not saved yet.
    GeneratedPasswords,
    RevealGenerated(u64),
    SaveGenerated(u64),
    ForgetGenerated(u64),
    /// The daemon's protection chains, probed again.
    SecurityStatus,
    /// Reused and weak passwords; with `exposed` the breach lookup of each password, with
    /// `site_breaches` the breached sites of each login.
    PasswordReport {
        exposed: bool,
        site_breaches: bool,
    },
    /// Ends the breach lookups of the password report in flight.
    CancelPasswordReport,
    PasswordHistory(Arc<str>),
    Emergency(EmergencyRequestDto),
    BackupStatus,
    SetBackupPassword {
        master_password: Zeroizing<String>,
        /// `None` removes the stored password.
        password: Option<Zeroizing<String>>,
    },
    /// A scheduled-style backup or an export into `folder` (path bytes).
    Backup {
        folder: Vec<u8>,
        mode: BackupModeDto,
    },
    EmptyTrash,
    /// One action on many items; the answer is how many it changed.
    Batch {
        ids: Vec<Arc<str>>,
        action: BatchActionDto,
    },
    /// Restores the backup `file` (path bytes) into the active account.
    RestoreBackup {
        file: Vec<u8>,
        password: Option<Zeroizing<String>>,
    },
}

impl Call {
    /// How long the client waits for the response.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        match self {
            Self::Login { .. }
            | Self::StartDeviceLogin { .. }
            | Self::DeviceLogin { .. }
            | Self::UnlockWithPin(_)
            | Self::SetPin(_)
            | Self::UnlockWithPassword(_)
            | Self::VerifyMasterPassword(_)
            | Self::RequestPasswordHint { .. }
            | Self::EnrollTouchId { .. }
            | Self::UnlockWithTouchId { .. }
            | Self::Sync
            | Self::PasswordReport { .. }
            | Self::DownloadAttachment { .. }
            | Self::UploadAttachment { .. }
            | Self::CreateFileSend { .. }
            | Self::DeleteAttachment { .. }
            | Self::Emergency(_)
            | Self::SetBackupPassword { .. }
            | Self::Backup { .. }
            | Self::EmptyTrash
            | Self::Batch { .. } => LONG_TIMEOUT,
            Self::RestoreBackup { .. } => RESTORE_TIMEOUT,
            Self::UpgradeEncryption(_) => UPGRADE_TIMEOUT,
            Self::ChangeMasterPassword { .. } => PASSWORD_CHANGE_TIMEOUT,
            Self::CopyToClipboard { .. } => CLIPBOARD_TIMEOUT,
            _ => DEFAULT_TIMEOUT,
        }
    }

    /// Calls that may change what [`Snapshot`] holds; the daemon refreshes the client's cache
    /// before it answers them, even when the vault did not bump its change counter.
    #[must_use]
    pub const fn changes_state(&self) -> bool {
        !matches!(
            self,
            Self::State
                | Self::Changes
                | Self::EnrollTouchId { .. }
                | Self::VerifyMasterPassword(_)
                | Self::RequestPasswordHint { .. }
                | Self::Accounts
                | Self::IsOffline
                | Self::Search { .. }
                | Self::Folders
                | Self::Organizations
                | Self::Collections
                | Self::Reveal { .. }
                | Self::Totp { .. }
                | Self::Draft(_)
                | Self::PasswordHistory(_)
                | Self::Attachments(_)
                | Self::Sends
                | Self::SendDraft(_)
                | Self::SendLink(_)
                | Self::DownloadAttachment { .. }
                | Self::ProbeServer(_)
                | Self::CopyToClipboard { .. }
                | Self::ClearClipboard
                | Self::SiteIcon(_)
                | Self::GeneratedPasswords
                | Self::RevealGenerated(_)
                | Self::SecurityStatus
                | Self::PasswordReport { .. }
                | Self::CancelPasswordReport
                | Self::AuthRequests
                | Self::StartDeviceLogin { .. }
                | Self::BackupStatus
        )
    }

    /// Calls answered at once that must not wait behind slow ones for a slot: a lock has to
    /// take effect even while every slot runs a long report or transfer.
    #[must_use]
    pub const fn skips_call_limits(&self) -> bool {
        matches!(self, Self::Lock | Self::CancelPasswordReport)
    }
}

/// The successful result of a [`Call`].
#[derive(Serialize, Deserialize)]
pub enum Reply {
    Unit,
    Bool(bool),
    Revision(u64),
    State(SessionStateDto),
    LoginStep(LoginStepDto),
    TouchId(Result<(), TouchIdFailure>),
    Copied(Result<(), vk_i18n::Message>),
    Accounts(Vec<AccountDto>),
    Items(Vec<ItemSummaryDto>),
    Folders(Vec<FolderDto>),
    Organizations(Vec<OrganizationDto>),
    Collections(Vec<CollectionDto>),
    Secret(Zeroizing<String>),
    Totp(TotpCodeDto),
    Draft(Box<ItemDraftDto>),
    ItemId(Arc<str>),
    Attachments(Vec<AttachmentDto>),
    Attachment(AttachmentDto),
    Folder(FolderDto),
    Sends(Vec<SendSummaryDto>),
    Send(SendSummaryDto),
    SendDraft(Box<SendDraftDto>),
    ServerProbe {
        software: Option<String>,
        version: Option<String>,
    },
    SiteIcon(crate::SiteIcon),
    Generated(Vec<crate::GeneratedDto>),
    Security(crate::SecurityReportDto),
    PasswordReport(PasswordReportDto),
    Text(String),
    AuthRequests(Vec<AuthRequestDto>),
    PasswordHistory(Vec<PasswordHistoryEntryDto>),
    Emergency(EmergencyReplyDto),
    BackupStatus(BackupStatusDto),
    Backup(BackupOutcomeDto),
    Count(u64),
    RestoreBackup(RestoreOutcomeDto),
    PasswordChanged {
        signed_in: bool,
    },
    /// The hint when the server shows it; `None` when it sends it by email.
    PasswordHint(Option<String>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{HEADER_LEN, decode, encode};

    #[test]
    fn handshake_variants_keep_their_wire_positions() {
        let refused = encode(&DaemonMessage::Refused(Refusal::VersionMismatch {
            daemon: 7,
        }))
        .expect("encode");
        // Refused = variant 0, VersionMismatch = variant 0, then the version as a varint.
        assert_eq!(&refused[HEADER_LEN..], &[0, 0, 7]);
        let busy = encode(&DaemonMessage::Refused(Refusal::Busy)).expect("encode");
        assert_eq!(&busy[HEADER_LEN..], &[0, 1]);
    }

    #[test]
    fn the_password_report_gets_the_long_timeout_and_leaves_the_snapshot_alone() {
        for (exposed, site_breaches) in [(false, false), (true, false), (false, true)] {
            let call = Call::PasswordReport {
                exposed,
                site_breaches,
            };
            assert_eq!(call.timeout(), LONG_TIMEOUT);
            assert!(!call.changes_state());
            assert!(!call.skips_call_limits());
        }
        assert!(!Call::CancelPasswordReport.changes_state());
    }

    #[test]
    fn backups_get_the_long_timeout_and_status_reads_leave_the_snapshot_alone() {
        let backup = Call::Backup {
            folder: b"/tmp".to_vec(),
            mode: BackupModeDto::Scheduled { keep: 7 },
        };
        assert_eq!(backup.timeout(), LONG_TIMEOUT);
        let password = Call::SetBackupPassword {
            master_password: Zeroizing::new("m".to_owned()),
            password: None,
        };
        assert_eq!(password.timeout(), LONG_TIMEOUT);
        assert!(!Call::BackupStatus.changes_state());
        assert_eq!(Call::BackupStatus.timeout(), DEFAULT_TIMEOUT);
        let restore = Call::RestoreBackup {
            file: b"/tmp/backup.json".to_vec(),
            password: None,
        };
        assert_eq!(restore.timeout(), RESTORE_TIMEOUT);
        assert!(restore.timeout() > LONG_TIMEOUT);
        assert!(restore.changes_state());
    }

    #[test]
    fn only_lock_and_report_cancel_skip_the_call_limits() {
        assert!(Call::Lock.skips_call_limits());
        assert!(Call::CancelPasswordReport.skips_call_limits());
        assert!(!Call::Sync.skips_call_limits());
        assert!(!Call::Folders.skips_call_limits());
    }

    #[test]
    fn key_derivation_and_hello_enrolment_get_the_long_timeout() {
        let password = || Zeroizing::new("p".to_owned());
        assert_eq!(Call::UnlockWithPassword(password()).timeout(), LONG_TIMEOUT);
        assert_eq!(
            Call::VerifyMasterPassword(password()).timeout(),
            LONG_TIMEOUT
        );
        assert_eq!(
            Call::EnrollTouchId {
                account_id: "a".to_owned(),
                parent_window: None
            }
            .timeout(),
            LONG_TIMEOUT,
            "the first Windows Hello key creation can prompt"
        );
    }

    #[test]
    fn network_calls_get_the_long_timeout() {
        assert_eq!(Call::Sync.timeout(), LONG_TIMEOUT);
        assert_eq!(
            Call::UploadAttachment {
                id: "i".into(),
                source: Vec::new()
            }
            .timeout(),
            LONG_TIMEOUT
        );
        assert_eq!(
            Call::UnlockWithTouchId {
                account_id: "a".to_owned(),
                parent_window: None
            }
            .timeout(),
            LONG_TIMEOUT,
            "the user may take a while to touch the sensor"
        );
        assert_eq!(Call::Folders.timeout(), DEFAULT_TIMEOUT);
        let copy = Call::CopyToClipboard {
            text: Zeroizing::new("x".to_owned()),
            clear_after_secs: None,
        };
        // The daemon's own wait for the permission dialog is four minutes.
        let expected = if cfg!(target_os = "linux") {
            Duration::from_mins(5)
        } else {
            DEFAULT_TIMEOUT
        };
        assert_eq!(copy.timeout(), expected);
        assert_eq!(Call::Lock.timeout(), DEFAULT_TIMEOUT);
    }

    #[test]
    fn reads_do_not_change_state_and_writes_do() {
        assert!(!Call::State.changes_state());
        assert!(
            !Call::Search {
                query: String::new(),
                filter: FilterDto::default()
            }
            .changes_state()
        );
        assert!(Call::Lock.changes_state());
        assert!(Call::UnlockWithPassword(Zeroizing::new(String::new())).changes_state());
        assert!(Call::SwitchAccount("a".to_owned()).changes_state());
        assert!(Call::CreateFolder("x".to_owned()).changes_state());
        assert!(!Call::ProbeServer("https://vault.example".to_owned()).changes_state());
        let account_id = "a".to_owned();
        assert!(
            !Call::EnrollTouchId {
                account_id: account_id.clone(),
                parent_window: None
            }
            .changes_state()
        );
        assert!(
            Call::UnlockWithTouchId {
                account_id,
                parent_window: None
            }
            .changes_state()
        );
        assert!(
            !Call::CopyToClipboard {
                text: Zeroizing::new("x".to_owned()),
                clear_after_secs: Some(30)
            }
            .changes_state()
        );
        assert!(!Call::ClearClipboard.changes_state());
        assert!(!Call::Sends.changes_state());
        assert!(!Call::SendLink("s".into()).changes_state());
        assert!(Call::DeleteSend("s".into()).changes_state());
        assert!(Call::RemoveSendPassword("s".into()).changes_state());
    }

    #[test]
    fn notices_decode_back() {
        let frame = encode(&UiMessage::Notice(UiNotice::SettingsChanged)).expect("encode");
        let UiMessage::Notice(notice) = decode(&frame[HEADER_LEN..]).expect("decode") else {
            panic!("wrong message");
        };
        assert_eq!(notice, UiNotice::SettingsChanged);
    }

    #[test]
    fn quick_panel_commands_carry_their_typing_target() {
        let safari = TypingTarget {
            pid: 812,
            name: "Safari".to_owned(),
        };
        for command in [
            UiCommand::ToggleQuickPanel {
                target: Some(safari.clone()),
            },
            UiCommand::ShowQuickPanel {
                target: Some(safari.clone()),
            },
            UiCommand::ToggleQuickPanel { target: None },
        ] {
            let frame = encode(&DaemonMessage::Event(Event::Command {
                seq: 3,
                command: command.clone(),
            }))
            .expect("encode");
            let DaemonMessage::Event(Event::Command {
                seq: 3,
                command: back,
            }) = decode(&frame[HEADER_LEN..]).expect("decode")
            else {
                panic!("wrong message");
            };
            assert_eq!(back, command);
        }
    }

    #[test]
    fn requests_decode_back() {
        let frame = encode(&UiMessage::Request {
            id: 9,
            call: Call::Reveal {
                id: "item".into(),
                field: CopyFieldDto::Custom(2),
            },
        })
        .expect("encode");
        let UiMessage::Request {
            id: 9,
            call: Call::Reveal { id, field },
        } = decode(&frame[HEADER_LEN..]).expect("decode")
        else {
            panic!("wrong message");
        };
        assert_eq!((id.as_ref(), field), ("item", CopyFieldDto::Custom(2)));
    }

    #[test]
    fn an_activation_token_hands_out_its_text_but_hides_it_from_debug() {
        let token = ActivationToken::new("xdg-secret".to_owned());
        assert_eq!(format!("{token:?}"), "ActivationToken(..)");
        assert_eq!(token.into_inner(), "xdg-secret");
    }
}
